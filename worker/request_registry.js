/**
 * Trust Layer — Request Lifecycle Registry v1.0 (Phase 1B.2)
 *
 * Implements a bounded, request-scoped lifecycle registry with:
 * 1. Immutable traceRequestId per admitted Playwright request.
 * 2. Enumerable, bounded active request registry (max 128 active requests).
 * 3. Ring-buffered terminal history without retaining Playwright Request or Response references.
 * 4. Single-settlement state transitions: preserves POLICY_BLOCKED, ORIGIN_RESPONSE,
 *    CLIENT_BLOCKED, NETWORK_ERROR across duplicate, late, or out-of-order events.
 * 5. Deterministic session termination (TERMINATED_WITH_SESSION).
 * 6. Cryptographic policy-marker validation against an explicit reason allowlist.
 * 7. Response header minimization with sensitive parameter and Location redaction.
 * 8. Zero token, credential, cookie, or body retention.
 * 9. Separation of raw network observations from derived causal attributions.
 *    (DIRECTLY_OBSERVED only for direct browser API operations; clicks/forms stay UNATTRIBUTED).
 */

import { redactSensitiveUrl } from '../core/investigators/url_redaction.js';

export const MAX_ACTIVE_REQUESTS = 128;
export const MAX_TERMINAL_HISTORY = 512;

export const ALLOWED_POLICY_REASONS = Object.freeze(new Set([
  'PORT_BLOCKED',
  'DESTINATION_BLOCKED',
  'REQUEST_LIMIT',
  'METHOD_BLOCKED',
  'REQUEST_TOO_LARGE'
]));

export const ALLOWED_SAFE_HEADERS = Object.freeze(new Set([
  'content-type',
  'content-length',
  'server',
  'via',
  'location',
  'date',
  'x-request-id',
  'cf-ray'
]));

export function extractSafeResponseHeaders(rawHeaders, requestUrl = '') {
  if (!rawHeaders || typeof rawHeaders !== 'object') return {};
  const safe = {};
  for (const [key, value] of Object.entries(rawHeaders)) {
    const lowerKey = key.toLowerCase();
    if (ALLOWED_SAFE_HEADERS.has(lowerKey)) {
      let strVal = String(value ?? '').slice(0, 512);
      if (lowerKey === 'location') {
        strVal = redactSensitiveUrl(strVal, requestUrl);
      }
      safe[lowerKey] = strVal;
    }
  }
  return safe;
}

export function validatePolicyMarker(rawPolicyHeader, policyToken) {
  if (typeof policyToken !== 'string' || policyToken.length < 32 || typeof rawPolicyHeader !== 'string') {
    return { valid: false, reason: null, isUpstreamFailed: false };
  }

  const cleanHeader = rawPolicyHeader.trim();
  const prefix = `${policyToken}:`;
  if (!cleanHeader.startsWith(prefix)) {
    return { valid: false, reason: null, isUpstreamFailed: false };
  }

  const candidateReason = cleanHeader.slice(prefix.length);
  if (ALLOWED_POLICY_REASONS.has(candidateReason)) {
    return { valid: true, reason: candidateReason, isUpstreamFailed: false };
  }

  if (candidateReason === 'UPSTREAM_FAILED') {
    return { valid: false, reason: null, isUpstreamFailed: true };
  }

  return { valid: false, reason: null, isUpstreamFailed: false };
}

export class RequestRegistry {
  constructor(options = {}) {
    this.maxActiveRequests = Number.isInteger(options.maxActiveRequests) && options.maxActiveRequests > 0
      ? options.maxActiveRequests : MAX_ACTIVE_REQUESTS;
    this.maxTerminalHistory = Number.isInteger(options.maxTerminalHistory) && options.maxTerminalHistory > 0
      ? options.maxTerminalHistory : MAX_TERMINAL_HISTORY;

    this.policyToken = typeof options.policyToken === 'string' && options.policyToken.length >= 32
      ? options.policyToken
      : null;

    this.onLifecycleEvent = typeof options.onLifecycleEvent === 'function'
      ? options.onLifecycleEvent
      : null;

    // Enumerable active request registry: Playwright Request -> RequestRecord
    this.activeRequests = new Map();

    // Trace-ID to RequestRecord index for terminal lookup & query
    this.recordsById = new Map();

    // Ordered trace-IDs for bounded terminal history ring buffer
    this.terminalOrder = [];

    // Capacity and telemetry metrics
    this.counter = 0;
    this.unindexedRequestCount = 0;
    this.telemetryGapDetected = false;
    this.telemetryGapEvents = [];

    // Registry lifecycle status
    this.isClosed = false;
  }

  /**
   * Register a new incoming Playwright request.
   * If capacity is exceeded, the request proceeds unindexed without interference.
   * @param {object} pwRequest Playwright Request object
   * @returns {object|null} RequestRecord or null if unindexed/closed
   */
  registerRequest(pwRequest) {
    if (this.isClosed || !pwRequest) return null;

    if (this.activeRequests.has(pwRequest)) {
      return this.activeRequests.get(pwRequest);
    }

    if (this.activeRequests.size >= this.maxActiveRequests) {
      this.unindexedRequestCount++;
      this.telemetryGapDetected = true;
      const gapEvent = {
        type: 'telemetry_gap',
        reason: 'CAPACITY_EXCEEDED',
        capacityLimit: this.maxActiveRequests,
        unindexedCount: this.unindexedRequestCount,
        timestamp: Date.now()
      };
      this.telemetryGapEvents.push(gapEvent);
      if (this.onLifecycleEvent) {
        try { this.onLifecycleEvent('telemetry_gap', null, gapEvent); } catch {}
      }
      return null;
    }

    this.counter++;
    const traceRequestId = `req-${this.counter}`;
    const rawUrl = typeof pwRequest.url === 'function' ? pwRequest.url() : String(pwRequest.url || '');
    const rawMethod = typeof pwRequest.method === 'function' ? pwRequest.method() : String(pwRequest.method || 'GET');
    const rawResourceType = typeof pwRequest.resourceType === 'function' ? pwRequest.resourceType() : String(pwRequest.resourceType || 'other');
    const safeMethod = /^[A-Z]{1,16}$/.test(rawMethod) ? rawMethod : 'OTHER';
    const safeUrl = redactSensitiveUrl(rawUrl);

    const record = {
      traceRequestId,
      url: safeUrl,
      method: safeMethod,
      resourceType: rawResourceType,
      startedAt: new Date().toISOString(),
      timestampMs: Date.now(),
      isSettled: false,
      settledAt: null,
      intermediateOutcome: null,
      terminalOutcome: 'PENDING',
      responseOrigin: 'UNKNOWN',
      policyReason: null,
      statusCode: null,
      statusText: null,
      responseHeaders: null,
      networkError: null
    };

    this.activeRequests.set(pwRequest, record);
    this.recordsById.set(traceRequestId, record);

    if (this.onLifecycleEvent) {
      try { this.onLifecycleEvent('request_started', record); } catch {}
    }

    return record;
  }

  /**
   * Record a client-side policy abort before or during route handling (e.g. non-GET method).
   * @param {object} pwRequest Playwright Request object
   * @param {string} reason Reason description
   */
  recordClientAbort(pwRequest, reason = 'BLOCKED_BY_CLIENT') {
    if (this.isClosed || !pwRequest) return;
    const record = this.activeRequests.get(pwRequest);
    if (!record || record.isSettled) return;

    record.intermediateOutcome = 'CLIENT_BLOCKED';
    record.responseOrigin = 'CLIENT_POLICY';
    record.networkError = String(reason).slice(0, 256);
  }

  /**
   * Record HTTP response arrival and evaluate policy markers.
   * @param {object} pwRequest Playwright Request object
   * @param {object} pwResponse Playwright Response object
   */
  recordResponse(pwRequest, pwResponse) {
    if (this.isClosed || !pwRequest || !pwResponse) return;
    const record = this.activeRequests.get(pwRequest);
    if (!record || record.isSettled) return;

    const status = typeof pwResponse.status === 'function' ? pwResponse.status() : Number(pwResponse.status || 0);
    const statusText = typeof pwResponse.statusText === 'function' ? pwResponse.statusText() : String(pwResponse.statusText || '');
    const rawHeaders = typeof pwResponse.headers === 'function' ? (pwResponse.headers() || {}) : (pwResponse.headers || {});

    record.statusCode = status;
    record.statusText = statusText;
    record.responseHeaders = extractSafeResponseHeaders(rawHeaders, record.url);

    const validation = validatePolicyMarker(rawHeaders['x-trustlayer-egress-policy'], this.policyToken);

    if (validation.valid) {
      record.responseOrigin = 'EGRESS_PROXY_POLICY';
      record.policyReason = validation.reason;
      record.intermediateOutcome = 'POLICY_BLOCKED';
    } else if (validation.isUpstreamFailed) {
      record.responseOrigin = 'UNKNOWN';
      record.policyReason = null;
      record.intermediateOutcome = 'NETWORK_ERROR';
      record.networkError = 'EGRESS_PROXY_UPSTREAM_FAILED';
    } else if (status >= 200 && status < 600) {
      record.responseOrigin = 'TARGET_TLS_ENDPOINT';
      record.policyReason = null;
      record.intermediateOutcome = 'ORIGIN_RESPONSE';
    } else {
      record.responseOrigin = 'UNKNOWN';
      record.policyReason = null;
      record.intermediateOutcome = 'NETWORK_ERROR';
    }

    if (this.onLifecycleEvent) {
      try { this.onLifecycleEvent('response_received', record); } catch {}
    }
  }

  /**
   * Settle an active request on completion or failure. Single settlement guarantee.
   * @param {object} pwRequest Playwright Request object
   * @param {'requestfinished'|'requestfailed'} eventType Lifecycle event type
   * @param {string|null} failureText Optional failure text from Playwright failure()
   */
  settle(pwRequest, eventType, failureText = null) {
    if (this.isClosed || !pwRequest) return;
    const record = this.activeRequests.get(pwRequest);
    if (!record || record.isSettled) return;

    record.isSettled = true;
    record.settledAt = new Date().toISOString();

    if (eventType === 'requestfinished') {
      if (record.intermediateOutcome !== null) {
        // Preserves POLICY_BLOCKED, CLIENT_BLOCKED, ORIGIN_RESPONSE, or NETWORK_ERROR
        record.terminalOutcome = record.intermediateOutcome;
      } else {
        // Stream completed without response headers ever captured
        record.terminalOutcome = 'COMPLETED_NO_RESPONSE';
        record.responseOrigin = 'UNKNOWN';
      }
      if (this.onLifecycleEvent) {
        try { this.onLifecycleEvent('request_completed', record); } catch {}
      }
    } else if (eventType === 'requestfailed') {
      if (record.intermediateOutcome === 'POLICY_BLOCKED') {
        // Proxy policy block that immediately tore down the connection remains POLICY_BLOCKED
        record.terminalOutcome = 'POLICY_BLOCKED';
      } else if (record.intermediateOutcome === 'CLIENT_BLOCKED') {
        record.terminalOutcome = 'CLIENT_BLOCKED';
      } else if (record.intermediateOutcome === 'ORIGIN_RESPONSE') {
        // Origin response headers captured, but transfer aborted mid-stream
        record.terminalOutcome = 'ORIGIN_RESPONSE';
        record.networkError = failureText ? String(failureText).slice(0, 256) : 'STREAM_TRUNCATED';
      } else {
        record.terminalOutcome = 'NETWORK_ERROR';
        record.responseOrigin = 'UNKNOWN';
        record.networkError = failureText ? String(failureText).slice(0, 256) : 'REQUEST_FAILED';
      }
      if (this.onLifecycleEvent) {
        try { this.onLifecycleEvent('request_failed', record); } catch {}
      }
    }

    // Release raw Playwright Request reference from memory
    this.activeRequests.delete(pwRequest);

    // Maintain terminal history ring buffer
    this._maintainHistory(record);
  }

  /**
   * Close registry and settle all remaining in-flight requests on session termination.
   * @param {string} reason Termination reason
   */
  terminateAll(reason = 'TERMINATED_WITH_SESSION') {
    if (this.isClosed) return;
    this.isClosed = true;

    for (const [pwRequest, record] of Array.from(this.activeRequests.entries())) {
      if (!record.isSettled) {
        record.isSettled = true;
        record.settledAt = new Date().toISOString();
        record.terminalOutcome = 'TERMINATED_WITH_SESSION';
        record.responseOrigin = record.responseOrigin || 'UNKNOWN';
        record.networkError = String(reason).slice(0, 256);
        if (this.onLifecycleEvent) {
          try { this.onLifecycleEvent('request_failed', record, { terminated: true }); } catch {}
        }
        this._maintainHistory(record);
      }
    }

    this.activeRequests.clear();
  }

  /**
   * Produce a derived DIRECTLY_OBSERVED attribution record for unmediated browser API calls.
   * Ordinary clicks, form submissions, and timers remain strictly UNATTRIBUTED.
   * @param {string} actionCorrelationId Action ID
   * @param {object} pwRequest Playwright Request object
   * @param {object} pwResponse Playwright Response object
   * @returns {object|null} Derived attribution record or null
   */
  createDirectAttribution(actionCorrelationId, pwRequest, pwResponse) {
    if (!actionCorrelationId || !pwRequest) return null;
    const record = this.activeRequests.get(pwRequest) || this._findRecordByRequest(pwRequest);
    if (!record) return null;

    return {
      attributionTier: 'DIRECTLY_OBSERVED',
      actionCorrelationId: String(actionCorrelationId),
      traceRequestId: record.traceRequestId,
      method: record.method,
      url: record.url,
      statusCode: record.statusCode,
      terminalOutcome: record.terminalOutcome,
      timestamp: Date.now()
    };
  }

  _findRecordByRequest(pwRequest) {
    for (const record of this.recordsById.values()) {
      if (record.rawUrl && pwRequest.url && record.rawUrl === pwRequest.url()) {
        return record;
      }
    }
    return null;
  }

  _maintainHistory(record) {
    this.terminalOrder.push(record.traceRequestId);
    if (this.terminalOrder.length > this.maxTerminalHistory) {
      const oldestId = this.terminalOrder.shift();
      this.recordsById.delete(oldestId);
    }
  }

  getRecord(traceRequestId) {
    return this.recordsById.get(traceRequestId) || null;
  }

  getActiveCount() {
    return this.activeRequests.size;
  }

  getUnindexedCount() {
    return this.unindexedRequestCount;
  }

  hasTelemetryGap() {
    return this.telemetryGapDetected;
  }

  getTelemetryGaps() {
    return [...this.telemetryGapEvents];
  }

  getAllRecords() {
    return Array.from(this.recordsById.values()).map(r => ({ ...r }));
  }
}
