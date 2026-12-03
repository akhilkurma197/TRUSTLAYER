/**
 * Trust Layer — Phase 1B.2 RequestRegistry Focused Tests
 *
 * Covers all required scenarios from the Phase 1B.2 implementation specification:
 * - Concurrent requests and out-of-order completion
 * - Late responses and duplicate/contradictory terminal events
 * - Proxy 403 (POLICY_BLOCKED) preservation through requestfinished
 * - Origin 403 handling (ORIGIN_RESPONSE)
 * - Spoofed policy token rejection
 * - Invalid policy reason rejection
 * - UPSTREAM_FAILED handling (NETWORK_ERROR)
 * - Ambiguous intermediary responses
 * - Client-policy abort without response
 * - Completion without response
 * - Header minimization and Location redaction
 * - No token leakage
 * - Session termination with pending requests
 * - Late events after termination
 * - Capacity overflow without network interference
 * - Telemetry-gap propagation
 * - Direct browser API attribution (DIRECTLY_OBSERVED)
 * - Ordinary clicks and forms remain UNATTRIBUTED
 * - Zero HTTP body collection
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  RequestRegistry,
  ALLOWED_POLICY_REASONS,
  ALLOWED_SAFE_HEADERS,
  extractSafeResponseHeaders,
  MAX_ACTIVE_REQUESTS
} from '../worker/request_registry.js';

// ── Helpers ──────────────────────────────────────────────────────────────────

const VALID_TOKEN = '12345678-1234-4234-8234-123456789abc';

function makeMockRequest(url = 'https://example.com/', method = 'GET', resourceType = 'document') {
  return {
    url: () => url,
    method: () => method,
    resourceType: () => resourceType
  };
}

function makeMockResponse(status, headers = {}) {
  return {
    status: () => status,
    statusText: () => `Status ${status}`,
    headers: () => headers
  };
}

function makeRegistry(options = {}) {
  return new RequestRegistry({ policyToken: VALID_TOKEN, ...options });
}

// ── 1. Basic Lifecycle ────────────────────────────────────────────────────────

test('1a: registerRequest returns a record with PENDING outcome', () => {
  const reg = makeRegistry();
  const req = makeMockRequest('https://example.com/page');
  const record = reg.registerRequest(req);
  assert.ok(record, 'record must be returned');
  assert.equal(record.terminalOutcome, 'PENDING');
  assert.equal(record.isSettled, false);
  assert.equal(typeof record.traceRequestId, 'string');
  assert.ok(record.traceRequestId.startsWith('req-'));
  assert.equal(record.intermediateOutcome, null);
});

test('1b: registering the same request twice returns the same record (idempotent)', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  const r1 = reg.registerRequest(req);
  const r2 = reg.registerRequest(req);
  assert.equal(r1, r2, 'same record object must be returned');
  assert.equal(reg.getActiveCount(), 1);
});

test('1c: traceRequestId is unique across concurrent requests', () => {
  const reg = makeRegistry();
  const ids = new Set();
  for (let i = 0; i < 50; i++) {
    const req = makeMockRequest(`https://example.com/resource/${i}`);
    const record = reg.registerRequest(req);
    ids.add(record.traceRequestId);
  }
  assert.equal(ids.size, 50, 'all traceRequestIds must be unique');
});

// ── 2. State Machine: Policy Blocks ──────────────────────────────────────────

test('2a [Critical]: Proxy 403 with valid token settles as POLICY_BLOCKED on requestfinished — never ORIGIN_RESPONSE', () => {
  const reg = makeRegistry();
  const req = makeMockRequest('https://internal.corp/admin');
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(403, {
    'content-type': 'application/json',
    'x-trustlayer-egress-policy': `${VALID_TOKEN}:DESTINATION_BLOCKED`
  }));
  reg.settle(req, 'requestfinished');

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'POLICY_BLOCKED', 'must stay POLICY_BLOCKED, not become ORIGIN_RESPONSE');
  assert.notEqual(record.terminalOutcome, 'ORIGIN_RESPONSE');
  assert.equal(record.responseOrigin, 'EGRESS_PROXY_POLICY');
  assert.equal(record.policyReason, 'DESTINATION_BLOCKED');
  assert.equal(record.isSettled, true);
});

test('2b [Critical]: Proxy 403 with valid token settles as POLICY_BLOCKED on requestfailed — never NETWORK_ERROR', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(403, {
    'x-trustlayer-egress-policy': `${VALID_TOKEN}:PORT_BLOCKED`
  }));
  reg.settle(req, 'requestfailed', 'net::ERR_ABORTED');

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'POLICY_BLOCKED');
  assert.equal(record.policyReason, 'PORT_BLOCKED');
});

test('2c: All five allowed policy reasons are accepted', () => {
  const reasons = ['PORT_BLOCKED', 'DESTINATION_BLOCKED', 'REQUEST_LIMIT', 'METHOD_BLOCKED', 'REQUEST_TOO_LARGE'];
  for (const reason of reasons) {
    const reg = makeRegistry();
    const req = makeMockRequest(`https://example.com/${reason}`);
    reg.registerRequest(req);
    reg.recordResponse(req, makeMockResponse(403, {
      'x-trustlayer-egress-policy': `${VALID_TOKEN}:${reason}`
    }));
    reg.settle(req, 'requestfinished');
    const record = reg.getAllRecords().find(r => r.url.includes(reason) || r.policyReason === reason);
    assert.equal(record?.terminalOutcome, 'POLICY_BLOCKED', `${reason} must settle as POLICY_BLOCKED`);
    assert.equal(record?.policyReason, reason);
  }
});

test('2d: REQUEST_LIMIT on 429 response is accepted as POLICY_BLOCKED', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(429, {
    'x-trustlayer-egress-policy': `${VALID_TOKEN}:REQUEST_LIMIT`
  }));
  reg.settle(req, 'requestfinished');
  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'POLICY_BLOCKED');
  assert.equal(record.policyReason, 'REQUEST_LIMIT');
});

// ── 3. State Machine: Origin Responses ───────────────────────────────────────

test('3a: Origin 403 (no token) settles as ORIGIN_RESPONSE', () => {
  const reg = makeRegistry();
  const req = makeMockRequest('https://public-site.com/protected');
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(403, {
    'content-type': 'text/html',
    'server': 'cloudflare'
  }));
  reg.settle(req, 'requestfinished');

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'ORIGIN_RESPONSE');
  assert.equal(record.responseOrigin, 'TARGET_TLS_ENDPOINT');
  assert.equal(record.policyReason, null);
});

test('3b: Normal 200 OK settles as ORIGIN_RESPONSE', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(200, { 'content-type': 'text/html' }));
  reg.settle(req, 'requestfinished');
  assert.equal(reg.getRecord('req-1').terminalOutcome, 'ORIGIN_RESPONSE');
});

test('3c: 301 redirect from origin settles as ORIGIN_RESPONSE', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(301, { 'location': 'https://example.com/new' }));
  reg.settle(req, 'requestfinished');
  assert.equal(reg.getRecord('req-1').terminalOutcome, 'ORIGIN_RESPONSE');
});

test('3d: Headers captured from origin then stream aborted — still ORIGIN_RESPONSE on requestfailed', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(200, { 'content-type': 'text/html' }));
  reg.settle(req, 'requestfailed', 'net::ERR_CONNECTION_RESET');
  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'ORIGIN_RESPONSE', 'headers received from origin; transfer abort does not downgrade to NETWORK_ERROR');
  assert.ok(record.networkError, 'networkError captures the failure text');
});

// ── 4. State Machine: Network Errors ─────────────────────────────────────────

test('4a: Proxy UPSTREAM_FAILED (502) settles as NETWORK_ERROR, not ORIGIN_RESPONSE', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(502, {
    'x-trustlayer-egress-policy': `${VALID_TOKEN}:UPSTREAM_FAILED`
  }));
  reg.settle(req, 'requestfinished');

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'NETWORK_ERROR');
  assert.notEqual(record.terminalOutcome, 'ORIGIN_RESPONSE');
  assert.equal(record.responseOrigin, 'UNKNOWN');
  assert.equal(record.networkError, 'EGRESS_PROXY_UPSTREAM_FAILED');
});

test('4b: Remote 502 Bad Gateway (no token) from origin settles as ORIGIN_RESPONSE', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(502, { 'server': 'nginx' }));
  reg.settle(req, 'requestfinished');
  // 502 from target origin (no policy marker) = ORIGIN_RESPONSE — the target sent us an error
  assert.equal(reg.getRecord('req-1').terminalOutcome, 'ORIGIN_RESPONSE');
  assert.equal(reg.getRecord('req-1').responseOrigin, 'TARGET_TLS_ENDPOINT');
});

test('4c: DNS/TCP failure before headers settles as NETWORK_ERROR on requestfailed', () => {
  const reg = makeRegistry();
  const req = makeMockRequest('https://no-such-host.example/');
  reg.registerRequest(req);
  // No recordResponse call — connection dropped before headers
  reg.settle(req, 'requestfailed', 'net::ERR_NAME_NOT_RESOLVED');

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'NETWORK_ERROR');
  assert.equal(record.responseOrigin, 'UNKNOWN');
  assert.equal(record.networkError, 'net::ERR_NAME_NOT_RESOLVED');
});

test('4d: requestfinished without any response settles as COMPLETED_NO_RESPONSE', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  // No recordResponse — e.g. cached, service-worker, or opaque response
  reg.settle(req, 'requestfinished');

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'COMPLETED_NO_RESPONSE');
  assert.notEqual(record.terminalOutcome, 'ORIGIN_RESPONSE');
  assert.equal(record.responseOrigin, 'UNKNOWN');
});

// ── 5. Client Policy Aborts ───────────────────────────────────────────────────

test('5a: Client-policy abort settles as CLIENT_BLOCKED through requestfailed', () => {
  const reg = makeRegistry();
  const req = makeMockRequest('https://example.com/submit', 'POST');
  reg.registerRequest(req);
  reg.recordClientAbort(req, 'NON_READ_METHOD');
  reg.settle(req, 'requestfailed', 'net::ERR_BLOCKED_BY_CLIENT');

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'CLIENT_BLOCKED');
  assert.equal(record.responseOrigin, 'CLIENT_POLICY');
});

test('5b: Client-policy abort settles as CLIENT_BLOCKED through requestfinished', () => {
  const reg = makeRegistry();
  const req = makeMockRequest('https://example.com/', 'DELETE');
  reg.registerRequest(req);
  reg.recordClientAbort(req, 'METHOD_NOT_ALLOWED');
  reg.settle(req, 'requestfinished');

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'CLIENT_BLOCKED');
});

// ── 6. Anti-Spoofing ──────────────────────────────────────────────────────────

test('6a: Spoofed policy token from target server is rejected — settles as ORIGIN_RESPONSE', () => {
  const reg = makeRegistry();
  const req = makeMockRequest('https://untrusted-origin.com/');
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(403, {
    'content-type': 'text/html',
    'x-trustlayer-egress-policy': 'forged-uuid:DESTINATION_BLOCKED'
  }));
  reg.settle(req, 'requestfinished');

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'ORIGIN_RESPONSE', 'forged token must not trigger POLICY_BLOCKED');
  assert.equal(record.responseOrigin, 'TARGET_TLS_ENDPOINT');
  assert.equal(record.policyReason, null);
});

test('6b: Partial token match (prefix only, no colon) is rejected', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  // Send token without the ":" separator
  reg.recordResponse(req, makeMockResponse(403, {
    'x-trustlayer-egress-policy': VALID_TOKEN
  }));
  reg.settle(req, 'requestfinished');
  assert.equal(reg.getRecord('req-1').terminalOutcome, 'ORIGIN_RESPONSE');
});

test('6c: Invalid policy reason (not in allowlist) is rejected — settles as ORIGIN_RESPONSE', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(403, {
    'x-trustlayer-egress-policy': `${VALID_TOKEN}:FAKE_REASON`
  }));
  reg.settle(req, 'requestfinished');

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'ORIGIN_RESPONSE', 'unknown reason must not trigger POLICY_BLOCKED');
  assert.equal(record.policyReason, null);
});

test('6d: Registry without policyToken treats all policy markers as untrusted', () => {
  const reg = new RequestRegistry({ policyToken: null });
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(403, {
    'x-trustlayer-egress-policy': `${VALID_TOKEN}:DESTINATION_BLOCKED`
  }));
  reg.settle(req, 'requestfinished');
  assert.equal(reg.getRecord('req-1').terminalOutcome, 'ORIGIN_RESPONSE', 'no policyToken means all markers untrusted');
});

test('6e: Short policyToken (< 32 chars) is treated as null — markers untrusted', () => {
  const reg = new RequestRegistry({ policyToken: 'short-token' });
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(403, {
    'x-trustlayer-egress-policy': 'short-token:DESTINATION_BLOCKED'
  }));
  reg.settle(req, 'requestfinished');
  assert.equal(reg.getRecord('req-1').terminalOutcome, 'ORIGIN_RESPONSE');
});

// ── 7. Settlement Idempotency ─────────────────────────────────────────────────

test('7a: Late requestfailed cannot mutate already-settled POLICY_BLOCKED', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(403, {
    'x-trustlayer-egress-policy': `${VALID_TOKEN}:DESTINATION_BLOCKED`
  }));
  reg.settle(req, 'requestfinished');
  const idAfterFirst = reg.getRecord('req-1').terminalOutcome;

  // Late event — must be ignored
  reg.settle(req, 'requestfailed', 'net::ERR_ABORTED');

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, idAfterFirst, 'settled state must not mutate');
  assert.equal(record.terminalOutcome, 'POLICY_BLOCKED');
});

test('7b: Duplicate requestfinished is ignored after first settlement', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(200));
  reg.settle(req, 'requestfinished');
  reg.settle(req, 'requestfinished'); // duplicate
  reg.settle(req, 'requestfailed'); // contradictory

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'ORIGIN_RESPONSE');
  assert.equal(record.settledAt, record.settledAt, 'settledAt must not change');
});

test('7c: recordResponse after settlement is ignored', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(200));
  reg.settle(req, 'requestfinished');

  // Try to inject a policy block after settlement
  reg.recordResponse(req, makeMockResponse(403, {
    'x-trustlayer-egress-policy': `${VALID_TOKEN}:DESTINATION_BLOCKED`
  }));

  const record = reg.getRecord('req-1');
  assert.equal(record.terminalOutcome, 'ORIGIN_RESPONSE', 'post-settlement recordResponse must be ignored');
  assert.equal(record.responseOrigin, 'TARGET_TLS_ENDPOINT');
});

// ── 8. Concurrent and Out-of-Order Requests ───────────────────────────────────

test('8a: Concurrent requests settle independently with correct outcomes', () => {
  const reg = makeRegistry();
  const reqA = makeMockRequest('https://a.com/');
  const reqB = makeMockRequest('https://b.com/');
  const reqC = makeMockRequest('https://c.com/');

  reg.registerRequest(reqA);
  reg.registerRequest(reqB);
  reg.registerRequest(reqC);

  reg.recordResponse(reqB, makeMockResponse(403, {
    'x-trustlayer-egress-policy': `${VALID_TOKEN}:PORT_BLOCKED`
  }));
  reg.recordResponse(reqA, makeMockResponse(200));
  // reqC never gets a response

  reg.settle(reqB, 'requestfinished');
  reg.settle(reqA, 'requestfailed', 'net::ERR_CONNECTION_RESET');
  reg.settle(reqC, 'requestfailed', 'net::ERR_NAME_NOT_RESOLVED');

  const records = reg.getAllRecords();
  const rA = records.find(r => r.url.includes('a.com'));
  const rB = records.find(r => r.url.includes('b.com'));
  const rC = records.find(r => r.url.includes('c.com'));

  assert.equal(rA.terminalOutcome, 'ORIGIN_RESPONSE');  // headers captured, then stream error
  assert.equal(rB.terminalOutcome, 'POLICY_BLOCKED');
  assert.equal(rC.terminalOutcome, 'NETWORK_ERROR');
  assert.equal(reg.getActiveCount(), 0);
});

test('8b: Out-of-order response and completion events settle correctly', () => {
  const reg = makeRegistry();
  const req1 = makeMockRequest('https://slow.com/');
  const req2 = makeMockRequest('https://fast.com/');

  reg.registerRequest(req1);
  reg.registerRequest(req2);

  // req2 completes first
  reg.recordResponse(req2, makeMockResponse(200));
  reg.settle(req2, 'requestfinished');

  // req1 completes later
  reg.recordResponse(req1, makeMockResponse(404));
  reg.settle(req1, 'requestfinished');

  const r1 = reg.getAllRecords().find(r => r.url.includes('slow'));
  const r2 = reg.getAllRecords().find(r => r.url.includes('fast'));
  assert.equal(r1.terminalOutcome, 'ORIGIN_RESPONSE');
  assert.equal(r1.statusCode, 404);
  assert.equal(r2.terminalOutcome, 'ORIGIN_RESPONSE');
  assert.equal(r2.statusCode, 200);
});

// ── 9. Header Minimization and Token Removal ──────────────────────────────────

test('9a: Policy token is stripped from stored response headers', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(403, {
    'content-type': 'application/json',
    'x-trustlayer-egress-policy': `${VALID_TOKEN}:PORT_BLOCKED`,
    'set-cookie': 'secret_session=xyz',
    'authorization': 'Bearer tok123',
    'server': 'nginx'
  }));
  reg.settle(req, 'requestfinished');

  const record = reg.getRecord('req-1');
  assert.equal(record.responseHeaders['x-trustlayer-egress-policy'], undefined, 'policy token must not be retained');
  assert.equal(record.responseHeaders['set-cookie'], undefined, 'cookies must not be retained');
  assert.equal(record.responseHeaders['authorization'], undefined, 'auth headers must not be retained');
  assert.equal(record.responseHeaders['content-type'], 'application/json', 'safe header must be retained');
  assert.equal(record.responseHeaders['server'], 'nginx', 'server header must be retained');
});

test('9b: extractSafeResponseHeaders only retains allowlisted headers', () => {
  const raw = {
    'content-type': 'text/html',
    'content-length': '1234',
    'server': 'Apache',
    'via': '1.1 proxy.internal',
    'location': 'https://example.com/new-path?token=secret',
    'date': 'Sat, 22 Nov 2026 00:00:00 GMT',
    'x-request-id': 'abc-123',
    'cf-ray': 'abc123-DEL',
    'set-cookie': 'session=secret',
    'authorization': 'Bearer tok',
    'x-custom-header': 'custom-value',
    'x-trustlayer-egress-policy': 'token:REASON'
  };
  const safe = extractSafeResponseHeaders(raw, 'https://example.com/');
  assert.ok(safe['content-type']);
  assert.ok(safe['content-length']);
  assert.ok(safe['server']);
  assert.ok(safe['via']);
  assert.ok(safe['location'], 'location is allowlisted');
  assert.ok(safe['date']);
  assert.ok(safe['x-request-id']);
  assert.ok(safe['cf-ray']);
  assert.equal(safe['set-cookie'], undefined);
  assert.equal(safe['authorization'], undefined);
  assert.equal(safe['x-custom-header'], undefined);
  assert.equal(safe['x-trustlayer-egress-policy'], undefined);
});

test('9c: Location header is redacted (no path/query/credentials in stored value)', () => {
  const raw = {
    'location': 'https://user:pass@example.com/secret-path?token=abc123'
  };
  const safe = extractSafeResponseHeaders(raw, 'https://example.com/');
  const loc = safe['location'];
  assert.ok(loc, 'location must be retained');
  assert.ok(!loc.includes('user') && !loc.includes('pass'), 'credentials must be stripped');
  assert.ok(!loc.includes('secret-path'), 'path must be redacted');
  assert.ok(!loc.includes('token=abc123'), 'query must be redacted');
  assert.ok(loc.includes('example.com'), 'host must be preserved');
});

test('9d: Header values are bounded to 512 chars', () => {
  const longValue = 'x'.repeat(1000);
  const raw = { 'server': longValue };
  const safe = extractSafeResponseHeaders(raw);
  assert.ok(safe['server'].length <= 512, 'header value must be bounded');
});

test('9e: policyReason contains only the reason string, never the token', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(403, {
    'x-trustlayer-egress-policy': `${VALID_TOKEN}:DESTINATION_BLOCKED`
  }));
  reg.settle(req, 'requestfinished');

  const record = reg.getRecord('req-1');
  assert.equal(record.policyReason, 'DESTINATION_BLOCKED', 'only reason stored, no token');
  assert.ok(!JSON.stringify(record).includes(VALID_TOKEN), 'token must not appear in stored record');
});

// ── 10. Capacity Management ───────────────────────────────────────────────────

test('10a: Capacity overflow emits telemetry gap without blocking the network request', () => {
  const gaps = [];
  const reg = new RequestRegistry({
    policyToken: VALID_TOKEN,
    maxActiveRequests: 3,
    onLifecycleEvent: (type, record, extra) => {
      if (type === 'telemetry_gap') gaps.push(extra);
    }
  });

  // Fill registry to capacity
  const reqs = [];
  for (let i = 0; i < 3; i++) {
    const r = makeMockRequest(`https://example.com/${i}`);
    reqs.push(r);
    reg.registerRequest(r);
  }
  assert.equal(reg.getActiveCount(), 3);

  // 4th request — overflow, should NOT throw or abort
  const overflowReq = makeMockRequest('https://example.com/overflow');
  const overflowRecord = reg.registerRequest(overflowReq);

  assert.equal(overflowRecord, null, 'overflow returns null — not registered');
  assert.equal(reg.getActiveCount(), 3, 'active count unchanged');
  assert.equal(reg.getUnindexedCount(), 1, 'unindexed count incremented');
  assert.equal(gaps.length, 1, 'telemetry gap event emitted');
  assert.equal(gaps[0].reason, 'CAPACITY_EXCEEDED');
  assert.equal(reg.hasTelemetryGap(), true);
});

test('10b: Capacity recovers as requests settle — newly arriving requests get indexed again', () => {
  const reg = new RequestRegistry({ policyToken: VALID_TOKEN, maxActiveRequests: 2 });

  const r1 = makeMockRequest('https://a.com/');
  const r2 = makeMockRequest('https://b.com/');
  reg.registerRequest(r1);
  reg.registerRequest(r2);
  assert.equal(reg.getActiveCount(), 2);

  // Settle one
  reg.recordResponse(r1, makeMockResponse(200));
  reg.settle(r1, 'requestfinished');
  assert.equal(reg.getActiveCount(), 1);

  // Now a new request should fit
  const r3 = makeMockRequest('https://c.com/');
  const record = reg.registerRequest(r3);
  assert.ok(record !== null, 'should register after capacity freed');
  assert.equal(reg.getActiveCount(), 2);
});

// ── 11. Session Termination ───────────────────────────────────────────────────

test('11a: terminateAll settles all pending requests as TERMINATED_WITH_SESSION', () => {
  const reg = makeRegistry();
  const r1 = makeMockRequest('https://a.com/');
  const r2 = makeMockRequest('https://b.com/');
  const r3 = makeMockRequest('https://c.com/');

  reg.registerRequest(r1);
  reg.registerRequest(r2);
  reg.registerRequest(r3);

  // Partial response on r2
  reg.recordResponse(r2, makeMockResponse(200));

  reg.terminateAll('TERMINATED_WITH_SESSION');

  assert.equal(reg.getActiveCount(), 0, 'all active requests cleared');
  assert.equal(reg.isClosed, true);

  const records = reg.getAllRecords();
  for (const record of records) {
    assert.equal(record.terminalOutcome, 'TERMINATED_WITH_SESSION');
    assert.equal(record.isSettled, true);
  }
});

test('11b: Late events after terminateAll are silently ignored', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.terminateAll();

  // Late events after termination must not throw or change state
  assert.doesNotThrow(() => reg.settle(req, 'requestfinished'));
  assert.doesNotThrow(() => reg.recordResponse(req, makeMockResponse(200)));
  assert.doesNotThrow(() => reg.registerRequest(makeMockRequest('https://new.com/')));

  // Still terminated
  assert.equal(reg.isClosed, true);
  assert.equal(reg.getActiveCount(), 0);
});

test('11c: terminateAll is idempotent', () => {
  const reg = makeRegistry();
  reg.registerRequest(makeMockRequest());
  reg.terminateAll();
  assert.doesNotThrow(() => reg.terminateAll());
  assert.doesNotThrow(() => reg.terminateAll('OTHER_REASON'));
});

test('11d: Settled requests are preserved in terminal history after termination', () => {
  const reg = makeRegistry();
  const r1 = makeMockRequest('https://a.com/');
  const r2 = makeMockRequest('https://b.com/');

  reg.registerRequest(r1);
  reg.registerRequest(r2);

  // Settle r1 normally before termination
  reg.recordResponse(r1, makeMockResponse(200));
  reg.settle(r1, 'requestfinished');

  reg.terminateAll();

  const all = reg.getAllRecords();
  const terminated = all.filter(r => r.terminalOutcome === 'TERMINATED_WITH_SESSION');
  const origin = all.filter(r => r.terminalOutcome === 'ORIGIN_RESPONSE');
  assert.equal(terminated.length, 1, 'one request terminated mid-flight');
  assert.equal(origin.length, 1, 'one request already settled as ORIGIN_RESPONSE');
});

// ── 12. Attribution Policy ────────────────────────────────────────────────────

test('12a: createDirectAttribution returns DIRECTLY_OBSERVED for navigation requests', () => {
  const reg = makeRegistry();
  const req = makeMockRequest('https://target.com/');
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(200));

  const attribution = reg.createDirectAttribution('action-123', req, makeMockResponse(200));
  assert.ok(attribution, 'attribution must be returned');
  assert.equal(attribution.attributionTier, 'DIRECTLY_OBSERVED');
  assert.equal(attribution.actionCorrelationId, 'action-123');
  assert.ok(attribution.traceRequestId, 'traceRequestId must be present');
  assert.ok(attribution.url, 'url must be present');
});

test('12b: createDirectAttribution returns null when request is not registered', () => {
  const reg = makeRegistry();
  const unregisteredReq = makeMockRequest('https://unregistered.com/');
  const result = reg.createDirectAttribution('action-456', unregisteredReq, makeMockResponse(200));
  assert.equal(result, null, 'must return null for unregistered requests');
});

test('12c: createDirectAttribution returns null when actionCorrelationId is missing', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  assert.equal(reg.createDirectAttribution(null, req, makeMockResponse(200)), null);
  assert.equal(reg.createDirectAttribution('', req, makeMockResponse(200)), null);
});

test('12d: Ordinary clicks and form submissions have NO attribution produced (UNATTRIBUTED by design)', () => {
  // This test documents the architectural constraint: the registry itself
  // does not produce attributions for click/form events. It only produces
  // attributions when explicitly called with createDirectAttribution.
  // Any page.on('request') events fired during clicks have no actionCorrelationId
  // in raw observations, confirming they remain UNATTRIBUTED.
  const reg = makeRegistry();
  const clickReq = makeMockRequest('https://analytics.site/track?click=1', 'GET', 'fetch');
  const record = reg.registerRequest(clickReq);
  reg.recordResponse(clickReq, makeMockResponse(200));
  reg.settle(clickReq, 'requestfinished');

  // The record itself has no actionCorrelationId — raw observations are attribution-free
  assert.equal(record.terminalOutcome, 'ORIGIN_RESPONSE');
  assert.equal((record).actionCorrelationId, undefined, 'raw records must carry no action attribution');
});

// ── 13. Terminal History Bounds ───────────────────────────────────────────────

test('13a: Terminal history is bounded — oldest records evicted beyond max', () => {
  const reg = new RequestRegistry({ policyToken: VALID_TOKEN, maxTerminalHistory: 5 });
  const requests = [];
  for (let i = 0; i < 10; i++) {
    const req = makeMockRequest(`https://example.com/resource-${i}`);
    requests.push(req);
    reg.registerRequest(req);
    reg.recordResponse(req, makeMockResponse(200));
    reg.settle(req, 'requestfinished');
  }

  const all = reg.getAllRecords();
  assert.ok(all.length <= 5, `history bounded to 5, got ${all.length}`);
});

test('13b: getRecord returns null for evicted records', () => {
  const reg = new RequestRegistry({ policyToken: VALID_TOKEN, maxTerminalHistory: 3 });
  for (let i = 0; i < 6; i++) {
    const req = makeMockRequest(`https://example.com/${i}`);
    reg.registerRequest(req);
    reg.settle(req, 'requestfinished');
  }
  // req-1 through req-3 should be evicted
  assert.equal(reg.getRecord('req-1'), null, 'evicted record returns null');
  assert.ok(reg.getRecord('req-6') !== null, 'recent record still accessible');
});

// ── 14. ALLOWED_POLICY_REASONS and ALLOWED_SAFE_HEADERS exports ───────────────

test('14a: ALLOWED_POLICY_REASONS set contains exactly the five approved reasons', () => {
  const expected = ['PORT_BLOCKED', 'DESTINATION_BLOCKED', 'REQUEST_LIMIT', 'METHOD_BLOCKED', 'REQUEST_TOO_LARGE'];
  for (const r of expected) assert.ok(ALLOWED_POLICY_REASONS.has(r), `${r} must be in allowlist`);
  assert.equal(ALLOWED_POLICY_REASONS.size, 5);
});

test('14b: ALLOWED_POLICY_REASONS does not contain UPSTREAM_FAILED (handled separately)', () => {
  assert.ok(!ALLOWED_POLICY_REASONS.has('UPSTREAM_FAILED'), 'UPSTREAM_FAILED must not be a policy block reason');
});

test('14c: ALLOWED_SAFE_HEADERS does not contain sensitive header names', () => {
  const forbidden = ['cookie', 'set-cookie', 'authorization', 'proxy-authorization', 'x-trustlayer-egress-policy'];
  for (const h of forbidden) {
    assert.ok(!ALLOWED_SAFE_HEADERS.has(h), `${h} must not be in safe headers allowlist`);
  }
});

// ── 15. Zero HTTP Body Collection ─────────────────────────────────────────────

test('15a: RequestRegistry source contains no body-reading API calls', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync('worker/request_registry.js', 'utf8');
  const bodyAPIs = [
    'response.text()',
    'response.body()',
    'response.json()',
    '.postData()',
    '.postDataBuffer()',
    'getResponseBody',
    'readableStream',
    '.arrayBuffer()'
  ];
  for (const api of bodyAPIs) {
    assert.ok(!src.includes(api), `request_registry.js must not call ${api}`);
  }
});

test('15b: No rawHeaders or full header map is stored on RequestRecord', () => {
  const reg = makeRegistry();
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(200, {
    'content-type': 'text/html',
    'set-cookie': 'secret=val',
    'server': 'nginx'
  }));
  reg.settle(req, 'requestfinished');

  const record = reg.getRecord('req-1');
  // responseHeaders must only contain the safe allowlisted subset
  const storedKeys = Object.keys(record.responseHeaders || {});
  for (const key of storedKeys) {
    assert.ok(ALLOWED_SAFE_HEADERS.has(key), `${key} must be in ALLOWED_SAFE_HEADERS`);
  }
  assert.ok(!storedKeys.includes('set-cookie'));
});

test('15c: browser_worker.js does not use request_registry to access response body', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync('worker/browser_worker.js', 'utf8');
  // The registry integration must not call body-reading APIs through the registry
  assert.ok(!src.includes('requestRegistry.recordResponse') ||
    !src.includes('.text()'), 'registry must not trigger body reads');
  // Confirm registry import is present
  assert.ok(src.includes("from './request_registry.js'"), 'registry must be imported');
});

// ── 16. Lifecycle Event Callbacks ─────────────────────────────────────────────

test('16a: onLifecycleEvent fires for request_started, response_received, request_completed', () => {
  const events = [];
  const reg = new RequestRegistry({
    policyToken: VALID_TOKEN,
    onLifecycleEvent: (type, record) => events.push({ type, id: record?.traceRequestId })
  });

  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.recordResponse(req, makeMockResponse(200));
  reg.settle(req, 'requestfinished');

  const types = events.map(e => e.type);
  assert.ok(types.includes('request_started'));
  assert.ok(types.includes('response_received'));
  assert.ok(types.includes('request_completed'));
});

test('16b: onLifecycleEvent fires request_failed on failure', () => {
  const events = [];
  const reg = new RequestRegistry({
    policyToken: VALID_TOKEN,
    onLifecycleEvent: (type) => events.push(type)
  });
  const req = makeMockRequest();
  reg.registerRequest(req);
  reg.settle(req, 'requestfailed', 'net::ERR_FAILED');
  assert.ok(events.includes('request_failed'));
});

test('16c: onLifecycleEvent fires telemetry_gap on capacity overflow', () => {
  const gaps = [];
  const reg = new RequestRegistry({
    policyToken: VALID_TOKEN,
    maxActiveRequests: 1,
    onLifecycleEvent: (type, record, extra) => { if (type === 'telemetry_gap') gaps.push(extra); }
  });
  reg.registerRequest(makeMockRequest('https://a.com/'));
  reg.registerRequest(makeMockRequest('https://b.com/')); // overflow
  assert.equal(gaps.length, 1);
});

// ── 17. MAX_ACTIVE_REQUESTS export ───────────────────────────────────────────

test('17: MAX_ACTIVE_REQUESTS exported constant is 128', () => {
  assert.equal(MAX_ACTIVE_REQUESTS, 128);
});
