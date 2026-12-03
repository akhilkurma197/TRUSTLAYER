/**
 * Trust Layer — Real Isolated Live Inspector v2.0
 * Mode C: ISOLATED_LIVE inspection orchestrator.
 * 
 * Architecture:
 * 1. Delegates execution to LiveJobController (Control Plane -> Worker boundary).
 * 2. Delegates to a disposable Docker worker with no app secrets.
 * 3. Enforces Controlled Egress Proxy with connection-time DNS pinning.
 * 4. Captures real DOM extraction, redirect hops, network events, and blocked requests.
 */

import { randomUUID } from 'node:crypto';
import { DEFAULT_INTERACTIVE_SESSION_MS } from '../interactive_action.js';
import { globalJobController, JOB_STATUS } from './live_job_controller.js';
import { PageStructureExtractor } from './page_extractor.js';
import { classifyNavigationFailure } from './worker_result_status.js';

const BUDGETS = {
  // Leave time for navigation, bounded readiness checks, and screenshot capture.
  timeoutMs: 160000,
  keepAliveMs: DEFAULT_INTERACTIVE_SESSION_MS,
  maxRedirects: 5,
  maxResponseBytes: 500000
};

export class LiveInspector {
  static startInteractiveSession(caseId) {
    return globalJobController.startInteractiveSession(caseId);
  }

  /**
   * Perform an isolated live inspection of the given URL.
   * @param {string} url
   * @param {object} options — { timeoutMs, caseId, skipWorkerProcess }
   * @param {AbortSignal|null} abortSignal
   * @returns {Promise<object>}
   */
  static async inspect(url, options = {}, abortSignal = null) {
    const inspectionId = randomUUID();
    const startTime = Date.now();
    const timeoutMs = options.timeoutMs || BUDGETS.timeoutMs;
    const caseId = options.caseId || `case-${Date.now()}`;
    const warnings = [];
    const errors = [];

    const defaultLimitations = [
      'Headless browser runs in an isolated ephemeral execution worker',
      'Observation mode active: All mutating requests (POST, PUT, DELETE) are strictly blocked',
      'No user credentials, cookies, or session tokens are transferred to or from the target',
      'Downloads, popups, permissions, and background sync are disabled by policy',
      'Outbound traffic strictly constrained through Controlled Egress Proxy with DNS pinning'
    ];

    // ── Pre-flight abort check ──
    if (abortSignal?.aborted) {
      return {
        status: 'CANCELLED',
        mode: 'ISOLATED_LIVE',
        isolationReport: {
          sandboxType: 'RUNTIME_NOT_VERIFIED',
          workerPid: process.pid,
          inspectionId
        },
        ssrfResult: { allowed: false, blockedReason: 'Cancelled by operator before start', resolvedIps: [] },
        finalUrl: url,
        redirectChain: [],
        httpStatus: null,
        httpHeaders: {},
        contentType: '',
        responseSizeBytes: 0,
        pageExtraction: null,
        networkEvents: [],
        blockedRequests: [],
        timingMs: 0,
        warnings,
        errors: ['Inspection cancelled before start'],
        limitations: defaultLimitations,
        evidenceProvenance: 'OBSERVED_LIVE'
      };
    }

    // ── Step 1: Pre-connection SSRF Check ──
    const ssrfResult = await globalJobController.validateDestination(url, options);
    if (!ssrfResult.allowed) {
      return {
        status: 'BLOCKED',
        mode: 'ISOLATED_LIVE',
        isolationReport: {
          sandboxType: 'RUNTIME_NOT_VERIFIED',
          workerPid: process.pid,
          inspectionId,
          ssrfProtection: 'PRE_CONNECTION_DNS_VALIDATION'
        },
        ssrfResult,
        failureCategory: 'POLICY_BLOCKED',
        failureSummary: { failureCategory: 'POLICY_BLOCKED',
          explanation: 'Trust Layer destination safety checks blocked the request before browser navigation.',
          httpStatus: null, responseDocumentRendered: false, targetContentAvailable: false,
          partialObservationsCollected: false, outsideTrustLayerControl: false },
        finalUrl: url,
        redirectChain: [],
        httpStatus: null,
        httpHeaders: {},
        contentType: '',
        responseSizeBytes: 0,
        pageExtraction: null,
        networkEvents: [],
        blockedRequests: [],
        timingMs: Date.now() - startTime,
        warnings,
        errors: [`SSRF Guard blocked target: ${ssrfResult.blockedReason}`],
        limitations: defaultLimitations,
        evidenceProvenance: 'OBSERVED_LIVE'
      };
    }

    // ── Step 2: Execute inspection through LiveJobController ──
    let jobRecord;
    try {
      // Connect abort signal to controller job cancellation
      if (abortSignal) {
        abortSignal.addEventListener('abort', () => {
          if (jobRecord?.jobId) {
            globalJobController.cancelJob(jobRecord.jobId);
          }
        }, { once: true });
      }

      jobRecord = await globalJobController.submitJob(url, caseId, {
        timeoutMs,
        keepAliveMs: options.keepAliveMs ?? BUDGETS.keepAliveMs,
        abortSignal,
        maxRedirects: BUDGETS.maxRedirects,
        maxBytes: BUDGETS.maxResponseBytes,
        ...options
      }, ssrfResult);
      if (abortSignal?.aborted && jobRecord.jobId) {
        globalJobController.cancelJob(jobRecord.jobId);
      }
    } catch (err) {
      const failure = classifyNavigationFailure({ navigationError: err?.message, renderStatus: 'RENDER_FAILED' }) || {
        failureCategory: 'RENDERING_FAILURE',
        explanation: 'The isolated browser could not start or complete the inspection.',
        outsideTrustLayerControl: false
      };
      return {
        status: 'FAILED',
        mode: 'ISOLATED_LIVE',
        failureCategory: failure.failureCategory,
        failureSummary: { ...failure, httpStatus: null, responseDocumentRendered: false,
          targetContentAvailable: false, partialObservationsCollected: false },
        isolationReport: {
          sandboxType: 'RUNTIME_NOT_VERIFIED',
          workerPid: process.pid,
          inspectionId
        },
        ssrfResult,
        finalUrl: url,
        redirectChain: [],
        httpStatus: null,
        httpHeaders: {},
        contentType: '',
        responseSizeBytes: 0,
        pageExtraction: null,
        networkEvents: [],
        blockedRequests: [],
        timingMs: Date.now() - startTime,
        warnings,
        errors: [failure.explanation],
        limitations: defaultLimitations,
        evidenceProvenance: 'OBSERVED_LIVE'
      };
    }

    const workerResult = jobRecord.result || {};
    const controllerFailure = !workerResult.failureSummary && !['SUCCESS', 'PARTIAL'].includes(workerResult.status)
      ? classifyNavigationFailure({ navigationError: jobRecord.error || workerResult.error, renderStatus: workerResult.renderStatus })
      : null;
    const effectiveFailureCategory = workerResult.failureCategory || workerResult.failureSummary?.failureCategory || controllerFailure?.failureCategory || null;
    const effectiveFailureSummary = workerResult.failureSummary || (controllerFailure ? {
      ...controllerFailure, httpStatus: Number.isInteger(workerResult.httpStatus) ? workerResult.httpStatus : null,
      responseDocumentRendered: Boolean(workerResult.pageExtraction?.domNodes),
      targetContentAvailable: Boolean(workerResult.pageExtraction?.domNodes && !effectiveFailureCategory?.includes('DENIED')),
      partialObservationsCollected: Boolean(workerResult.pageExtraction?.domNodes && workerResult.renderStatus !== 'RENDER_COMPLETE')
    } : null);
    const hasRenderedResponse = Number.isInteger(workerResult.httpStatus) && Boolean(workerResult.pageExtraction) &&
      workerResult.failureCategory !== 'PROXY_FAILURE';
    const finalStatus = jobRecord.status === JOB_STATUS.COMPLETED ? 'SUCCESS'
      : (jobRecord.status === JOB_STATUS.PARTIAL ? 'PARTIAL'
      : (jobRecord.status === JOB_STATUS.CANCELLED ? 'CANCELLED'
      : (jobRecord.status === JOB_STATUS.TIMED_OUT ? 'TIMEOUT'
      : (jobRecord.status === JOB_STATUS.BLOCKED ? (hasRenderedResponse ? 'PARTIAL' : 'BLOCKED')
      : (jobRecord.status === JOB_STATUS.HTTP_ERROR ? 'HTTP_ERROR'
      : (jobRecord.status === JOB_STATUS.BUSY ? 'BUSY' : 'FAILED'))))));

    if (workerResult.warnings) warnings.push(...workerResult.warnings);
    if (workerResult.errors?.length || jobRecord.error) {
      errors.push(effectiveFailureSummary?.explanation || 'The browser inspection reported an incomplete operation.');
    }

    const limitations = workerResult.limitations && workerResult.limitations.length > 0
      ? workerResult.limitations
      : defaultLimitations;

    const result = {
      status: finalStatus,
      mode: 'ISOLATED_LIVE',
      isolationReport: workerResult.isolationReport || {
        sandboxType: 'RUNTIME_NOT_VERIFIED',
        playwrightAvailable: false,
        credentialsIsolated: true,
        cookiesIsolated: true,
        downloadsBlocked: true,
        storageEphemeral: true,
        proxyEnforced: true,
        workerPid: process.pid,
        inspectionId
      },
      ssrfResult,
      finalUrl: workerResult.finalUrl || url,
      redirectChain: workerResult.redirectChain || [],
      httpStatus: workerResult.httpStatus || null,
      httpHeaders: workerResult.responseHeaders || workerResult.headers || {},
      requestHeaders: workerResult.requestHeaders || {},
      responseDiagnostics: workerResult.responseDiagnostics || null,
      failureCategory: effectiveFailureCategory,
      failureSummary: effectiveFailureSummary,
      browserDiagnostics: workerResult.browserDiagnostics || null,
      correlationId: workerResult.correlationId || jobRecord.jobId,
      egressObservations: workerResult.egressObservations || null,
      contentType: workerResult.contentType || '',
      responseSizeBytes: workerResult.pageExtraction?.htmlBytes || 0,
      renderStatus: workerResult.renderStatus || workerResult.pageExtraction?.renderStatus || 'RENDER_PARTIAL',
      readinessDiagnostics: workerResult.readinessDiagnostics || null,
      screenshotCapture: workerResult.screenshotCapture || null,
      screenshotCaptured: workerResult.screenshotCaptured === true,
      modeCTimings: workerResult.modeCTimings || {},
      runtimeSessionActive: workerResult.runtimeSessionActive === true,
      runtimeSessionUntil: workerResult.runtimeSessionUntil || null,
      pageExtraction: workerResult.pageExtraction || null,
      networkEvents: workerResult.networkEvents || [],
      blockedRequests: workerResult.blockedRequests || [],
      timingMs: jobRecord.durationMs || (Date.now() - startTime),
      warnings,
      errors,
      limitations,
      evidenceProvenance: 'OBSERVED_LIVE'
    };
    const destinationTargets = Array.isArray(workerResult.pageExtraction?.interactiveElements)
      ? workerResult.pageExtraction.interactiveElements
        .filter(item => typeof item?.inspectionTargetUrl === 'string')
        .map(item => ({ elementId: item.elementId, url: item.inspectionTargetUrl }))
      : [];
    if (result.pageExtraction?.interactiveElements) {
      for (const item of result.pageExtraction.interactiveElements) delete item.inspectionTargetUrl;
    }
    Object.defineProperty(result, 'destinationTargets', { value: destinationTargets, enumerable: false, configurable: false });
    return result;
  }
}
