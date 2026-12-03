/**
 * Trust Layer — Shared Investigation Orchestrator Contracts
 * Single source of truth for orchestrator data contracts, enums, and validation.
 */

export const EXECUTION_PROFILE = Object.freeze({
  QUICK_PROTECTION: 'QUICK_PROTECTION',
  DEEP_INVESTIGATION: 'DEEP_INVESTIGATION'
});

export const INVESTIGATION_STATUS = Object.freeze({
  PENDING: 'PENDING',
  PLANNING: 'PLANNING',
  ACTIVE: 'ACTIVE',
  SETTLING: 'SETTLING',
  FINALIZING: 'FINALIZING',
  COMPLETED: 'COMPLETED',
  PARTIAL: 'PARTIAL',
  CANCELLED: 'CANCELLED',
  FAILED: 'FAILED',
  BUDGET_EXHAUSTED: 'BUDGET_EXHAUSTED'
});

export const TASK_PRIORITY = Object.freeze({
  IMMEDIATE: 0,
  HIGH: 1,
  NORMAL: 2,
  BACKGROUND: 3
});

export const TASK_STATUS = Object.freeze({
  SCHEDULED: 'SCHEDULED',
  RUNNING: 'RUNNING',
  COMPLETED: 'COMPLETED',
  SKIPPED: 'SKIPPED',
  FAILED: 'FAILED',
  CANCELLED: 'CANCELLED',
  TIMED_OUT: 'TIMED_OUT'
});

export const SERVICE_COST = Object.freeze({
  MINIMAL: 'MINIMAL',       // in-memory string parsing / deterministic rules (< 5ms)
  LOW: 'LOW',               // in-memory ML inference (< 50ms)
  MODERATE: 'MODERATE',     // network DNS/WHOIS lookup (< 500ms)
  HIGH: 'HIGH',             // passive HTTP probe / redirect chain (< 3000ms)
  ISOLATED_CONTAINER: 'ISOLATED_CONTAINER' // isolated Docker container browser execution (> 5000ms)
});

export const EPISTEMIC_TIER = Object.freeze({
  DIRECTLY_OBSERVED: 'DIRECTLY_OBSERVED', // directly witnessed in DOM/network/proxy
  CORRELATED: 'CORRELATED',               // associated via temporal/session binding
  INFERRED: 'INFERRED',                   // logical deduction from observed facts
  PREDICTED: 'PREDICTED',                 // forward-looking prediction (ML/rule intent)
  UNATTRIBUTED: 'UNATTRIBUTED',           // unlinked to causal action
  UNKNOWN: 'UNKNOWN'                      // unobserved or undetermined
});

export const ASSESSMENT_STATE = Object.freeze({
  LOW_CONCERN: 'LOW_CONCERN',             // explicitly NOT "safe" or "benign"
  CAUTION: 'CAUTION',                     // notable risk indicators or anomalies
  HIGH_RISK: 'HIGH_RISK',                 // confirmed or strong phishing/fraud signals
  ANALYZING: 'ANALYZING',                 // investigation in progress
  INSUFFICIENT_INFORMATION: 'INSUFFICIENT_INFORMATION', // missing vital evidence
  ANALYSIS_FAILED: 'ANALYSIS_FAILED'      // technical failure
});

export const TERMINATION_REASON = Object.freeze({
  GOAL_SATISFIED: 'GOAL_SATISFIED',
  PROFILE_COMPLETE: 'PROFILE_COMPLETE',
  BUDGET_EXHAUSTED: 'BUDGET_EXHAUSTED',
  USER_CANCELLED: 'USER_CANCELLED',
  TIMEOUT: 'TIMEOUT',
  SECURITY_BLOCK: 'SECURITY_BLOCK',
  UNRECOVERABLE_FAILURE: 'UNRECOVERABLE_FAILURE'
});

export const HYPOTHESIS_STATUS = Object.freeze({
  UNTESTED: 'UNTESTED',
  SUPPORTED: 'SUPPORTED',
  REFUTED: 'REFUTED',
  INCONCLUSIVE: 'INCONCLUSIVE'
});

const DEFAULT_QUICK_BUDGET = Object.freeze({
  maxDurationMs: 3000,
  maxPages: 1,
  maxInteractions: 0,
  maxNetworkRequests: 0,
  maxRedirectDepth: 2,
  maxScreenshots: 0,
  maxConcurrentTasks: 4
});

const DEFAULT_DEEP_BUDGET = Object.freeze({
  maxDurationMs: 60000,
  maxPages: 5,
  maxInteractions: 20,
  maxNetworkRequests: 100,
  maxRedirectDepth: 10,
  maxScreenshots: 5,
  maxConcurrentTasks: 6
});

/**
 * Validate and create a canonical resource budget.
 */
export function createResourceBudget(profile = EXECUTION_PROFILE.QUICK_PROTECTION, overrides = {}) {
  const defaults = profile === EXECUTION_PROFILE.DEEP_INVESTIGATION ? DEFAULT_DEEP_BUDGET : DEFAULT_QUICK_BUDGET;
  const safeInt = (val, def, min = 0, max = 300000) => {
    if (typeof val === 'number' && Number.isFinite(val) && val >= min && val <= max) return Math.floor(val);
    return def;
  };

  return {
    maxDurationMs: safeInt(overrides.maxDurationMs, defaults.maxDurationMs, 500, 300000),
    maxPages: safeInt(overrides.maxPages, defaults.maxPages, 1, 50),
    maxInteractions: safeInt(overrides.maxInteractions, defaults.maxInteractions, 0, 100),
    maxNetworkRequests: safeInt(overrides.maxNetworkRequests, defaults.maxNetworkRequests, 0, 1000),
    maxRedirectDepth: safeInt(overrides.maxRedirectDepth, defaults.maxRedirectDepth, 0, 20),
    maxScreenshots: safeInt(overrides.maxScreenshots, defaults.maxScreenshots, 0, 20),
    maxConcurrentTasks: safeInt(overrides.maxConcurrentTasks, defaults.maxConcurrentTasks, 1, 16)
  };
}

/**
 * Validate and create an investigation request.
 */
export function createInvestigationRequest({
  target,
  targetType = 'URL',
  profile = EXECUTION_PROFILE.QUICK_PROTECTION,
  context = null,
  budget = null,
  consentConfirmed = false,
  interactive = false,
  autonomous = false,
  reusableEvidence = []
} = {}) {
  if (typeof target !== 'string' || !target.trim()) {
    throw new TypeError('Investigation target must be a non-empty string.');
  }
  const cleanTarget = target.trim();
  if (!['URL', 'QR', 'UPI'].includes(targetType)) {
    throw new TypeError(`Invalid targetType: ${targetType}`);
  }
  if (!Object.values(EXECUTION_PROFILE).includes(profile)) {
    throw new TypeError(`Invalid execution profile: ${profile}`);
  }

  // Quick Protection cannot run interactive Mode C or full autonomous browser
  const effectiveInteractive = profile === EXECUTION_PROFILE.DEEP_INVESTIGATION && interactive === true;
  const effectiveAutonomous = profile === EXECUTION_PROFILE.DEEP_INVESTIGATION && autonomous === true;
  const effectiveConsent = consentConfirmed === true;

  return {
    id: `req_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`,
    target: cleanTarget,
    targetType,
    profile,
    context: context && typeof context === 'object' ? context : {},
    budget: createResourceBudget(profile, budget || {}),
    consentConfirmed: effectiveConsent,
    interactive: effectiveInteractive,
    autonomous: effectiveAutonomous,
    reusableEvidence: Array.isArray(reusableEvidence) ? reusableEvidence : [],
    requestedAt: Date.now()
  };
}

/**
 * Validate and create an intelligence task contract.
 */
export function createIntelligenceTask({
  id,
  serviceId,
  priority = TASK_PRIORITY.NORMAL,
  inputs = {},
  dependencies = [],
  timeoutMs = 5000,
  cost = SERVICE_COST.LOW
} = {}) {
  if (typeof id !== 'string' || !id) throw new TypeError('Task id is required.');
  if (typeof serviceId !== 'string' || !serviceId) throw new TypeError('Task serviceId is required.');

  return {
    id,
    serviceId,
    priority: Number.isInteger(priority) ? priority : TASK_PRIORITY.NORMAL,
    inputs: inputs && typeof inputs === 'object' ? inputs : {},
    dependencies: Array.isArray(dependencies) ? dependencies : [],
    timeoutMs: Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 5000,
    cost: Object.values(SERVICE_COST).includes(cost) ? cost : SERVICE_COST.LOW,
    status: TASK_STATUS.SCHEDULED,
    createdAt: Date.now(),
    startedAt: null,
    completedAt: null
  };
}

/**
 * Validate and create an intelligence task result.
 */
export function createTaskResult({
  taskId,
  serviceId,
  status = TASK_STATUS.COMPLETED,
  output = null,
  evidenceItems = [],
  error = null,
  durationMs = 0,
  epistemicTier = EPISTEMIC_TIER.INFERRED,
  limitations = []
} = {}) {
  return {
    taskId,
    serviceId,
    status,
    output,
    evidenceItems: Array.isArray(evidenceItems) ? evidenceItems : [],
    error: error ? (error instanceof Error ? error.message : String(error)) : null,
    durationMs: Number.isFinite(durationMs) ? durationMs : 0,
    epistemicTier: Object.values(EPISTEMIC_TIER).includes(epistemicTier) ? epistemicTier : EPISTEMIC_TIER.UNKNOWN,
    limitations: Array.isArray(limitations) ? limitations : []
  };
}

/**
 * Validate and create an explainable assessment record.
 */
export function createInvestigationAssessment({
  state = ASSESSMENT_STATE.INSUFFICIENT_INFORMATION,
  riskLevel = 'UNKNOWN',
  confidence = 0.0,
  confidenceLevel = 'LOW',
  headline = 'Assessment Pending',
  summary = 'Evidence collection in progress.',
  reasons = [],
  supportingEvidenceIds = [],
  missingEvidence = [],
  contradictions = [],
  limitations = [],
  coverage = null,
  driftAssessment = null,
  integrityAssessment = null,
  urlAssessment = null
} = {}) {
  return {
    state: Object.values(ASSESSMENT_STATE).includes(state) ? state : ASSESSMENT_STATE.INSUFFICIENT_INFORMATION,
    riskLevel: ['UNKNOWN', 'LOW', 'MODERATE', 'HIGH', 'CRITICAL'].includes(riskLevel) ? riskLevel : 'UNKNOWN',
    confidence: Number.isFinite(confidence) ? Math.max(0, Math.min(1, confidence)) : 0.0,
    confidenceLevel: ['LOW', 'MEDIUM', 'HIGH'].includes(confidenceLevel) ? confidenceLevel : 'LOW',
    headline: String(headline || '').slice(0, 200),
    summary: String(summary || '').slice(0, 1000),
    reasons: Array.isArray(reasons) ? reasons.map(r => String(r).slice(0, 300)) : [],
    supportingEvidenceIds: Array.isArray(supportingEvidenceIds) ? supportingEvidenceIds : [],
    missingEvidence: Array.isArray(missingEvidence) ? missingEvidence : [],
    contradictions: Array.isArray(contradictions) ? contradictions : [],
    limitations: Array.isArray(limitations) ? limitations : [],
    coverage: coverage && typeof coverage === 'object' ? coverage : null,
    driftAssessment: driftAssessment && typeof driftAssessment === 'object' ? driftAssessment : null,
    integrityAssessment: integrityAssessment && typeof integrityAssessment === 'object' ? integrityAssessment : null,
    urlAssessment: urlAssessment && typeof urlAssessment === 'object' ? urlAssessment : null,
    assessedAt: Date.now()
  };
}

/**
 * Create a hypothesis item for adaptive investigation loops.
 */
export function createHypothesis({
  id,
  description,
  rationale = '',
  testAction = null,
  status = HYPOTHESIS_STATUS.UNTESTED,
  epistemicTier = EPISTEMIC_TIER.INFERRED,
  findings = []
} = {}) {
  return {
    id: id || `hyp_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    description: String(description || '').slice(0, 250),
    rationale: String(rationale || '').slice(0, 500),
    testAction: testAction && typeof testAction === 'object' ? testAction : null,
    status: Object.values(HYPOTHESIS_STATUS).includes(status) ? status : HYPOTHESIS_STATUS.UNTESTED,
    epistemicTier: Object.values(EPISTEMIC_TIER).includes(epistemicTier) ? epistemicTier : EPISTEMIC_TIER.INFERRED,
    findings: Array.isArray(findings) ? findings : [],
    updatedAt: Date.now()
  };
}
