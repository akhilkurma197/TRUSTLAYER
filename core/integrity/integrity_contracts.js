/**
 * Trust Layer — Canonical Website Integrity Intelligence Contracts
 * Defines schemas, enums, finding factories, and assessment structures for:
 * 1. Promise-Reality Analysis
 * 2. Choice Integrity Intelligence
 * 3. Counterfactual Interaction Intelligence
 * 4. Website Self-Consistency Investigation
 */

import { EPISTEMIC_TIER } from '../orchestrator/contracts.js';

export const INTEGRITY_CATEGORY = Object.freeze({
  PROMISE_REALITY: 'PROMISE_REALITY',
  CHOICE_INTEGRITY: 'CHOICE_INTEGRITY',
  COUNTERFACTUAL_INTERACTION: 'COUNTERFACTUAL_INTERACTION',
  SELF_CONSISTENCY: 'SELF_CONSISTENCY'
});

export const INTEGRITY_SEVERITY = Object.freeze({
  CRITICAL: 'CRITICAL',       // Direct deceptive trap, e.g. credentials routed to untrusted origin after claiming no data sharing
  HIGH: 'HIGH',               // Severe choice asymmetry or misleading action with irreversible consequences
  MEDIUM: 'MEDIUM',           // Preselected optional marketing, visual asymmetry, or unverified secondary claim
  LOW: 'LOW',                 // Minor interface discrepancy, non-prejudicial presentation difference
  INFORMATIONAL: 'INFORMATIONAL' // Observed claim verified as consistent or benign routine variation
});

export const INTEGRITY_STATUS = Object.freeze({
  CONSISTENT: 'CONSISTENT',
  DISCREPANCY_DETECTED: 'DISCREPANCY_DETECTED',
  CHOICE_MANIPULATION_OBSERVED: 'CHOICE_MANIPULATION_OBSERVED',
  COUNTERFACTUAL_RISK_IDENTIFIED: 'COUNTERFACTUAL_RISK_IDENTIFIED',
  INSUFFICIENT_EVIDENCE: 'INSUFFICIENT_EVIDENCE',
  UNVERIFIED: 'UNVERIFIED'
});

export const CLAIM_TOPIC = Object.freeze({
  PRIVACY_DATA_SHARING: 'PRIVACY_DATA_SHARING',
  SECURITY_PROTECTION: 'SECURITY_PROTECTION',
  SUBSCRIPTION_CANCELLATION: 'SUBSCRIPTION_CANCELLATION',
  CONSENT_COOKIES: 'CONSENT_COOKIES',
  REGISTRATION_REQUIREMENTS: 'REGISTRATION_REQUIREMENTS',
  BUTTON_ACTION_DESCRIPTION: 'BUTTON_ACTION_DESCRIPTION',
  IDENTITY_AFFILIATION: 'IDENTITY_AFFILIATION',
  GENERAL_PROMISE: 'GENERAL_PROMISE'
});

export const CHOICE_PATTERN = Object.freeze({
  ACCEPT_REJECT_ASYMMETRY: 'ACCEPT_REJECT_ASYMMETRY',
  HIDDEN_REJECTION_PATH: 'HIDDEN_REJECTION_PATH',
  PRESELECTED_OPTIONAL: 'PRESELECTED_OPTIONAL',
  EXCESSIVE_STEPS_TO_REJECT: 'EXCESSIVE_STEPS_TO_REJECT',
  REPEATED_CONSENT_PROMPTS: 'REPEATED_CONSENT_PROMPTS',
  PREFERENCE_REVERSION: 'PREFERENCE_REVERSION',
  MISLEADING_LABEL: 'MISLEADING_LABEL',
  OBSTRUCTIVE_DISMISSAL: 'OBSTRUCTIVE_DISMISSAL',
  STANDARD_ACCESSIBLE_INTERFACE: 'STANDARD_ACCESSIBLE_INTERFACE'
});

/**
 * Factory for a canonical website claim extracted from page or policies.
 */
export function createWebsiteClaim({
  claimId = null,
  topic = CLAIM_TOPIC.GENERAL_PROMISE,
  statement = '',
  sourceType = 'PAGE_DOM', // 'PAGE_DOM' | 'FOOTER' | 'POLICY_DOCUMENT' | 'BUTTON_TEXT'
  sourceSelector = null,
  extractedText = '',
  verifiableAgainst = [], // ['FORMS', 'NETWORK', 'COOKIES', 'REDIRECTS', 'IDENTITY']
  confidence = 0.8
} = {}) {
  const finalId = String(claimId || `claim_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`);
  return {
    claimId: finalId,
    topic,
    statement: String(statement || extractedText).trim(),
    sourceType,
    sourceSelector,
    extractedText: String(extractedText).trim(),
    verifiableAgainst: Array.isArray(verifiableAgainst) ? verifiableAgainst : [],
    confidence: Number(confidence) || 0.8
  };
}

/**
 * Factory for a canonical Choice Presentation Model.
 */
export function createChoiceInterfaceModel({
  controlId = null,
  context = 'COOKIE_CONSENT', // 'COOKIE_CONSENT' | 'MARKETING_OPTIN' | 'SUBSCRIPTION' | 'MODAL_DIALOG'
  acceptOption = null,        // { label, visualWeight, clicksRequired, selector }
  rejectOption = null,        // { label, visualWeight, clicksRequired, selector }
  optionalOptions = [],       // Array<{ label, preselected, category }>
  dismissOption = null,       // { hasCloseButton, closeButtonAction }
  detectedPatterns = []
} = {}) {
  return {
    controlId: String(controlId || `ctrl_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`),
    context,
    acceptOption,
    rejectOption,
    optionalOptions: Array.isArray(optionalOptions) ? optionalOptions : [],
    dismissOption,
    detectedPatterns: Array.isArray(detectedPatterns) ? detectedPatterns : []
  };
}

/**
 * Factory for a Counterfactual Interaction Path prediction.
 */
export function createCounterfactualPath({
  pathId = null,
  targetElement = {},       // { tag, label, selector, role }
  declaredAction = '',      // What user is led to believe happens (e.g. "Download Free Report")
  predictedOutcome = '',     // What will actually be triggered (e.g. "Submits form to external billing origin")
  actionDestination = null,
  actionMethod = null,
  requestedInputs = [],
  reversibility = 'UNKNOWN', // 'REVERSIBLE' | 'IRREVERSIBLE' | 'UNCERTAIN'
  epistemicTier = EPISTEMIC_TIER.PREDICTED,
  supportingEvidence = []
} = {}) {
  return {
    pathId: String(pathId || `cf_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`),
    targetElement,
    declaredAction: String(declaredAction),
    predictedOutcome: String(predictedOutcome),
    actionDestination,
    actionMethod,
    requestedInputs: Array.isArray(requestedInputs) ? requestedInputs : [],
    reversibility,
    epistemicTier: EPISTEMIC_TIER.PREDICTED, // ALWAYS marked PREDICTED
    supportingEvidence: Array.isArray(supportingEvidence) ? supportingEvidence : []
  };
}

/**
 * Factory for a Canonical Integrity Finding.
 * Must reference real evidence in the current case ledger.
 */
export function createIntegrityFinding({
  findingId = null,
  category = INTEGRITY_CATEGORY.PROMISE_REALITY,
  subtype = 'UNKNOWN_DISCREPANCY',
  affectedTarget = '',      // Affected claim, control, or button label
  supportingEvidence = [],  // Case evidence IDs supporting this finding
  contradictingEvidence = [],
  evidenceProvenance = {},
  epistemicTier = EPISTEMIC_TIER.DIRECTLY_OBSERVED,
  severity = INTEGRITY_SEVERITY.INFORMATIONAL,
  confidence = 'SUPPORTED', // 'STRONGLY_SUPPORTED' | 'SUPPORTED' | 'INSUFFICIENT'
  explanation = '',
  limitations = [],
  relatedHistoricalObservations = null,
  predictedConsequences = null
} = {}) {
  const finalId = String(findingId || `intg_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`);

  return {
    findingId: finalId,
    category,
    subtype: String(subtype),
    affectedTarget: String(affectedTarget),
    supportingEvidence: Array.isArray(supportingEvidence) ? supportingEvidence : [],
    contradictingEvidence: Array.isArray(contradictingEvidence) ? contradictingEvidence : [],
    evidenceProvenance: typeof evidenceProvenance === 'object' && evidenceProvenance !== null ? evidenceProvenance : {},
    epistemicTier: Object.values(EPISTEMIC_TIER).includes(epistemicTier) ? epistemicTier : EPISTEMIC_TIER.INFERRED,
    severity: Object.values(INTEGRITY_SEVERITY).includes(severity) ? severity : INTEGRITY_SEVERITY.INFORMATIONAL,
    confidence: String(confidence),
    explanation: String(explanation),
    limitations: Array.isArray(limitations) ? limitations : [],
    relatedHistoricalObservations,
    predictedConsequences: predictedConsequences || null
  };
}

/**
 * Factory for a Canonical Website Integrity Assessment.
 */
export function createCanonicalIntegrityAssessment({
  targetUrl = '',
  registrableDomain = '',
  status = INTEGRITY_STATUS.CONSISTENT,
  claimsEvaluated = [],
  choiceEvaluations = [],
  counterfactualPaths = [],
  findings = [],
  hasCriticalDiscrepancy = false,
  hasChoiceManipulation = false,
  summary = 'Website integrity evaluation complete.',
  limitations = [],
  evaluatedAt = Date.now()
} = {}) {
  const allFindings = Array.isArray(findings) ? findings : [];
  const computedCritical = hasCriticalDiscrepancy || allFindings.some(f => f.severity === INTEGRITY_SEVERITY.CRITICAL);
  const computedManipulation = hasChoiceManipulation || allFindings.some(f => f.category === INTEGRITY_CATEGORY.CHOICE_INTEGRITY && (f.severity === INTEGRITY_SEVERITY.HIGH || f.severity === INTEGRITY_SEVERITY.CRITICAL));

  return {
    targetUrl: String(targetUrl),
    registrableDomain: String(registrableDomain).toLowerCase().trim(),
    status,
    claimsEvaluated: Array.isArray(claimsEvaluated) ? claimsEvaluated : [],
    choiceEvaluations: Array.isArray(choiceEvaluations) ? choiceEvaluations : [],
    counterfactualPaths: Array.isArray(counterfactualPaths) ? counterfactualPaths : [],
    findings: allFindings,
    findingsCount: allFindings.length,
    hasCriticalDiscrepancy: computedCritical,
    hasChoiceManipulation: computedManipulation,
    summary: String(summary),
    limitations: Array.isArray(limitations) ? limitations : [],
    evaluatedAt: Number(evaluatedAt) || Date.now()
  };
}
