/**
 * Trust Layer — Canonical Trust Memory & Behavioural Drift Contracts
 * Standard schemas for historical observations, memory records, drift categories,
 * drift findings, intent-action comparisons, and assessment contracts.
 */

export const MEMORY_COLLECTION_COMPLETENESS = Object.freeze({
  COMPLETE: 'COMPLETE',   // Deep Investigation with full DOM, DNS, TLS, Forms, Comms
  PARTIAL: 'PARTIAL',     // Deep Investigation with partial/interrupted service outputs
  MINIMAL: 'MINIMAL'      // Quick Protection lightweight navigation/passive observation
});

export const DRIFT_CATEGORY = Object.freeze({
  IDENTITY_DRIFT: 'IDENTITY_DRIFT',
  INFRASTRUCTURE_DRIFT: 'INFRASTRUCTURE_DRIFT',
  FORM_DESTINATION_DRIFT: 'FORM_DESTINATION_DRIFT',
  REDIRECT_DRIFT: 'REDIRECT_DRIFT',
  COMMUNICATION_DRIFT: 'COMMUNICATION_DRIFT',
  PAGE_STRUCTURE_DRIFT: 'PAGE_STRUCTURE_DRIFT',
  INTENT_ACTION_DRIFT: 'INTENT_ACTION_DRIFT'
});

export const DRIFT_SEVERITY = Object.freeze({
  CRITICAL: 'CRITICAL',       // e.g. Form destination exfiltration, brand impersonation appeared
  HIGH: 'HIGH',               // e.g. Auth provider changed, new password field on non-auth page
  MEDIUM: 'MEDIUM',           // e.g. New external comms domains, redirect hops increased
  LOW: 'LOW',                 // e.g. Routine nameserver/IP change across known cloud CDN
  INFORMATIONAL: 'INFORMATIONAL' // e.g. Routine certificate renewal, harmless minor DOM tweak
});

export const INTENT_ACTION_STATUS = Object.freeze({
  INTENT_ACTION_CONSISTENT: 'INTENT_ACTION_CONSISTENT',
  INTENT_ACTION_DISCREPANCY: 'INTENT_ACTION_DISCREPANCY',
  HISTORICAL_BEHAVIOUR_CHANGE: 'HISTORICAL_BEHAVIOUR_CHANGE',
  INSUFFICIENT_EVIDENCE: 'INSUFFICIENT_EVIDENCE',
  UNKNOWN: 'UNKNOWN'
});

export const DRIFT_STATUS = Object.freeze({
  NO_DRIFT_DETECTED: 'NO_DRIFT_DETECTED',
  DRIFT_OBSERVED: 'DRIFT_OBSERVED',
  INSUFFICIENT_HISTORICAL_DATA: 'INSUFFICIENT_HISTORICAL_DATA',
  FIRST_OBSERVATION: 'FIRST_OBSERVATION'
});

/**
 * Factory for a canonical historical memory record.
 * Represents a single versioned observation of a website under an authorized scope.
 */
export function createMemoryRecord({
  recordId = null,
  ownerScope = 'local:default',
  registrableDomain,
  hostname,
  observedAt = Date.now(),
  sourceCaseId = null,
  sourceProfile = 'DEEP_INVESTIGATION',
  version = 1,
  evidenceRefs = [],
  collectionCompleteness = MEMORY_COLLECTION_COMPLETENESS.COMPLETE,
  fingerprints = {},
  normalizedSnapshot = {},
  retention = {}
} = {}) {
  if (!registrableDomain) {
    throw new TypeError('Memory record requires a registrableDomain.');
  }

  const finalRecordId = String(recordId || `MEM-${Date.now()}-${Math.random().toString(36).slice(2, 9).toUpperCase()}`);

  return {
    recordId: finalRecordId,
    ownerScope: String(ownerScope || 'local:default').toLowerCase().trim(),
    registrableDomain: String(registrableDomain).toLowerCase().trim(),
    hostname: String(hostname || registrableDomain).toLowerCase().trim(),
    observedAt: Number(observedAt) || Date.now(),
    sourceCaseId: sourceCaseId ? String(sourceCaseId) : null,
    sourceProfile: String(sourceProfile),
    version: Math.max(1, parseInt(version, 10) || 1),
    evidenceRefs: Array.isArray(evidenceRefs) ? evidenceRefs.map(String) : [],
    collectionCompleteness: Object.values(MEMORY_COLLECTION_COMPLETENESS).includes(collectionCompleteness)
      ? collectionCompleteness
      : MEMORY_COLLECTION_COMPLETENESS.PARTIAL,
    fingerprints: {
      identity: fingerprints?.identity || '',
      infrastructure: fingerprints?.infrastructure || '',
      page: fingerprints?.page || '',
      behaviour: fingerprints?.behaviour || '',
      intent: fingerprints?.intent || '',
      ...(fingerprints || {})
    },
    normalizedSnapshot: {
      identity: normalizedSnapshot?.identity || null,
      infrastructure: normalizedSnapshot?.infrastructure || null,
      page: normalizedSnapshot?.page || null,
      behaviour: normalizedSnapshot?.behaviour || null,
      intent: normalizedSnapshot?.intent || null
    },
    retention: {
      expiresAt: Number(retention?.expiresAt) || (observedAt + 90 * 24 * 60 * 60 * 1000), // Default 90 days
      ttlMs: Number(retention?.ttlMs) || (90 * 24 * 60 * 60 * 1000),
      isPinned: Boolean(retention?.isPinned)
    }
  };
}

/**
 * Factory for a structured drift finding.
 */
export function createDriftFinding({
  findingId = null,
  category = DRIFT_CATEGORY.PAGE_STRUCTURE_DRIFT,
  subtype = 'UNKNOWN_DRIFT',
  severity = DRIFT_SEVERITY.INFORMATIONAL,
  previousValue = null,
  currentValue = null,
  whatChanged = '',
  whyItMatters = '',
  supportingEvidence = [],
  confidence = 'SUPPORTED', // 'STRONGLY_SUPPORTED' | 'SUPPORTED' | 'MIXED_EVIDENCE' | 'INSUFFICIENT'
  epistemicTier = 'DIRECTLY_OBSERVED', // 'DIRECTLY_OBSERVED' | 'INFERRED' | 'CORRELATED'
  limitations = [],
  missingEvidence = [],
  assessmentImpact = 'INFORMATIONAL'
} = {}) {
  const finalId = String(findingId || `drift_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`);

  return {
    findingId: finalId,
    category,
    subtype: String(subtype),
    severity,
    previousValue,
    currentValue,
    whatChanged: String(whatChanged || ''),
    whyItMatters: String(whyItMatters || ''),
    supportingEvidence: Array.isArray(supportingEvidence) ? supportingEvidence : [],
    confidence: String(confidence),
    epistemicTier: String(epistemicTier),
    limitations: Array.isArray(limitations) ? limitations : [],
    missingEvidence: Array.isArray(missingEvidence) ? missingEvidence : [],
    assessmentImpact: String(assessmentImpact)
  };
}

/**
 * Factory for a canonical drift assessment result.
 */
export function createCanonicalDriftAssessment({
  registrableDomain,
  hostname,
  ownerScope = 'local:default',
  comparisonStatus = DRIFT_STATUS.INSUFFICIENT_HISTORICAL_DATA,
  baselineVersion = null,
  currentVersion = null,
  baselineObservedAt = null,
  currentObservedAt = Date.now(),
  findings = [],
  intentActionStatus = INTENT_ACTION_STATUS.UNKNOWN,
  hasCriticalDrift = false,
  hasSuspiciousDrift = false,
  summary = 'Evaluating behavioural and identity drift against historical baseline.',
  contradictions = [],
  limitations = []
} = {}) {
  const allFindings = Array.isArray(findings) ? findings : [];
  const computedCritical = hasCriticalDrift || allFindings.some(f => f.severity === DRIFT_SEVERITY.CRITICAL);
  const computedSuspicious = hasSuspiciousDrift || allFindings.some(f => f.severity === DRIFT_SEVERITY.HIGH);

  return {
    registrableDomain: String(registrableDomain || '').toLowerCase().trim(),
    hostname: String(hostname || registrableDomain || '').toLowerCase().trim(),
    ownerScope: String(ownerScope || 'local:default'),
    comparisonStatus,
    baselineVersion,
    currentVersion,
    baselineObservedAt,
    currentObservedAt: Number(currentObservedAt) || Date.now(),
    findings: allFindings,
    findingsCount: allFindings.length,
    intentActionStatus,
    hasCriticalDrift: computedCritical,
    hasSuspiciousDrift: computedSuspicious,
    summary: String(summary || ''),
    contradictions: Array.isArray(contradictions) ? contradictions : [],
    limitations: Array.isArray(limitations) ? limitations : []
  };
}
