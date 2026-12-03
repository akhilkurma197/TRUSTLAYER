/**
 * Trust Layer — Canonical URL Intelligence Contracts
 * Defines canonical decision states, rule severities, categories, and evidence schemas.
 */

export const URL_DECISION_STATE = Object.freeze({
  LOW_CONCERN: 'LOW_CONCERN',
  CAUTION: 'CAUTION',
  HIGH_RISK: 'HIGH_RISK',
  INSUFFICIENT_INFORMATION: 'INSUFFICIENT_INFORMATION',
  ANALYSIS_FAILED: 'ANALYSIS_FAILED'
});

export const URL_RULE_SEVERITY = Object.freeze({
  INFORMATIONAL: 'INFORMATIONAL',
  LOW: 'LOW',
  MEDIUM: 'MEDIUM',
  HIGH: 'HIGH',
  CRITICAL: 'CRITICAL'
});

export const URL_RULE_CATEGORY = Object.freeze({
  HOST: 'HOST',
  IDENTITY_IMPERSONATION: 'IDENTITY_IMPERSONATION',
  STRUCTURE: 'STRUCTURE',
  LEXICAL: 'LEXICAL',
  ENCODING_OBFUSCATION: 'ENCODING_OBFUSCATION',
  CREDENTIAL_DECEPTION: 'CREDENTIAL_DECEPTION',
  REDIRECT: 'REDIRECT'
});

export const REPUTATION_SOURCE_STATUS = Object.freeze({
  AVAILABLE: 'AVAILABLE',
  LOOKUP_FAILED: 'LOOKUP_FAILED',
  NOT_OBSERVED: 'NOT_OBSERVED',
  RATE_LIMITED: 'RATE_LIMITED'
});

/**
 * Redacts credential tokens, passwords, and sensitive query keys from URLs.
 * Preserves scheme, host, port, path, and non-sensitive query keys for analysis.
 */
export function redactSensitiveUrlTokens(urlInput) {
  if (!urlInput || typeof urlInput !== 'string') return '[URL_UNAVAILABLE]';
  try {
    const parsed = new URL(urlInput);
    // Strip HTTP basic/digest credentials
    if (parsed.username || parsed.password) {
      parsed.username = 'REDACTED';
      parsed.password = 'REDACTED';
    }

    // Redact sensitive query parameter values
    const sensitiveKeys = /(?:token|auth|key|password|pass|secret|session|jwt|bearer|signature|sig|code|otp|credential)/i;
    const keys = Array.from(parsed.searchParams.keys());
    for (const key of keys) {
      if (sensitiveKeys.test(key)) {
        parsed.searchParams.set(key, '[REDACTED]');
      }
    }

    return parsed.href;
  } catch {
    // Safe fallback for unparseable raw inputs
    return urlInput.replace(/:\/\/([^@/]+)@/g, '://[REDACTED]@');
  }
}

/**
 * Creates a structured finding for URL deterministic rule evaluation.
 */
export function createUrlRuleFinding({
  ruleId,
  name,
  category,
  severity = URL_RULE_SEVERITY.MEDIUM,
  weight = 10,
  explanation,
  extractedEvidence = {},
  epistemicTier = 'DIRECTLY_OBSERVED',
  confidence = 'HIGH'
} = {}) {
  return {
    ruleId,
    name,
    category,
    severity,
    weight,
    explanation,
    extractedEvidence,
    epistemicTier,
    confidence,
    timestamp: Date.now()
  };
}

/**
 * Creates a canonical URL assessment structure.
 */
export function createCanonicalUrlAssessment({
  targetUrl = '',
  canonicalUrl = '',
  redactedUrl = '',
  decision = URL_DECISION_STATE.INSUFFICIENT_INFORMATION,
  riskCategory = null,
  finalAssessment = null,
  confidence = 'NONE',
  rules = null,
  ml = null,
  identity = null,
  reputation = null,
  explanation = '',
  limitations = [],
  evidenceItems = []
} = {}) {
  return {
    targetUrl,
    canonicalUrl: canonicalUrl || targetUrl,
    redactedUrl: redactedUrl || redactSensitiveUrlTokens(targetUrl),
    decision,
    riskCategory: riskCategory || (decision === URL_DECISION_STATE.ANALYSIS_FAILED ? 'ANALYSIS_FAILED' : 'INSUFFICIENT_EVIDENCE'),
    // null means no number could be given; it is never replaced by zero.
    finalAssessment,
    riskIndex: finalAssessment?.index ?? null,
    confidence,
    rules: rules || { rulesTriggered: [], ruleScore: 0, classification: 'SAFE' },
    ml: ml || { status: 'UNAVAILABLE', prediction: 'UNCERTAIN', probabilityPhishing: null, abstain: true },
    identity: identity || { isImpersonation: false, continuity: 'UNVERIFIED' },
    reputation: reputation || { status: REPUTATION_SOURCE_STATUS.NOT_OBSERVED, records: [] },
    explanation,
    limitations: Array.isArray(limitations) ? limitations : [],
    evidenceItems: Array.isArray(evidenceItems) ? evidenceItems : [],
    timestamp: Date.now()
  };
}
