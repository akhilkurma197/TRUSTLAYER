/**
 * Trust Layer — Landing-page URL assessment projection.
 *
 * This is NOT a second URL engine. It projects the canonical Quick Protection
 * result (URL decision engine + identity intelligence) into a compact,
 * explanation-first view for the landing page. It never computes a new score,
 * never invents a probability, and never echoes userinfo, query values or
 * raw feature payloads beyond the bounded set listed here.
 */

export const LANDING_DECISIONS = Object.freeze(['LOW_CONCERN', 'CAUTION', 'HIGH_RISK', 'INSUFFICIENT_INFORMATION', 'ANALYSIS_FAILED']);

const MAX_URL_LENGTH = 2048;
const DECISION_COPY = Object.freeze({
  LOW_CONCERN: 'No strong URL-level risk indicators were found. This is not a safety guarantee: the page itself was not fetched or rendered.',
  CAUTION: 'Some URL-level indicators warrant care before you enter information or follow this link.',
  HIGH_RISK: 'Multiple URL-level indicators point to phishing or impersonation. Treat this link as dangerous until investigated further.',
  INSUFFICIENT_INFORMATION: 'The available URL evidence is not strong enough to support a conclusion either way.',
  ANALYSIS_FAILED: 'The URL could not be analysed.'
});

// Features worth surfacing because they are human-interpretable. Values are
// structural counts/flags derived from the URL string, never page content.
const NOTABLE_FEATURES = Object.freeze([
  ['has_https', 'HTTPS scheme', v => v === 1 ? 'Yes' : 'No'],
  ['has_ip_address', 'Host is an IP literal', v => v === 1 ? 'Yes' : 'No'],
  ['has_punycode', 'Punycode / non-ASCII host', v => v === 1 ? 'Yes' : 'No'],
  ['has_homoglyphs', 'Confusable characters', v => v === 1 ? 'Yes' : 'No'],
  ['has_suspicious_tld', 'High-abuse top-level domain', v => v === 1 ? 'Yes' : 'No'],
  ['has_brand_token_mismatch', 'Brand name outside its official domain', v => v === 1 ? 'Yes' : 'No'],
  ['is_url_shortener', 'Known URL shortener', v => v === 1 ? 'Yes' : 'No'],
  ['has_port', 'Non-standard port', v => v === 1 ? 'Yes' : 'No'],
  ['num_at_symbols', '"@" characters', v => String(v)],
  ['num_subdomains', 'Subdomain levels (after public suffix)', v => String(v)],
  ['sensitive_word_count', 'Sensitive words (login, verify, …)', v => String(v)],
  ['num_percent_encoded', 'Percent-encoded sequences', v => String(v)],
  ['url_length', 'URL length', v => `${v} characters`],
  ['hostname_entropy', 'Hostname character entropy', v => Number(v).toFixed(2)]
]);

const SAFE_TIERS = new Set(['DIRECTLY_OBSERVED', 'CORRELATED', 'INFERRED', 'PREDICTED', 'UNATTRIBUTED', 'UNKNOWN']);
const tier = value => (SAFE_TIERS.has(value) ? value : 'UNKNOWN');
const str = (value, max = 400) => (typeof value === 'string' ? value.slice(0, max) : null);
const arr = (value, max = 20) => (Array.isArray(value) ? value.slice(0, max) : []);

/**
 * Validate and normalise a user-entered target. Bare domains get https://.
 * Returns { ok, url } or { ok: false, code, message }.
 */
export function normalizeLandingTarget(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return { ok: false, code: 'EMPTY', message: 'Enter a URL or domain to analyse.' };
  const text = raw.trim();
  if (text.length > MAX_URL_LENGTH) return { ok: false, code: 'TOO_LONG', message: `URLs longer than ${MAX_URL_LENGTH} characters are not analysed.` };
  if (/[\u0000-\u001f\u007f\s]/.test(text)) return { ok: false, code: 'MALFORMED', message: 'The URL contains spaces or control characters.' };
  const schemeMatch = /^([a-z][a-z0-9+.-]*):/i.exec(text);
  const hasAuthorityScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text);
  if (schemeMatch && (hasAuthorityScheme || !/^[^:]+:\d+(?:[/?#]|$)/.test(text))) {
    if (!['http', 'https'].includes(schemeMatch[1].toLowerCase())) {
      return { ok: false, code: 'UNSUPPORTED_SCHEME', message: `The "${schemeMatch[1].toLowerCase()}:" scheme is not a website address. Only HTTP and HTTPS URLs can be analysed.` };
    }
  }
  let url;
  try { url = new URL(hasAuthorityScheme ? text : `https://${text}`); }
  catch { return { ok: false, code: 'MALFORMED', message: 'That URL is incomplete or invalid. Check the address and try again.' }; }
  if (!['http:', 'https:'].includes(url.protocol)) return { ok: false, code: 'UNSUPPORTED_SCHEME', message: 'Only HTTP and HTTPS URLs can be analysed.' };
  if (!url.hostname || (!url.hostname.includes('.') && !/^\[.*\]$/.test(url.hostname) && url.hostname !== 'localhost')) {
    return { ok: false, code: 'MALFORMED', message: 'The address has no recognisable host name.' };
  }
  return { ok: true, url: url.href };
}

function projectRules(rules) {
  return arr(rules?.rulesTriggered, 12).map(rule => ({
    id: str(rule.ruleId || rule.id, 80),
    name: str(rule.name, 160),
    category: str(rule.category, 60),
    severity: str(rule.severity, 30),
    contribution: Number.isFinite(rule.contribution) ? rule.contribution : null,
    explanation: str(rule.explanation, 400),
    classification: tier(rule.epistemicTier || 'INFERRED')
  }));
}

function projectFeatures(raw) {
  if (!raw || typeof raw !== 'object') return [];
  return NOTABLE_FEATURES
    .filter(([key]) => Number.isFinite(raw[key]))
    .map(([key, label, format]) => ({ key, label, value: format(raw[key]) }));
}

function projectModel(ml) {
  if (!ml || typeof ml !== 'object') return { status: 'NOT_AVAILABLE' };
  return {
    status: str(ml.status, 30) || 'UNKNOWN',
    name: str(ml.modelName, 80),
    version: str(ml.modelVersion, 40),
    prediction: str(ml.prediction, 40),
    probabilityPhishing: Number.isFinite(ml.probabilityPhishing) ? ml.probabilityPhishing : null,
    calibrated: ml.isCalibrated === true,
    confidenceLevel: str(ml.confidenceLevel, 30),
    abstained: ml.abstain === true,
    abstainReason: str(ml.abstainReason, 400),
    topFeatures: arr(ml.topContributingFeatures, 5).map(item => ({
      name: str(item?.name, 60),
      direction: Number.isFinite(item?.contribution) ? (item.contribution >= 0 ? 'TOWARD_PHISHING' : 'TOWARD_LEGITIMATE') : null
    })),
    classification: 'PREDICTED'
  };
}

function projectIdentity(identity, urlAssessment) {
  const anatomy = identity?.observedDomainIdentity || {};
  const impersonation = anatomy.impersonationDetails || urlAssessment?.identity || {};
  return {
    status: identity?.status || 'NOT_AVAILABLE',
    hostname: str(anatomy.hostname || identity?.hostname, 253),
    unicodeHostname: str(anatomy.unicodeHostname, 253),
    registrableDomain: str(anatomy.registrableDomain || identity?.registrableDomain, 253),
    publicSuffix: str(anatomy.publicSuffix || identity?.publicSuffix, 63),
    subdomains: arr(anatomy.subdomains, 12).map(s => str(s, 63)),
    isPunycode: anatomy.isPunycode === true,
    hasHomoglyphs: anatomy.hasHomoglyphs === true,
    confusables: arr(anatomy.confusables, 8).map(c => (typeof c === 'string' ? c.slice(0, 40) : str(c?.char || c?.character, 8))).filter(Boolean),
    misleadingSubdomains: anatomy.misleadingSubdomains === true,
    targetedBrand: impersonation.isImpersonation ? str(impersonation.targetedBrand, 80) : null,
    officialDomains: impersonation.isImpersonation ? arr(impersonation.brandRecord?.officialDomains, 6).map(d => str(d, 120)) : [],
    impersonationType: impersonation.isImpersonation ? str(impersonation.impersonationType, 60) : null,
    isOfficialBrandDomain: impersonation.isLegitimateBrandDomain === true,
    continuity: str(identity?.identityContinuity, 40),
    headline: str(identity?.headline, 200),
    summary: str(identity?.summary, 500),
    mismatches: arr(identity?.mismatchFindings, 8).map(f => ({
      title: str(f.title, 160),
      claimed: str(f.claimed, 160),
      observed: str(f.observed, 253),
      severity: str(f.severity, 30),
      whyItMatters: str(f.whyItMatters, 400),
      uncertainty: str(f.uncertainty, 400),
      classification: tier(f.epistemicTier)
    })),
    unverified: arr(identity?.infrastructureIdentity?.missingSignals, 6).map(s => str(s, 200)),
    // Ownership is never established from a URL string alone.
    ownershipVerified: false
  };
}

function whyEvidenceMatters(item) {
  switch (item.category) {
    case 'url': return 'The URL string is the only thing a user sees before clicking; its structure is directly observable.';
    case 'model': return 'A statistical prediction from URL structure. It is not direct evidence about the page.';
    case 'identity': return 'Whether the domain belongs to the organisation it appears to represent.';
    case 'reputation': return 'Absence of a reputation record is not evidence of safety.';
    default: return null;
  }
}

function projectEvidence(evidence) {
  return arr(evidence, 24).map(item => ({
    id: str(item.id, 40),
    title: str(item.title, 200),
    observed: str(item.detail, 400),
    source: str(item.source, 60) || 'orchestrator',
    category: str(item.category, 40),
    classification: tier(item.epistemicTier),
    observedAt: Number.isFinite(item.timestamp) ? item.timestamp : null,
    whyItMatters: whyEvidenceMatters(item)
  }));
}

/**
 * @param {object} quickResult output of InvestigationOrchestrator.quickProtect
 * @param {{ analysisId: string, requestedUrl: string, now?: number }} context
 */
export function buildUrlAssessmentView(quickResult, { analysisId, requestedUrl, now = Date.now() } = {}) {
  const assessment = quickResult?.assessment || {};
  const urlAssessment = quickResult?.urlAssessment || assessment.urlAssessment || null;
  const identityOutput = quickResult?.taskResults?.task_identity?.output || null;
  const rawDecision = urlAssessment?.decision || assessment.state;
  const decision = LANDING_DECISIONS.includes(assessment.state) ? assessment.state
    : (LANDING_DECISIONS.includes(rawDecision) ? rawDecision : 'ANALYSIS_FAILED');
  const ml = urlAssessment?.ml;
  const identity = projectIdentity(identityOutput, urlAssessment);
  const unknowns = [...new Set([
    ...arr(assessment.missingEvidence, 10).map(code => ({
      LIVE_RENDERED_DOM: 'The page was not fetched or rendered, so its content, forms and scripts are unknown.',
      NETWORK_INTERACTION_TELEMETRY: 'No network traffic was observed; where the page communicates is unknown.',
      INDEPENDENT_ORGANIZATIONAL_REGISTRATION: 'Domain ownership was not independently verified (no WHOIS or registry lookup).'
    }[code] || String(code).slice(0, 200))),
    'Redirects were not followed. Where this link finally leads is unknown until a deeper investigation traces it.'
  ])];

  return {
    analysisId,
    status: decision === 'ANALYSIS_FAILED' ? 'ANALYSIS_FAILED' : 'COMPLETED',
    header: {
      requestedUrl: str(urlAssessment?.redactedUrl || requestedUrl, MAX_URL_LENGTH),
      normalizedUrl: str(urlAssessment?.redactedUrl || urlAssessment?.canonicalUrl, MAX_URL_LENGTH),
      hostname: identity.hostname,
      registrableDomain: identity.registrableDomain,
      analyzedAt: Number.isFinite(quickResult?.completedAt) ? quickResult.completedAt : now,
      profile: quickResult?.profile || 'QUICK_PROTECTION',
      model: { name: str(ml?.modelName, 80), version: str(ml?.modelVersion, 40), calibrated: ml?.isCalibrated === true },
      rulesetVersion: str(urlAssessment?.rules?.configVersion, 40),
      servicesEvaluated: arr(assessment.coverage?.servicesEvaluated, 8),
      cacheStatus: str(quickResult?.cacheStatus, 10)
    },
    security: {
      decision,
      plainLanguage: DECISION_COPY[decision],
      headline: str(assessment.headline, 200),
      summary: str(assessment.summary, 600),
      // Only qualitative confidence is shown: the aggregate is not calibrated.
      confidenceLevel: str(assessment.confidenceLevel, 30),
      reasons: arr(assessment.reasons, 8).map(r => str(r, 400)),
      contradictions: arr(assessment.contradictions, 6).map(c => str(typeof c === 'string' ? c : c?.description, 300)).filter(Boolean),
      limitations: arr(assessment.limitations, 6).map(l => str(l, 300)),
      decisionExplanation: str(urlAssessment?.explanation, 500),
      // null is shown as "not scored", never as zero.
      riskCategory: str(urlAssessment?.riskCategory, 40),
      riskIndex: Number.isFinite(urlAssessment?.riskIndex) ? urlAssessment.riskIndex : null
    },
    identity,
    indicators: {
      rules: projectRules(urlAssessment?.rules),
      ruleScore: Number.isFinite(urlAssessment?.rules?.ruleScore) ? urlAssessment.rules.ruleScore : null,
      ruleClassification: str(urlAssessment?.rules?.classification, 40),
      features: projectFeatures(ml?.rawFeatures),
      model: projectModel(ml),
      redirects: { status: 'NOT_OBSERVED', note: 'Quick assessment does not make network requests to the target.' },
      reputation: urlAssessment?.reputation ? {
        status: str(urlAssessment.reputation.status, 40),
        detail: str(urlAssessment.reputation.detail, 300),
        classification: urlAssessment.reputation.status === 'NOT_OBSERVED' ? 'UNKNOWN' : 'CORRELATED'
      } : null
    },
    evidence: projectEvidence(quickResult?.evidence),
    unknowns
  };
}

export function buildFailedUrlAssessmentView({ analysisId, requestedUrl, code, message, now = Date.now() }) {
  return {
    analysisId,
    status: 'ANALYSIS_FAILED',
    error: { code: str(code, 40), message: str(message, 300) },
    header: { requestedUrl: str(requestedUrl, MAX_URL_LENGTH), analyzedAt: now },
    security: { decision: 'ANALYSIS_FAILED', plainLanguage: str(message, 300) || DECISION_COPY.ANALYSIS_FAILED }
  };
}
