/**
 * Trust Layer — Unified URL Decision & Calibration Engine
 * Orchestrates deterministic rules, calibrated ML inference, Identity Intelligence,
 * reputation signals, and historical observations into traceable decision states.
 *
 * Precedence Order:
 * 1. ANALYSIS_FAILED: Malformed, non-navigable, or extraction-failed inputs.
 * 2. HIGH_RISK: Confirmed critical rules (userinfo credential injection, brand impersonation,
 *    punycode homoglyph) or high-confidence ML prediction corroborated by severe rules.
 * 3. CAUTION: Elevated structural risk, suspicious TLD with sensitive keywords, open redirect,
 *    or ML predicting phishing without decisive rule corroboration.
 * 4. LOW_CONCERN: Authoritative brand domains or trusted providers with zero malicious signals.
 * 5. INSUFFICIENT_INFORMATION: ML abstains (within uncertainty margin) with no decisive rules.
 */

import {
  URL_DECISION_STATE,
  URL_RULE_SEVERITY,
  createCanonicalUrlAssessment,
  redactSensitiveUrlTokens
} from './url_contracts.js';
import { CanonicalUrlParser } from './canonical_url_parser.js';
import { URLFeatureExtractor } from './url_feature_extractor.js';
import { URLRuleEngine } from './url_rule_engine.js';
import { MLInferenceEngine } from './ml_inference_engine.js';
import { ReputationAdapter } from './reputation_adapter.js';
import { isUserPublishedHost } from './user_content.js';
import { BrandRegistry } from '../identity/brand_registry.js';

/**
 * Risk index: a position inside the category's band, ordered by how strong the evidence is. It is NOT a probability.
 * Evidence = 1 - (1 - model)(1 - rules/100), so either source raises it and neither can cancel the other.
 * Without a category that makes a claim (insufficient evidence, failed analysis) there is no number at all.
 */
export const RISK_BANDS = Object.freeze({ HIGH_RISK: [70, 100], SUSPICIOUS: [50, 69], CAUTION: [25, 49], NO_MAJOR_INDICATORS: [0, 24] });
export function riskIndex(riskCategory, probability, ruleScore) {
  const band = RISK_BANDS[riskCategory];
  if (!band) return null;
  const model = Number.isFinite(probability) ? probability : 0;
  const evidence = 1 - (1 - model) * (1 - Math.min(100, ruleScore || 0) / 100);
  return Math.round(band[0] + evidence * (band[1] - band[0]));
}

/** Words that suggest unlicensed copies. This is about what a site offers, not phishing, so it never adds risk. */
const CONTENT_WORDS = /(?:torrent|crack(?:ed)?|warez|keygen|pirate|123movies|putlocker|free-?(?:hd-?)?(?:movies?|download|stream))/i;

const NON_WEB_SCHEMES = new Set(['mailto', 'javascript', 'data', 'file', 'ftp', 'ftps', 'sftp', 'ws', 'wss', 'tel', 'sms', 'blob', 'about', 'chrome', 'view-source', 'vbscript']);

export class URLDecisionEngine {
  /**
   * Evaluates a URL with full multimodal lexical, ML, identity, and reputation signals.
   *
   * @param {object} params
   * @param {string} params.targetUrl
   * @param {boolean} [params.useCandidateModel=false]
   * @param {object} [params.historicalMemory=null]
   * @returns {object} CanonicalUrlAssessment
   */
  static evaluateUrl({
    targetUrl = '',
    useCandidateModel = false,
    historicalMemory = null
  } = {}) {
    if (!targetUrl || typeof targetUrl !== 'string' || !targetUrl.trim()) {
      return createCanonicalUrlAssessment({
        targetUrl,
        decision: URL_DECISION_STATE.ANALYSIS_FAILED,
        confidence: 'NONE',
        explanation: 'Target URL is missing or empty.',
        limitations: ['No URL string was provided for evaluation.']
      });
    }

    const rawUrl = targetUrl.trim();
    const redactedUrl = redactSensitiveUrlTokens(rawUrl);

    // 0. Only web addresses are assessed. A non-web scheme is refused by name, not scored as if it were a host.
    const scheme = rawUrl.match(/^([a-z][a-z0-9+.-]*):(?=\/\/|[^0-9])/i)?.[1]?.toLowerCase();
    if (scheme && !['http', 'https'].includes(scheme) && (rawUrl.slice(scheme.length + 1, scheme.length + 3) === '//' || NON_WEB_SCHEMES.has(scheme))) {
      return createCanonicalUrlAssessment({
        targetUrl: rawUrl,
        redactedUrl,
        decision: URL_DECISION_STATE.ANALYSIS_FAILED,
        confidence: 'HIGH',
        explanation: `Unsupported URL scheme "${scheme}:". Only http and https addresses can be assessed.`,
        limitations: ['This is a refusal to assess, not a finding about the address.']
      });
    }

    // 1. Parsing & Normalization
    const parsed = CanonicalUrlParser.parse(rawUrl);
    if (!parsed.isValid) {
      return createCanonicalUrlAssessment({
        targetUrl: rawUrl,
        redactedUrl,
        decision: URL_DECISION_STATE.ANALYSIS_FAILED,
        confidence: 'HIGH',
        explanation: `URL parsing failed: ${parsed.error || 'Invalid syntactic structure'}.`,
        limitations: ['URL could not be parsed according to WHATWG standards.']
      });
    }

    // 2. Feature Extraction
    const extraction = URLFeatureExtractor.extract(rawUrl);
    if (extraction.extractionStatus !== 'SUCCESS') {
      return createCanonicalUrlAssessment({
        targetUrl: rawUrl,
        canonicalUrl: parsed.normalizedUrl,
        redactedUrl,
        decision: URL_DECISION_STATE.ANALYSIS_FAILED,
        confidence: 'HIGH',
        explanation: `Feature extraction failed: ${extraction.error || 'Vector generation error'}.`,
        limitations: ['Structural URL features could not be derived.']
      });
    }

    // 3. Deterministic Rules Evaluation
    const rules = URLRuleEngine.evaluate(parsed, extraction.features);

    // 4. ML Model Inference
    const ml = MLInferenceEngine.predict(extraction, { useCandidate: useCandidateModel });

    // 5. Identity Intelligence Analysis
    const identity = BrandRegistry.analyzeDomainImpersonation({
      hostname: parsed.hostname,
      registrableDomain: parsed.registrableDomain,
      subdomains: parsed.subdomains
    }) || {
      isImpersonation: false,
      isLegitimateBrandDomain: false,
      targetedBrand: null,
      confidence: 'INSUFFICIENT_INFORMATION',
      explanation: 'No recognized brand impersonation patterns detected.'
    };

    // 6. Reputation Signal
    const reputation = ReputationAdapter.checkReputation({
      targetUrl: parsed.normalizedUrl,
      hostname: parsed.hostname,
      registrableDomain: parsed.registrableDomain
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 7. Calibrated Arbitration Policy
    // ──────────────────────────────────────────────────────────────────────────
    const triggeredRules = rules.rulesTriggered || [];
    const hasCriticalRule = triggeredRules.some(r => r.severity === URL_RULE_SEVERITY.CRITICAL);
    const hasHighRule = triggeredRules.some(r => r.severity === URL_RULE_SEVERITY.HIGH);
    const ruleScore = rules.ruleScore || 0;

    const isModelPhish = ml.status === 'SUCCESS' && !ml.abstain && ml.prediction === 'PHISHING';
    const isModelLegit = ml.status === 'SUCCESS' && !ml.abstain && ml.prediction === 'LEGITIMATE';
    const isModelAbstain = ml.status === 'SUCCESS' && ml.abstain;

    let decision = URL_DECISION_STATE.INSUFFICIENT_INFORMATION;
    let confidence = 'MEDIUM';
    const explanationParts = [];
    const limitations = [];

    // The model's score is calibrated: "elevated" was set at about 5% false positives and "high" at about 1% on
    // held-out domains. Rules are observed properties of the URL. Each category says which of them produced it.
    const modelReady = ml.status === 'SUCCESS' && Number.isFinite(ml.probabilityPhishing);
    const modelHigh = modelReady && ml.strength === 'HIGH';
    const modelElevated = modelReady && (ml.strength ? ml.strength === 'HIGH' || ml.strength === 'ELEVATED' : isModelPhish);
    const names = list => list.map(r => r.name).join(', ');
    // Long ordinary host names trip the entropy rule, so it does not by itself corroborate the model.
    const corroboration = ruleScore - triggeredRules.filter(r => r.name === 'EXCESSIVE_HOSTNAME_ENTROPY').reduce((sum, r) => sum + (r.contribution || 0), 0);
    const userPublished = isUserPublishedHost(parsed.hostname, parsed.isPrivateSuffix);
    const anchor = !userPublished && (identity.isLegitimateBrandDomain || (reputation && reputation.isTrustedAnchor));
    let riskCategory;

    if (hasCriticalRule || (modelHigh && !anchor && (hasHighRule || corroboration >= 20))) {
      decision = URL_DECISION_STATE.HIGH_RISK; riskCategory = 'HIGH_RISK'; confidence = 'HIGH';
      explanationParts.push(hasCriticalRule ? `High risk: the URL itself shows deception (${names(triggeredRules.filter(r => r.severity === URL_RULE_SEVERITY.CRITICAL))}).`
        : `High risk: the address scores like known phishing addresses and also triggers ${names(triggeredRules)}.`);
    } else if (!anchor && (hasHighRule || (modelElevated && corroboration >= 15) || modelHigh)) {
      decision = URL_DECISION_STATE.CAUTION; riskCategory = 'SUSPICIOUS'; confidence = 'MEDIUM';
      explanationParts.push(`Suspicious: ${[modelElevated ? `the address ${modelHigh ? 'strongly ' : ''}resembles phishing addresses` : null, triggeredRules.length ? `rules triggered: ${names(triggeredRules)}` : null].filter(Boolean).join('; ')}.`);
    } else if (!anchor && (modelElevated || ruleScore >= 25)) {
      decision = URL_DECISION_STATE.CAUTION; riskCategory = 'CAUTION'; confidence = 'LOW';
      // A model result alone never reaches High risk: that needs something observed in the address itself.
      explanationParts.push(modelElevated ? 'Caution: the address resembles phishing addresses, with no rule to corroborate it.' : `Caution: warning signs in the URL (${names(triggeredRules)}).`);
    } else if (anchor && ruleScore < 25 && !hasHighRule) {
      decision = URL_DECISION_STATE.LOW_CONCERN; riskCategory = 'NO_MAJOR_INDICATORS'; confidence = 'MEDIUM';
      explanationParts.push(identity.isLegitimateBrandDomain ? `No major indicators: the host is on a domain listed for ${identity.targetedBrand}.` : `No major indicators: recognised infrastructure provider '${reputation.source}'.`);
    } else if (modelReady && !userPublished && !ml.abstain && !modelElevated && ruleScore < 15) {
      decision = URL_DECISION_STATE.LOW_CONCERN; riskCategory = 'NO_MAJOR_INDICATORS'; confidence = 'MEDIUM';
      explanationParts.push('No major indicators in the URL. The page itself was not examined, so this says nothing about whether the site is trustworthy.');
    } else {
      decision = URL_DECISION_STATE.INSUFFICIENT_INFORMATION; riskCategory = 'INSUFFICIENT_EVIDENCE'; confidence = 'LOW';
      explanationParts.push(`Insufficient evidence: ${!modelReady ? 'the URL model could not score this address' : userPublished ? 'anyone can publish on this host, so its name says little' : ml.abstain ? 'the address alone does not settle it' : `minor warning signs (${names(triggeredRules)})`}.`);
      limitations.push('URL features alone neither prove nor disprove malicious intent.');
    }
    limitations.push('Only the address was assessed: domain age, certificates, reputation feeds and page content were not checked here.');

    const conflicts = [];
    if (modelElevated && !triggeredRules.length) conflicts.push('The model finds the address suspicious, but no written rule matched.');
    if (modelReady && !modelElevated && (hasHighRule || ruleScore >= 25)) conflicts.push('Rules found warning signs although the model does not find the address suspicious; the rules are not overruled by the model.');
    if (anchor && modelElevated) conflicts.push('The model scores this address high, but it is a listed official or recognised domain.');
    const missing = ['domain age', 'TLS certificate', 'reputation feeds', 'redirect chain', 'page content'];
    if (!modelReady) missing.unshift('URL model result');
    const notes = CONTENT_WORDS.test(parsed.hostname) && !anchor
      ? ['The address suggests free copies of paid films or software. That is a content and legality question, not evidence of phishing, and it does not change the risk result. Such sites often carry deceptive advertising.'] : [];
    const finalAssessment = {
      category: riskCategory, index: riskIndex(riskCategory, modelReady ? ml.probabilityPhishing : null, ruleScore),
      indexMeaning: 'Position inside the category band by strength of evidence; not a probability.',
      model: { status: ml.status, available: modelReady, probability: modelReady ? ml.probabilityPhishing : null, strength: ml.strength || null, version: ml.modelVersion || null, reads: ml.scope === 'HOST_AND_PATH' ? 'the host name and path, not the query' : 'the host name only' },
      rules: { points: ruleScore, triggered: triggeredRules.map(x => ({ id: x.ruleId, name: x.name, severity: x.severity, points: x.contribution, explanation: x.explanation })) },
      reasons: [...explanationParts], conflicts, missing, notes
    };

    if (reputation.limitations) {
      limitations.push(...reputation.limitations);
    }

    return createCanonicalUrlAssessment({
      targetUrl: rawUrl,
      canonicalUrl: parsed.cleanNormalizedUrl || parsed.normalizedUrl,
      redactedUrl,
      decision,
      riskCategory,
      finalAssessment,
      confidence,
      rules,
      ml,
      identity,
      reputation,
      explanation: explanationParts.join(' '),
      limitations,
      evidenceItems: [
        {
          category: 'url',
          title: 'URL Structural Decomposition',
          detail: `Host: ${parsed.hostname}, Registrable Domain: ${parsed.registrableDomain}, Scheme: ${parsed.protocol}`,
          data: { parsed }
        },
        {
          category: 'rules',
          title: 'Deterministic Anti-Phishing Rules',
          detail: `Rules Triggered: ${triggeredRules.length}, Score: ${ruleScore}`,
          data: rules
        },
        {
          category: 'model',
          title: `ML Classification (${ml.modelName})`,
          detail: `Model prediction (${ml.scope === 'HOST_NAME_ONLY' ? 'host name only' : ml.scope === 'HOST_AND_PATH' ? 'host and path' : 'URL'}): ${ml.prediction}${ml.strength ? `, strength ${ml.strength.toLowerCase()}` : ''}.`,
          data: ml
        }
      ]
    });
  }
}
