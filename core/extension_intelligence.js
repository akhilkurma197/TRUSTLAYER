import { createHash } from 'node:crypto';
import { URLFeatureExtractor } from './ml/url_features.js';
import { URLClassifier } from './ml/url_classifier.js';
import { URLRuleEngine } from './rules/url_rule_engine.js';

const MAX_URL_BYTES = 4096;

export function validateExtensionTarget(value) {
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > MAX_URL_BYTES) return null;
  try {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || !url.hostname) return null;
    return url;
  } catch { return null; }
}

export function extensionUrlIdentity(value) {
  const url = validateExtensionTarget(value);
  if (!url) return null;
  // Keep path and every query pair in the identity; only normalize origin case/default port.
  return createHash('sha256').update(url.href).digest('hex');
}

export function analyzeExtensionUrl(value, now = Date.now()) {
  const url = validateExtensionTarget(value);
  if (!url) return { status: 'UNKNOWN', classification: 'UNKNOWN', reasons: ['The destination is not a valid HTTP(S) URL.'], analyzedAt: now,
    deeperInvestigationRecommended: true };

  const extraction = URLFeatureExtractor.extract(url.href);
  if (extraction.extractionStatus !== 'SUCCESS') return { status: 'UNKNOWN', classification: 'UNKNOWN', reasons: ['URL features could not be extracted.'],
    analyzedAt: now, deeperInvestigationRecommended: true };
  const model = URLClassifier.predict(url.href);
  const rules = URLRuleEngine.evaluate(extraction.parsed, extraction.features);
  const modelPhishing = Number.isFinite(model.probabilityPhishing) ? model.probabilityPhishing : null;
  const confidentModelPhishing = model.status === 'SUCCESS' && !model.abstain && model.prediction === 'PHISHING';
  const rulePhishing = rules.classification === 'PHISHING';
  let classification = 'UNDER_REVIEW';
  if (confidentModelPhishing || rulePhishing) classification = 'PHISHING';
  else if (model.status === 'SUCCESS' && !model.abstain && model.prediction === 'LEGITIMATE' && modelPhishing <= 0.15 && rules.classification === 'SAFE') {
    classification = 'SAFE-looking';
  } else if (model.status !== 'SUCCESS' && !rules.rulesEvaluated?.length) classification = 'UNKNOWN';

  const topModelReasons = (model.topContributingFeatures || []).filter(item => item.contribution > 0).slice(0, 2)
    .map(item => `Model signal: ${item.description.toLowerCase()}.`);
  const ruleReasons = (rules.rulesTriggered || []).slice(0, 3).map(item => `Rule finding: ${item.name}.`);
  const reasons = [...ruleReasons, ...topModelReasons].slice(0, 3);
  if (!reasons.length) reasons.push(classification === 'SAFE-looking'
    ? 'The production URL model and configured URL rules found no strong risk signal; this is not a guarantee of safety.'
    : 'Production URL evidence is inconclusive; page behavior has not been inspected.');
  const relevant = {
    hostname: url.hostname,
    protocol: url.protocol.slice(0, -1),
    hasQuery: url.search.length > 0,
    hasFragment: Boolean(url.hash),
    ruleFindings: (rules.rulesTriggered || []).slice(0, 6).map(item => ({ id: item.ruleId, name: item.name, severity: item.severity }))
  };
  const modelRuleAgreement = model.abstain ? 'MODEL_ABSTAINED'
    : confidentModelPhishing === rulePhishing ? 'AGREE'
      : ((rules.classification === 'PHISHING') !== confidentModelPhishing ? 'DISAGREE' : 'PARTIAL');
  return {
    status: 'COMPLETED', classification,
    ...(Number.isFinite(rules.ruleScore) ? { riskScore: rules.ruleScore } : {}),
    confidence: model.abstain ? 'LOW' : (model.confidenceLevel || 'UNKNOWN'),
    reasons, relevantCharacteristics: relevant,
    model: { name: model.modelName, version: model.modelVersion, prediction: model.prediction, probabilityPhishing: modelPhishing, abstained: model.abstain === true },
    rules: { classification: rules.classification, score: rules.ruleScore, configVersion: rules.configVersion },
    agreement: modelRuleAgreement, analyzedAt: now,
    deeperInvestigationRecommended: classification !== 'SAFE-looking' || model.abstain === true,
    limitations: ['URL-only analysis; destination page and redirect behavior were not inspected.', 'A low-risk URL result is not a safety guarantee.']
  };
}

export class BoundedAnalysisCache {
  #completed = new Map();
  #pending = new Map();
  constructor({ maxEntries = 256, ttlMs = 5 * 60_000, now = () => Date.now() } = {}) {
    this.maxEntries = maxEntries; this.ttlMs = ttlMs; this.now = now;
  }
  async getOrAnalyze(identity, analyze) {
    const now = this.now();
    for (const [key, entry] of this.#completed) if (entry.expiresAt <= now) this.#completed.delete(key);
    const cached = this.#completed.get(identity);
    if (cached) { this.#completed.delete(identity); this.#completed.set(identity, cached); return { result: cached.result, cached: true }; }
    if (this.#pending.has(identity)) return { result: await this.#pending.get(identity), cached: false, deduplicated: true };
    const promise = Promise.resolve().then(analyze);
    this.#pending.set(identity, promise);
    try {
      const result = await promise;
      this.#completed.set(identity, { result, expiresAt: this.now() + this.ttlMs });
      while (this.#completed.size > this.maxEntries) this.#completed.delete(this.#completed.keys().next().value);
      return { result, cached: false };
    } finally { this.#pending.delete(identity); }
  }
}
