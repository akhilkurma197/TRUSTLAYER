// Evaluates URL model 4.0.0 (and the rules) on hyphenated and authentication-style names. Read-only: it fetches nothing, trains nothing
// and changes no file other than the report it is asked to write.
//   node scripts/eval_url_model_hyphens.mjs [report.json]
import fs from 'node:fs';
import { URLDecisionEngine } from '../core/url/url_decision_engine.js';

const set = JSON.parse(fs.readFileSync(new URL('../tests/fixtures/url_hyphen_eval_set.json', import.meta.url), 'utf8'));
const FLAGGED = new Set(['CAUTION', 'SUSPICIOUS', 'HIGH_RISK']);
const evaluate = url => {
  const r = URLDecisionEngine.evaluateUrl({ targetUrl: url });
  return { url, category: r.riskCategory, index: r.riskIndex, decision: r.decision, ruleScore: r.rules?.ruleScore ?? 0, rules: (r.rules?.rulesTriggered || []).map(x => x.name),
    modelStatus: r.ml?.status, modelPhishing: r.ml?.probabilityPhishing ?? null, modelPrediction: r.ml?.prediction ?? null, abstained: Boolean(r.ml?.abstain), flagged: FLAGGED.has(r.riskCategory), modelFlagged: r.ml?.prediction === 'PHISHING' };
};
const rate = (rows, key) => rows.length ? +(rows.filter(r => r[key]).length / rows.length).toFixed(3) : null;
const mean = xs => xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null;

const byCategory = {};
for (const [name, { label, urls }] of Object.entries(set.categories)) {
  const rows = urls.map(evaluate);
  byCategory[name] = { label, n: rows.length, flaggedRate: rate(rows, 'flagged'), modelFlaggedRate: rate(rows, 'modelFlagged'), withRuleHits: +(rows.filter(r => r.ruleScore > 0).length / rows.length).toFixed(3), meanModelPhishing: +mean(rows.map(r => r.modelPhishing ?? 0)).toFixed(3),
    flagged: rows.filter(r => r.flagged || r.modelFlagged).map(r => ({ url: r.url, category: r.category, index: r.index, ruleScore: r.ruleScore, modelPhishing: r.modelPhishing, rules: r.rules })), rows };
}
const benign = Object.values(byCategory).filter(c => c.label === 'benign'), phishing = Object.values(byCategory).filter(c => c.label === 'phishing');
const sum = (cs, key) => cs.reduce((n, c) => n + Math.round(c[key] * c.n), 0), total = cs => cs.reduce((n, c) => n + c.n, 0);
const overall = { benignN: total(benign), phishingN: total(phishing), falsePositiveRate: +(sum(benign, 'flaggedRate') / total(benign)).toFixed(3), modelOnlyFalsePositiveRate: +(sum(benign, 'modelFlaggedRate') / total(benign)).toFixed(3),
  phishingRecall: +(sum(phishing, 'flaggedRate') / total(phishing)).toFixed(3), modelOnlyPhishingRecall: +(sum(phishing, 'modelFlaggedRate') / total(phishing)).toFixed(3) };

// Controlled experiment: the same two words as "a-b.org" and "ab.org". Any systematic difference is the hyphen.
const words = set.matchedPairWords, pairs = [];
for (let i = 0; i + 1 < words.length; i += 2) for (const tld of ['org', 'com']) {
  const a = words[i], b = words[i + 1];
  pairs.push({ hyphenated: evaluate(`https://${a}-${b}.${tld}/`), joined: evaluate(`https://${a}${b}.${tld}/`) });
}
const delta = pairs.map(p => (p.hyphenated.modelPhishing ?? 0) - (p.joined.modelPhishing ?? 0));
const sorted = [...delta].sort((x, y) => x - y);
const matched = { pairs: pairs.length, meanModelPhishingHyphenated: +mean(pairs.map(p => p.hyphenated.modelPhishing ?? 0)).toFixed(3), meanModelPhishingJoined: +mean(pairs.map(p => p.joined.modelPhishing ?? 0)).toFixed(3),
  meanDelta: +mean(delta).toFixed(3), medianDelta: +sorted[Math.floor(sorted.length / 2)].toFixed(3), hyphenatedHigherShare: +(delta.filter(d => d > 0.0005).length / delta.length).toFixed(3),
  flaggedHyphenated: rate(pairs.map(p => p.hyphenated), 'flagged'), flaggedJoined: rate(pairs.map(p => p.joined), 'flagged'),
  worst: pairs.map(p => ({ hyphenated: p.hyphenated.url, joined: p.joined.url, hyphenatedPhishing: p.hyphenated.modelPhishing, joinedPhishing: p.joined.modelPhishing, hyphenatedCategory: p.hyphenated.category })).sort((x, y) => (y.hyphenatedPhishing - y.joinedPhishing) - (x.hyphenatedPhishing - x.joinedPhishing)).slice(0, 5) };

// The sso-app.org example, signal by signal.
const sso = evaluate('https://sso-app.org/login'), ssoJoined = evaluate('https://ssoapp.org/login'), ssoPlain = evaluate('https://sso.org/login');
const report = { model: URLDecisionEngine.evaluateUrl({ targetUrl: 'https://example.org/' }).ml?.modelVersion, overall, byCategory: Object.fromEntries(Object.entries(byCategory).map(([k, v]) => [k, { ...v, rows: undefined }])), matchedPairs: matched,
  ssoExample: { 'sso-app.org': sso, 'ssoapp.org': ssoJoined, 'sso.org': ssoPlain } };
if (process.argv[2]) fs.writeFileSync(process.argv[2], JSON.stringify(report, null, 2));
console.log(JSON.stringify({ model: report.model, overall, categories: Object.fromEntries(Object.entries(byCategory).map(([k, v]) => [k, { n: v.n, flaggedRate: v.flaggedRate, modelFlaggedRate: v.modelFlaggedRate, meanModelPhishing: v.meanModelPhishing }])), matchedPairs: { ...matched, worst: undefined }, worstPairs: matched.worst, sso: { 'sso-app.org': [sso.category, sso.index, sso.modelPhishing, sso.ruleScore], 'ssoapp.org': [ssoJoined.category, ssoJoined.modelPhishing], 'sso.org': [ssoPlain.category, ssoPlain.modelPhishing] },
  benignFlagged: benign.flatMap(c => c.flagged.map(f => `${f.url} -> ${f.category} idx ${f.index} model ${f.modelPhishing} rules ${f.rules.join('+') || 'none'}`)) }, null, 1));
