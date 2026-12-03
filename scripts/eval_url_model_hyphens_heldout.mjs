// Held-out analysis of URL model 4.0.0 by hyphen subgroup, on the three test corpora the v4 trainer never saw: PhiUSIIL (its domain-disjoint test
// partition), PhreshPhish (its later test split) and Mendeley. A test URL whose registrable domain appears in any training source is excluded, as in
// ml/training/export_url_features.js. Read-only: it trains nothing and changes no file but the report.
//   node scripts/eval_url_model_hyphens_heldout.mjs [report.json]
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { readJsonlGzip, splitByRegistrableDomain } from '../ml/evaluation/evaluate_phiusiil_benchmark.js';
import { summarizeBinaryRows } from '../ml/evaluation/evaluate_url_model.js';
import { scoreUrl } from '../core/url/url_model.js';
import { urlParts } from '../core/url/url_model_features.js';
import { URLDecisionEngine } from '../core/url/url_decision_engine.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const model = JSON.parse(fs.readFileSync(path.join(root, 'models/url_model_v4/model.json'), 'utf8'));
const ELEVATED = model.thresholds.elevated, HIGH = model.thresholds.high;
const wilson = (k, n, z = 1.96) => { if (!n) return null; const p = k / n, z2 = z * z, d = 1 + z2 / n, c = (p + z2 / (2 * n)) / d, m = z * Math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / d; return [+(Math.max(0, c - m)).toFixed(4), +(Math.min(1, c + m)).toFixed(4)]; };
const t0 = Date.now();
const hyphenClass = domain => { const n = (String(domain).split('.')[0].match(/-/g) || []).length; return n === 0 ? 'none' : n === 1 ? 'one' : 'two_or_more'; };

// ── corpora ──
const phiusiil = await readJsonlGzip(path.join(root, 'data/benchmarks/phiusiil_uci_967_2024.jsonl.gz'));
const { splitByDomain } = splitByRegistrableDomain(phiusiil);
const trainDomains = new Set();
for (const r of phiusiil) if (splitByDomain.get(r.domain) !== 'test') { const p = urlParts(r.originalUrl); if (p?.domain) trainDomains.add(p.domain); }
async function readPhresh(split) {
  const out = []; const lines = readline.createInterface({ input: fs.createReadStream(path.join(root, `data/external/phreshphish_${split}_urls.jsonl.gz`)).pipe(zlib.createGunzip()), crlfDelay: Infinity });
  for await (const line of lines) { const r = JSON.parse(line); out.push({ url: r.url, label: r.label === 'phish' ? 1 : 0 }); } return out;
}
for (const r of await readPhresh('train')) { const p = urlParts(r.url); if (p?.domain) trainDomains.add(p.domain); }
const mendeley = fs.readFileSync(path.join(root, 'data/external/mendeley_c2gw7fy2j4_v3.csv'), 'utf8').split(/\r?\n/).slice(1).filter(Boolean).map(line => {
  const url = line.startsWith('"') ? line.slice(1, line.indexOf('",')).replaceAll('""', '"') : line.slice(0, line.indexOf(','));
  return { url, label: line.trim().endsWith('phishing') ? 1 : 0 };
});
const sources = {
  phiusiil: phiusiil.filter(r => splitByDomain.get(r.domain) === 'test').map(r => ({ url: r.originalUrl, label: r.label })),
  phreshphish: await readPhresh('test'),
  mendeley
};

function prepare(raw, dedupe) {
  const seen = new Set(), rows = []; let shared = 0;
  for (const r of raw) {
    const parts = urlParts(r.url); if (!parts?.domain) continue;
    if (dedupe) { const key = `${parts.host}${parts.path}\n${r.label}`; if (seen.has(key)) continue; seen.add(key); if (trainDomains.has(parts.domain)) { shared++; continue; } }
    rows.push({ url: r.url, label: r.label, probability: scoreUrl(r.url).probability, group: hyphenClass(parts.domain) });
  }
  return { rows, shared };
}
function analyse(rows) {
  const groups = {};
  for (const group of ['none', 'one', 'two_or_more']) {
    const g = rows.filter(r => r.group === group), legit = g.filter(r => r.label === 0), phish = g.filter(r => r.label === 1);
    if (!g.length) { groups[group] = { n: 0 }; continue; }
    const fp = legit.filter(r => r.probability >= ELEVATED).length, tp = phish.filter(r => r.probability >= ELEVATED).length;
    const meanP = a => a.length ? +(a.reduce((x, r) => x + r.probability, 0) / a.length).toFixed(4) : null;
    groups[group] = { n: g.length, legit: legit.length, phishing: phish.length, phishingShare: +(phish.length / g.length).toFixed(4), falsePositiveRate: legit.length ? +(fp / legit.length).toFixed(4) : null, falsePositiveCI: wilson(fp, legit.length),
      recall: phish.length ? +(tp / phish.length).toFixed(4) : null, recallCI: wilson(tp, phish.length), meanPredictedPhishing: meanP(g), meanScoreOfLegit: meanP(legit), rocAuc: legit.length && phish.length ? +summarizeBinaryRows(g).rocAuc.toFixed(4) : null };
  }
  const lg = key => rows.filter(r => r.group === key && r.label === 0), fpOf = a => a.filter(r => r.probability >= ELEVATED).length;
  const hy = [...lg('one'), ...lg('two_or_more')], no = lg('none');
  let comparison = null;
  if (hy.length && no.length) { const p1 = fpOf(hy) / hy.length, p2 = fpOf(no) / no.length, pooled = (fpOf(hy) + fpOf(no)) / (hy.length + no.length), se = Math.sqrt(pooled * (1 - pooled) * (1 / hy.length + 1 / no.length));
    comparison = { hyphenatedLegit: hy.length, unhyphenatedLegit: no.length, fpHyphenated: +p1.toFixed(4), fpUnhyphenated: +p2.toFixed(4), ratio: p2 ? +(p1 / p2).toFixed(2) : null, zScore: se ? +((p1 - p2) / se).toFixed(1) : null }; }
  const bands = [[0, 0.2], [0.2, ELEVATED], [ELEVATED, HIGH], [HIGH, 1.0001]];
  const hyRows = rows.filter(r => r.group !== 'none');
  const calibration = bands.map(([lo, hi]) => { const g = hyRows.filter(r => r.probability >= lo && r.probability < hi); return { band: `${lo.toFixed(2)}-${Math.min(1, hi).toFixed(2)}`, n: g.length, meanScore: g.length ? +(g.reduce((x, r) => x + r.probability, 0) / g.length).toFixed(3) : null, actualPhishingRate: g.length ? +(g.filter(r => r.label === 1).length / g.length).toFixed(3) : null }; });
  return { n: rows.length, groups, comparison, calibrationOfHyphenatedDomains: calibration };
}

const corpora = {};
for (const [name, raw] of Object.entries(sources)) { const { rows, shared } = prepare(raw, name !== 'phiusiil'); corpora[name] = { ...analyse(rows), excludedBecauseDomainSeenInTraining: shared, _rows: rows }; }

// The whole decision (rules plus model) on a deterministic sample of hyphenated legitimate PhiUSIIL rows.
const hyLegit = corpora.phiusiil._rows.filter(r => r.group !== 'none' && r.label === 0);
const sample = hyLegit.filter((_, i) => i % Math.max(1, Math.floor(hyLegit.length / 1200)) === 0).slice(0, 1200);
const FLAG = new Set(['CAUTION', 'SUSPICIOUS', 'HIGH_RISK']); let flagged = 0; const byRule = {};
for (const r of sample) { const d = URLDecisionEngine.evaluateUrl({ targetUrl: r.url }); if (FLAG.has(d.riskCategory)) { flagged++; for (const rule of d.rules?.rulesTriggered || []) byRule[rule.name] = (byRule[rule.name] || 0) + 1; } }
const decision = { sampledHyphenatedLegit: sample.length, flaggedByDecision: +(flagged / sample.length).toFixed(4), ruleHitsAmongFlagged: byRule };
for (const c of Object.values(corpora)) delete c._rows;
const report = { model: model.version, thresholds: { elevated: ELEVATED, high: HIGH }, trainingDomainsExcluded: trainDomains.size, corpora, decision, seconds: Math.round((Date.now() - t0) / 1000) };
if (process.argv[2]) fs.writeFileSync(process.argv[2], JSON.stringify(report, null, 2));
const brief = Object.fromEntries(Object.entries(corpora).map(([k, c]) => [k, { n: c.n, excluded: c.excludedBecauseDomainSeenInTraining, comparison: c.comparison, none: c.groups.none, one: c.groups.one, two: c.groups.two_or_more, calibration: c.calibrationOfHyphenatedDomains }]));
console.log(JSON.stringify({ model: report.model, trainingDomainsExcluded: report.trainingDomainsExcluded, corpora: brief, decision, seconds: report.seconds }, null, 1));
