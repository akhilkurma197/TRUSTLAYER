// End-to-end evaluation of the URL decision (rules + model + arbitration) on the domain-disjoint test split.
//   node ml/evaluation/evaluate_url_decisions.js --out data/benchmarks/<name>.json
// Two views of the same URLs:
//   original  - as published. In this dataset every legitimate URL is a bare https://www. homepage, so scheme, www
//               and path give the answer away. Reported for completeness, not as the headline.
//   hostOnly  - every URL reduced to https://<host without www>/ for BOTH classes, which removes that artefact.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readJsonlGzip, splitByRegistrableDomain } from './evaluate_phiusiil_benchmark.js';
import { URLDecisionEngine } from '../../core/url/url_decision_engine.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const outIndex = process.argv.indexOf('--out');
const outFile = outIndex > 0 ? path.resolve(root, process.argv[outIndex + 1]) : null;

export const hostOnly = raw => { try { return `https://${new URL(raw).hostname.replace(/^www\./, '')}/`; } catch { return raw; } };

export function summarise(rows) {
  const count = (label, test) => rows.filter(r => r.label === label && test(r.decision)).length;
  const flagged = d => d === 'CAUTION' || d === 'HIGH_RISK';
  const phishing = rows.filter(r => r.label === 1).length, legitimate = rows.filter(r => r.label === 0).length;
  const tp = count(1, flagged), fp = count(0, flagged), tn = count(0, d => !flagged(d)), fn = count(1, d => !flagged(d));
  const precision = tp / (tp + fp || 1), recall = tp / (phishing || 1), specificity = tn / (legitimate || 1);
  const negPrecision = tn / (tn + fn || 1);
  const f1 = 2 * precision * recall / (precision + recall || 1), negF1 = 2 * negPrecision * specificity / (negPrecision + specificity || 1);
  const share = (label, total, d) => +(count(label, x => x === d) / (total || 1)).toFixed(4);
  const states = ['LOW_CONCERN', 'CAUTION', 'HIGH_RISK', 'INSUFFICIENT_INFORMATION', 'ANALYSIS_FAILED'];
  return { samples: rows.length, phishing, legitimate,
    flaggedAsRisk: { accuracy: +((tp + tn) / (rows.length || 1)).toFixed(4), precision: +precision.toFixed(4), phishingRecall: +recall.toFixed(4), legitimateRecall: +specificity.toFixed(4),
      macroF1: +((f1 + negF1) / 2).toFixed(4), falsePositiveRate: +(fp / (legitimate || 1)).toFixed(4), falseNegativeRate: +(fn / (phishing || 1)).toFixed(4), confusion: { tp, fp, tn, fn } },
    phishingByState: Object.fromEntries(states.map(s => [s, share(1, phishing, s)])),
    legitimateByState: Object.fromEntries(states.map(s => [s, share(0, legitimate, s)])) };
}

const decide = url => URLDecisionEngine.evaluateUrl({ targetUrl: url }).decision;

export async function evaluate({ onProgress = () => {} } = {}) {
  const records = await readJsonlGzip(path.join(root, 'data/benchmarks/phiusiil_uci_967_2024.jsonl.gz'));
  const { splitByDomain } = splitByRegistrableDomain(records);
  const test = records.filter(r => splitByDomain.get(r.domain) === 'test');
  onProgress(`test rows ${test.length}`);
  const run = transform => test.map(r => ({ label: r.label, decision: decide(transform(r.originalUrl)) }));
  const probe = JSON.parse(fs.readFileSync(path.join(root, 'data/benchmarks/legit_deep_link_probe_v1.json'), 'utf8'));
  return {
    evaluatedAt: new Date().toISOString(),
    split: 'registrable-domain-disjoint test split (15%), seed of evaluate_phiusiil_benchmark.js',
    hostOnly: summarise(run(hostOnly)),
    original: summarise(run(u => u)),
    legitimateDeepLinkProbe: summarise(probe.urls.map(u => ({ label: 0, decision: decide(typeof u === 'string' ? u : u.url) })))
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = await evaluate({ onProgress: m => console.log(m) });
  if (outFile) fs.writeFileSync(outFile, JSON.stringify(result, null, 2), { flag: 'wx' });
  console.log(JSON.stringify(result, null, 1));
}
