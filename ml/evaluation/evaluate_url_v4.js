// Old and new URL models, and the whole decision (rules + model + policy), on the same three test sets.
//   node ml/evaluation/evaluate_url_v4.js <features_dir> <out.json>
// "flagged" means the user is told Caution or worse.
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { scoreHost, HOST_MODEL } from '../../core/url/host_model.js';
import { scoreUrl, URL_MODEL } from '../../core/url/url_model.js';
import { URLDecisionEngine } from '../../core/url/url_decision_engine.js';

const [dir, out] = process.argv.slice(2);
if (!dir || !out) throw new Error('usage: node ml/evaluation/evaluate_url_v4.js <features_dir> <out.json>');

const metrics = ({ tp, fp, tn, fn }) => {
  const precision = tp / Math.max(1, tp + fp), recall = tp / Math.max(1, tp + fn), specificity = tn / Math.max(1, tn + fp), negative = tn / Math.max(1, tn + fn);
  const f1 = 2 * precision * recall / Math.max(1e-9, precision + recall), nf1 = 2 * negative * specificity / Math.max(1e-9, negative + specificity);
  const r = v => Math.round(v * 10000) / 10000;
  return { accuracy: r((tp + tn) / Math.max(1, tp + fp + tn + fn)), precision: r(precision), phishingRecall: r(recall), legitimateRecall: r(specificity), macroF1: r((f1 + nf1) / 2),
    falsePositiveRate: r(fp / Math.max(1, fp + tn)), falseNegativeRate: r(fn / Math.max(1, fn + tp)), confusion: { tp, fp, tn, fn } };
};
const add = (m, truth, flagged) => { m[truth ? (flagged ? 'tp' : 'fn') : (flagged ? 'fp' : 'tn')]++; };
const empty = () => ({ tp: 0, fp: 0, tn: 0, fn: 0 });

async function* rows(file, every) {
  const lines = readline.createInterface({ input: fs.createReadStream(file), crlfDelay: Infinity });
  let i = 0;
  for await (const line of lines) if (i++ % every === 0) yield JSON.parse(line);
}

const result = { evaluatedAt: new Date().toISOString(), note: 'Every test URL is from a registrable domain absent from v4 training. v3 was trained on PhiUSIIL training domains only.', sets: {} };
for (const name of ['phreshphish', 'phiusiil', 'mendeley']) {
  // The full decision is slower, so the largest set is sampled evenly for it.
  const every = name === 'phreshphish' ? 3 : 1;
  const model = { v3: empty(), v4: empty() }, decision = { v3: empty(), v4: empty() }, states = { v4: { phishing: {}, legitimate: {} } };
  let count = 0, sampled = 0, index = 0;
  for await (const { url, label } of rows(path.join(dir, `test_${name}.jsonl`), 1)) {
    count++;
    const host = scoreHost(new URL(/^[a-z]+:\/\//i.test(url) ? url : `http://${url}`).hostname), full = scoreUrl(url);
    add(model.v3, label, (host?.probability ?? 0) >= HOST_MODEL.thresholds.elevated);
    add(model.v4, label, (full?.probability ?? 0) >= URL_MODEL.thresholds.elevated);
    if (index++ % every) continue;
    sampled++;
    for (const version of ['v3', 'v4']) {
      process.env.TRUSTLAYER_URL_MODEL = version;
      const d = URLDecisionEngine.evaluateUrl({ targetUrl: url });
      add(decision[version], label, ['HIGH_RISK', 'SUSPICIOUS', 'CAUTION'].includes(d.riskCategory));
      if (version === 'v4') { const bucket = states.v4[label ? 'phishing' : 'legitimate']; bucket[d.riskCategory] = (bucket[d.riskCategory] || 0) + 1; }
    }
  }
  result.sets[name] = { rows: count, decisionRows: sampled, modelAlone: { v3: metrics(model.v3), v4: metrics(model.v4) }, wholeDecision: { v3: metrics(decision.v3), v4: metrics(decision.v4) }, v4States: states.v4 };
  const s = result.sets[name];
  console.log(name, count, '\n  model  v3', JSON.stringify(s.modelAlone.v3), '\n  model  v4', JSON.stringify(s.modelAlone.v4), '\n  shown  v3', JSON.stringify(s.wholeDecision.v3), '\n  shown  v4', JSON.stringify(s.wholeDecision.v4), '\n  states', JSON.stringify(s.v4States));
}
fs.writeFileSync(out, JSON.stringify(result, null, 1), { flag: 'wx' });
