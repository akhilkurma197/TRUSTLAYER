// Writes features for every training and test URL, with the splits, for ml/training/train_url_model_v4.py.
//   node ml/training/export_url_features.js <output_dir>
// Sets: train/validation = PhreshPhish training split + PhiUSIIL training domains (validation is held-out domains);
// test sets never share a registrable domain with training:
//   phreshphish  its own later test split      phiusiil  the earlier benchmark's test domains
//   mendeley     an independent, older source  (never used for training or choosing anything)
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import readline from 'node:readline';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { readJsonlGzip, splitByRegistrableDomain } from '../evaluation/evaluate_phiusiil_benchmark.js';
import { gramBuckets, numericFeatures, urlParts } from '../../core/url/url_model_features.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const out = process.argv[2];
if (!out) throw new Error('usage: node ml/training/export_url_features.js <output_dir>');
fs.mkdirSync(out, { recursive: true });
/** Rows one domain may contribute to training per label, so one campaign or one big site cannot dominate. */
const PER_DOMAIN = 25;

async function* phreshphish(split) {
  const lines = readline.createInterface({ input: fs.createReadStream(path.join(root, `data/external/phreshphish_${split}_urls.jsonl.gz`)).pipe(zlib.createGunzip()), crlfDelay: Infinity });
  for await (const line of lines) { const r = JSON.parse(line); yield { url: r.url, y: r.label === 'phish' ? 1 : 0 }; }
}
function mendeley() {
  const rows = fs.readFileSync(path.join(root, 'data/external/mendeley_c2gw7fy2j4_v3.csv'), 'utf8').split(/\r?\n/).slice(1).filter(Boolean);
  return rows.map(line => {
    const url = line.startsWith('"') ? line.slice(1, line.indexOf('",')).replaceAll('""', '"') : line.slice(0, line.indexOf(','));
    return { url, y: line.trim().endsWith('phishing') ? 1 : 0 };
  });
}

const meta = fs.openSync(path.join(out, 'rows.jsonl'), 'w'), grams = fs.openSync(path.join(out, 'grams.bin'), 'w');
let written = 0, pending = [];
const flush = () => { if (pending.length) { fs.writeSync(meta, pending.join('')); pending = []; } };
function write(parts, y, set) {
  const g = gramBuckets(parts);
  fs.writeSync(grams, Buffer.from(Int32Array.from(g).buffer));
  pending.push(`${JSON.stringify({ y, s: set, f: createHash('sha256').update(`fold\0${parts.domain}`).digest()[0] % 5, k: g.length, n: numericFeatures(parts) })}\n`);
  if (pending.length >= 5000) flush();
  written++;
}

const phiusiil = await readJsonlGzip(path.join(root, 'data/benchmarks/phiusiil_uci_967_2024.jsonl.gz'));
const { splitByDomain } = splitByRegistrableDomain(phiusiil);

// Training candidates. The PhiUSIIL test domains are removed from PhreshPhish training too.
const trainDomains = new Set(), seen = new Set(), perDomain = new Map(), counts = {};
const heldOut = new Set(phiusiil.filter(r => splitByDomain.get(r.domain) === 'test').map(r => urlParts(r.originalUrl)?.domain).filter(Boolean));
const validationDomain = domain => createHash('sha256').update(`validation\0${domain}`).digest()[0] < 31; // about 12%
function offer(url, y, source) {
  const parts = urlParts(url);
  if (!parts || heldOut.has(parts.domain)) return;
  const key = `${parts.host}${parts.path}\n${y}`;
  if (seen.has(key)) return;
  const slot = `${parts.domain}\n${y}`, used = perDomain.get(slot) || 0;
  if (used >= PER_DOMAIN) return;
  seen.add(key); perDomain.set(slot, used + 1); trainDomains.add(parts.domain);
  const set = validationDomain(parts.domain) ? 'validation' : 'train';
  counts[`${source}:${set}:${y}`] = (counts[`${source}:${set}:${y}`] || 0) + 1;
  write(parts, y, set);
}
for await (const r of phreshphish('train')) offer(r.url, r.y, 'phreshphish');
console.log('phreshphish training rows', written);
for (const r of phiusiil) if (splitByDomain.get(r.domain) !== 'test') offer(r.originalUrl, r.label, 'phiusiil');
console.log('after phiusiil', written);

async function testSet(name, source) {
  const unique = new Set(); let kept = 0, shared = 0;
  for await (const r of source) {
    const parts = urlParts(r.url);
    if (!parts) continue;
    const key = `${parts.host}${parts.path}\n${r.y}`;
    if (unique.has(key)) continue;
    unique.add(key);
    if (trainDomains.has(parts.domain)) { shared++; continue; }
    write(parts, r.y, `test:${name}`); kept++;
    // The URL text is kept for the test sets only, so the whole decision (rules + model) can be measured on them.
    fs.appendFileSync(path.join(out, `test_${name}.jsonl`), `${JSON.stringify({ url: r.url, label: r.y })}\n`);
  }
  counts[`test:${name}`] = { kept, removedBecauseDomainSeenInTraining: shared };
}
await testSet('phreshphish', phreshphish('test'));
await testSet('phiusiil', phiusiil.filter(r => splitByDomain.get(r.domain) === 'test').map(r => ({ url: r.originalUrl, y: r.label })));
await testSet('mendeley', mendeley());
flush();
fs.closeSync(meta); fs.closeSync(grams);
fs.writeFileSync(path.join(out, 'counts.json'), JSON.stringify(counts, null, 1));
console.log(JSON.stringify(counts), 'rows', written);
