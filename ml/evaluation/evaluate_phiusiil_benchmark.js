/** Evaluate the frozen production URL classifier on the pinned unseen-domain benchmark. */
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { createGunzip } from 'node:zlib';
import readline from 'node:readline';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { URLClassifier } from '../../core/ml/url_classifier.js';
import { URLFeatureExtractor } from '../../core/ml/url_features.js';
import { URLParser } from '../../core/ml/url_parser.js';
import { URLRuleEngine } from '../../core/rules/url_rule_engine.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const BENCHMARK_PATH = path.join(ROOT, 'data/benchmarks/phiusiil_uci_967_2024.jsonl.gz');
const MANIFEST_PATH = path.join(ROOT, 'data/benchmarks/phiusiil_uci_967_manifest.json');
const PSL_PATH = path.join(ROOT, 'data/benchmarks/public_suffix_list.dat');
const LEGACY_PATH = path.join(ROOT, 'data/processed/labeled_urls.json');
const EXPECTED_PSL_SHA256 = '027fe126522e646b2335c3d564750d7223f0994a1a460107ce4f3a40bd682310';
export const DOMAIN_SPLIT_SEED = 'trustlayer-phiusiil-uci967-v1';

function hashFile(filePath) {
  return createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

export async function readJsonlGzip(filePath) {
  const records = [];
  let lineNumber = 0;
  const input = fs.createReadStream(filePath).pipe(createGunzip());
  const lines = readline.createInterface({ input, crlfDelay: Infinity });
  for await (const line of lines) {
    lineNumber++;
    if (!line) continue;
    try {
      records.push(JSON.parse(line));
    } catch {
      throw new Error(`Malformed benchmark JSONL at record ${lineNumber}.`);
    }
  }
  return records;
}

export function splitByRegistrableDomain(records, seed = DOMAIN_SPLIT_SEED) {
  const groups = new Map();
  for (const record of records) {
    if (!record || typeof record.domain !== 'string' || !record.domain || ![0, 1].includes(record.label)) {
      throw new TypeError('Every benchmark row needs a registrable domain and binary label.');
    }
    let group = groups.get(record.domain);
    if (!group) {
      group = { domain: record.domain, records: [], labels: new Set() };
      groups.set(record.domain, group);
    }
    group.records.push(record);
    group.labels.add(record.label);
  }

  const strata = new Map();
  for (const group of groups.values()) {
    const profile = [...group.labels].sort().join(',');
    if (!strata.has(profile)) strata.set(profile, []);
    strata.get(profile).push(group);
  }

  const splitByDomain = new Map();
  for (const stratumGroups of strata.values()) {
    stratumGroups.sort((left, right) => {
      const leftHash = createHash('sha256').update(`${seed}\0${left.domain}`).digest('hex');
      const rightHash = createHash('sha256').update(`${seed}\0${right.domain}`).digest('hex');
      return leftHash.localeCompare(rightHash);
    });
    const totalRows = stratumGroups.reduce((sum, group) => sum + group.records.length, 0);
    let seenRows = 0;
    for (const group of stratumGroups) {
      const midpoint = (seenRows + group.records.length / 2) / totalRows;
      splitByDomain.set(group.domain, midpoint < 0.70 ? 'train' : midpoint < 0.85 ? 'validation' : 'test');
      seenRows += group.records.length;
    }
  }
  return { splitByDomain, groupCount: groups.size };
}

function ratio(numerator, denominator) {
  return denominator ? numerator / denominator : null;
}

export function confusionMetrics(rows, threshold = 0.5) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const row of rows) {
    const actual = row.label;
    const predicted = row.probability >= threshold ? 1 : 0;
    if (predicted && actual) tp++;
    else if (predicted) fp++;
    else if (!actual) tn++;
    else fn++;
  }
  const precision = ratio(tp, tp + fp) ?? 0;
  const recall = ratio(tp, tp + fn) ?? 0;
  const negativePrecision = ratio(tn, tn + fn) ?? 0;
  const specificity = ratio(tn, tn + fp);
  const f1 = ratio(2 * precision * recall, precision + recall) ?? 0;
  const negativeF1 = ratio(2 * negativePrecision * (specificity ?? 0), negativePrecision + (specificity ?? 0)) ?? 0;
  return {
    samples: rows.length,
    accuracy: ratio(tp + tn, rows.length),
    precision,
    recall,
    f1,
    macroF1: (f1 + negativeF1) / 2,
    falsePositiveRate: ratio(fp, fp + tn),
    falseNegativeRate: ratio(fn, fn + tp),
    confusionMatrix: { tp, fp, tn, fn }
  };
}

function rankAuc(rows) {
  const positives = rows.filter(row => row.label === 1).length;
  const negatives = rows.length - positives;
  if (!positives || !negatives) return null;
  const sorted = [...rows].sort((a, b) => a.probability - b.probability);
  let positiveRankSum = 0;
  for (let start = 0; start < sorted.length;) {
    let end = start + 1;
    while (end < sorted.length && sorted[end].probability === sorted[start].probability) end++;
    const averageRank = ((start + 1) + end) / 2;
    for (let index = start; index < end; index++) if (sorted[index].label === 1) positiveRankSum += averageRank;
    start = end;
  }
  return (positiveRankSum - positives * (positives + 1) / 2) / (positives * negatives);
}

function precisionRecallArea(rows) {
  const positives = rows.filter(row => row.label === 1).length;
  if (!positives) return null;
  const sorted = [...rows].sort((a, b) => b.probability - a.probability);
  let tp = 0, seen = 0, previousRecall = 0, previousPrecision = 1, area = 0;
  for (let index = 0; index < sorted.length;) {
    const threshold = sorted[index].probability;
    while (index < sorted.length && sorted[index].probability === threshold) {
      if (sorted[index].label === 1) tp++;
      seen++;
      index++;
    }
    const recall = tp / positives;
    const precision = tp / seen;
    area += (recall - previousRecall) * (precision + previousPrecision) / 2;
    previousRecall = recall;
    previousPrecision = precision;
  }
  return area;
}

function calibrationSummary(rows, binCount = 10) {
  const bins = Array.from({ length: binCount }, (_, index) => ({
    lower: index / binCount,
    upper: (index + 1) / binCount,
    count: 0,
    probabilitySum: 0,
    positives: 0
  }));
  let brier = 0;
  for (const row of rows) {
    const index = Math.min(binCount - 1, Math.floor(row.probability * binCount));
    const bin = bins[index];
    bin.count++;
    bin.probabilitySum += row.probability;
    bin.positives += row.label;
    brier += (row.probability - row.label) ** 2;
  }
  let ece = 0;
  const reliability = bins.map(bin => {
    if (!bin.count) return { lower: bin.lower, upper: bin.upper, count: 0, meanProbability: null, observedPositiveRate: null };
    const meanProbability = bin.probabilitySum / bin.count;
    const observedPositiveRate = bin.positives / bin.count;
    ece += bin.count / rows.length * Math.abs(meanProbability - observedPositiveRate);
    return { lower: bin.lower, upper: bin.upper, count: bin.count, meanProbability, observedPositiveRate };
  });
  return { brierScore: rows.length ? brier / rows.length : null, expectedCalibrationError: rows.length ? ece : null, reliabilityBins: reliability };
}

function seededRandom(seed) {
  let state = 2166136261;
  for (const char of seed) state = Math.imul(state ^ char.charCodeAt(0), 16777619) >>> 0;
  return () => {
    state ^= state << 13; state ^= state >>> 17; state ^= state << 5;
    return (state >>> 0) / 0x100000000;
  };
}

function domainClusterConfidenceIntervals(rows, iterations = 1000, seed = 'trustlayer-phiusiil-ci-v1') {
  const domains = new Map();
  for (const row of rows) {
    if (!domains.has(row.domain)) domains.set(row.domain, []);
    domains.get(row.domain).push(row);
  }
  const clusters = [...domains.values()];
  if (clusters.length < 2) return { method: 'registrable-domain bootstrap', iterations: 0, intervals95: null };
  const random = seededRandom(seed);
  const metrics = { accuracy: [], precision: [], recall: [], macroF1: [], falsePositiveRate: [], falseNegativeRate: [] };
  for (let iteration = 0; iteration < iterations; iteration++) {
    const sample = [];
    for (let index = 0; index < clusters.length; index++) sample.push(...clusters[Math.floor(random() * clusters.length)]);
    const result = confusionMetrics(sample);
    for (const key of Object.keys(metrics)) if (result[key] !== null) metrics[key].push(result[key]);
  }
  const percentile = (values, q) => {
    if (!values.length) return null;
    values.sort((a, b) => a - b);
    return values[Math.min(values.length - 1, Math.floor(q * (values.length - 1)))];
  };
  return {
    method: 'percentile bootstrap resampling registrable-domain clusters with replacement',
    iterations,
    seed,
    intervals95: Object.fromEntries(Object.entries(metrics).map(([key, values]) => [key, [percentile(values, 0.025), percentile(values, 0.975)]]))
  };
}

function thresholdTable(rows, thresholds = [0.15, 0.38, 0.5, 0.62, 0.85]) {
  return thresholds.map(threshold => ({ threshold, ...confusionMetrics(rows, threshold) }));
}

function safeErrorSummary(row) {
  return {
    sourceRecordId: row.sourceRecordIds[0],
    registrableDomain: row.domain,
    label: row.labelName,
    prediction: row.probability >= 0.5 ? 'PHISHING' : 'LEGITIMATE',
    phishingProbability: row.probability
  };
}

export async function evaluatePhiusiilBenchmark() {
  if (hashFile(PSL_PATH) !== EXPECTED_PSL_SHA256) throw new Error('Pinned Public Suffix List hash mismatch.');
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  if (hashFile(BENCHMARK_PATH) !== manifest.benchmarkSha256) throw new Error('Benchmark dataset hash mismatch.');
  const sourceRecords = await readJsonlGzip(BENCHMARK_PATH);
  const legacyRecords = JSON.parse(fs.readFileSync(LEGACY_PATH, 'utf8'));
  const legacyDomains = new Set(legacyRecords.map(record => record.domain));
  const legacyUrls = new Map(legacyRecords.map(record => [record.url, record.label]));

  const domainOverlaps = new Set(sourceRecords.filter(record => legacyDomains.has(record.domain)).map(record => record.domain));
  const overlapRows = sourceRecords.filter(record => legacyDomains.has(record.domain));
  const conflicts = sourceRecords.filter(record => record.exactLabelConflict);
  const eligible = sourceRecords.filter(record => !record.exactLabelConflict && !legacyDomains.has(record.domain));
  const split = splitByRegistrableDomain(eligible);
  const testRecords = eligible.filter(record => split.splitByDomain.get(record.domain) === 'test');

  const predictions = [];
  const ruleDisagreements = [];
  const confidenceCounts = { LOW: 0, MODERATE: 0, HIGH: 0, CRITICAL: 0 };
  const structural = new Map();
  let productionAbstentions = 0;
  const caseDomains = new Set(['netflix-billing-alert.gq', 'evil-phish-portal.pw', 'dhl-express-package-delivery-tax.racing']);
  const legacyCaseSummary = new Map();
  const uciCaseSummary = new Map();

  for (const legacy of legacyRecords) {
    const domain = legacy.domain;
    if (!caseDomains.has(domain)) continue;
    const prediction = URLClassifier.predict(legacy.url);
    const parsed = URLParser.parse(legacy.url);
    const extraction = URLFeatureExtractor.extract(legacy.url);
    const rule = URLRuleEngine.evaluate(parsed, extraction.features);
    legacyCaseSummary.set(domain, {
      legacyLabel: legacy.label === 1 ? 'PHISHING' : 'LEGITIMATE',
      modelPrediction: prediction.prediction,
      phishingProbability: prediction.probabilityPhishing,
      ruleClassification: rule.classification,
      ruleScore: rule.ruleScore
    });
  }

  for (const record of sourceRecords) {
    if (!caseDomains.has(record.domain)) continue;
    if (!uciCaseSummary.has(record.domain)) uciCaseSummary.set(record.domain, { records: 0, sourceLabels: { PHISHING: 0, LEGITIMATE: 0 }, sourceRecordIds: [], exactUrlMatchRecordIds: [] });
    const entry = uciCaseSummary.get(record.domain);
    entry.records++;
    entry.sourceLabels[record.labelName]++;
    entry.sourceRecordIds.push(...record.sourceRecordIds);
    if (legacyUrls.has(record.originalUrl)) entry.exactUrlMatchRecordIds.push(...record.sourceRecordIds);
  }

  for (const record of testRecords) {
    const prediction = URLClassifier.predict(record.originalUrl);
    if (prediction.status !== 'SUCCESS' || !Number.isFinite(prediction.probabilityPhishing)) {
      throw new Error(`Runtime URL model did not return a probability for ${record.sourceRecordIds[0]}.`);
    }
    const parsed = URLParser.parse(record.originalUrl);
    const extraction = URLFeatureExtractor.extract(record.originalUrl);
    const rules = URLRuleEngine.evaluate(parsed, extraction.features);
    const row = { ...record, probability: prediction.probabilityPhishing, prediction: prediction.prediction,
      confidenceLevel: prediction.confidenceLevel, abstain: prediction.abstain, ruleClassification: rules.classification,
      ruleScore: rules.ruleScore, hostname: parsed.hostname };
    predictions.push(row);
    confidenceCounts[prediction.confidenceLevel] = (confidenceCounts[prediction.confidenceLevel] || 0) + 1;
    if (prediction.abstain) productionAbstentions++;
    if ((prediction.prediction === 'PHISHING' && rules.classification !== 'PHISHING') ||
        (prediction.prediction === 'LEGITIMATE' && rules.classification !== 'SAFE')) ruleDisagreements.push(row);

    const addSlice = (name, condition) => {
      if (!condition) return;
      if (!structural.has(name)) structural.set(name, []);
      structural.get(name).push(row);
    };
    addSlice('HTTPS', parsed.protocol === 'https:');
    addSlice('HTTP or other scheme', parsed.protocol !== 'https:');
    addSlice('IP literal host', parsed.isIp);
    addSlice('Punycode or IDN host', parsed.isPunycode);
    addSlice('Suspicious TLD feature present', extraction.features.has_suspicious_tld === 1);
    const parsedUrl = new URL(parsed.normalizedUrl);
    addSlice('URL userinfo present', Boolean(parsedUrl.username || parsedUrl.password));
    addSlice('Sensitive-looking query key present', /(?:token|secret|auth|session|pass|otp|api.?key|signature)/i.test(parsedUrl.search));
  }

  const forcedBinary = confusionMetrics(predictions, 0.5);
  const selectiveRows = predictions.filter(row => !row.abstain);
  const selective = confusionMetrics(selectiveRows, 0.5);
  const thresholdMetrics = thresholdTable(predictions);
  const calibration = calibrationSummary(predictions);
  const domainIntervals = domainClusterConfidenceIntervals(predictions);
  const stratified = {};
  for (const [name, rows] of structural.entries()) {
    if (rows.length >= 100) stratified[name] = { ...confusionMetrics(rows), shareOfTest: rows.length / predictions.length };
  }

  const splitCounts = {};
  for (const name of ['train', 'validation', 'test']) {
    const rows = eligible.filter(record => split.splitByDomain.get(record.domain) === name);
    splitCounts[name] = { records: rows.length, domains: new Set(rows.map(record => record.domain)).size,
      labelCounts: { legitimate: rows.filter(record => record.label === 0).length, phishing: rows.filter(record => record.label === 1).length } };
  }
  const domainToSplits = new Map();
  const nearToSplits = new Map();
  for (const record of eligible) {
    const name = split.splitByDomain.get(record.domain);
    if (!domainToSplits.has(record.domain)) domainToSplits.set(record.domain, new Set());
    domainToSplits.get(record.domain).add(name);
    if (!nearToSplits.has(record.nearDuplicateGroupId)) nearToSplits.set(record.nearDuplicateGroupId, new Set());
    nearToSplits.get(record.nearDuplicateGroupId).add(name);
  }
  const domainLeakage = [...domainToSplits.values()].filter(names => names.size > 1).length;
  const nearDuplicateLeakage = [...nearToSplits.values()].filter(names => names.size > 1).length;

  const exactLegacyOverlap = sourceRecords.filter(record => legacyUrls.has(record.originalUrl));
  const exactLegacyConflicts = exactLegacyOverlap.filter(record => record.label !== legacyUrls.get(record.originalUrl));
  const investigationCases = [...caseDomains].map(domain => ({
    registrableDomain: domain,
    legacy: legacyCaseSummary.get(domain) || null,
    benchmark: uciCaseSummary.get(domain) || { records: 0, sourceLabels: { PHISHING: 0, LEGITIMATE: 0 }, sourceRecordIds: [], exactUrlMatchRecordIds: [] }
  }));

  return {
    benchmark: manifest.benchmark,
    benchmarkVersion: manifest.benchmarkVersion,
    dataSnapshot: { rows: sourceRecords.length, sourceRows: manifest.quality.sourceRows,
      sourceSha256: manifest.source.sourceSha256, benchmarkSha256: manifest.benchmarkSha256,
      labels: { legitimate: manifest.quality.sourceLabelCounts['1'], phishing: manifest.quality.sourceLabelCounts['0'] } },
    legacyCorpusComparison: { rows: legacyRecords.length, exactUrlMatches: exactLegacyOverlap.length,
      exactUrlLabelDisagreements: exactLegacyConflicts.length, matchingRegistrableDomainsExcluded: domainOverlaps.size,
      excludedRows: overlapRows.length, eligibleRows: eligible.length },
    split: { seed: DOMAIN_SPLIT_SEED, method: 'PSL registrable-domain groups stratified by domain label profile; SHA-256 ordering and weighted 70/15/15 allocation',
      counts: splitCounts, domainOverlap: domainLeakage, nearDuplicateGroupOverlap: nearDuplicateLeakage,
      exactUrlConflictsExcluded: conflicts.length },
    testMetrics: {
      threshold0_5: { ...forcedBinary, rocAuc: rankAuc(predictions), prAuc: precisionRecallArea(predictions) },
      currentProductionAbstention: { thresholdLow: 0.38, thresholdHigh: 0.62,
        abstentions: productionAbstentions, abstentionRate: productionAbstentions / predictions.length,
        coverage: selectiveRows.length / predictions.length, errorRateAmongCovered: selectiveRows.length ? 1 - selective.accuracy : null,
        metricsAmongCovered: selective },
      byPhishingThreshold: thresholdMetrics,
      calibration: { ...calibration, domainClusterConfidenceIntervals: domainIntervals },
      confidenceCounts,
      urlStructuralSlices: stratified,
      modelRuleDisagreementCount: ruleDisagreements.length,
      modelRuleDisagreements: ruleDisagreements.slice(0, 30).map(safeErrorSummary),
      falsePositives: predictions.filter(row => row.label === 0 && row.probability >= 0.5).slice(0, 50).map(safeErrorSummary),
      falseNegatives: predictions.filter(row => row.label === 1 && row.probability < 0.5).slice(0, 50).map(safeErrorSummary),
      legacyDisagreementCaseReview: investigationCases
    },
    quality: { ...manifest.quality, exactUrlMatchesWithLegacyCorpus: exactLegacyOverlap.length,
      exactUrlLabelDisagreementsWithLegacyCorpus: exactLegacyConflicts.length },
    limitations: [
      'UCI labels are dataset reference labels, not independently re-adjudicated Trust Layer ground truth.',
      'No per-record source origin or collection timestamp is present; source-level collection time cannot be assigned to each URL.',
      'Confidence intervals bootstrap registrable-domain clusters, but do not account for source-label error or the single-source dataset design.',
      'The fixed model has never been fitted or calibrated on this benchmark; calibration values are evaluation only and were not used to adjust it.'
    ]
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const result = await evaluatePhiusiilBenchmark();
    const outputIndex = process.argv.indexOf('--out');
    if (outputIndex >= 0) {
      const requestedPath = process.argv[outputIndex + 1];
      if (!requestedPath) throw new Error('--out requires a report path.');
      const outputPath = path.resolve(process.cwd(), requestedPath);
      if (!outputPath.startsWith(`${ROOT}${path.sep}`)) throw new Error('Report output must remain inside the repository.');
      if (fs.existsSync(outputPath)) throw new Error('Report output exists; refusing to overwrite it.');
      fs.writeFileSync(outputPath, `${JSON.stringify(result, null, 2)}\n`, { flag: 'wx', encoding: 'utf8' });
      process.stdout.write(`Wrote redacted evaluation report: ${path.relative(ROOT, outputPath)}\n`);
    } else {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    }
  } catch (error) {
    console.error(`PhiUSIIL evaluation failed: ${error.message}`);
    process.exitCode = 1;
  }
}
