import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { URLClassifier } from '../../core/ml/url_classifier.js';
import { URLFeatureExtractor } from '../../core/ml/url_features.js';
import { URLParser } from '../../core/ml/url_parser.js';
import { URLRuleEngine } from '../../core/rules/url_rule_engine.js';
import { readJsonlGzip, splitByRegistrableDomain, DOMAIN_SPLIT_SEED } from '../evaluation/evaluate_phiusiil_benchmark.js';
import { loadCandidateModel } from './url_model_candidate.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const BENCHMARK_PATH = path.join(ROOT, 'data/benchmarks/phiusiil_uci_967_2024.jsonl.gz');
const MANIFEST_PATH = path.join(ROOT, 'data/benchmarks/phiusiil_uci_967_manifest.json');
const PSL_PATH = path.join(ROOT, 'data/benchmarks/public_suffix_list.dat');
const LEGACY_PATH = path.join(ROOT, 'data/processed/labeled_urls.json');
const PRODUCTION_MODEL_PATH = path.join(ROOT, 'models/url_model_v1/model.json');
const CANDIDATE_DIR = path.join(ROOT, 'models/url_model_candidate_v2');
const PSL_SHA256 = '027fe126522e646b2335c3d564750d7223f0994a1a460107ce4f3a40bd682310';
export const CANDIDATE_SPLIT_SEED = 'trustlayer-phiusiil-candidate-v2-2026-11-07';
export const CANDIDATE_SPLIT_RATIOS = { train: 0.70, validation: 0.10, calibration: 0.10, test: 0.10 };
export const CANDIDATE_TRAINING_CONFIG = {
  architecture: 'L2-regularized weighted logistic regression',
  optimizer: 'deterministic full-batch gradient descent',
  classWeighting: 'inverse-frequency weights normalized to equal class contribution',
  learningRate: 0.08,
  maximumEpochs: 30,
  convergenceTolerance: 1e-7,
  regularizationGrid: [0.0001, 0.001, 0.01],
  selectionMetric: 'validation PR-AUC; ties prefer lower regularization',
  validationMaximumFalsePositiveRate: 0.01,
  abstentionTargetCoveredErrorRate: 0.05,
  calibration: 'Platt logistic calibration fit on the isolated calibration partition',
  splitSeed: CANDIDATE_SPLIT_SEED,
  splitRatios: CANDIDATE_SPLIT_RATIOS
};

export function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function hashFile(filePath) {
  return sha256(fs.readFileSync(filePath));
}

export function splitDomainGroups(records, { seed = CANDIDATE_SPLIT_SEED, ratios = CANDIDATE_SPLIT_RATIOS } = {}) {
  const names = ['train', 'validation', 'calibration', 'test'];
  if (names.some(name => !Number.isFinite(ratios[name]) || ratios[name] <= 0) || Math.abs(names.reduce((sum, name) => sum + ratios[name], 0) - 1) > 1e-9) {
    throw new TypeError('Four positive partition ratios that sum to one are required.');
  }
  const groups = new Map();
  for (const record of records) {
    if (!record || typeof record.domain !== 'string' || !record.domain || ![0, 1].includes(record.label)) throw new TypeError('Every row requires a registrable domain and binary label.');
    if (!groups.has(record.domain)) groups.set(record.domain, { domain: record.domain, records: [], labels: new Set() });
    const group = groups.get(record.domain);
    group.records.push(record);
    group.labels.add(record.label);
  }
  const strata = new Map();
  for (const group of groups.values()) {
    const key = [...group.labels].sort().join(',');
    if (!strata.has(key)) strata.set(key, []);
    strata.get(key).push(group);
  }
  const assignment = new Map();
  for (const stratum of strata.values()) {
    stratum.sort((a, b) => sha256(`${seed}\0${a.domain}`).localeCompare(sha256(`${seed}\0${b.domain}`)));
    const total = stratum.reduce((sum, group) => sum + group.records.length, 0);
    const boundaries = [];
    let cumulative = 0;
    for (let index = 0; index < names.length - 1; index++) {
      cumulative += ratios[names[index]];
      boundaries.push(cumulative);
    }
    let seen = 0;
    for (const group of stratum) {
      const midpoint = (seen + group.records.length / 2) / total;
      const partitionIndex = boundaries.findIndex(boundary => midpoint < boundary);
      assignment.set(group.domain, names[partitionIndex < 0 ? names.length - 1 : partitionIndex]);
      seen += group.records.length;
    }
  }
  return { assignment, domainCount: groups.size };
}

export function computeFeatureVectors(records, schema = URLFeatureExtractor.SCHEMA) {
  const rows = [];
  let invalid = 0;
  for (const record of records) {
    const extracted = URLFeatureExtractor.extract(record.originalUrl);
    if (extracted.extractionStatus !== 'SUCCESS' || extracted.featureVector.length !== schema.length) {
      invalid++;
      continue;
    }
    rows.push({ label: record.label, domain: record.domain, nearDuplicateGroupId: record.nearDuplicateGroupId, sourceRecordIds: record.sourceRecordIds, exactUrlHash: sha256(record.originalUrl), vector: Float64Array.from(extracted.featureVector) });
  }
  return { rows, invalid };
}

export function fitScaler(trainingRows, featureCount = URLFeatureExtractor.SCHEMA.length) {
  if (!Array.isArray(trainingRows) || !trainingRows.length) throw new TypeError('Scaler requires non-empty training rows.');
  const means = new Array(featureCount).fill(0);
  const stds = new Array(featureCount).fill(1);
  const constants = [];
  for (let column = 0; column < featureCount; column++) {
    let sum = 0;
    for (const row of trainingRows) sum += row.vector[column];
    const mean = sum / trainingRows.length;
    let squared = 0;
    for (const row of trainingRows) squared += (row.vector[column] - mean) ** 2;
    const sd = Math.sqrt(squared / trainingRows.length);
    means[column] = mean;
    stds[column] = sd > 0 && Number.isFinite(sd) ? sd : 1;
    if (sd === 0) constants.push(URLFeatureExtractor.SCHEMA[column].name);
  }
  return { means, stds, constantFeatures: constants, fittedRows: trainingRows.length };
}

function sigmoid(logit) {
  const bounded = Math.max(-35, Math.min(35, logit));
  return 1 / (1 + Math.exp(-bounded));
}

function rawLogit(vector, weights, bias, scaler) {
  let result = bias;
  for (let index = 0; index < weights.length; index++) result += weights[index] * ((vector[index] - scaler.means[index]) / scaler.stds[index]);
  return result;
}

export function trainLogisticRegression(trainingRows, scaler, { lambda = 0.001, learningRate = CANDIDATE_TRAINING_CONFIG.learningRate, maximumEpochs = CANDIDATE_TRAINING_CONFIG.maximumEpochs, convergenceTolerance = CANDIDATE_TRAINING_CONFIG.convergenceTolerance } = {}) {
  if (!trainingRows.length) throw new TypeError('Training requires non-empty rows.');
  const positives = trainingRows.reduce((sum, row) => sum + row.label, 0);
  const negatives = trainingRows.length - positives;
  if (!positives || !negatives) throw new TypeError('Training requires both classes.');
  const positiveWeight = trainingRows.length / (2 * positives);
  const negativeWeight = trainingRows.length / (2 * negatives);
  const dimension = scaler.means.length;
  const weights = new Float64Array(dimension);
  let bias = 0;
  let previousLoss = Infinity;
  let epochsRun = 0;
  for (let epoch = 0; epoch < maximumEpochs; epoch++) {
    const gradient = new Float64Array(dimension);
    let biasGradient = 0;
    let loss = 0;
    for (const row of trainingRows) {
      const logit = rawLogit(row.vector, weights, bias, scaler);
      const probability = sigmoid(logit);
      const sampleWeight = row.label ? positiveWeight : negativeWeight;
      const error = (probability - row.label) * sampleWeight;
      biasGradient += error;
      for (let column = 0; column < dimension; column++) gradient[column] += error * ((row.vector[column] - scaler.means[column]) / scaler.stds[column]);
      const clipped = Math.max(1e-12, Math.min(1 - 1e-12, probability));
      loss -= sampleWeight * (row.label ? Math.log(clipped) : Math.log(1 - clipped));
    }
    const invCount = 1 / trainingRows.length;
    bias -= learningRate * biasGradient * invCount;
    for (let column = 0; column < dimension; column++) {
      gradient[column] = gradient[column] * invCount + lambda * weights[column];
      weights[column] -= learningRate * gradient[column];
      loss += 0.5 * lambda * weights[column] ** 2 * trainingRows.length;
    }
    loss *= invCount;
    epochsRun = epoch + 1;
    if (Math.abs(previousLoss - loss) < convergenceTolerance) break;
    previousLoss = loss;
  }
  return { weights: Array.from(weights), bias, lambda, positiveClassWeight: positiveWeight, negativeClassWeight: negativeWeight, epochsRun, finalTrainingLoss: previousLoss };
}

export function rankAuc(rows) {
  const positives = rows.reduce((sum, row) => sum + row.label, 0);
  const negatives = rows.length - positives;
  if (!positives || !negatives) return null;
  const ordered = [...rows].sort((a, b) => a.score - b.score);
  let rankSum = 0;
  for (let start = 0; start < ordered.length;) {
    let end = start + 1;
    while (end < ordered.length && ordered[end].score === ordered[start].score) end++;
    const averageRank = (start + 1 + end) / 2;
    for (let index = start; index < end; index++) if (ordered[index].label === 1) rankSum += averageRank;
    start = end;
  }
  return (rankSum - positives * (positives + 1) / 2) / (positives * negatives);
}

export function precisionRecallArea(rows) {
  const positives = rows.reduce((sum, row) => sum + row.label, 0);
  if (!positives) return null;
  const ordered = [...rows].sort((a, b) => b.score - a.score);
  let tp = 0, seen = 0, priorRecall = 0, priorPrecision = 1, area = 0;
  for (let index = 0; index < ordered.length;) {
    const score = ordered[index].score;
    while (index < ordered.length && ordered[index].score === score) {
      tp += ordered[index].label;
      seen++;
      index++;
    }
    const recall = tp / positives;
    const precision = tp / seen;
    area += (recall - priorRecall) * (precision + priorPrecision) / 2;
    priorRecall = recall;
    priorPrecision = precision;
  }
  return area;
}

export function binaryMetrics(rows, threshold = 0.5) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const row of rows) {
    const predicted = row.score >= threshold;
    if (predicted && row.label) tp++;
    else if (predicted) fp++;
    else if (!row.label) tn++;
    else fn++;
  }
  const ratio = (a, b) => b ? a / b : 0;
  const precision = ratio(tp, tp + fp);
  const recall = ratio(tp, tp + fn);
  const negPrecision = ratio(tn, tn + fn);
  const specificity = ratio(tn, tn + fp);
  const f1 = ratio(2 * precision * recall, precision + recall);
  const negativeF1 = ratio(2 * negPrecision * specificity, negPrecision + specificity);
  return { samples: rows.length, accuracy: ratio(tp + tn, rows.length), precision, recall, f1, macroF1: (f1 + negativeF1) / 2, falsePositiveRate: ratio(fp, fp + tn), falseNegativeRate: ratio(fn, fn + tp), confusionMatrix: { tp, fp, tn, fn } };
}

export function fitPlattCalibration(rows, { maximumIterations = 100, ridge = 1e-8 } = {}) {
  if (!rows.length || !rows.some(row => row.label === 1) || !rows.some(row => row.label === 0)) throw new TypeError('Calibration requires both classes and a separate calibration set.');
  let slope = 1;
  let intercept = 0;
  for (let iteration = 0; iteration < maximumIterations; iteration++) {
    let ga = 0, gb = 0, haa = ridge, hab = 0, hbb = ridge;
    for (const row of rows) {
      const p = sigmoid(slope * row.logit + intercept);
      const residual = p - row.label;
      const variance = p * (1 - p);
      ga += residual * row.logit;
      gb += residual;
      haa += variance * row.logit * row.logit;
      hab += variance * row.logit;
      hbb += variance;
    }
    const determinant = haa * hbb - hab * hab;
    if (!(determinant > 1e-14)) break;
    const stepA = (hbb * ga - hab * gb) / determinant;
    const stepB = (haa * gb - hab * ga) / determinant;
    const nextSlope = Math.max(0, Math.min(10, slope - stepA));
    const nextIntercept = Math.max(-20, Math.min(20, intercept - stepB));
    const change = Math.max(Math.abs(nextSlope - slope), Math.abs(nextIntercept - intercept));
    slope = nextSlope;
    intercept = nextIntercept;
    if (change < 1e-8) break;
  }
  return { method: 'Platt logistic calibration', slope, intercept, samples: rows.length, trainingPartition: 'calibration' };
}

export function selectThreshold(rows, maximumFalsePositiveRate) {
  const sorted = [...rows].sort((a, b) => b.score - a.score);
  const positives = rows.reduce((sum, row) => sum + row.label, 0);
  const negatives = rows.length - positives;
  let tp = 0, fp = 0;
  let best = null;
  for (let index = 0; index < sorted.length;) {
    const threshold = sorted[index].score;
    while (index < sorted.length && sorted[index].score === threshold) {
      if (sorted[index].label) tp++; else fp++;
      index++;
    }
    const fpr = negatives ? fp / negatives : 1;
    if (fpr <= maximumFalsePositiveRate) best = { threshold, recall: positives ? tp / positives : 0, fpr, precision: tp + fp ? tp / (tp + fp) : 0 };
  }
  return best || { threshold: 1.000001, recall: 0, fpr: 0, precision: 0 };
}

export function selectAbstentionMargin(rows, threshold, maxErrorRate) {
  const ordered = rows.map(row => ({ ...row, distance: Math.abs(row.score - threshold), positivePrediction: row.score >= threshold })).sort((a, b) => a.distance - b.distance);
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const row of ordered) {
    if (row.positivePrediction && row.label) tp++;
    else if (row.positivePrediction) fp++;
    else if (!row.label) tn++;
    else fn++;
  }
  let selected = 0;
  let selectedCounts = { tp, fp, tn, fn };
  for (let index = 0; index < ordered.length;) {
    const distance = ordered[index].distance;
    while (index < ordered.length && ordered[index].distance === distance) {
      const row = ordered[index++];
      if (row.positivePrediction && row.label) tp--;
      else if (row.positivePrediction) fp--;
      else if (!row.label) tn--;
      else fn--;
    }
    const covered = tp + fp + tn + fn;
    const errorRate = covered ? (fp + fn) / covered : 0;
    if (covered && errorRate <= maxErrorRate) {
      selected = distance + Number.EPSILON;
      selectedCounts = { tp, fp, tn, fn };
      break;
    }
  }
  const covered = selectedCounts.tp + selectedCounts.fp + selectedCounts.tn + selectedCounts.fn;
  return { margin: selected, targetCoveredErrorRate: maxErrorRate, validationCoverage: covered / rows.length, validationCoveredErrorRate: covered ? (selectedCounts.fp + selectedCounts.fn) / covered : null };
}

function calibrationMetrics(rows) {
  let brier = 0;
  const bins = Array.from({ length: 10 }, (_, index) => ({ lower: index / 10, upper: (index + 1) / 10, count: 0, probability: 0, positives: 0 }));
  for (const row of rows) {
    brier += (row.score - row.label) ** 2;
    const bin = bins[Math.min(9, Math.floor(row.score * 10))];
    bin.count++;
    bin.probability += row.score;
    bin.positives += row.label;
  }
  let ece = 0;
  const reliability = bins.map(bin => {
    if (!bin.count) return { lower: bin.lower, upper: bin.upper, count: 0, meanProbability: null, observedPositiveRate: null };
    const meanProbability = bin.probability / bin.count;
    const observedPositiveRate = bin.positives / bin.count;
    ece += bin.count / rows.length * Math.abs(meanProbability - observedPositiveRate);
    return { lower: bin.lower, upper: bin.upper, count: bin.count, meanProbability, observedPositiveRate };
  });
  return { brierScore: rows.length ? brier / rows.length : null, expectedCalibrationError10Bins: rows.length ? ece : null, reliabilityBins: reliability };
}

function percentile(values, p) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * p))];
}

function clusterBootstrap(rows, iterations = 500) {
  const clusters = new Map();
  for (const row of rows) {
    if (!clusters.has(row.domain)) clusters.set(row.domain, { prod: { tp: 0, fp: 0, tn: 0, fn: 0 }, candidate: { tp: 0, fp: 0, tn: 0, fn: 0 } });
    const cluster = clusters.get(row.domain);
    for (const [key, pred] of [['prod', row.productionScore >= 0.5], ['candidate', row.candidateScore >= row.threshold]]) {
      if (pred && row.label) cluster[key].tp++;
      else if (pred) cluster[key].fp++;
      else if (!row.label) cluster[key].tn++;
      else cluster[key].fn++;
    }
  }
  const values = { candidateRecall: [], productionRecall: [], deltaRecall: [], candidateFpr: [], productionFpr: [], deltaFpr: [] };
  let state = 0x5f3759df;
  const random = () => { state ^= state << 13; state ^= state >>> 17; state ^= state << 5; return (state >>> 0) / 0x100000000; };
  const list = [...clusters.values()];
  for (let iteration = 0; iteration < iterations; iteration++) {
    const sums = { prod: { tp: 0, fp: 0, tn: 0, fn: 0 }, candidate: { tp: 0, fp: 0, tn: 0, fn: 0 } };
    for (let index = 0; index < list.length; index++) {
      const cluster = list[Math.floor(random() * list.length)];
      for (const model of ['prod', 'candidate']) for (const key of ['tp', 'fp', 'tn', 'fn']) sums[model][key] += cluster[model][key];
    }
    const recall = model => sums[model].tp / (sums[model].tp + sums[model].fn);
    const fpr = model => sums[model].fp / (sums[model].fp + sums[model].tn);
    values.candidateRecall.push(recall('candidate'));
    values.productionRecall.push(recall('prod'));
    values.deltaRecall.push(recall('candidate') - recall('prod'));
    values.candidateFpr.push(fpr('candidate'));
    values.productionFpr.push(fpr('prod'));
    values.deltaFpr.push(fpr('candidate') - fpr('prod'));
  }
  return { method: 'registrable-domain cluster bootstrap, percentile interval', iterations, seed: '0x5f3759df', intervals95: Object.fromEntries(Object.entries(values).map(([key, samples]) => [key, [percentile(samples, 0.025), percentile(samples, 0.975)]])) };
}

function partitionSummary(rows) {
  return { records: rows.length, domains: new Set(rows.map(row => row.domain)).size, labelCounts: { legitimate: rows.filter(row => row.label === 0).length, phishing: rows.filter(row => row.label === 1).length } };
}

export function assertSplitIntegrity(partitions) {
  const domainOwner = new Map();
  const nearOwner = new Map();
  const urlOwner = new Map();
  for (const [name, rows] of Object.entries(partitions)) for (const row of rows) {
    if (domainOwner.has(row.domain) && domainOwner.get(row.domain) !== name) throw new Error(`Domain split leakage: ${row.domain}`);
    domainOwner.set(row.domain, name);
    if (nearOwner.has(row.nearDuplicateGroupId) && nearOwner.get(row.nearDuplicateGroupId) !== name) throw new Error(`Near-duplicate split leakage: ${row.nearDuplicateGroupId}`);
    nearOwner.set(row.nearDuplicateGroupId, name);
    if (urlOwner.has(row.exactUrlHash) && urlOwner.get(row.exactUrlHash) !== name) throw new Error('Exact URL leakage across partitions.');
    urlOwner.set(row.exactUrlHash, name);
  }
  return { domainOverlap: 0, nearDuplicateGroupOverlap: 0, exactUrlOverlap: 0 };
}

function sigmoidProbability(logit) { return sigmoid(logit); }

function summarizeError(row) {
  return { sourceRecordId: row.sourceRecordIds?.[0], registrableDomain: row.domain, probability: row.candidateScore, productionProbability: row.productionScore, urlLength: row.urlLength, hostnameLength: row.hostnameLength, pathDepth: row.pathDepth };
}

function writeJson(filePath, value) {
  fs.writeFileSync(filePath, `${JSON.stringify(value, null, 2)}\n`, { encoding: 'utf8', flag: 'wx' });
}

export async function buildAndEvaluateCandidate({ outputDirectory = CANDIDATE_DIR, onProgress = () => {} } = {}) {
  const outDir = path.resolve(outputDirectory);
  if (!outDir.startsWith(`${ROOT}${path.sep}`)) throw new Error('Candidate artifacts must be written inside this repository.');
  if (fs.existsSync(outDir)) throw new Error('Candidate output directory already exists; refusing to overwrite it.');
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  if (hashFile(BENCHMARK_PATH) !== manifest.benchmarkSha256 || hashFile(PSL_PATH) !== PSL_SHA256 || hashFile(PSL_PATH) !== manifest.publicSuffixList.sha256) throw new Error('Pinned benchmark or Public Suffix List integrity check failed.');
  const records = await readJsonlGzip(BENCHMARK_PATH);
  let runtimeUnparseableRows = 0;
  for (const record of records) if (!URLParser.parse(record.originalUrl).isValid) runtimeUnparseableRows++;
  const runtimeValidRecords = records.filter(record => URLParser.parse(record.originalUrl).isValid);
  const legacy = JSON.parse(fs.readFileSync(LEGACY_PATH, 'utf8'));
  const legacyDomains = new Set(legacy.map(row => row.domain));
  const baseEligible = runtimeValidRecords.filter(row => !row.exactLabelConflict && !legacyDomains.has(row.domain));
  const priorSplit = splitByRegistrableDomain(baseEligible, DOMAIN_SPLIT_SEED);
  const previouslyInspectedTestDomains = new Set(baseEligible.filter(row => priorSplit.splitByDomain.get(row.domain) === 'test').map(row => row.domain));
  const independentSource = baseEligible.filter(row => !previouslyInspectedTestDomains.has(row.domain));
  const assignment = splitDomainGroups(independentSource).assignment;
  const rawPartitions = Object.fromEntries(['train', 'validation', 'calibration', 'test'].map(name => [name, independentSource.filter(row => assignment.get(row.domain) === name)]));
  const partitions = {};
  let invalidAfterSplit = 0;
  for (const [name, data] of Object.entries(rawPartitions)) {
    const prepared = computeFeatureVectors(data);
    invalidAfterSplit += prepared.invalid;
    partitions[name] = prepared.rows;
    onProgress(`Extracted ${prepared.rows.length} ${name} records (${prepared.invalid} unparseable).`);
  }
  const splitIntegrity = assertSplitIntegrity(partitions);
  if (invalidAfterSplit) throw new Error(`Runtime feature extraction rejected ${invalidAfterSplit} partitioned records; inspect before training.`);
  const schema = URLFeatureExtractor.SCHEMA;
  const scaler = fitScaler(partitions.train, schema.length);
  const candidates = [];
  for (const lambda of CANDIDATE_TRAINING_CONFIG.regularizationGrid) {
    const model = trainLogisticRegression(partitions.train, scaler, { lambda });
    const validationRows = partitions.validation.map(row => ({ label: row.label, score: sigmoidProbability(rawLogit(row.vector, model.weights, model.bias, scaler)) }));
    const candidate = { model, validationPrAuc: precisionRecallArea(validationRows), validationRocAuc: rankAuc(validationRows), validationMetricsAt05: binaryMetrics(validationRows, 0.5) };
    candidates.push(candidate);
    onProgress(`Validated lambda=${lambda}, PR-AUC=${candidate.validationPrAuc.toFixed(5)} after ${model.epochsRun} epochs.`);
  }
  candidates.sort((a, b) => b.validationPrAuc - a.validationPrAuc || a.model.lambda - b.model.lambda);
  const selected = candidates[0];
  const calibrationRows = partitions.calibration.map(row => ({ label: row.label, logit: rawLogit(row.vector, selected.model.weights, selected.model.bias, scaler) }));
  const calibration = fitPlattCalibration(calibrationRows);
  const calibrate = logit => sigmoidProbability(calibration.slope * logit + calibration.intercept);
  const validationCalibrated = partitions.validation.map(row => ({ label: row.label, score: calibrate(rawLogit(row.vector, selected.model.weights, selected.model.bias, scaler)) }));
  const selectedThreshold = selectThreshold(validationCalibrated, CANDIDATE_TRAINING_CONFIG.validationMaximumFalsePositiveRate);
  const abstention = selectAbstentionMargin(validationCalibrated, selectedThreshold.threshold, CANDIDATE_TRAINING_CONFIG.abstentionTargetCoveredErrorRate);
  const decisionPolicy = { threshold: selectedThreshold.threshold, maximumValidationFpr: CANDIDATE_TRAINING_CONFIG.validationMaximumFalsePositiveRate, validationSelection: selectedThreshold, abstentionMargin: abstention.margin, abstentionTargetCoveredErrorRate: abstention.targetCoveredErrorRate, validationAbstention: { coverage: abstention.validationCoverage, coveredErrorRate: abstention.validationCoveredErrorRate } };

  const candidateTestRows = partitions.test;
  const testResults = [];
  const testDomainsInPriorSplit = new Set([...previouslyInspectedTestDomains]);
  const sourceById = new Map(records.flatMap(record => (record.sourceRecordIds || []).map(id => [id, record])));
  for (const row of candidateTestRows) {
    if (testDomainsInPriorSplit.has(row.domain)) throw new Error('Previously examined benchmark test domain entered candidate final test.');
    const candidateLogit = rawLogit(row.vector, selected.model.weights, selected.model.bias, scaler);
    const candidateScore = calibrate(candidateLogit);
    const source = sourceById.get(row.sourceRecordIds?.[0]);
    if (!source) throw new Error('Could not resolve test source record for production comparison.');
    const production = URLClassifier.predict(source.originalUrl);
    const productionExtraction = URLFeatureExtractor.extract(source.originalUrl);
    const parsed = URLParser.parse(source.originalUrl);
    const rules = URLRuleEngine.evaluate(parsed, productionExtraction.features);
    testResults.push({ label: row.label, domain: row.domain, candidateScore, threshold: decisionPolicy.threshold, productionScore: production.probabilityPhishing, productionAbstain: production.abstain, ruleClassification: rules.classification, sourceRecordIds: row.sourceRecordIds, urlLength: productionExtraction.features.url_length, hostnameLength: productionExtraction.features.hostname_length, pathDepth: productionExtraction.features.num_path_segments });
  }

  const candidateBinary = testResults.map(row => ({ label: row.label, score: row.candidateScore }));
  const productionBinary = testResults.map(row => ({ label: row.label, score: row.productionScore }));
  const coveredCandidate = testResults.filter(row => Math.abs(row.candidateScore - decisionPolicy.threshold) >= decisionPolicy.abstentionMargin).map(row => ({ label: row.label, score: row.candidateScore }));
  const coveredProduction = testResults.filter(row => !row.productionAbstain).map(row => ({ label: row.label, score: row.productionScore }));
  const candidateFinalMetrics = binaryMetrics(candidateBinary, decisionPolicy.threshold);
  const productionFinalMetrics = binaryMetrics(productionBinary, 0.5);
  const newlyDetected = testResults.filter(row => row.label === 1 && row.candidateScore >= decisionPolicy.threshold && row.productionScore < 0.5);
  const newFalsePositives = testResults.filter(row => row.label === 0 && row.candidateScore >= decisionPolicy.threshold && row.productionScore < 0.5);
  const missedByBoth = testResults.filter(row => row.label === 1 && row.candidateScore < decisionPolicy.threshold && row.productionScore < 0.5);
  const ruleDisagreements = testResults.filter(row => (row.candidateScore >= decisionPolicy.threshold && row.ruleClassification !== 'PHISHING') || (row.candidateScore < decisionPolicy.threshold && row.ruleClassification !== 'SAFE'));
  const ruleCounts = Object.fromEntries(['PHISHING', 'UNDER_REVIEW', 'SAFE'].map(classification => [classification, testResults.filter(row => row.ruleClassification === classification).length]));
  const candidateCalibrationRows = testResults.map(row => ({ label: row.label, score: row.candidateScore }));
  const productionCalibrationRows = testResults.map(row => ({ label: row.label, score: row.productionScore }));
  const evaluation = {
    comparison: 'Same separate final domain-disjoint test records; labels are UCI reference labels, not verified current outcomes.',
    testRecords: testResults.length,
    testDomains: new Set(testResults.map(row => row.domain)).size,
    candidateThreshold: decisionPolicy.threshold,
    productionThreshold: 0.5,
    production: { binaryAt0_5: productionFinalMetrics, calibration: calibrationMetrics(productionCalibrationRows), abstention: { band: [0.38, 0.62], abstentions: testResults.filter(row => row.productionAbstain).length, coverage: coveredProduction.length / testResults.length, coveredMetricsAt0_5: binaryMetrics(coveredProduction, 0.5) } },
    candidate: { binaryAtSelectedThreshold: candidateFinalMetrics, calibration: calibrationMetrics(candidateCalibrationRows), abstention: { marginAroundThreshold: decisionPolicy.abstentionMargin, abstentions: testResults.length - coveredCandidate.length, coverage: coveredCandidate.length / testResults.length, coveredMetricsAtThreshold: binaryMetrics(coveredCandidate, decisionPolicy.threshold) } },
    auc: { productionRoc: rankAuc(productionBinary), productionPr: precisionRecallArea(productionBinary), candidateRoc: rankAuc(candidateBinary), candidatePr: precisionRecallArea(candidateBinary) },
    confidenceIntervals95: clusterBootstrap(testResults),
    changes: { newlyDetectedPhishingLabels: newlyDetected.length, newlyIntroducedFalsePositives: newFalsePositives.length, missedByBoth: missedByBoth.length, modelRuleDisagreements: ruleDisagreements.length, ruleOutcomeCounts: ruleCounts,
      examples: { newlyDetected: newlyDetected.slice(0, 25).map(summarizeError), newlyIntroducedFalsePositives: newFalsePositives.slice(0, 25).map(summarizeError), missedByBoth: missedByBoth.slice(0, 25).map(summarizeError) } }
  };

  fs.mkdirSync(outDir, { recursive: false });
  const schemaBytes = Buffer.from(`${JSON.stringify(schema, null, 2)}\n`);
  const schemaHash = sha256(schemaBytes);
  const modelArtifact = {
    artifactVersion: 'url-model-candidate-v2.0.0', modelName: 'TrustLayer-URL-Logistic-Candidate', modelType: 'weighted-l2-logistic-regression',
    schemaVersion: 'url_features_v1.0', featureSchemaSha256: schemaHash, featureCount: schema.length,
    weights: selected.model.weights, bias: selected.model.bias,
    scaler: { means: scaler.means, stds: scaler.stds, fittedRows: scaler.fittedRows, constantFeatures: scaler.constantFeatures },
    classWeights: { positive: selected.model.positiveClassWeight, negative: selected.model.negativeClassWeight },
    calibration, decisionPolicy
  };
  const trainingConfig = { ...CANDIDATE_TRAINING_CONFIG, selectedLambda: selected.model.lambda, selectedValidationPrAuc: selected.validationPrAuc, validationResults: candidates.map(item => ({ lambda: item.model.lambda, prAuc: item.validationPrAuc, rocAuc: item.validationRocAuc, metricsAt0_5: item.validationMetricsAt05 })) };
  const provenance = {
    dataset: { name: manifest.source.name, datasetId: manifest.source.datasetId, version: manifest.source.sourceLastUpdated, sourceRows: manifest.quality.sourceRows, deduplicatedRows: records.length, sourceSha256: manifest.source.sourceSha256, benchmarkSha256: manifest.benchmarkSha256, labelMapping: manifest.source.labelMapping, labelQualityWarning: 'Dataset-level labels; no row-level adjudication history. Labels are not independently verified outcomes.' },
    transformations: { sourceFeaturesUsed: false, features: 'Recomputed with core/ml/url_features.js and URLFeatureExtractor.SCHEMA.', exactDuplicateHandling: 'Pinned builder merges same exact URL and source label, retaining source row ordinals; conflicting-label records are excluded.', malformedRows: manifest.quality.malformedRowsExcluded, runtimeUnparseableRows, runtimeUnparseableInPartitions: invalidAfterSplit, nearDuplicates: 'Kept; deterministic group uses registrable domain, case-folded path and query parameter names; same-domain partitioning prevents cross-partition leakage.' },
    exclusions: { exactLabelConflictRecords: records.filter(row => row.exactLabelConflict).length, legacyDomainRecords: records.filter(row => legacyDomains.has(row.domain)).length, previouslyInspectedBenchmarkTestDomains: previouslyInspectedTestDomains.size, previouslyInspectedBenchmarkTestRecords: baseEligible.filter(row => previouslyInspectedTestDomains.has(row.domain)).length },
    split: { seed: CANDIDATE_SPLIT_SEED, ratios: CANDIDATE_SPLIT_RATIOS, unit: 'Pinned Public Suffix List registrable domain', classProfileStratification: true, excludedEarlierHoldout: true, integrity: splitIntegrity, partitions: Object.fromEntries(Object.entries(partitions).map(([name, rows]) => [name, partitionSummary(rows)])), finalTestUsedForSelectionOrCalibration: false },
    files: { publicSuffixListSha256: hashFile(PSL_PATH), trainerSourceSha256: hashFile(fileURLToPath(new URL('../training/train_url_model.js', import.meta.url))), candidatePipelineSha256: hashFile(fileURLToPath(import.meta.url)), productionModelSha256: hashFile(PRODUCTION_MODEL_PATH), legacyTrainingCorpusSha256: hashFile(LEGACY_PATH) },
    runtime: { node: process.version, extractorSchemaVersion: 'url_features_v1.0' }
  };
  writeJson(path.join(outDir, 'candidate_model.json'), modelArtifact);
  fs.writeFileSync(path.join(outDir, 'feature_schema.json'), schemaBytes, { flag: 'wx' });
  writeJson(path.join(outDir, 'training_config.json'), trainingConfig);
  writeJson(path.join(outDir, 'provenance.json'), provenance);
  writeJson(path.join(outDir, 'evaluation.json'), evaluation);
  const artifactFiles = ['candidate_model.json', 'feature_schema.json', 'training_config.json', 'provenance.json', 'evaluation.json'];
  const artifactManifest = { artifactVersion: modelArtifact.artifactVersion, createdAt: new Date().toISOString(), files: Object.fromEntries(artifactFiles.map(file => [file, hashFile(path.join(outDir, file))])), featureSchemaSha256: schemaHash, modelFile: 'candidate_model.json' };
  writeJson(path.join(outDir, 'manifest.json'), artifactManifest);
  const independentlyLoaded = loadCandidateModel(outDir);
  if (independentlyLoaded.metadata.artifactVersion !== modelArtifact.artifactVersion) throw new Error('Candidate artifact did not reload with matching metadata.');
  return { outDir, provenance, trainingConfig, evaluation, scaler, modelArtifact, selectedLambda: selected.model.lambda };
}
