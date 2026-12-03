/** Diagnose the frozen URL model on the fixed, unseen-domain PhiUSIIL holdout. */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { URLClassifier } from '../../core/ml/url_classifier.js';
import { MLInferenceEngine } from '../../core/url/ml_inference_engine.js';
import { URLFeatureExtractor } from '../../core/ml/url_features.js';
import { URLParser } from '../../core/ml/url_parser.js';
import { URLRuleEngine } from '../../core/rules/url_rule_engine.js';
import { readJsonlGzip, splitByRegistrableDomain, DOMAIN_SPLIT_SEED, confusionMetrics } from './evaluate_phiusiil_benchmark.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const BENCHMARK_PATH = path.join(ROOT, 'data/benchmarks/phiusiil_uci_967_2024.jsonl.gz');
const MANIFEST_PATH = path.join(ROOT, 'data/benchmarks/phiusiil_uci_967_manifest.json');
const PSL_PATH = path.join(ROOT, 'data/benchmarks/public_suffix_list.dat');
const LEGACY_PATH = path.join(ROOT, 'data/processed/labeled_urls.json');
const MODEL_PATH = path.join(ROOT, 'models/url_model_v1/model.json');
const MODEL_METRICS_PATH = path.join(ROOT, 'models/url_model_v1/metrics.json');
const SCHEMA_PATH = path.join(ROOT, 'models/url_model_v1/feature_schema.json');
const TRAINER_PATH = path.join(ROOT, 'ml/training/train_url_model.js');
const THRESHOLDS = [0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.38, 0.40, 0.50, 0.60, 0.62, 0.70, 0.80, 0.85, 0.90, 0.95];
const EXPECTED_PSL_SHA256 = '027fe126522e646b2335c3d564750d7223f0994a1a460107ce4f3a40bd682310';

function sha256File(filePath) {
  return createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function quantile(values, fraction) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const position = (sorted.length - 1) * fraction;
  const lower = Math.floor(position);
  const upper = Math.ceil(position);
  return sorted[lower] + (sorted[upper] - sorted[lower]) * (position - lower);
}

export function numericSummary(rows, feature) {
  const values = rows.map(row => row.features[feature]).filter(Number.isFinite);
  const unique = new Set(values);
  const mean = values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : null;
  const frequency = new Map();
  for (const value of values) frequency.set(value, (frequency.get(value) || 0) + 1);
  const dominantValueRate = values.length ? Math.max(0, ...frequency.values()) / values.length : null;
  return {
    count: rows.length,
    missing: rows.length - values.length,
    missingRate: rows.length ? (rows.length - values.length) / rows.length : null,
    mean,
    std: values.length ? Math.sqrt(values.reduce((sum, value) => sum + (value - mean) ** 2, 0) / values.length) : null,
    min: values.length ? Math.min(...values) : null,
    p05: quantile(values, 0.05),
    median: quantile(values, 0.5),
    p95: quantile(values, 0.95),
    max: values.length ? Math.max(...values) : null,
    uniqueValues: unique.size,
    constant: unique.size === 1,
    nearConstant: dominantValueRate !== null && dominantValueRate >= 0.95,
    dominantValueRate,
    zeroRate: values.length ? values.filter(value => value === 0).length / values.length : null
  };
}

function trainingRowsFromTrainerCorpus(items) {
  const groups = new Map();
  for (const item of items) {
    const extraction = URLFeatureExtractor.extract(item.url);
    if (extraction.extractionStatus !== 'SUCCESS') continue;
    const domain = item.domain || extraction.parsed.domain;
    if (!groups.has(domain)) groups.set(domain, []);
    groups.get(domain).push({ label: item.label, features: extraction.features });
  }
  const train = [];
  let groupIndex = 0;
  for (const group of groups.values()) {
    if (groupIndex % 3 !== 0) train.push(...group);
    groupIndex++;
  }
  return { train, domainCount: groups.size };
}

function makePatternGroups(rows) {
  const groups = new Map();
  const add = (dimension, value, current) => {
    const key = `${dimension}: ${value}`;
    if (!groups.has(key)) groups.set(key, { dimension, value, records: 0, phishingLabels: 0, falseNegatives: 0 });
    const group = groups.get(key);
    group.records++;
    if (current.label === 1) group.phishingLabels++;
    if (current.label === 1 && current.probability < 0.5) group.falseNegatives++;
  };

  for (const row of rows) {
    const f = row.features;
    const parsed = row.parsed;
    const band = (n, edges) => {
      let lower = 0;
      for (const edge of edges) {
        if (n < edge) return edges.every(Number.isInteger) ? `${lower}-${edge - 1}` : `[${lower}, ${edge})`;
        lower = edge;
      }
      return `${edges.at(-1)}+`;
    };
    add('URL length', band(f.url_length, [50, 75, 100, 150, 200]), row.current);
    add('Hostname length', band(f.hostname_length, [20, 30, 40, 60]), row.current);
    add('Subdomain depth', band(f.num_subdomains, [1, 2, 3, 4]), row.current);
    add('Path depth', band(f.num_path_segments, [1, 2, 4, 7]), row.current);
    add('Query parameter count', band(f.num_parameters, [1, 2, 4, 8]), row.current);
    add('URL scheme', parsed.protocol === 'https:' ? 'HTTPS' : 'non-HTTPS', row.current);
    add('Host form', parsed.isIp ? 'IP literal' : parsed.isPunycode ? 'Punycode/IDN' : 'domain hostname', row.current);
    add('Sensitive keyword feature', f.has_sensitive_keyword ? 'present' : 'absent', row.current);
    add('Suspicious TLD feature', f.has_suspicious_tld ? 'present' : 'absent', row.current);
    add('Brand mismatch feature', f.has_brand_token_mismatch ? 'present' : 'absent', row.current);
    add('Shortener feature', f.is_url_shortener ? 'present' : 'absent', row.current);
    add('Percent-encoded sequences', band(f.num_percent_encoded, [1, 2, 3, 5]), row.current);
    add('Query presence', f.num_parameters ? 'present' : 'absent', row.current);
    add('Special character ratio', band(f.special_char_ratio, [0.05, 0.10, 0.15, 0.25]), row.current);
  }
  return [...groups.values()].map(group => ({
    ...group,
    phishingRate: group.records ? group.phishingLabels / group.records : null,
    falseNegativeRateAmongPhishing: group.phishingLabels ? group.falseNegatives / group.phishingLabels : null
  })).sort((a, b) => a.dimension.localeCompare(b.dimension) || String(a.value).localeCompare(String(b.value)));
}

function probabilitySummary(rows) {
  const values = rows.map(row => row.probability);
  return {
    count: values.length,
    mean: values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : null,
    min: values.length ? Math.min(...values) : null,
    p05: quantile(values, 0.05),
    median: quantile(values, 0.5),
    p95: quantile(values, 0.95),
    max: values.length ? Math.max(...values) : null,
    bins: Array.from({ length: 10 }, (_, index) => ({
      lower: index / 10,
      upper: (index + 1) / 10,
      count: values.filter(value => value >= index / 10 && (value < (index + 1) / 10 || index === 9 && value === 1)).length
    }))
  };
}

function calibrationSummary(rows) {
  let brier = 0;
  const bins = Array.from({ length: 10 }, (_, index) => ({ lower: index / 10, upper: (index + 1) / 10, count: 0, sum: 0, positives: 0 }));
  for (const row of rows) {
    const bin = bins[Math.min(9, Math.floor(row.probability * 10))];
    bin.count++;
    bin.sum += row.probability;
    bin.positives += row.label;
    brier += (row.probability - row.label) ** 2;
  }
  let ece = 0;
  const reliabilityBins = bins.map(bin => {
    if (!bin.count) return { lower: bin.lower, upper: bin.upper, count: 0, meanProbability: null, observedPhishingRate: null };
    const meanProbability = bin.sum / bin.count;
    const observedPhishingRate = bin.positives / bin.count;
    ece += bin.count / rows.length * Math.abs(meanProbability - observedPhishingRate);
    return { lower: bin.lower, upper: bin.upper, count: bin.count, meanProbability, observedPhishingRate };
  });
  return { brierScore: rows.length ? brier / rows.length : null, expectedCalibrationError10Bins: rows.length ? ece : null, reliabilityBins };
}

function safeSample(row) {
  return {
    sourceRecordId: row.sourceRecordIds[0],
    registrableDomain: row.domain,
    phishingProbability: row.probability,
    urlLength: row.features.url_length,
    hostLength: row.features.hostname_length,
    pathDepth: row.features.num_path_segments,
    queryParameterCount: row.features.num_parameters,
    https: row.features.has_https === 1,
    sensitiveKeywordFeature: row.features.has_sensitive_keyword === 1
  };
}

export async function runPhiusiilFalseNegativeDiagnostics() {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  if (sha256File(BENCHMARK_PATH) !== manifest.benchmarkSha256) throw new Error('Pinned benchmark hash mismatch.');
  if (sha256File(PSL_PATH) !== EXPECTED_PSL_SHA256 || sha256File(PSL_PATH) !== manifest.publicSuffixList.sha256) throw new Error('Pinned Public Suffix List hash mismatch.');
  const source = await readJsonlGzip(BENCHMARK_PATH);
  const legacy = JSON.parse(fs.readFileSync(LEGACY_PATH, 'utf8'));
  const model = JSON.parse(fs.readFileSync(MODEL_PATH, 'utf8'));
  const modelMetrics = JSON.parse(fs.readFileSync(MODEL_METRICS_PATH, 'utf8'));
  const artifactSchema = JSON.parse(fs.readFileSync(SCHEMA_PATH, 'utf8'));
  const runtimeSchema = URLFeatureExtractor.SCHEMA;
  const trainerSource = fs.readFileSync(TRAINER_PATH, 'utf8');
  const legacyDomains = new Set(legacy.map(record => record.domain));
  const eligible = source.filter(record => !record.exactLabelConflict && !legacyDomains.has(record.domain));
  const split = splitByRegistrableDomain(eligible, DOMAIN_SPLIT_SEED);
  const test = eligible.filter(record => split.splitByDomain.get(record.domain) === 'test');
  const trained = trainingRowsFromTrainerCorpus(legacy);
  const trainStats = new Map(runtimeSchema.map(feature => [feature.name, numericSummary(trained.train, feature.name)]));

  const predictions = [];
  for (const record of test) {
    const extraction = URLFeatureExtractor.extract(record.originalUrl);
    const prediction = MLInferenceEngine.predict(record.originalUrl, { model: 'v1' });
    const parsed = URLParser.parse(record.originalUrl);
    const rule = URLRuleEngine.evaluate(parsed, extraction.features);
    predictions.push({
      ...record,
      label: record.label,
      probability: prediction.probabilityPhishing,
      prediction: prediction.prediction,
      features: extraction.features,
      parsed,
      rules: rule.rulesTriggered.map(item => item.ruleId),
      ruleClassification: rule.classification,
      ruleScore: rule.ruleScore
    });
  }

  const phishingRows = predictions.filter(row => row.label === 1);
  const falseNegatives = phishingRows.filter(row => row.probability < 0.5);
  const truePositives = phishingRows.filter(row => row.probability >= 0.5);
  const featureDistributions = runtimeSchema.map((feature, index) => {
    const name = feature.name;
    const training = trainStats.get(name);
    const benchmark = numericSummary(predictions.map(row => ({ features: row.features })), name);
    const modelMean = model.scaler.means[index];
    const modelStd = model.scaler.stds[index];
    return {
      name,
      index,
      type: feature.type,
      training,
      benchmarkTest: benchmark,
      frozenScalerMean: modelMean,
      frozenScalerStd: modelStd,
      scalerMeanMatchesRecomputedTraining: Math.abs(modelMean - training.mean) < 0.00001,
      frozenScalerMeanMinusCurrentTrainerMean: modelMean - training.mean,
      scalerStdMatchesRecomputedTraining: Math.abs(modelStd - (training.std || 1)) < 0.00001,
      frozenScalerStdMinusCurrentTrainerStd: modelStd - (training.std || 1),
      standardizedMeanShift: modelStd ? (benchmark.mean - modelMean) / modelStd : null,
      benchmarkOutsideTrainingRangeRate: predictions.length ? predictions.filter(row => row.features[name] < training.min || row.features[name] > training.max).length / predictions.length : null
    };
  });

  const thresholds = THRESHOLDS.map(threshold => ({ threshold, ...confusionMetrics(predictions, threshold) }));
  const precisionRecallCurve = Array.from({ length: 101 }, (_, index) => {
    const threshold = index / 100;
    const metrics = confusionMetrics(predictions, threshold);
    return { threshold, precision: metrics.precision, recall: metrics.recall, falsePositiveRate: metrics.falsePositiveRate };
  });
  const ruleCounts = new Map();
  const ruleClassCounts = { PHISHING: 0, UNDER_REVIEW: 0, SAFE: 0 };
  for (const row of falseNegatives) {
    ruleClassCounts[row.ruleClassification] = (ruleClassCounts[row.ruleClassification] || 0) + 1;
    for (const ruleId of row.rules) ruleCounts.set(ruleId, (ruleCounts.get(ruleId) || 0) + 1);
  }
  const distributionConsistency = {
    runtimeSchemaEqualsArtifactSchema: JSON.stringify(runtimeSchema) === JSON.stringify(artifactSchema),
    runtimeSchemaLength: runtimeSchema.length,
    modelWeightCount: model.weights.length,
    modelMeanCount: model.scaler.means.length,
    modelStdCount: model.scaler.stds.length,
    modelLengthsMatchRuntimeSchema: model.weights.length === runtimeSchema.length && model.scaler.means.length === runtimeSchema.length && model.scaler.stds.length === runtimeSchema.length,
    trainerUsesSameRuntimeExtractor: trainerSource.includes("URLFeatureExtractor.extract(item.url)"),
    trainingRows: trained.train.length,
    trainingDomains: trained.domainCount,
    modelTrainingMeansMatchRecomputedTrainerSplit: featureDistributions.every(item => item.scalerMeanMatchesRecomputedTraining),
    modelTrainingMeanMismatches: featureDistributions.filter(item => !item.scalerMeanMatchesRecomputedTraining).map(item => ({ feature: item.name, frozenScalerMean: item.frozenScalerMean, currentTrainerMean: item.training.mean, difference: item.frozenScalerMeanMinusCurrentTrainerMean })),
    modelTrainingStdMismatches: featureDistributions.filter(item => !item.scalerStdMatchesRecomputedTraining).map(item => ({ feature: item.name, frozenScalerStd: item.frozenScalerStd, currentTrainerStd: item.training.std || 1, difference: item.frozenScalerStdMinusCurrentTrainerStd })),
    maximumAbsoluteScalerMeanDifference: Math.max(...featureDistributions.map(item => Math.abs(item.frozenScalerMeanMinusCurrentTrainerMean))),
    noMissingTrainingFeatures: featureDistributions.every(item => item.training.missing === 0),
    noMissingBenchmarkFeatures: featureDistributions.every(item => item.benchmarkTest.missing === 0),
    trainingRows: trained.train.length,
    auxiliaryExtractorFieldsExcludedFromModel: ['sensitive_word_count', 'brand_token_count', 'detected_brands'].every(name => !runtimeSchema.some(item => item.name === name))
  };

  const ruleRecoverable = falseNegatives.filter(row => row.ruleClassification === 'PHISHING');
  const abstained = predictions.filter(row => row.probability >= 0.38 && row.probability <= 0.62);
  const covered = predictions.filter(row => row.probability < 0.38 || row.probability > 0.62);
  const rulePredictions = predictions.map(row => ({ label: row.label, probability: row.ruleClassification === 'PHISHING' ? 1 : 0 }));
  const ruleCoveredPredictions = predictions.filter(row => row.ruleClassification !== 'UNDER_REVIEW').map(row => ({ label: row.label, probability: row.ruleClassification === 'PHISHING' ? 1 : 0 }));
  const ruleOutcomeCounts = Object.fromEntries(['PHISHING', 'UNDER_REVIEW', 'SAFE'].map(classification => [classification, predictions.filter(row => row.ruleClassification === classification).length]));
  const meanContributions = runtimeSchema.map((feature, index) => {
    const values = falseNegatives.map(row => {
      const value = row.features[feature.name];
      const mean = model.scaler.means[index] || 0;
      const std = model.scaler.stds[index] || 1;
      return Number((model.weights[index] * ((value - mean) / std)).toFixed(4));
    });
    return { feature: feature.name, meanContribution: values.reduce((sum, value) => sum + value, 0) / values.length, meanAbsoluteContribution: values.reduce((sum, value) => sum + Math.abs(value), 0) / values.length, negativeShare: values.filter(value => value < 0).length / values.length, positiveShare: values.filter(value => value > 0).length / values.length };
  }).sort((a, b) => a.meanContribution - b.meanContribution);

  return {
    diagnosticVersion: '1.0.0',
    benchmark: { name: manifest.benchmark, version: manifest.benchmarkVersion, sourceRows: manifest.quality.sourceRows, deduplicatedRows: source.length, records: predictions.length, sourceSha256: manifest.source.sourceSha256, benchmarkSha256: manifest.benchmarkSha256, modelArtifactSha256: sha256File(MODEL_PATH), trainingCorpusSha256: sha256File(LEGACY_PATH), positiveLabel: 'PHISHING', labelMapping: 'UCI 0 -> PHISHING; UCI 1 -> LEGITIMATE', splitSeed: DOMAIN_SPLIT_SEED, splitUnit: 'PSL registrable domain', split: '70/15/15; test only', model: 'models/url_model_v1/model.json', modelName: model.model_name, modelVersion: modelMetrics.model_version, modelSchemaVersion: model.schema_version, modelTrainedAt: model.trained_at, calibrationMetadata: model.calibration, inference: 'URLClassifier.predict -> URLFeatureExtractor.extract, frozen model weights and scaler', binaryThreshold: 0.5, productionAbstentionBand: [0.38, 0.62] },
    reproduced: { ...confusionMetrics(predictions), falseNegativeCount: falseNegatives.length, falseNegativeSampleCount: falseNegatives.length },
    distributionConsistency,
    trainingCorpus: { totalRows: legacy.length, trainingRows: trained.train.length, trainingDomainGroups: trained.domainCount, classCounts: { legitimate: trained.train.filter(row => row.label === 0).length, phishing: trained.train.filter(row => row.label === 1).length }, splitRule: 'URLModelTrainer: first insertion-ordered domain group in each block of three goes to test; remaining groups train' },
    featureDistributions,
    falseNegativePatterns: makePatternGroups(predictions.map(row => ({ features: row.features, parsed: row.parsed, current: row }))).filter(row => row.phishingLabels > 0),
    falseNegativeProbability: probabilitySummary(falseNegatives),
    truePositiveProbability: probabilitySummary(truePositives),
    probabilityCalibration: calibrationSummary(predictions),
    averageLinearContributionsOnFalseNegatives: meanContributions,
    thresholds,
    currentProductionAbstentionBand: { lowerInclusive: 0.38, upperInclusive: 0.62, abstentions: abstained.length, coverage: covered.length / predictions.length, coveredBinaryMetricsAt0_5: confusionMetrics(covered, 0.5) },
    precisionRecallCurve,
    rulesOnFalseNegatives: { classifications: ruleClassCounts, recordsAlsoRuledPhishing: ruleRecoverable.length, triggeredRuleCounts: [...ruleCounts].map(([ruleId, count]) => ({ ruleId, count })).sort((a, b) => b.count - a.count || a.ruleId.localeCompare(b.ruleId)), fullHoldoutOutcomeCounts: ruleOutcomeCounts, fullHoldoutPhishingOnlyMetrics: confusionMetrics(rulePredictions), resolvedOnlyCoverage: ruleCoveredPredictions.length / predictions.length, resolvedOnlyMetrics: confusionMetrics(ruleCoveredPredictions) },
    representativeFalseNegatives: falseNegatives.slice().sort((a, b) => a.probability - b.probability).slice(0, 12).map(safeSample),
    highestProbabilityFalseNegatives: falseNegatives.slice().sort((a, b) => b.probability - a.probability).slice(0, 12).map(safeSample),
    limitations: ['PhiUSIIL labels are treated as reference labels, not verified current maliciousness.', 'URL-based patterns are correlational; no pattern alone establishes maliciousness.', 'Feature ranges compare the 39 trainer-selected records with the frozen unseen-domain test split.', 'Threshold metrics are diagnostic only and do not validate a deployment threshold.', 'The evaluation model probabilities are rounded by the production classifier to four decimal places.']
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const result = await runPhiusiilFalseNegativeDiagnostics();
    const index = process.argv.indexOf('--out');
    if (index >= 0) {
      const output = path.resolve(process.cwd(), process.argv[index + 1] || '');
      if (!process.argv[index + 1] || !output.startsWith(`${ROOT}${path.sep}`) || fs.existsSync(output)) throw new Error('Provide a new --out path inside the repository.');
      fs.writeFileSync(output, `${JSON.stringify(result, null, 2)}\n`, { encoding: 'utf8', flag: 'wx' });
      process.stdout.write(`Wrote redacted diagnostic result: ${path.relative(ROOT, output)}\n`);
    } else {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    }
  } catch (error) {
    process.stderr.write(`PhiUSIIL diagnosis failed: ${error.message}\n`);
    process.exitCode = 1;
  }
}
