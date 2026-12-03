/**
 * Read-only evaluation of the checked-in URL model on the held-out partition
 * used by ml/training/train_url_model.js. The split deliberately mirrors that
 * trainer so the existing artifact's recorded result can be reproduced.
 * This is a diagnostic of the current corpus, not a claim of generalization.
 */
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { URLClassifier } from '../../core/ml/url_classifier.js';
import { MLInferenceEngine } from '../../core/url/ml_inference_engine.js';
import { URLParser } from '../../core/ml/url_parser.js';
import { URLFeatureExtractor } from '../../core/ml/url_features.js';
import { URLRuleEngine } from '../../core/rules/url_rule_engine.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '../..');

export function splitByTrainerDomainOrder(samples) {
  if (!Array.isArray(samples) || samples.some(item => !item || typeof item.domain !== 'string' || !item.domain)) {
    throw new TypeError('Every dataset row must have a non-empty domain field.');
  }
  const domains = [...new Set(samples.map(item => item.domain))];
  const testDomains = new Set(domains.filter((_, index) => index % 3 === 0));
  return {
    train: samples.filter(item => !testDomains.has(item.domain)),
    test: samples.filter(item => testDomains.has(item.domain)),
    trainDomains: new Set(domains.filter(domain => !testDomains.has(domain))),
    testDomains
  };
}

function wilsonInterval(successes, total, z = 1.959963984540054) {
  if (total === 0) return null;
  const p = successes / total;
  const z2 = z * z;
  const denominator = 1 + z2 / total;
  const center = (p + z2 / (2 * total)) / denominator;
  const margin = z * Math.sqrt((p * (1 - p) / total) + (z2 / (4 * total * total))) / denominator;
  return [Math.max(0, center - margin), Math.min(1, center + margin)].map(value => Number(value.toFixed(4)));
}

export function summarizeBinaryRows(rows) {
  if (!Array.isArray(rows) || rows.some(row => ![0, 1].includes(row.label) || !Number.isFinite(row.probability) || row.probability < 0 || row.probability > 1)) {
    throw new TypeError('Rows require binary labels and probabilities in [0, 1].');
  }
  let tp = 0, fp = 0, tn = 0, fn = 0;
  let brierTotal = 0;
  for (const row of rows) {
    const predicted = row.probability >= 0.5 ? 1 : 0;
    if (predicted === 1 && row.label === 1) tp++;
    else if (predicted === 1) fp++;
    else if (row.label === 0) tn++;
    else fn++;
    brierTotal += (row.probability - row.label) ** 2;
  }

  const positives = tp + fn;
  const negatives = tn + fp;
  const precision = tp + fp ? tp / (tp + fp) : 0;
  const recall = positives ? tp / positives : 0;
  const negativePrecision = tn + fn ? tn / (tn + fn) : 0;
  const negativeRecall = negatives ? tn / negatives : 0;
  const f1 = precision + recall ? 2 * precision * recall / (precision + recall) : 0;
  const negativeF1 = negativePrecision + negativeRecall
    ? 2 * negativePrecision * negativeRecall / (negativePrecision + negativeRecall) : 0;

  let concordantPairs = 0;
  for (const positive of rows.filter(row => row.label === 1)) {
    for (const negative of rows.filter(row => row.label === 0)) {
      if (positive.probability > negative.probability) concordantPairs++;
      else if (positive.probability === negative.probability) concordantPairs += 0.5;
    }
  }
  const rocAuc = positives && negatives ? concordantPairs / (positives * negatives) : null;

  // Trapezoidal precision-recall area at complete tied-score thresholds.
  const sorted = [...rows].sort((a, b) => b.probability - a.probability);
  let seenPositives = 0;
  let seen = 0;
  let previousRecall = 0;
  let previousPrecision = 1;
  let prAuc = positives ? 0 : null;
  for (let index = 0; index < sorted.length;) {
    const threshold = sorted[index].probability;
    while (index < sorted.length && sorted[index].probability === threshold) {
      if (sorted[index].label === 1) seenPositives++;
      seen++;
      index++;
    }
    const currentRecall = positives ? seenPositives / positives : 0;
    const currentPrecision = seenPositives / seen;
    if (prAuc !== null) prAuc += (currentRecall - previousRecall) * (previousPrecision + currentPrecision) / 2;
    previousRecall = currentRecall;
    previousPrecision = currentPrecision;
  }

  const total = rows.length;
  const accuracy = total ? (tp + tn) / total : null;
  const falsePositiveRate = negatives ? fp / negatives : null;
  const falseNegativeRate = positives ? fn / positives : null;
  return {
    samples: total,
    classCounts: { legitimate: negatives, phishing: positives },
    precision, recall, f1, macroF1: (f1 + negativeF1) / 2,
    accuracy,
    accuracyWilson95: wilsonInterval(tp + tn, total),
    falsePositiveRate,
    falsePositiveRateWilson95: wilsonInterval(fp, negatives),
    falseNegativeRate,
    falseNegativeRateWilson95: wilsonInterval(fn, positives),
    rocAuc, prAuc,
    brierScore: total ? brierTotal / total : null,
    confusionMatrix: { tp, fp, tn, fn }
  };
}

export function evaluateDataset(dataset, metadata = {}) {
  if (!Array.isArray(dataset) || dataset.length === 0) throw new TypeError('Dataset must be a non-empty array.');
  for (const [index, row] of dataset.entries()) {
    if (!row || typeof row.url !== 'string' || !row.url || typeof row.domain !== 'string' || !row.domain || ![0, 1].includes(row.label)) {
      throw new TypeError(`Invalid URL, domain, or binary label at dataset row ${index + 1}.`);
    }
  }

  const split = splitByTrainerDomainOrder(dataset);
  const rows = split.test.map(item => {
    const prediction = MLInferenceEngine.predict(item.url, { model: 'v1' });
    if (prediction.status !== 'SUCCESS' || !Number.isFinite(prediction.probabilityPhishing)) {
      throw new Error(`Model inference failed for held-out row on ${item.domain}.`);
    }
    const parsed = URLParser.parse(item.url);
    const extracted = URLFeatureExtractor.extract(item.url);
    const rules = URLRuleEngine.evaluate(parsed, extracted.features);
    return {
      domain: item.domain,
      url: item.url,
      label: item.label,
      probability: prediction.probabilityPhishing,
      prediction: prediction.prediction,
      abstain: prediction.abstain,
      confidenceLevel: prediction.confidenceLevel,
      ruleClassification: rules.classification,
      ruleScore: rules.ruleScore
    };
  });

  const exactUrlCounts = new Map();
  const domainLabels = new Map();
  for (const row of dataset) {
    exactUrlCounts.set(row.url, (exactUrlCounts.get(row.url) || 0) + 1);
    if (!domainLabels.has(row.domain)) domainLabels.set(row.domain, new Set());
    domainLabels.get(row.domain).add(row.label);
  }
  const predictionsByLabel = summarizeBinaryRows(rows);
  const abstentions = rows.filter(row => row.abstain).length;
  const ruleDisagreements = rows.filter(row =>
    (row.prediction === 'PHISHING' && row.ruleClassification !== 'PHISHING') ||
    (row.prediction === 'LEGITIMATE' && row.ruleClassification !== 'SAFE')
  );
  const datasetPath = path.join(rootDir, 'data/processed/labeled_urls.json');
  const modelPath = path.join(rootDir, 'models/url_model_v1/model.json');
  const rawDataset = fs.readFileSync(datasetPath);
  const modelArtifact = JSON.parse(fs.readFileSync(modelPath, 'utf8'));

  return {
    evaluation: 'checked-in model on trainer-compatible domain holdout; diagnostic only',
    model: { name: modelArtifact.model_name, version: modelArtifact.schema_version, trainedAt: modelArtifact.trained_at },
    dataset: {
      name: metadata.dataset_name || null,
      rows: dataset.length,
      metadataRecordCount: metadata.total_records ?? null,
      classCounts: Object.fromEntries([0, 1].map(label => [label, dataset.filter(row => row.label === label).length])),
      uniqueDomains: domainLabels.size,
      exactDuplicateUrlRows: dataset.length - exactUrlCounts.size,
      mixedLabelDomains: [...domainLabels.values()].filter(labels => labels.size > 1).length,
      sha256: createHash('sha256').update(rawDataset).digest('hex')
    },
    split: {
      method: 'domain groups in dataset first-seen order; every third distinct domain is held out (mirrors current trainer)',
      trainRows: split.train.length,
      testRows: split.test.length,
      trainDomains: split.trainDomains.size,
      testDomains: split.testDomains.size,
      domainOverlap: [...split.trainDomains].filter(domain => split.testDomains.has(domain)).length,
      testRowsByClass: predictionsByLabel.classCounts
    },
    metrics: predictionsByLabel,
    diagnostics: {
      productionAbstentions: abstentions,
      confidenceCounts: Object.fromEntries(['LOW', 'MODERATE', 'HIGH', 'CRITICAL'].map(level => [level, rows.filter(row => row.confidenceLevel === level).length])),
      ruleModelDisagreementCount: ruleDisagreements.length,
      ruleModelDisagreements: ruleDisagreements.map(({ domain, url, label, prediction, probability, ruleClassification, ruleScore }) => ({
        domain, url, label, prediction, probability, ruleClassification, ruleScore
      })),
      errors: rows.filter(row => (row.probability >= 0.5 ? 1 : 0) !== row.label)
        .map(({ domain, url, label, probability, prediction, confidenceLevel }) => ({ domain, url, label, probability, prediction, confidenceLevel }))
    },
    warnings: [
      ...(metadata.total_records !== undefined && metadata.total_records !== dataset.length
        ? [`dataset_info.json declares ${metadata.total_records} records, but labeled_urls.json contains ${dataset.length}.`] : []),
      'No per-record source, capture date, adjudication trail, or URL category is available to verify label provenance or report category metrics.',
      'The holdout split depends on current dataset order and is not stratified; results are not a trustworthy estimate of production generalization.'
    ]
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const dataset = JSON.parse(fs.readFileSync(path.join(rootDir, 'data/processed/labeled_urls.json'), 'utf8'));
    const metadata = JSON.parse(fs.readFileSync(path.join(rootDir, 'data/metadata/dataset_info.json'), 'utf8'));
    process.stdout.write(`${JSON.stringify(evaluateDataset(dataset, metadata), null, 2)}\n`);
  } catch (error) {
    console.error(`URL model evaluation failed: ${error.message}`);
    process.exitCode = 1;
  }
}
