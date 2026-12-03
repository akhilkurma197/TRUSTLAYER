import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, describe, it } from 'node:test';
import { URLFeatureExtractor } from '../core/ml/url_features.js';
import { binaryMetrics, fitPlattCalibration, fitScaler, selectAbstentionMargin, selectThreshold, splitDomainGroups, trainLogisticRegression, assertSplitIntegrity } from '../ml/candidate/candidate_training_pipeline.js';
import { loadCandidateModel } from '../ml/candidate/url_model_candidate.js';

const tempDirs = [];
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function writeMinimalCandidateFixture() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'trustlayer-candidate-'));
  tempDirs.push(directory);
  const schemaBytes = Buffer.from(`${JSON.stringify(URLFeatureExtractor.SCHEMA, null, 2)}\n`);
  const schema = URLFeatureExtractor.SCHEMA;
  const model = {
    artifactVersion: 'test-candidate-v1', modelName: 'test-candidate', schemaVersion: 'url_features_v1.0', featureSchemaSha256: sha(schemaBytes), featureCount: schema.length,
    weights: new Array(schema.length).fill(0), bias: 0,
    scaler: { means: new Array(schema.length).fill(0), stds: new Array(schema.length).fill(1) },
    calibration: { slope: 1, intercept: 0 }, decisionPolicy: { threshold: 0.5, abstentionMargin: 0.1 }
  };
  fs.writeFileSync(path.join(directory, 'feature_schema.json'), schemaBytes);
  fs.writeFileSync(path.join(directory, 'candidate_model.json'), `${JSON.stringify(model, null, 2)}\n`);
  const files = Object.fromEntries(['feature_schema.json', 'candidate_model.json'].map(name => [name, sha(fs.readFileSync(path.join(directory, name)))]));
  fs.writeFileSync(path.join(directory, 'manifest.json'), JSON.stringify({ artifactVersion: model.artifactVersion, featureSchemaSha256: sha(schemaBytes), modelFile: 'candidate_model.json', files }, null, 2));
  return directory;
}

after(() => {
  for (const directory of tempDirs) fs.rmSync(directory, { recursive: true, force: true });
});

describe('independent URL model candidate pipeline', () => {
  it('creates deterministic class-profile-stratified partitions with no domain overlap', () => {
    const rows = Array.from({ length: 120 }, (_, index) => ({ domain: `site-${index}.test`, label: index % 2, originalUrl: `https://site-${index}.test/` }));
    const first = splitDomainGroups(rows);
    const second = splitDomainGroups([...rows].reverse());
    assert.deepEqual(first.assignment, second.assignment);
    assert.equal(first.domainCount, 120);
    assert.deepEqual([...new Set(first.assignment.values())].sort(), ['calibration', 'test', 'train', 'validation']);
  });

  it('rejects domain, near-duplicate, and exact-URL leakage across partitions', () => {
    const partitions = {
      train: [{ domain: 'same.test', nearDuplicateGroupId: 'near-a', exactUrlHash: 'exact-a', sourceRecordIds: ['1'] }],
      validation: [{ domain: 'other.test', nearDuplicateGroupId: 'near-b', exactUrlHash: 'exact-b', sourceRecordIds: ['2'] }],
      calibration: [],
      test: []
    };
    assert.deepEqual(assertSplitIntegrity(partitions), { domainOverlap: 0, nearDuplicateGroupOverlap: 0, exactUrlOverlap: 0 });
    assert.throws(() => assertSplitIntegrity({ ...partitions, test: [{ domain: 'same.test', nearDuplicateGroupId: 'near-c', exactUrlHash: 'exact-c' }] }), /Domain split leakage/);
    assert.throws(() => assertSplitIntegrity({ ...partitions, test: [{ domain: 'third.test', nearDuplicateGroupId: 'near-a', exactUrlHash: 'exact-c' }] }), /Near-duplicate split leakage/);
    assert.throws(() => assertSplitIntegrity({ ...partitions, test: [{ domain: 'third.test', nearDuplicateGroupId: 'near-c', exactUrlHash: 'exact-a' }] }), /Exact URL leakage/);
  });

  it('preserves extractor feature ordering and uses the shared runtime feature semantics', () => {
    const url = 'https://login.example.test/a?otp=123';
    const extracted = URLFeatureExtractor.extract(url);
    const bySchema = URLFeatureExtractor.SCHEMA.map(feature => extracted.features[feature.name]);
    assert.deepEqual(extracted.featureVector, bySchema);
    assert.equal(URLFeatureExtractor.SCHEMA.length, 28);
  });

  it('fits its scaler from training rows only and handles constant dimensions safely', () => {
    const train = [
      { label: 0, vector: Float64Array.from([1, 4]) },
      { label: 1, vector: Float64Array.from([3, 4]) }
    ];
    const scaler = fitScaler(train, 2);
    assert.deepEqual(scaler.means, [2, 4]);
    assert.deepEqual(scaler.stds, [1, 1]);
    assert.deepEqual(scaler.constantFeatures, [URLFeatureExtractor.SCHEMA[1].name]);
    assert.equal(scaler.fittedRows, train.length);
  });

  it('trains deterministic weighted logistic regression and validates constant features', () => {
    const train = [
      { label: 0, vector: Float64Array.from([0, 5]) }, { label: 0, vector: Float64Array.from([0.1, 5]) },
      { label: 1, vector: Float64Array.from([2, 5]) }, { label: 1, vector: Float64Array.from([2.1, 5]) }
    ];
    const scaler = { means: [1.05, 5], stds: [1, 1], constantFeatures: ['constant'], fittedRows: 4 };
    const options = { lambda: 0.001, maximumEpochs: 12 };
    const a = trainLogisticRegression(train, scaler, options);
    const b = trainLogisticRegression(train, scaler, options);
    assert.deepEqual(a, b);
    assert.equal(a.positiveClassWeight, 1);
    assert.equal(a.negativeClassWeight, 1);
    assert.equal(a.weights[1], 0);
  });

  it('fits Platt calibration on the calibration input and selects policy from validation inputs', () => {
    const calibration = fitPlattCalibration([
      { logit: -2, label: 0 }, { logit: -1, label: 0 }, { logit: 1, label: 1 }, { logit: 2, label: 1 }
    ]);
    assert.equal(calibration.trainingPartition, 'calibration');
    assert.equal(calibration.samples, 4);
    const validation = [
      { score: 0.01, label: 0 }, { score: 0.05, label: 0 }, { score: 0.4, label: 1 }, { score: 0.8, label: 1 }
    ];
    const policy = selectThreshold(validation, 0.01);
    assert.equal(policy.threshold, 0.4);
    const abstention = selectAbstentionMargin(validation, policy.threshold, 0.5);
    assert.ok(abstention.margin >= 0);
    assert.ok(abstention.validationCoverage <= 1);
  });

  it('loads candidate inference independently and rejects artifact/schema tampering', () => {
    const directory = writeMinimalCandidateFixture();
    const candidate = loadCandidateModel(directory);
    const prediction = candidate.predict('https://example.test/');
    assert.equal(candidate.metadata.featureCount, 28);
    assert.equal(prediction.status, 'SUCCESS');
    assert.equal(prediction.prediction, 'UNCERTAIN');
    assert.equal(prediction.abstain, true);
    fs.appendFileSync(path.join(directory, 'feature_schema.json'), ' ');
    assert.throws(() => loadCandidateModel(directory), /integrity check failed/);
  });

  it('loads the generated candidate artifact and preserves final-test isolation metadata', () => {
    const artifactDir = fileURLToPath(new URL('../models/url_model_candidate_v2/', import.meta.url));
    const candidate = loadCandidateModel(artifactDir);
    const provenance = JSON.parse(fs.readFileSync(new URL('../models/url_model_candidate_v2/provenance.json', import.meta.url), 'utf8'));
    const evaluation = JSON.parse(fs.readFileSync(new URL('../models/url_model_candidate_v2/evaluation.json', import.meta.url), 'utf8'));
    const url = 'https://login.example.test/account';
    assert.deepEqual(candidate.predict(url), candidate.predict(url));
    assert.equal(provenance.split.finalTestUsedForSelectionOrCalibration, false);
    assert.deepEqual(provenance.split.integrity, { domainOverlap: 0, nearDuplicateGroupOverlap: 0, exactUrlOverlap: 0 });
    assert.equal(evaluation.testRecords, provenance.split.partitions.test.records);
    assert.equal(evaluation.testDomains, provenance.split.partitions.test.domains);
    assert.equal(provenance.files.productionModelSha256, '08c76466a5d6ed1133296fe6f31bffce869b75d2280888b54a48c9dd8fffa959');
  });

  it('computes identical binary evaluation metrics for identical inputs', () => {
    const rows = [
      { label: 1, score: 0.9 }, { label: 1, score: 0.3 },
      { label: 0, score: 0.7 }, { label: 0, score: 0.1 }
    ];
    assert.deepEqual(binaryMetrics(rows, 0.5), binaryMetrics(rows, 0.5));
  });

  it('keeps the committed production model artifact byte-for-byte unchanged', () => {
    const productionModel = fs.readFileSync(new URL('../models/url_model_v1/model.json', import.meta.url));
    assert.equal(sha(productionModel), '08c76466a5d6ed1133296fe6f31bffce869b75d2280888b54a48c9dd8fffa959');
  });
});
