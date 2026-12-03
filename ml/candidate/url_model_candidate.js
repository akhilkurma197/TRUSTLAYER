import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { URLFeatureExtractor } from '../../core/ml/url_features.js';

function fileHash(filePath) {
  return createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function sigmoid(value) {
  const bounded = Math.max(-35, Math.min(35, value));
  return 1 / (1 + Math.exp(-bounded));
}

export function loadCandidateModel(directory) {
  const root = path.resolve(directory);
  const manifestPath = path.join(root, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (!manifest.files || typeof manifest.files !== 'object') throw new Error('Candidate artifact manifest is malformed.');
  for (const [name, expectedHash] of Object.entries(manifest.files)) {
    if (path.basename(name) !== name || !/^[a-f0-9]{64}$/.test(expectedHash)) throw new Error('Candidate artifact manifest contains an invalid file entry.');
    const target = path.join(root, name);
    if (!fs.existsSync(target) || fileHash(target) !== expectedHash) throw new Error(`Candidate artifact integrity check failed: ${name}`);
  }
  const modelPath = path.join(root, manifest.modelFile || 'candidate_model.json');
  const schemaPath = path.join(root, 'feature_schema.json');
  const model = JSON.parse(fs.readFileSync(modelPath, 'utf8'));
  const schema = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  const runtimeSchema = URLFeatureExtractor.SCHEMA;
  const schemaHash = fileHash(schemaPath);
  if (schemaHash !== manifest.featureSchemaSha256 || schemaHash !== model.featureSchemaSha256) throw new Error('Candidate model and feature schema hashes do not match.');
  if (JSON.stringify(schema) !== JSON.stringify(runtimeSchema)) throw new Error('Candidate feature schema differs from the runtime extractor.');
  if (model.featureCount !== runtimeSchema.length || model.weights?.length !== runtimeSchema.length || model.scaler?.means?.length !== runtimeSchema.length || model.scaler?.stds?.length !== runtimeSchema.length) throw new Error('Candidate model dimensions do not match the runtime feature schema.');
  if (![...model.weights, ...model.scaler.means, ...model.scaler.stds, model.bias, model.calibration?.slope, model.calibration?.intercept, model.decisionPolicy?.threshold, model.decisionPolicy?.abstentionMargin].every(Number.isFinite)) throw new Error('Candidate model contains non-finite parameters.');
  if (model.scaler.stds.some(value => value <= 0)) throw new Error('Candidate scaler standard deviations must be positive.');
  if (manifest.artifactVersion !== model.artifactVersion) throw new Error('Candidate manifest and model versions differ.');

  function predict(rawUrl) {
    const extraction = URLFeatureExtractor.extract(rawUrl);
    if (extraction.extractionStatus !== 'SUCCESS') return { status: 'EXTRACTION_ERROR', prediction: 'UNCERTAIN', probabilityPhishing: null, abstain: true, abstainReason: 'URL features could not be extracted.' };
    let logit = model.bias;
    for (let index = 0; index < model.weights.length; index++) logit += model.weights[index] * ((extraction.featureVector[index] - model.scaler.means[index]) / model.scaler.stds[index]);
    const probabilityPhishing = sigmoid(model.calibration.slope * logit + model.calibration.intercept);
    const distance = Math.abs(probabilityPhishing - model.decisionPolicy.threshold);
    const abstain = distance < model.decisionPolicy.abstentionMargin;
    return { status: 'SUCCESS', prediction: abstain ? 'UNCERTAIN' : probabilityPhishing >= model.decisionPolicy.threshold ? 'PHISHING' : 'LEGITIMATE', probabilityPhishing, abstain, abstainReason: abstain ? 'Probability is within the validation-selected abstention margin.' : null, modelName: model.modelName, modelVersion: model.artifactVersion };
  }

  return { metadata: { artifactVersion: model.artifactVersion, schemaVersion: model.schemaVersion, featureCount: model.featureCount, directory: root }, predict };
}
