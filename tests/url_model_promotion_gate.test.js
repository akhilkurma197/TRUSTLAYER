import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import { URLDecisionEngine } from '../core/url/url_decision_engine.js';
import { MLInferenceEngine } from '../core/url/ml_inference_engine.js';
import { loadCandidateModel } from '../ml/candidate/url_model_candidate.js';
import { brierScore, calibration, abstentionMetrics } from '../ml/evaluation/compare_url_models.js';

const probe = JSON.parse(fs.readFileSync(new URL('../data/benchmarks/legit_deep_link_probe_v1.json', import.meta.url), 'utf8'));

test('production URL decisions use the v4 URL model with v3 and v1 rollbacks; the candidate stays offline', () => {
  const assessment = URLDecisionEngine.evaluateUrl({ targetUrl: 'https://example.com/' });
  // URL model v4 was promoted on three domain-disjoint test sets; v3 and v1 stay available as rollbacks.
  process.env.TRUSTLAYER_URL_MODEL = 'v3';
  try { assert.equal(MLInferenceEngine.getActiveModelMetadata().name, 'trustlayer-host-model'); } finally { delete process.env.TRUSTLAYER_URL_MODEL; }
  assert.equal(assessment.ml.modelName, 'trustlayer-url-model');
  assert.equal(MLInferenceEngine.getActiveModelMetadata().name, 'trustlayer-url-model');
  process.env.TRUSTLAYER_URL_MODEL = 'v1';
  try { assert.equal(MLInferenceEngine.getActiveModelMetadata().name, 'URL-TABULAR-V1'); } finally { delete process.env.TRUSTLAYER_URL_MODEL; }
});

test('legitimate deep-link probe: production raises no HIGH_RISK, and V2 rejection evidence still holds', () => {
  const productionHighRisk = probe.urls.filter(url => URLDecisionEngine.evaluateUrl({ targetUrl: url }).decision === 'HIGH_RISK');
  assert.deepEqual(productionHighRisk, [], 'official-domain deep links must not be called HIGH_RISK');
  // Documents why V2 was not promoted (docs/url-model-comparison-v1-v2.md). If a future
  // candidate fixes this, replace this assertion with that candidate's gate result.
  const candidate = loadCandidateModel(new URL('../models/url_model_candidate_v2', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
  const v2Flags = probe.urls.filter(url => candidate.predict(url).prediction === 'PHISHING').length;
  assert.ok(v2Flags >= 30, `V2 flagged ${v2Flags}/40 legitimate deep links`);
});

test('evaluation helpers compute Brier, ECE and abstention coverage correctly', () => {
  const rows = [{ label: 1, score: 0.9 }, { label: 0, score: 0.1 }, { label: 1, score: 0.5 }, { label: 0, score: 0.6 }];
  assert.equal(Number(brierScore(rows).toFixed(4)), Number(((0.01 + 0.01 + 0.25 + 0.36) / 4).toFixed(4)));
  const cal = calibration([{ label: 1, score: 0.95 }, { label: 0, score: 0.05 }]);
  assert.equal(Number(cal.expectedCalibrationError.toFixed(4)), 0.05);
  const ab = abstentionMetrics(rows, 0.38, 0.62, 0.5);
  assert.equal(ab.coverage, 0.5);
  assert.equal(ab.abstained, 2);
  assert.equal(ab.allRowRecall, 0.5);
});
