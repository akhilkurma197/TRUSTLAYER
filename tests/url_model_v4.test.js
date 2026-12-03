// URL model v4: the JavaScript matches the trainer, the query is not learned, and it fails visibly.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import { MLInferenceEngine } from '../core/url/ml_inference_engine.js';
import { scoreFeatures, scoreUrl, URL_MODEL } from '../core/url/url_model.js';
import { urlParts } from '../core/url/url_model_features.js';
import { URLDecisionEngine } from '../core/url/url_decision_engine.js';

const json = name => JSON.parse(fs.readFileSync(new URL(`../models/url_model_v4/${name}`, import.meta.url), 'utf8'));

test('inference reproduces the trainer on the parity sample', () => {
  const sample = json('parity_sample.json');
  assert.ok(sample.length >= 100);
  for (const row of sample) assert.ok(Math.abs(scoreFeatures(row.n, row.g).probability - row.p) < 0.0005);
});

test('scheme, www, query and trailing slash do not change the model score', () => {
  const base = scoreUrl('https://shop-example.org/account/login').probability;
  for (const other of ['http://www.shop-example.org/account/login', 'https://shop-example.org/account/login/', 'https://shop-example.org/account/login?a=1&redirect=x']) assert.equal(scoreUrl(other).probability, base, other);
  assert.notEqual(scoreUrl('https://shop-example.org/').probability, base, 'the path is read');
  assert.equal(urlParts('not a url at all'), null);
});

test('the recorded evaluation beats the earlier model on every unseen test set', () => {
  const report = JSON.parse(fs.readFileSync(new URL('../data/benchmarks/url_v3_v4_comparison_20261201.json', import.meta.url), 'utf8'));
  for (const [name, set] of Object.entries(report.sets)) {
    assert.ok(set.wholeDecision.v4.phishingRecall > set.wholeDecision.v3.phishingRecall, `${name} recall`);
    assert.ok(set.wholeDecision.v4.falsePositiveRate <= set.wholeDecision.v3.falsePositiveRate, `${name} false positives`);
  }
  assert.match(json('provenance.json').datasets.join(' '), /CC BY 4\.0/);
});

test('official domains are not flagged for how their paths look; the model alone stops at suspicious', () => {
  assert.equal(URLDecisionEngine.evaluateUrl({ targetUrl: 'https://accounts.google.com/signin/v2/identifier' }).riskCategory, 'NO_MAJOR_INDICATORS');
  const unknown = URLDecisionEngine.evaluateUrl({ targetUrl: 'https://example-bakery-shop.com/menu' });
  assert.notEqual(unknown.riskCategory, 'HIGH_RISK');
  assert.equal(MLInferenceEngine.getActiveModelMetadata().version, URL_MODEL.version);
  assert.equal(MLInferenceEngine.predict('https://anything.invalid/login').probabilityPhishing, null, 'a reserved name is not scored as zero');
});
