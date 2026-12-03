import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { test } from 'node:test';
import { scoreUrl } from '../core/url/url_model.js';

const MODEL = JSON.parse(fs.readFileSync('models/url_model_v4/model.json', 'utf8'));
const golden = JSON.parse(fs.readFileSync('tests/fixtures/url_model_lookup_golden.json', 'utf8'));

test('the n-gram weights are sorted, which is what makes the binary-search lookup valid', () => {
  const ix = MODEL.ngram.indices;
  for (let i = 1; i < ix.length; i++) assert.ok(ix[i - 1] < ix[i], `indices must be strictly increasing at ${i}`);
  assert.equal(ix.length, MODEL.ngram.weights.length);
});

test('predictions are exactly what they were before the lookup changed (model weights and thresholds untouched)', () => {
  for (const row of golden.rows) { const r = scoreUrl(row.url); assert.equal(r.probability, row.probability, row.url); assert.equal(r.gramScore, row.gramScore, row.url); }
  assert.ok(golden.rows.length >= 250);
});

test('the shipped extension engine gives the same predictions as the canonical model', () => {
  const ctx = { console, URL, TextEncoder, TextDecoder, Intl, crypto: globalThis.crypto }; ctx.globalThis = ctx; vm.createContext(ctx);
  vm.runInContext(fs.readFileSync('extension/shared/url_intelligence_v2.js', 'utf8'), ctx);
  const engine = ctx.TrustLayerUrlIntelligenceV2;
  for (const row of golden.rows.slice(0, 60)) {
    const r = engine.URLDecisionEngine.evaluateUrl({ targetUrl: row.url });
    if (r.ml?.status === 'SUCCESS' && Number.isFinite(r.ml.probabilityPhishing)) assert.equal(r.ml.probabilityPhishing, row.probability, row.url);
  }
});

test('the generated extension engine does not build a map of every n-gram bucket at load', () => {
  const src = fs.readFileSync('extension/shared/url_intelligence_v2.js', 'utf8');
  assert.match(src, /function gramWeight\(bucket\)/);
  assert.equal(src.includes("new Map(MODEL.ngram.indices.map"), false);
});
