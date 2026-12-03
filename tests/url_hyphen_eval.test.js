// A light guard over the curated hyphen set (docs/url-model-hyphen-evaluation.md): behaviour on it should not drift unnoticed. It trains nothing.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { URLDecisionEngine } from '../core/url/url_decision_engine.js';

const set = JSON.parse(fs.readFileSync(new URL('./fixtures/url_hyphen_eval_set.json', import.meta.url), 'utf8'));
const flagged = url => ['CAUTION', 'SUSPICIOUS', 'HIGH_RISK'].includes(URLDecisionEngine.evaluateUrl({ targetUrl: url }).riskCategory);
const rate = label => { const urls = Object.values(set.categories).filter(c => c.label === label).flatMap(c => c.urls); return urls.filter(flagged).length / urls.length; };

test('curated hyphen set: false positives and phishing recall stay where they were measured', () => {
  assert.ok(rate('benign') <= 0.15, `benign flagged: ${rate('benign')}`);
  assert.ok(rate('phishing') >= 0.9, `phishing flagged: ${rate('phishing')}`);
});
