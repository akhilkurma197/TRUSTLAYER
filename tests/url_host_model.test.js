// URL host model and arbitration: JavaScript inference matches the trainer, generic signals work on names never
// seen anywhere in the code, no brand is needed, and unknowns do not become "safe".
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import { scoreFeatures, scoreHost } from '../core/url/host_model.js';
import { canonicalHost, numericFeatures } from '../core/url/host_features.js';
import { URLDecisionEngine } from '../core/url/url_decision_engine.js';

const decide = url => URLDecisionEngine.evaluateUrl({ targetUrl: url });
const read = name => JSON.parse(fs.readFileSync(new URL(`../models/url_model_host_v3/${name}`, import.meta.url), 'utf8'));

test('JavaScript inference reproduces the trainer\'s probabilities', () => {
  const parity = read('parity_sample.json');
  assert.ok(parity.length >= 100);
  let worst = 0;
  for (const row of parity) worst = Math.max(worst, Math.abs(scoreFeatures(row.n, row.g).probability - row.p));
  assert.ok(worst < 0.01, `largest difference ${worst}`);
});

test('scheme, www and path do not change the host model', () => {
  assert.equal(canonicalHost('https://WWW.Example.org./login?x=1'), 'example.org');
  assert.deepEqual(numericFeatures('www.example.org'), numericFeatures('example.org'));
  assert.equal(scoreHost('http://www.example.org/a').probability, scoreHost('https://example.org/b?c').probability);
});

test('invented hosts with phishing structure are flagged without any brand list', () => {
  for (const url of ['http://zorvex-secure-login-verify.example-account.xyz/signin', 'http://northwind.com.account-check.top/verify', 'http://192.0.2.44:8081/webmail/login.php']) {
    const result = decide(url);
    assert.ok(['SUSPICIOUS', 'HIGH_RISK'].includes(result.riskCategory), `${url} -> ${result.riskCategory}`);
  }
});

test('categories are one of the five and an ordinary address is never called safe', () => {
  const allowed = ['NO_MAJOR_INDICATORS', 'CAUTION', 'SUSPICIOUS', 'HIGH_RISK', 'INSUFFICIENT_EVIDENCE'];
  for (const url of ['https://example.org/', 'https://docs.python.org/3/library/json.html', 'http://qzkv81x.top/', 'https://en.wikipedia.org/wiki/URL']) {
    const result = decide(url);
    assert.ok(allowed.includes(result.riskCategory), `${url} -> ${result.riskCategory}`);
    assert.doesNotMatch(result.explanation, /\bis safe\b|\d%/);
    assert.ok(result.limitations.some(l => /not checked/.test(l)), 'missing signals are stated');
  }
  assert.equal(decide('not a url at all').riskCategory, 'ANALYSIS_FAILED');
});

test('demo pages are never substituted for a real host that merely contains a demo name', () => {
  const source = fs.readFileSync(new URL('../core/investigation_engine.js', import.meta.url), 'utf8');
  assert.match(source, /DEMO_ONLY_HOSTS = new Set\(\['hdfc-netbanking-verify\.xyz', 'paypal-security-update\.top', 'testsafebrowsing\.appspot\.com'\]\)/);
  assert.doesNotMatch(source, /parsed\.hostname\.includes\(key\.split/);
});

test('a platform\'s reputation never extends to pages anyone can publish on it', () => {
  for (const url of ['https://secure-login-verify.github.io/account', 'https://x9q-wallet.pages.dev/', 'https://sites.google.com/view/bank-login-verify', 'https://someone.web.app/']) {
    const result = decide(url);
    assert.notEqual(result.riskCategory, 'NO_MAJOR_INDICATORS', url);
  }
  assert.equal(decide('https://www.google.com/').riskCategory, 'NO_MAJOR_INDICATORS');
});
