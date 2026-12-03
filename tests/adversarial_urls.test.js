// Difficult URLs against URL Model 4.0.0 and the rules, on the server and in the extension's own copy.
// Synthetic or reserved names only. Unusual does not mean malicious, so legitimate-looking cases are included, and the
// cases where the current model is known to be wrong are recorded as such rather than hidden.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { test } from 'node:test';
import { URLDecisionEngine } from '../core/url/url_decision_engine.js';

const sandbox = { console, URL, URLSearchParams, TextEncoder, TextDecoder };
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync('extension/shared/url_intelligence_v2.js', 'utf8'), sandbox);
const extensionEngine = sandbox.TrustLayerUrlIntelligenceV2.URLDecisionEngine;
const assess = url => URLDecisionEngine.evaluateUrl({ targetUrl: url });
const category = url => assess(url).riskCategory;

const REFUSED = ['ht!tp://bad url', 'http://', 'javascript:alert(1)', 'data:text/html,<h1>x</h1>', 'file:///C:/Windows/win.ini', 'ftp://files.example.com/a', 'mailto:a@b.example', 'wss://x.example.com/'];
const FLAGGED = { // at least this serious
  'https://paypa1.com/signin': 'HIGH_RISK', 'https://arnazon.com/': 'SUSPICIOUS', 'https://xn--pple-43d.com/': 'HIGH_RISK', 'https://paypal.com.account-verify.example.top/login': 'HIGH_RISK',
  'http://203.0.113.5/login': 'HIGH_RISK', 'https://203.0.113.5/': 'HIGH_RISK', 'http://3405803781/login': 'HIGH_RISK', 'http://0xCB007105/': 'HIGH_RISK', 'http://[2001:db8::1]/login': 'HIGH_RISK',
  'https://www.google.com@evil.example.top/login': 'HIGH_RISK', 'https://bit.ly/3abcde': 'SUSPICIOUS', 'https://free-gift-card-claim.top/': 'HIGH_RISK', 'https://example-bakery.com/secure/login/verify/account/update': 'SUSPICIOUS'
};
const QUIET = [ // ordinary or merely unusual: never High risk or Suspicious
  'https://chatgpt.com/', 'https://github.com/', 'https://www.irs.gov/payments', 'https://login.microsoftonline.com/common/oauth2/authorize', 'https://us-east-1.console.aws.amazon.com/ec2/home', 'https://docs.github.com/en/get-started',
  'https://www.google.com/search?q=weather+tomorrow&hl=en&gl=us&source=hp&ei=abc&oq=weather', 'https://example.com:443/', 'https://%65xample.com/', 'HTTPS://EXAMPLE.COM/PATH', ' https://example.com/ ', 'https://example.com/#/login',
  'https://example.com//login//', 'https://example.com/search?' + Array.from({ length: 60 }, (_, i) => `p${i}=v${i}`).join('&'), 'https://shop.example.com/p/1?utm_source=a&utm_medium=b&utm_campaign=c&fbclid=xyz&gclid=abc',
  'https://accounts.google.com/o/oauth2/v2/auth?client_id=1&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&response_type=code&scope=email', 'https://sites.google.com/view/wallet-restore/home', 'http://localhost:3000/', 'https://example.com:8443/app'
];

test('unsupported and malformed addresses are refused by name, never scored as if they were hosts', () => {
  for (const url of REFUSED) {
    const r = assess(url);
    assert.equal(r.decision, 'ANALYSIS_FAILED', url);
    assert.equal(r.riskCategory, 'ANALYSIS_FAILED', url);
    assert.ok(r.explanation.length > 20, url);
    assert.equal(r.ml?.probabilityPhishing ?? null, null, `${url} must not carry a model score`);
  }
  assert.match(assess('ftp://files.example.com/a').explanation, /Unsupported URL scheme "ftp:"/);
  assert.equal(assess('example.com:8080/login').decision !== 'ANALYSIS_FAILED', true, 'a host with a port is not mistaken for a scheme');
});

test('lookalikes, raw IP addresses, user-info tricks and abused TLDs are flagged, with the rule that fired', () => {
  const order = ['NO_MAJOR_INDICATORS', 'INSUFFICIENT_EVIDENCE', 'CAUTION', 'SUSPICIOUS', 'HIGH_RISK'];
  for (const [url, atLeast] of Object.entries(FLAGGED)) {
    const r = assess(url);
    assert.ok(order.indexOf(r.riskCategory) >= order.indexOf(atLeast), `${url} was ${r.riskCategory}, expected ${atLeast} or worse`);
    assert.ok(r.explanation.length > 20 && r.ml.modelVersion === '4.0.0', url);
  }
  assert.ok(assess('http://203.0.113.5/login').rules.rulesTriggered.some(x => x.name === 'RAW_IP_ADDRESS_AS_HOSTNAME'));
  assert.ok(assess('https://www.google.com@evil.example.top/login').rules.rulesTriggered.some(x => x.name === 'USER_INFO_CREDENTIAL_INJECTION'));
});

test('ordinary and merely unusual addresses are not called suspicious or high risk', () => {
  for (const url of QUIET) assert.ok(!['SUSPICIOUS', 'HIGH_RISK'].includes(category(url)), `${url} was ${category(url)}`);
  assert.equal(category('https://chatgpt.com/'), 'NO_MAJOR_INDICATORS');
  // Excessive parameters are reported as a signal, and do not by themselves make an address malicious.
  const many = assess('https://example.com/search?' + Array.from({ length: 60 }, (_, i) => `p${i}=v${i}`).join('&'));
  assert.ok(many.rules.rulesTriggered.some(x => x.name === 'MANY_QUERY_PARAMETERS'));
  assert.equal(many.riskCategory, 'NO_MAJOR_INDICATORS');
});

test('an address the model cannot separate from legitimate ones says so instead of guessing', () => {
  for (const url of ['https://example-bakery.com/menu/lunch', 'https://chatgpt.com/c/abc', 'https://a.b.c.d.e.f.g.example.com/x', 'https://anything.invalid/']) {
    const r = assess(url);
    assert.equal(r.riskCategory, 'INSUFFICIENT_EVIDENCE', url);
    assert.match(r.explanation, /Insufficient evidence/);
  }
});

test('KNOWN FALSE POSITIVES of model 4.0.0, recorded so that a change in them is noticed and reviewed', () => {
  // These are legitimate addresses the current model scores as risky. They are not corrected by editing thresholds.
  assert.equal(category('https://docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/edit'), 'CAUTION');
  assert.equal(category('https://www.onlinesbi.sbi/sbicollect/icollecthome.htm'), 'CAUTION');
  assert.equal(category('http://192.168.0.10:8080/admin'), 'HIGH_RISK', 'a private-network address is treated like a public raw IP');
});

test('the extension\'s copy gives the same category, index, model version and rules for every address', () => {
  const all = [...REFUSED, ...Object.keys(FLAGGED), ...QUIET, 'https://example-bakery.com/menu/lunch', 'https://docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/edit', 'http://192.168.0.10:8080/admin', 'example.com/login'];
  for (const url of all) {
    const [server, local] = [assess(url), extensionEngine.evaluateUrl({ targetUrl: url })];
    const pick = r => JSON.stringify([r.decision, r.riskCategory, r.riskIndex, r.ml?.modelVersion ?? null, r.ml?.probabilityPhishing ?? null, (r.rules?.rulesTriggered || []).map(x => x.name)]);
    assert.equal(pick(local), pick(server), url);
  }
});
