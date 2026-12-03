// The extension's offline analysis is the backend's engine and model 4.0.0, not an older or second model.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { test } from 'node:test';
import { URLDecisionEngine } from '../core/url/url_decision_engine.js';
import { URL_MODEL } from '../core/url/url_model.js';

const sandbox = { console, URL, URLSearchParams, TextEncoder, TextDecoder };
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync('extension/shared/url_intelligence_v2.js', 'utf8'), sandbox);
const bundle = sandbox.TrustLayerUrlIntelligenceV2;

const URLS = ['https://www.wikipedia.org/', 'https://github.com/nodejs/node/pull/12/files', 'http://secure-paypal-login.verify-account.tk/signin.php', 'http://185.23.14.9/login', 'https://paypa1.com/', 'https://arnazon.com/',
  'https://netflix-billing-update.vercel.app/login', 'https://sites.google.com/view/wallet-restore/home', 'http://123movies-free.stream/film', 'https://example-bakery-shop.com/menu', 'https://bit.ly/3abcde', 'https://www.onlinesbi.sbi/sbicollect/icollecthome.htm',
  'https://anything.invalid/login', 'https://xn--pple-43d.com/', 'https://shop.example.co.uk/account/update?next=http://evil.test/login', 'https://user.github.io/docs/page', 'https://something.s3.amazonaws.com/index.html', 'ht!tp://bad url'];

test('offline and backend give the same category, index, rules and model score', () => {
  assert.equal(bundle.modelVersion, URL_MODEL.version);
  for (const url of URLS) {
    const server = URLDecisionEngine.evaluateUrl({ targetUrl: url }), local = bundle.URLDecisionEngine.evaluateUrl({ targetUrl: url });
    assert.deepEqual([local.riskCategory, local.riskIndex, local.ml.probabilityPhishing, local.ml.modelVersion, local.rules.rulesTriggered?.map(r => r.name) ?? []].map(x => JSON.stringify(x)),
      [server.riskCategory, server.riskIndex, server.ml.probabilityPhishing, server.ml.modelVersion, server.rules.rulesTriggered?.map(r => r.name) ?? []].map(x => JSON.stringify(x)), url);
  }
});

test('the offline result names its model version, and unavailable stays distinct from zero', () => {
  const analysis = fs.readFileSync('extension/shared/analysis.js', 'utf8');
  assert.match(analysis, /modelVersion: res\.ml\?\.modelVersion/);
  const reserved = bundle.URLDecisionEngine.evaluateUrl({ targetUrl: 'https://anything.invalid/' });
  assert.equal(reserved.ml.probabilityPhishing, null);
  assert.equal(reserved.ml.modelVersion, '4.0.0');
});
