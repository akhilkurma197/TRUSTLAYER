import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import express from 'express';
import { createApp } from '../backend/server.js';
import { MLInferenceEngine } from '../core/url/ml_inference_engine.js';

// Headed acceptance for the REAL unpacked extension against the CURRENT backend contract:
// pairing (/api/extension/pair, /api/extension/exchange), Quick Protection through the shared
// orchestrator (/api/orchestrator/quick-protection), and the investigation handoff
// (/api/extension/cases + /api/extension/cases/:id/adopt). The retired /api/extension/intelligence
// and /api/extension/action-intelligence endpoints are asserted to be unused.

const CANARIES = [
  'EMAIL_VALUE_CANARY', 'FORM_VALUE_CANARY', 'OTP_VALUE_CANARY', 'NAME_VALUE_CANARY', 'REG_EMAIL_CANARY', 'REG_PASSWORD_CANARY',
  'CARD_VALUE_CANARY', 'CVV_VALUE_CANARY', 'DYNAMIC_VALUE_CANARY', 'fixture-secret', 'SESSION_QUERY_CANARY', 'OTP_QUERY_CANARY',
  'FRAGMENT_CANARY', 'SPA_TOKEN_CANARY', 'SPA_FRAGMENT_CANARY'
];
const RETIRED_ENDPOINTS = ['/api/extension/intelligence', '/api/extension/action-intelligence'];

async function waitFor(predicate, label, timeoutMs = 10_000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) { if (await predicate()) return; await new Promise(resolve => setTimeout(resolve, 25)); }
  throw new Error(`Timed out waiting for: ${label}`);
}

/** Minimal valid PNG (solid colour) built with node:zlib: a real image that contains no QR code. */
function solidPng(width = 64, height = 64) {
  const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
  const crc = buf => { let c = 0xffffffff; for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const chunk = (type, data) => { const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const body = Buffer.concat([Buffer.from(type), data]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(body)); return Buffer.concat([len, body, c]); };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(width, 0); ihdr.writeUInt32BE(height, 4); ihdr[8] = 8; ihdr[9] = 2;
  const raw = Buffer.alloc((width * 3 + 1) * height, 0xcc); for (let y = 0; y < height; y++) raw[y * (width * 3 + 1)] = 0;
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}

const MAIN_PAGE = `<!doctype html><html><head><title>Account sign in</title></head><body>
  <h1>Account sign in</h1>
  <a id="link" href="https://secure-login.example.invalid/auth?campaign=fixture&token=fixture-secret&session=SESSION_QUERY_CANARY&otp=OTP_QUERY_CANARY#frag-FRAGMENT_CANARY">Review destination</a>
  <a id="slow-link" href="https://slow.example.invalid/path">Slow destination</a>
  <a id="offline-link" href="https://offline.example.invalid/private-path">Offline destination</a>
  <a id="recovery-link" href="https://recovered.example.invalid/next">Recovered destination</a>
  <a id="svg-link" href="https://files.example.invalid/invoice" aria-label="Open invoice"><svg width="50" height="24"><rect width="50" height="24" fill="transparent"/></svg></a>
  <a id="download-link" href="/manual.pdf" download>Manual</a>
  <p id="unrelated-copy">Drag items here to upload your documents.</p><button id="recents" type="button">Recents</button>
  <form id="login" method="post" action="https://identity.example/submit"><label>Email<input id="email" type="email" value="EMAIL_VALUE_CANARY" aria-label="Email"></label><label>Password<input id="password" type="password" value="FORM_VALUE_CANARY" aria-label="Password"></label>
    <button id="submit" type="submit">Sign in</button></form>
  <form id="otp-form" method="post" action="/verify"><label>One-time code<input id="otp" autocomplete="one-time-code" inputmode="numeric" value="OTP_VALUE_CANARY" aria-label="One-time code"></label><button id="verify" type="submit">Verify code</button></form>
  <section><h2>Create account</h2><form id="register" method="post" action="/register"><label>Name<input type="text" aria-label="Full name" value="NAME_VALUE_CANARY"></label><label>Email<input type="email" aria-label="Registration email" value="REG_EMAIL_CANARY"></label><label>Password<input type="password" aria-label="Create password" value="REG_PASSWORD_CANARY"></label><button id="register-button" type="submit">Create account</button></form></section>
  <section><h2>Payment</h2><form id="payment" method="post" action="https://processor.example.invalid/charge"><label>Card number<input type="text" aria-label="Card number" value="CARD_VALUE_CANARY"></label><label>CVV<input type="text" aria-label="CVV" value="CVV_VALUE_CANARY"></label><button id="pay" type="submit">Pay now</button></form></section>
  <button id="js-action" type="button">Open panel</button><button id="unknown" type="button">Do thing</button><button id="unlabelled" type="button"></button><button id="attribute-action" type="button" aria-label="Do thing">Update action</button><button id="nested"><span id="nested-label">Nested button</span></button>
  <x-fixture id="shadow-widget"></x-fixture><div id="dynamic-root"></div>
  <script>window.fixtureClicks=0;window.fixtureSubmits=0;window.lastHovered='';document.addEventListener('pointerover',e=>{const el=e.target.closest?.('a,button,input');if(el?.id)window.lastHovered=el.id},true);document.addEventListener('click',e=>{if(e.target.closest?.('button'))window.fixtureClicks++},true);document.addEventListener('submit',e=>{window.fixtureSubmits++;e.preventDefault()},true);customElements.define('x-fixture',class extends HTMLElement{connectedCallback(){const s=this.attachShadow({mode:'open'});s.innerHTML='<button id="shadow-button">Shadow control</button>'}});setTimeout(()=>{const f=document.createElement('form');f.id='dynamic-form';f.method='post';f.action='https://dynamic-collector.example.invalid/collect';f.innerHTML='<h3>Dynamic registration</h3><label>Email<input type="email" aria-label="Dynamic email" value="DYNAMIC_VALUE_CANARY"></label><label>Password<input type="password" aria-label="Dynamic password" value="DYNAMIC_VALUE_CANARY"></label><button id="dynamic-submit" type="submit">Register</button>';document.querySelector('#dynamic-root').append(f)},250);</script>
</body></html>`;

test('real unpacked extension: pairing, orchestrator Quick Protection, hover, navigation, privacy, handoff and QR Guardian', {
  skip: process.env.RUN_EXTENSION_E2E !== '1' ? 'Set RUN_EXTENSION_E2E=1 to run the headed unpacked-extension fixture.' : false,
  timeout: 240_000
}, async t => {
  const { chromium } = await import('playwright');
  const extensionDir = path.resolve(process.env.TRUST_LAYER_EXTENSION_DIR || 'extension');
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'trust-layer-extension-e2e-'));
  const qrDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trust-layer-qr-'));
  const apiToken = randomBytes(32).toString('base64url');
  const cases = new Map();

  // Instrumentation in front of the real backend app (no backend logic is replaced):
  // every /api/* request body and JSON response is recorded, and Quick Protection can be
  // made slow or unavailable for specific targets.
  const traffic = [];
  const faults = { down: false, delay: null };
  const inner = createApp({ apiToken, localDevelopmentAuth: true, cases, investigateCase: async () => {} });
  const outer = express();
  outer.use(express.json({ limit: '64kb' }));
  outer.use((req, res, next) => {
    if (!req.path.startsWith('/api/') || req.method === 'OPTIONS') return next();
    const entry = { at: Date.now(), method: req.method, path: req.path, url: req.originalUrl, origin: req.get('origin') || '', body: req.body && Object.keys(req.body).length ? JSON.stringify(req.body) : '', status: null, response: null };
    traffic.push(entry);
    const json = res.json.bind(res);
    res.json = payload => { entry.response = payload; return json(payload); };
    res.on('finish', () => { entry.status = res.statusCode; entry.finishedAt = Date.now(); });
    res.on('close', () => { entry.settled = true; if (!res.writableFinished) entry.clientAborted = true; });
    if (req.path === '/api/orchestrator/quick-protection') {
      if (faults.down) return res.status(503).json({ error: 'Fixture outage' });
      const target = String(req.body?.url || '');
      if (faults.delay && target.includes(faults.delay.match)) return setTimeout(next, faults.delay.ms);
    }
    return next();
  });
  outer.use(inner);
  const backend = outer.listen(0, '127.0.0.1');
  await new Promise(resolve => backend.once('listening', resolve));
  const backendBase = `http://127.0.0.1:${backend.address().port}`;

  const fixture = express();
  fixture.get('/', (_req, res) => res.type('html').send(MAIN_PAGE));
  fixture.get('/second', (_req, res) => res.type('html').send('<!doctype html><title>Second</title><h1>Second fixture page</h1>'));
  fixture.get('/slow-nav', (_req, res) => res.type('html').send('<!doctype html><title>Slow</title><h1>Slow assessment page</h1>'));
  fixture.get('/spa', (_req, res) => res.type('html').send('<!doctype html><title>SPA</title><h1>Single-page app</h1><div id="view">home</div>'));
  const fixtureServer = fixture.listen(0, '127.0.0.1');
  await new Promise(resolve => fixtureServer.once('listening', resolve));
  const fixtureOrigin = `http://127.0.0.1:${fixtureServer.address().port}`;

  // Backend process logs are part of the privacy surface.
  const logs = [];
  const original = { log: console.log, warn: console.warn, error: console.error };
  for (const level of ['log', 'warn', 'error']) console[level] = (...args) => { logs.push(args.map(String).join(' ')); original[level](...args); };

  const browserRequests = [];
  let context;
  const qp = () => traffic.filter(e => e.path === '/api/orchestrator/quick-protection');
  const qpFor = fragment => qp().filter(e => e.body.includes(fragment));
  // URL lookups only; a link hover also sends a passive action observation for the page origin.
  const qpUrlFor = fragment => qp().filter(e => e.body.includes(fragment) && !e.body.includes('passiveObservation'));
  const clearHover = async page => { await page.mouse.move(1200, 850); await page.waitForFunction(() => document.getElementById('trust-layer-hover-root')?.dataset.trustLayerVisible !== 'true', null, { timeout: 3000 }); };
  const quiet = async (ms = 600) => { let last = traffic.length; const end = Date.now() + 8000; while (Date.now() < end) { await new Promise(r => setTimeout(r, ms)); if (traffic.length === last) return; last = traffic.length; } };
  const hoverRoot = page => page.evaluate(() => { const r = document.getElementById('trust-layer-hover-root'); const part = n => r?.shadowRoot?.querySelector(`[data-part="${n}"]`)?.textContent || ''; return { visible: r?.dataset.trustLayerVisible, latency: Number(r?.dataset.trustLayerLocalLatencyMs), title: r?.shadowRoot?.querySelector('.title')?.textContent || part('title'), status: part('status'), body: part('body'), evidence: part('evidence') }; });

  try {
    context = await chromium.launchPersistentContext(profile, { headless: false, viewport: { width: 1280, height: 900 },
      args: [`--disable-extensions-except=${extensionDir}`, `--load-extension=${extensionDir}`, '--no-first-run'] });
    context.on('request', request => {
      if (request.url().startsWith(backendBase)) browserRequests.push({ url: request.url(), method: request.method(), body: request.postData() || '' });
    });
    let worker = context.serviceWorkers()[0];
    if (!worker) worker = await context.waitForEvent('serviceworker', { timeout: 15_000 });
    const extensionId = new URL(worker.url()).host;
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extensionId}/popup/popup.html`);
    const send = message => popup.evaluate(m => new Promise(resolve => chrome.runtime.sendMessage(m, resolve)), message);
    const tabIdFor = urlPrefix => popup.evaluate(prefix => new Promise(resolve => chrome.tabs.query({}, tabs => resolve(tabs.find(tab => tab.url?.startsWith(prefix))?.id ?? null))), urlPrefix);
    const tabAssessment = tabId => send({ type: 'TRUST_LAYER_GET_TAB_ASSESSMENT', tabId }).then(r => r?.data || null);
    const badge = tabId => popup.evaluate(id => chrome.action.getBadgeText({ tabId: id }), tabId);
    let firstCode;
    let page;

    await t.test('pairing: invalid code is rejected, a one-time code establishes a scoped grant and cannot be reused', async () => {
      // Hover cards are opt-in now; this fixture exercises them.
      await popup.evaluate(() => chrome.storage.local.set({ hoverCards: true }));
      await popup.locator('#console-url').fill(backendBase);
      await popup.locator('#save-console').click();
      await popup.locator('#pair-code').fill('not-a-real-pairing-code-000000000000000000');
      await popup.locator('#exchange-code').click();
      await popup.waitForFunction(() => document.querySelector('#connection-state')?.textContent === 'Not connected.');
      assert.match(await popup.locator('#message').innerText(), /Pairing code expired or invalid/);
      assert.equal((await popup.evaluate(() => chrome.storage.local.get({ extensionToken: '' }))).extensionToken, '', 'a rejected code stores no grant');

      const consolePage = await context.newPage();
      await consolePage.goto(`${backendBase}/investigation.html?trustLayerPairExtension=${extensionId}`);
      await consolePage.getByRole('button', { name: 'Create one-time pairing code' }).click();
      await consolePage.locator('[role="dialog"] pre').filter({ hasText: 'Expires in' }).waitFor();
      firstCode = (await consolePage.locator('[role="dialog"] pre').innerText()).split('\n')[0];
      assert.match(firstCode, /^[A-Za-z0-9_-]{43}$/);
      await consolePage.close();
      await popup.locator('#pair-code').fill(firstCode);
      await popup.locator('#exchange-code').click();
      await popup.waitForFunction(() => document.querySelector('#connection-state')?.textContent.includes('Connected with a scoped'), null, { timeout: 10_000 });
      const stored = await popup.evaluate(() => chrome.storage.local.get({ extensionToken: '', tokenExpiresAt: 0 }));
      assert.match(stored.extensionToken, /^[A-Za-z0-9_-]{43}$/);
      assert.ok(stored.tokenExpiresAt > Date.now(), 'the grant carries an expiry');
      const exchange = traffic.find(e => e.path === '/api/extension/exchange' && e.status === 200);
      assert.deepEqual(exchange.response.scope, ['url:intelligence', 'action:intelligence', 'case:create-url-only', 'case:read-own'], 'the grant is scoped');
      assert.equal(exchange.origin, `chrome-extension://${extensionId}`);

      const reuse = await popup.evaluate(async ({ base, code }) => { const r = await fetch(`${base}/api/extension/exchange`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) }); return r.status; }, { base: backendBase, code: firstCode });
      assert.equal(reuse, 401, 'a pairing code is single-use');
      // The scoped grant cannot reach operator routes.
      const operatorRoute = await popup.evaluate(async ({ base, token }) => (await fetch(`${base}/api/cases`, { headers: { Authorization: `Bearer ${token}` } })).status, { base: backendBase, token: stored.extensionToken });
      assert.equal(operatorRoute, 403, 'the extension grant is rejected outside its scope');
    });

    await t.test('navigation: Quick Protection through the orchestrator sets the tab protection state and badge', async () => {
      page = await context.newPage();
      await page.goto(fixtureOrigin);
      await waitFor(() => qpFor(`${fixtureOrigin}/`).some(e => e.status === 200), 'navigation Quick Protection for the fixture page');
      const tabId = await tabIdFor(fixtureOrigin);
      const navRequest = qpFor(`${fixtureOrigin}/`).find(e => e.status === 200 && !e.body.includes('passiveObservation'));
      assert.ok(navRequest, 'the navigation assessment is a plain URL Quick Protection request');
      assert.equal(navRequest.response.profile, 'QUICK_PROTECTION');
      const expectedState = navRequest.response.assessment.state;
      assert.ok(['LOW_CONCERN', 'CAUTION', 'HIGH_RISK', 'INSUFFICIENT_INFORMATION'].includes(expectedState));
      await waitFor(async () => (await tabAssessment(tabId))?.source === 'BACKEND', 'tab assessment from the backend');
      const assessment = await tabAssessment(tabId);
      assert.equal(assessment.status, expectedState, 'the tab state is the orchestrator decision, not a local guess');
      assert.equal(assessment.url, `${fixtureOrigin}/`);
      const expectedBadge = { LOW_CONCERN: '', CAUTION: 'WARN', HIGH_RISK: 'RISK', INSUFFICIENT_INFORMATION: '' }[expectedState];   // no verdict is neutral: nothing on the icon, never '?'
      assert.equal(await badge(tabId), expectedBadge);
      assert.notEqual(assessment.status, 'SAFE', 'no SAFE state exists');

      await page.goto(`${fixtureOrigin}/second`);
      await waitFor(async () => (await tabAssessment(tabId))?.url === `${fixtureOrigin}/second` && (await tabAssessment(tabId))?.source === 'BACKEND', 'assessment for the second page');
      const second = qpFor(`${fixtureOrigin}/second`).find(e => e.status === 200);
      assert.equal((await tabAssessment(tabId)).status, second.response.assessment.state);
    });

    await t.test('stale-response protection: a slow assessment of a page already left never overwrites the current page', async () => {
      const tabId = await tabIdFor(fixtureOrigin);
      faults.delay = { match: '/slow-nav', ms: 2500 };
      await page.goto(`${fixtureOrigin}/slow-nav`);
      await waitFor(() => qpFor('/slow-nav').length > 0, 'slow navigation request issued');
      await page.goto(`${fixtureOrigin}/second?view=current`);
      await waitFor(async () => (await tabAssessment(tabId))?.url === `${fixtureOrigin}/second?view=current` && (await tabAssessment(tabId))?.source === 'BACKEND', 'assessment for the current page');
      await waitFor(() => qpFor('/slow-nav').some(e => e.settled), 'superseded slow request settled (aborted or answered)', 8000);
      t.diagnostic(`Superseded /slow-nav request: ${qpFor('/slow-nav').map(e => (e.clientAborted ? 'aborted by the extension' : `answered ${e.status}`)).join(', ')}`);
      await new Promise(resolve => setTimeout(resolve, 200));
      assert.equal((await tabAssessment(tabId)).url, `${fixtureOrigin}/second?view=current`, 'the stale /slow-nav result was discarded');
      faults.delay = null;
    });

    await t.test('SPA navigation: history changes are reassessed and their secrets stripped before transmission', async () => {
      await page.goto(`${fixtureOrigin}/spa`);
      const tabId = await tabIdFor(fixtureOrigin);
      await waitFor(async () => (await tabAssessment(tabId))?.url === `${fixtureOrigin}/spa`, 'SPA initial assessment');
      await page.evaluate(() => { history.pushState({}, '', '/spa/account?token=SPA_TOKEN_CANARY&tab=profile#SPA_FRAGMENT_CANARY'); document.getElementById('view').textContent = 'account'; });
      // startTabNavigation records a LOCAL_EARLY state immediately; wait for the backend result.
      await waitFor(async () => { const a = await tabAssessment(tabId); return a?.url === `${fixtureOrigin}/spa/account?tab=profile` && a?.source === 'BACKEND' && qpFor('/spa/account').length > 0; }, 'SPA route reassessed by the backend with sanitized URL');
      const spaRequest = qpFor('/spa/account').at(-1);
      assert.ok(spaRequest, 'a pushState route change triggers a new Quick Protection request');
      assert.equal(JSON.parse(spaRequest.body).url, `${fixtureOrigin}/spa/account?tab=profile`, 'sensitive query parameters and the fragment are removed; benign parameters are kept');
    });

    await t.test('hover: local popup is immediate, link analysis uses the orchestrator, results are cached and de-duplicated', async () => {
      await page.goto(fixtureOrigin);
      await page.locator('#link').hover();
      await page.waitForFunction(() => document.getElementById('trust-layer-hover-root')?.dataset.trustLayerVisible === 'true', null, { timeout: 10_000 });
      const immediate = await hoverRoot(page);
      assert.ok(Number.isFinite(immediate.latency) && immediate.latency < 100, `local popup rendered in ${immediate.latency}ms`);
      t.diagnostic(`Measured local hover-to-popup render: ${immediate.latency} ms`);
      await waitFor(() => qpUrlFor('secure-login.example.invalid').some(e => e.status === 200), 'link Quick Protection');
      const linkRequest = qpUrlFor('secure-login.example.invalid').find(e => e.status === 200);
      assert.equal(JSON.parse(linkRequest.body).url, 'https://secure-login.example.invalid/auth?campaign=fixture', 'link URL is sanitized before leaving the browser');
      await page.waitForFunction(() => /SERVER ANALYSIS ·/.test(document.getElementById('trust-layer-hover-root')?.shadowRoot?.querySelector('[data-part="status"]')?.textContent || ''), null, { timeout: 5000 });

      const analysis = await send({ type: 'TRUST_LAYER_ANALYZE_URL', url: 'https://secure-login.example.invalid/auth?campaign=fixture&token=fixture-secret' });
      assert.equal(analysis.ok, true);
      assert.equal(analysis.analysis.status, 'COMPLETED');
      assert.equal(analysis.analysis.cache, 'EXTENSION', 'a repeat analysis of the same sanitized destination is served from the extension cache');
      const orchestrated = linkRequest.response;
      assert.equal(orchestrated.urlAssessment.ml.modelName, 'trustlayer-url-model', 'the production URL model produced the server analysis');
      assert.equal(analysis.analysis.model.prediction, orchestrated.urlAssessment.ml.prediction, 'model prediction is carried from the orchestrator response');
      assert.equal(analysis.analysis.model.abstained, orchestrated.urlAssessment.ml.abstain === true);
      assert.equal(analysis.analysis.rules.classification, orchestrated.urlAssessment.rules.classification, 'rule classification is preserved');
      assert.equal(analysis.analysis.assessment.state, orchestrated.assessment.state);

      const before = qpUrlFor('secure-login.example.invalid').length;
      await page.mouse.move(5, 5);
      await page.locator('#link').hover();
      await page.waitForTimeout(250);
      assert.equal(qpUrlFor('secure-login.example.invalid').length, before, 'a second hover does not reach the backend (cache)');

      const unique = 'https://dedupe.example.invalid/one';
      const responses = await Promise.all([1, 2, 3].map(() => send({ type: 'TRUST_LAYER_ANALYZE_URL', url: unique })));
      assert.ok(responses.every(r => r.ok === true));
      assert.equal(qpUrlFor('dedupe.example.invalid').length, 1, 'concurrent analyses of one destination share one backend request');
      assert.ok(RETIRED_ENDPOINTS.every(p => !traffic.some(e => e.path === p)), 'retired extension intelligence endpoints are never used');
    });

    await t.test('slow responses: the popup shows a pending local state first, then the server result', async () => {
      faults.delay = { match: 'slow.example.invalid', ms: 1500 };
      await page.mouse.move(1200, 850); await page.waitForTimeout(320);
      await page.locator('#slow-link').hover();
      await page.waitForFunction(() => document.getElementById('trust-layer-hover-root')?.dataset.trustLayerVisible === 'true');
      assert.match((await hoverRoot(page)).status, /ANALYSIS PENDING · LOCAL ONLY|LOCAL ONLY/, 'nothing is presented as a server verdict before the server answers');
      await page.waitForFunction(() => /SERVER ANALYSIS ·/.test(document.getElementById('trust-layer-hover-root')?.shadowRoot?.querySelector('[data-part="status"]')?.textContent || ''), null, { timeout: 6000 })
        .catch(async error => { throw new Error(`${error.message}; slow-link requests: ${JSON.stringify(qpUrlFor('slow.example.invalid').map(e => ({ status: e.status, aborted: e.clientAborted === true })))}; card=${JSON.stringify(await hoverRoot(page))}`); })
        .finally(() => { faults.delay = null; });
    });

    await t.test('backend unavailable: explicitly local-only, no fabricated verdict, back-off, then recovery', async () => {
      await quiet();
      faults.down = true;
      try {
      const unavailable = await send({ type: 'TRUST_LAYER_ANALYZE_URL', url: 'https://offline.example.invalid/unique-destination' });
      assert.equal(unavailable.ok, false);
      assert.equal(unavailable.unavailable, true, 'an unavailable backend stays unavailable instead of becoming safe');
      assert.notEqual(unavailable.localAnalysis?.status, 'LOW_CONCERN', 'degraded local analysis never reports low concern');
      // The extension's own back-off window, read from the real service worker.
      const [[, backoff] = []] = await worker.evaluate(() => [...globalThis.__trustLayerSW.backendRetryState.entries()]);
      assert.ok(backoff?.retryAfter > Date.now(), 'the first outage response opened a back-off window');
      const atOutage = qp().length;
      const probe = await send({ type: 'TRUST_LAYER_ANALYZE_ACTION', observation: { kind: 'button', label: 'Probe', accessibleName: 'Probe', elementType: 'button:button', enabled: true, pageOrigin: fixtureOrigin, context: '' } });
      assert.equal(probe.unavailable, true, 'action analysis is also held back during the back-off');
      await page.mouse.move(1200, 850); await page.waitForTimeout(320);
      await page.locator('#offline-link').hover();
      await page.waitForFunction(() => (document.getElementById('trust-layer-hover-root')?.shadowRoot?.querySelector('[data-part="status"]')?.textContent || '').includes('SERVER UNAVAILABLE'), null, { timeout: 5000 });
      const offlineView = await hoverRoot(page);
      assert.match(offlineView.status, /SERVER UNAVAILABLE · LOCAL ONLY/);
      assert.match(offlineView.body, /offline\.example\.invalid|Destination reputation not yet verified/);
      // The offline view may show the extension's bundled local model output, labelled as such.
      // It must make no verdict, state that verification is unavailable, and any probability it
      // shows must be exactly the bundled V1 model's output for this URL (not an invented score). The offline copy is
      // still V1; the server's model is newer.
      assert.doesNotMatch(offlineView.body, /SAFE-looking|LOW_CONCERN|is safe|verified safe|PHISHING|risk score/, 'offline local view makes no verdict and shows no score');
      assert.match(offlineView.body, /cannot be verified|not yet verified|unavailable/i, 'the view states that server verification is unavailable');
      const shown = /Local URL model phishing probability: (\d+(?:\.\d)?)%/.exec(offlineView.body);
      if (shown) {
        const core = MLInferenceEngine.predict('https://offline.example.invalid/private-path', { model: 'v1' });
        assert.equal(shown[1], (core.probabilityPhishing * 100).toFixed(1), 'the shown local probability equals the bundled V1 model output (not an invented score)');
      }
      assert.doesNotMatch(offlineView.body.replace(/Local URL model phishing probability: \d+(?:\.\d)?%\./, ''), /\d+(?:\.\d+)?%/, 'no unattributed percentage is shown');
      await page.locator('#recents').hover();
      const recents = await hoverRoot(page);
      assert.match(recents.body, /Purpose not established/);
      assert.doesNotMatch(`${recents.body} ${recents.evidence}`, /drag items|upload your documents/i, 'unrelated nearby copy is excluded');
      // Requests after retryAfter are legitimate retries; none may arrive inside the window.
      const leaked = qp().slice(atOutage).filter(e => e.at < backoff.retryAfter).map(e => ({ kind: e.body.includes('passiveObservation') ? 'action' : 'url', status: e.status, msBeforeRetryAfter: backoff.retryAfter - e.at }));
      assert.deepEqual(leaked, [], `the back-off prevents backend requests inside its retry window; leaked: ${JSON.stringify(leaked)}`);

      } finally { faults.down = false; }
      assert.equal((await send({ type: 'TRUST_LAYER_CLEAR_BACKOFF' })).ok, true);
      await page.mouse.move(1200, 850); await page.waitForTimeout(320);
      await page.locator('#recovery-link').hover();
      await page.waitForFunction(() => /SERVER ANALYSIS ·/.test(document.getElementById('trust-layer-hover-root')?.shadowRoot?.querySelector('[data-part="status"]')?.textContent || ''), null, { timeout: 6000 });
      assert.ok(qpUrlFor('recovered.example.invalid').some(e => e.status === 200), 'requests resume after recovery');
    });

    await t.test('controls and fields: action classification via the orchestrator, no activation, no URL lookups', async () => {
      const urlLookups = () => qp().filter(e => !e.body.includes('passiveObservation')).length;
      const linkLookupsBefore = urlLookups();
      const casesBefore = traffic.filter(e => e.path === '/api/extension/cases').length;
      await clearHover(page);
      await page.locator('#submit').hover(); await page.waitForFunction(() => window.lastHovered === 'submit');
      await page.locator('#password').hover(); await page.waitForFunction(() => window.lastHovered === 'password');
      await page.locator('#otp').hover(); await page.waitForFunction(() => window.lastHovered === 'otp');
      assert.equal(await page.locator('#password').inputValue(), 'FORM_VALUE_CANARY', 'the fixture really holds the sensitive values');
      const hoverAndRead = async (selector, expectedAction) => {
        const before = qp().length;
        await page.mouse.move(1200, 850); await page.waitForTimeout(300);
        await page.locator(selector).hover();
        await waitFor(() => qp().slice(before).some(e => e.body.includes('passiveObservation') && e.status === 200), `action Quick Protection for ${selector}`)
          .catch(error => { throw new Error(`${error.message}; Quick Protection statuses since hover: ${JSON.stringify(qp().slice(before).map(e => e.status))}; all statuses: ${JSON.stringify(qp().map(e => e.status))}`); });
        const request = qp().slice(before).find(e => e.body.includes('passiveObservation') && e.status === 200);
        const body = JSON.parse(request.body);
        assert.equal(body.url, fixtureOrigin, 'passive action analysis sends only the page origin, never the page or target path');
        const taskPage = request.response.taskResults?.task_page?.output || request.response.taskResults?.task_page;
        assert.ok(taskPage?.requestedActions?.some(item => item.classification === expectedAction), `Page Understanding should derive ${expectedAction} for ${selector}; got ${JSON.stringify(taskPage?.requestedActions)}`);
        if (expectedAction === 'UNKNOWN') {
          // The card never presents UNKNOWN as evidence; it states that the purpose is not established
          // and must not claim any specific action for the control.
          await page.waitForFunction(() => /Purpose not established/.test(document.getElementById('trust-layer-hover-root')?.shadowRoot?.querySelector('[data-part="body"]')?.textContent || ''), null, { timeout: 3000 })
            .catch(async error => { throw new Error(`${error.message}; current=${JSON.stringify(await hoverRoot(page))}`); });
          const view = await hoverRoot(page);
          assert.doesNotMatch(`${view.status} ${view.evidence}`, /REGISTER|MAKE[_ ]PAYMENT|SIGN[_ ]IN|DOWNLOAD[_ ]FILE|ENTER[_ ]OTP|VERIFY[_ ]IDENTITY|SEARCH/, `no specific action is claimed for ${selector}`);
        } else {
          await page.waitForFunction(action => { const root = document.getElementById('trust-layer-hover-root'); return root?.dataset.trustLayerVisible === 'true' && (root.shadowRoot?.querySelector('[data-part="evidence"]')?.textContent || '').includes(action); }, expectedAction, { timeout: 3000 })
            .catch(async error => { throw new Error(`${error.message}; current=${JSON.stringify(await hoverRoot(page))}`); });
        }
        return request;
      };
      await hoverAndRead('#register-button', 'REGISTER');
      await hoverAndRead('#pay', 'MAKE_PAYMENT');
      await hoverAndRead('#unknown', 'UNKNOWN');
      await page.mouse.move(1200, 850); await page.waitForTimeout(300);
      await page.locator('#unlabelled').hover();
      await page.waitForFunction(() => document.getElementById('trust-layer-hover-root')?.shadowRoot?.querySelector('.title')?.textContent === 'Unlabelled control');
      assert.match((await hoverRoot(page)).body, /Purpose not established/);
      await hoverAndRead('#js-action', 'UNKNOWN');
      await hoverAndRead('#attribute-action', 'UNKNOWN');
      const beforeAttribute = qp().length;
      await page.locator('#attribute-action').evaluate(el => el.setAttribute('aria-label', 'Search'));
      await waitFor(() => qp().slice(beforeAttribute).some(e => e.body.includes('"Search"') && e.status === 200), 'attribute change re-analysed');
      const searchReq = qp().slice(beforeAttribute).find(e => e.body.includes('"Search"') && e.status === 200);
      assert.ok((searchReq.response.taskResults?.task_page?.output || searchReq.response.taskResults?.task_page)?.requestedActions?.some(item => item.classification === 'SEARCH'), 'attribute changes under the stationary pointer refresh action intelligence');
      assert.equal(urlLookups(), linkLookupsBefore, 'control and field hovers never start URL lookups or investigations');
      // Links do start a URL lookup; that is expected for the two link hovers below.
      await hoverAndRead('#svg-link rect', 'NAVIGATE');
      await hoverAndRead('#download-link', 'DOWNLOAD_FILE');
      await hoverAndRead('#dynamic-submit', 'REGISTER');
      await hoverAndRead('x-fixture >>> #shadow-button', 'UNKNOWN');
      await hoverAndRead('#nested-label', 'UNKNOWN');
      assert.equal(traffic.filter(e => e.path === '/api/extension/cases').length, casesBefore, 'hovering never creates an investigation');
      assert.deepEqual(await page.evaluate(() => [window.fixtureClicks, window.fixtureSubmits]), [0, 0], 'hover inspection never activates controls or submits forms');
    });

    await t.test('dynamic DOM: an injected external credential form triggers a structural reassessment without values', async () => {
      const mutation = qp().find(e => e.body.includes('Dynamic form injected') && e.status === 200);
      assert.ok(mutation, 'the injected credential form was reported through Quick Protection');
      const observation = JSON.parse(mutation.body).passiveObservation;
      assert.equal(observation.form.actionOrigin, 'https://dynamic-collector.example.invalid');
      assert.ok(observation.form.fields.some(field => field.type === 'password'));
      assert.equal(mutation.body.includes('DYNAMIC_VALUE_CANARY'), false);
    });

    await t.test('handoff: investigation opens a bound Console case with projected evidence; invalid handoffs are rejected', async () => {
      await page.goto(fixtureOrigin);
      const tabId = await tabIdFor(fixtureOrigin);
      await waitFor(async () => (await tabAssessment(tabId))?.source === 'BACKEND' && (await tabAssessment(tabId))?.url === `${fixtureOrigin}/`, 'fresh tab assessment for the handoff');
      const newConsole = context.waitForEvent('page');
      const opened = await send({ type: 'TRUST_LAYER_OPEN_INVESTIGATION', url: `${fixtureOrigin}/?token=fixture-secret#frag-FRAGMENT_CANARY`, tabId,
        sourceObservation: { kind: 'field', elementType: 'input:password', enabled: true, accessibleName: 'Password', label: '', pageOrigin: fixtureOrigin, context: 'Account sign in',
          form: { method: 'POST', actionConfigured: true, actionOrigin: 'https://identity.example', fields: [{ type: 'password', label: 'Password', required: true, disabled: false }] } } });
      assert.equal(opened.ok, true, JSON.stringify(opened));
      const casePage = await newConsole;
      await casePage.waitForFunction(id => window.activeCase?.id === id, opened.caseId, { timeout: 15_000 });
      assert.equal(casePage.url().includes('trustLayerCaseAccess'), false, 'the one-time case credential is removed from the Console URL fragment');
      const createRequest = traffic.find(e => e.path === '/api/extension/cases' && e.status === 201);
      const sent = JSON.parse(createRequest.body);
      assert.equal(sent.url, `${fixtureOrigin}/`, 'the handoff target is sanitized before transmission');
      assert.equal(sent.quickProtectionHandoff?.version, 1, 'a fresh backend tab assessment travels with the handoff');
      const schema = cases.get(opened.caseId)?.schema;
      assert.equal(schema.inspectionMode, 'URL_ONLY', 'the extension can only create URL-only cases');
      assert.equal(schema.target, `${fixtureOrigin}/`);
      assert.equal(schema.extensionSourceObservation.form.fields[0].type, 'password');
      assert.ok(sent.quickProtectionHandoff.reusableEvidence.length > 0, 'the handoff carries the compact Quick Protection evidence');
      await waitFor(() => (cases.get(opened.caseId)?.schema?.evidence || []).some(ev => ev.handoffSource === 'quick_protection_handoff'), 'handoff evidence imported into the case', 30_000);
      const imported = cases.get(opened.caseId).schema.evidence.filter(ev => ev.handoffSource === 'quick_protection_handoff');
      for (const ev of imported) {
        assert.equal(ev.caseId, opened.caseId, 'imported evidence is re-bound to the new case');
        assert.ok(['OBSERVED', 'INFERRED', 'PREDICTED', 'UNKNOWN', 'DIRECTLY_OBSERVED', 'CORRELATED'].includes(ev.epistemicTier), 'imported evidence keeps an epistemic classification');
      }
      const adopt = traffic.find(e => e.path === `/api/extension/cases/${opened.caseId}/adopt`);
      assert.equal(adopt?.status, 204, 'the Console adopted the case credential into an HttpOnly cookie');
      const wrongCredential = await casePage.evaluate(async id => (await fetch(`/api/extension/cases/${id}/adopt`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ caseAccessToken: 'wrong-token-wrong-token-wrong-token-wrong00' }) })).status, opened.caseId);
      assert.equal(wrongCredential, 404, 'a wrong case credential from the Console origin is rejected');

      // Reuse applies only while the first case is still active; a finished case is never reopened.
      const firstFinished = Boolean(cases.get(opened.caseId)?.schema?.completedAt);
      const reopened = await send({ type: 'TRUST_LAYER_OPEN_INVESTIGATION', url: `${fixtureOrigin}/`, tabId });
      assert.equal(reopened.ok, true);
      if (firstFinished) {
        assert.notEqual(reopened.caseId, opened.caseId, 'a completed case is not reused');
        assert.equal(reopened.reused, false);
      } else {
        assert.equal(reopened.caseId, opened.caseId, 'repeat handoff reuses the active case');
        assert.equal(reopened.reused, true);
      }
      await context.pages().filter(p => p.url().includes('/investigation.html') && p !== casePage).reduce((chain, p) => chain.then(() => p.close()), Promise.resolve());

      const token = (await popup.evaluate(() => chrome.storage.local.get({ extensionToken: '' }))).extensionToken;
      const badAdopt = await popup.evaluate(async ({ base, id }) => (await fetch(`${base}/api/extension/cases/${id}/adopt`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ caseAccessToken: 'wrong-token-wrong-token-wrong-token-wrong00' }) })).status, { base: backendBase, id: opened.caseId });
      assert.equal(badAdopt, 403, 'adoption from a non-Console origin with a wrong credential is refused');
      const stale = await popup.evaluate(async ({ base, token }) => { const r = await fetch(`${base}/api/extension/cases`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ url: 'https://stale-handoff.example.invalid/', quickProtectionHandoff: { version: 1, targetUrl: 'https://different-target.example.invalid/', generatedAt: Date.now() - 10 * 60_000,
          reusableEvidence: [{ id: 'X', title: 'Injected stale evidence', detail: 'must not be imported' }] } }) }); return { status: r.status, body: await r.json() }; }, { base: backendBase, token });
      assert.equal(stale.status, 201);
      await new Promise(resolve => setTimeout(resolve, 300));
      const staleSchema = cases.get(stale.body.caseId)?.schema;
      assert.equal(JSON.stringify(staleSchema?.evidence || []).includes('Injected stale evidence'), false, 'stale or mismatched handoff evidence is never imported');
      const noCredentialRead = await popup.evaluate(async ({ base, id, token }) => (await fetch(`${base}/api/cases/${id}`, { headers: { Authorization: `Bearer ${token}` } })).status, { base: backendBase, id: opened.caseId, token });
      assert.ok([403, 404].includes(noCredentialRead), 'the extension grant cannot read Console cases');
      for (const created of [opened.caseId, stale.body.caseId]) {
        const text = JSON.stringify(cases.get(created)?.schema || {});
        for (const canary of CANARIES) assert.equal(text.includes(canary), false, `${canary} must not appear in case data`);
      }
      assert.deepEqual(await page.evaluate(() => [window.fixtureClicks, window.fixtureSubmits]), [0, 0]);
      await casePage.close();
    });

    await t.test('QR Guardian (extension popup): a non-QR image is reported locally with no backend request', async () => {
      const file = path.join(qrDir, 'not-a-qr.png');
      fs.writeFileSync(file, solidPng());
      for (const p of context.pages()) if (p !== popup) await p.close();
      await quiet();
      const before = traffic.length;
      await popup.locator('#qr-file-input').setInputFiles(file);
      await popup.waitForFunction(() => /No valid QR code payload detected/.test(document.querySelector('#qr-report-container')?.textContent || ''), null, { timeout: 8000 });
      await new Promise(resolve => setTimeout(resolve, 500));
      assert.deepEqual(traffic.slice(before).map(e => `${e.method} ${e.path}`), [], 'QR decoding is local; no backend call is made for an image without a QR code');
      assert.equal(await popup.locator('#qr-report-container button').count(), 0, 'no investigation action is offered without a decoded URL');
    });

    await t.test('privacy: no sensitive fixture value crosses the extension boundary, appears in logs, or reaches case data', async () => {
      const endpoints = [...new Set(traffic.map(e => e.path.replace(/TL-[A-Z0-9-]+/, ':id')))].sort();
      const histogram = qp().reduce((acc, e) => { acc[e.status ?? (e.clientAborted ? 'aborted' : 'pending')] = (acc[String(e.status ?? (e.clientAborted ? 'aborted' : 'pending'))] || 0) + 1; return acc; }, {});
      t.diagnostic(`Quick Protection response statuses: ${JSON.stringify(histogram)}`);
      t.diagnostic(`Endpoints observed: ${JSON.stringify(endpoints)}; backend requests recorded: ${traffic.length}; browser-side requests: ${browserRequests.length}`);
      assert.ok(endpoints.includes('/api/orchestrator/quick-protection') && endpoints.includes('/api/extension/cases') && endpoints.includes('/api/extension/exchange'));
      for (const retired of RETIRED_ENDPOINTS) assert.equal(endpoints.includes(retired), false, `${retired} is retired and never used`);
      const surfaces = [
        ['backend request bodies', traffic.map(e => e.body).join('\n')],
        ['backend request URLs', traffic.map(e => e.url).join('\n')],
        ['browser-side request bodies and URLs', browserRequests.map(r => `${r.url} ${r.body}`).join('\n')],
        ['backend logs', logs.join('\n')],
        ['quick-protection responses', JSON.stringify(qp().map(e => e.response))]
      ];
      for (const [surface, text] of surfaces) for (const canary of CANARIES) assert.equal(text.includes(canary), false, `${canary} must not appear in ${surface}`);
    });
  } finally {
    for (const level of ['log', 'warn', 'error']) console[level] = original[level];
    await context?.close().catch(() => {});
    backend.closeAllConnections(); fixtureServer.closeAllConnections();
    await Promise.all([new Promise(resolve => backend.close(resolve)), new Promise(resolve => fixtureServer.close(resolve))]);
    fs.rmSync(profile, { recursive: true, force: true });
    fs.rmSync(qrDir, { recursive: true, force: true });
  }
});
