// Side panel: manifest, shared design, wording, quiet protection, shortcut handling and the two panel routes.
// No browser: the service worker runs against a stand-in chrome API; the routes run in the real backend app.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { createApp } from '../backend/server.js';
import { buildTheme } from '../scripts/build_extension_theme.mjs';
import { findings, offlineFindings, offlineView, plainText, quickView, offlineNote } from '../extension/shared/panel_view.js';
import { panelStatus } from '../core/investigator/panel_status.js';

const read = file => fs.readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
const manifest = JSON.parse(read('extension/manifest.json'));

test('manifest: side panel, shortcut and toolbar icon; no popup, no always-on content script, no notifications', () => {
  assert.equal(manifest.side_panel.default_path, 'sidepanel/sidepanel.html');
  assert.equal(manifest.commands['toggle-side-panel'].suggested_key.default, 'Ctrl+Shift+Y');
  assert.ok(Number(manifest.minimum_chrome_version) >= 116, 'sidePanel.open needs Chrome 116');
  assert.equal(manifest.action.default_popup, undefined);
  assert.equal(manifest.content_scripts, undefined);
  assert.deepEqual(manifest.permissions.sort(), ['activeTab', 'scripting', 'sidePanel', 'storage', 'webNavigation']);
});

test('the panel uses the website\'s own styles, background script and logo', () => {
  assert.equal(read('extension/sidepanel/site.css').replace(/\r\n/g, '\n'), buildTheme(read('index.html')), 'run node scripts/build_extension_theme.mjs');
  for (const name of ['matrix-rain.js', 'matrix-rain.css']) assert.equal(read(`extension/vendor/${name}`), read(`vendor/${name}`), name);
  const html = read('extension/sidepanel/sidepanel.html');
  assert.match(html, /class="brand-icon" aria-hidden="true">🛡️</);
  assert.match(html, /<h2>TRUST LAYER<\/h2>/);
  assert.doesNotMatch(read('extension/sidepanel/sidepanel.css'), /@font-face|font-family|Roboto|Arial/, 'the panel adds no typeface of its own');
});

const entry = (status, extra = {}) => ({ url: 'https://a.example/', status, source: 'BACKEND', updatedAt: Date.now(), evidence: [], assessment: {}, ...extra });

test('wording: no percentages or scores, no safety claim, and an honest state when URL analysis did not run', () => {
  assert.equal(plainText('Signals detected by rules (Score: 96) and ML prediction (100.0%).'), 'Signals detected by rules and ML prediction.');
  assert.doesNotMatch(plainText('Production URL model indicated 99.2% phishing probability.'), /\d/);
  assert.doesNotMatch(plainText('Prediction: PHISHING, P(Phishing): 100.0%, Calibrated: false'), /%|100/);
  assert.equal(plainText('URL classification model flagged risk (45.1% P(Phishing)).'), 'The URL model (uncalibrated) flagged this URL as a risk.');
  assert.equal(plainText('URL rules evaluated suspicious score: 33.'), 'The URL rules marked this URL as suspicious.');
  const low = quickView(entry('LOW_CONCERN', { assessment: { headline: 'Safe site', summary: 'Safe' } }));
  assert.match(low.headline, /No major indicators detected/);
  assert.equal(low.label, 'No major indicators detected');
  assert.equal(quickView(entry('CAUTION', { assessment: { urlAssessment: { riskCategory: 'SUSPICIOUS' } } })).label, 'Suspicious');
  assert.match(low.summary, /not proof the site is safe/);
  for (const source of ['LOCAL_DEGRADED', 'LOCAL_NOT_PAIRED']) {
    // Nothing was worked out on this device either: the panel says so, and why, instead of a bare "No verdict".
    const view = quickView(entry('CAUTION', { source, assessment: { unavailableReason: 'The URL model could not score this address.' } }));
    assert.equal(view.headline, 'No assessment could be made for this address.');
    assert.match(view.summary, /could not score/);
    assert.equal(view.modeA, false);
    assert.deepEqual(findings(entry('CAUTION', { source, evidence: [{ title: 't', detail: 'd' }] })), []);
  }
  assert.match(quickView(null, { protectionOn: false }).headline, /Protection is off/);
  assert.equal(quickView(entry('HIGH_RISK'), { safeUrl: 'https://other.example/' }).label, 'Not checked yet', 'another page\'s result is never shown');
  const list = findings(entry('HIGH_RISK', { evidence: [{ id: 'E-002', type: 'MODEL', title: 'URL model', detail: 'P(Phishing): 99.9%', epistemicTier: 'DIRECTLY_OBSERVED' }] }));
  assert.deepEqual([list[0].basis, list[0].ref], ['Model prediction', 'E-002']);
});

// ── service worker ───────────────────────────────────────────────────────────
function worker({ enabled = true, fetchImpl } = {}) {
  const local = { enabled, consoleUrl: 'http://127.0.0.1:3000', extensionToken: 'test-token', tokenExpiresAt: Date.now() + 60_000 };
  const session = {};
  const calls = { fetch: [], opened: [], tabs: [], scripts: [] };
  const listeners = {};
  const on = name => ({ addListener: fn => { listeners[name] = fn; } });
  let registered = [];
  const chrome = {
    runtime: { id: 'a'.repeat(32), getURL: p => `chrome-extension://${'a'.repeat(32)}/${p}`, onMessage: on('message'), onConnect: on('connect'), onInstalled: on('installed'), onStartup: on('startup') },
    storage: { local: { get: async d => ({ ...d, ...local }), set: async p => { Object.assign(local, p); } }, session: { get: async d => ({ ...d, ...session }), set: async p => { Object.assign(session, p); } }, onChanged: on('storage') },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    webNavigation: { onCommitted: on('committed'), onHistoryStateUpdated: on('history') },
    tabs: { onRemoved: on('removed'), create: async o => { calls.tabs.push(o); return o; }, query: async () => [], sendMessage: async () => {} },
    sidePanel: { setPanelBehavior: async b => { calls.behaviour = b; }, open: async o => { calls.opened.push(o); } },
    commands: { onCommand: on('command') },
    scripting: { getRegisteredContentScripts: async () => registered, registerContentScripts: async s => { registered = s; calls.scripts.push('register'); }, unregisterContentScripts: async () => { registered = []; calls.scripts.push('unregister'); } }
  };
  const sandbox = { chrome, URL, URLSearchParams, TextDecoder, AbortController, setTimeout, clearTimeout, console, fetch: async (url, init) => { calls.fetch.push({ url: String(url), body: init?.body }); return fetchImpl(String(url), init); } };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  for (const file of ['extension/shared/url_intelligence_v2.js', 'extension/shared/analysis.js', 'extension/background/service_worker.js']) vm.runInContext(read(file), sandbox);
  const message = (body, sender = {}) => new Promise(resolve => { listeners.message(body, { id: 'a'.repeat(32), ...sender }, resolve); });
  return { local, session, calls, listeners, message, sw: sandbox.__trustLayerSW };
}
const reply = (status, json) => new Response(JSON.stringify(json), { status });
const settle = () => new Promise(resolve => setTimeout(resolve, 60));

test('protection off: navigating and asking for the tab state send nothing; an explicit check still can', async () => {
  const w = worker({ enabled: false, fetchImpl: async () => reply(503, { error: 'down' }) });
  await w.listeners.committed({ frameId: 0, tabId: 1, url: 'https://a.example/' });
  await w.listeners.history({ frameId: 0, tabId: 1, url: 'https://a.example/x' });
  await w.message({ type: 'TRUST_LAYER_GET_TAB_ASSESSMENT', tabId: 1, url: 'https://a.example/', refresh: true });
  await settle();
  assert.equal(w.calls.fetch.length, 0);
  await w.message({ type: 'TRUST_LAYER_RETRY_TAB_ASSESSMENT', tabId: 1, url: 'https://a.example/' });
  await settle();
  assert.equal(w.calls.fetch.length, 1);
});

test('protection on: one URL check per page, cached on repeat navigation, and no investigation is started', async () => {
  const w = worker({ fetchImpl: async () => reply(200, { assessment: { state: 'LOW_CONCERN', reasons: [] }, evidence: [] }) });
  for (let i = 0; i < 3; i++) { await w.listeners.committed({ frameId: 0, tabId: 1, url: 'https://a.example/' }); await settle(); }
  assert.equal(w.calls.fetch.length, 1);
  assert.match(w.calls.fetch[0].url, /\/api\/orchestrator\/quick-protection$/);
  await w.message({ type: 'TRUST_LAYER_GET_TAB_ASSESSMENT', tabId: 1, url: 'https://a.example/', refresh: true });
  await settle();
  assert.equal(w.calls.fetch.length, 1, 'a fresh result is not requested again');
  w.sw.tabAssessments.get(1).updatedAt = Date.now() - 10 * 60_000;
  w.sw.recent.clear();
  await w.message({ type: 'TRUST_LAYER_GET_TAB_ASSESSMENT', tabId: 1, url: 'https://a.example/', refresh: true });
  await settle();
  assert.equal(w.calls.fetch.length, 2, 'a stale result is refreshed');
  assert.equal(w.calls.tabs.length, 0);
});

test('the shortcut opens the panel and closes it when it is open; the icon opens it', async () => {
  const w = worker({ fetchImpl: async () => reply(200, {}) });
  assert.equal(w.calls.behaviour.openPanelOnActionClick, true);
  w.listeners.command('toggle-side-panel', { windowId: 7 });
  assert.equal(JSON.stringify(w.calls.opened), '[{"windowId":7}]', 'open() is called synchronously, inside the user gesture');
  const posted = [];
  let announce, disconnect;
  w.listeners.connect({ name: 'trust-layer-panel', sender: { id: 'a'.repeat(32) }, postMessage: m => posted.push(m), onMessage: { addListener: fn => { announce = fn; } }, onDisconnect: { addListener: fn => { disconnect = fn; } } });
  announce({ windowId: 7 });
  w.listeners.command('toggle-side-panel', { windowId: 7 });
  assert.equal(JSON.stringify(posted), '[{"type":"close"}]');
  assert.equal(w.calls.opened.length, 1);
  disconnect();
  w.listeners.command('toggle-side-panel', { windowId: 7 });
  assert.equal(w.calls.opened.length, 2);
  assert.equal(w.local.enabled, true, 'the shortcut never changes protection');
});

test('web pages cannot switch protection off or start an investigation; hover cards are injected only when chosen', async () => {
  const w = worker({ fetchImpl: async () => reply(200, {}) });
  const page = { url: 'https://evil.example/', tab: { id: 2 } };
  assert.equal((await w.message({ type: 'TRUST_LAYER_SET_ENABLED', enabled: false }, page)).ok, false);
  assert.equal((await w.message({ type: 'TRUST_LAYER_START_INVESTIGATION', url: 'https://evil.example/' }, page)).ok, false);
  assert.equal(w.local.enabled, true);
  await settle();
  assert.deepEqual(w.calls.scripts, [], 'nothing is injected by default');
  w.local.hoverCards = true;
  await w.listeners.storage({ hoverCards: { newValue: true } }, 'local'); await settle();
  w.local.enabled = false;
  await w.listeners.storage({ enabled: { newValue: false } }, 'local'); await settle();
  assert.deepEqual(w.calls.scripts, ['register', 'unregister']);
});

test('starting an investigation twice opens the same case', async () => {
  const w = worker({ fetchImpl: async url => (url.endsWith('/api/extension/cases') ? reply(201, { caseId: 'TL-2026-0001-0001-ABC', caseAccessToken: 't'.repeat(43), consolePath: '/investigation.html?caseId=TL-2026-0001-0001-ABC' })
    : reply(200, { activeCaseId: 'TL-2026-0001-0001-ABC' })) });
  const first = await w.message({ type: 'TRUST_LAYER_START_INVESTIGATION', url: 'https://a.example/' });
  const second = await w.message({ type: 'TRUST_LAYER_START_INVESTIGATION', url: 'https://a.example/' });
  assert.deepEqual([first.ok, second.ok, second.reused], [true, true, true]);
  assert.equal(w.calls.fetch.filter(c => c.url.endsWith('/api/extension/cases')).length, 1);
  assert.equal(w.calls.tabs.length, 2);
  assert.match(w.calls.tabs[1].url, /#trustLayerCaseAccess=/);
});

// ── backend panel routes ─────────────────────────────────────────────────────
async function backend(run, { idleTimeout = 0, ...options } = {}) {
  const apiToken = randomBytes(32).toString('base64url');
  const cases = new Map();
  const grants = new Map();
  const origin = `chrome-extension://${'a'.repeat(32)}`;
  const other = `chrome-extension://${'b'.repeat(32)}`;
  grants.set('grant-one', { extensionOrigin: origin, expiresAt: Date.now() + 60_000 });
  grants.set('grant-two', { extensionOrigin: other, expiresAt: Date.now() + 60_000 });
  const app = createApp({ apiToken, localDevelopmentAuth: true, cases, extensionGrants: grants, investigateCase: async () => {}, ...options });
  const server = app.listen(0, '127.0.0.1');
  if (idleTimeout) server.timeout = idleTimeout;
  await new Promise(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const ext = async (path, body, grant = 'grant-one', from = origin) => {
    const response = await fetch(`${base}/api${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${grant}`, Origin: from }, body: JSON.stringify(body) });
    return { status: response.status, body: await response.json().catch(() => null) };
  };
  const operator = async (path, body, cookie = '') => {
    const response = await fetch(`${base}/api${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiToken}`, ...(cookie ? { Cookie: cookie } : {}) }, body: JSON.stringify(body) });
    return { status: response.status, body: await response.json().catch(() => null) };
  };
  try { await run({ cases, ext, operator, other }); }
  finally { server.closeAllConnections?.(); await new Promise(resolve => server.close(resolve)); }
}

test('panel routes: only a case this extension created, with its token; read and ask only', async () => {
  await backend(async ({ cases, ext, operator, other }) => {
    const created = (await ext('/extension/cases', { url: 'http://shop.example.test/login' })).body;
    const status = body => `/extension/cases/${body.caseId}/panel-status`;
    const good = await ext(status(created), { caseAccessToken: created.caseAccessToken });
    assert.equal(good.status, 200);
    assert.deepEqual(good.body.stages.map(s => s.key), ['url', 'http', 'browser', 'ai']);
    assert.deepEqual(good.body.stages.slice(2).map(s => s.state), ['NOT_STARTED', 'NOT_STARTED'], 'URL intake never claims browser or AI work');
    assert.equal(good.body.analyst, null, 'no AI analyst link before an investigation exists');
    assert.equal((await ext(status(created), { caseAccessToken: 'x'.repeat(43) })).status, 404);
    assert.equal((await ext(status(created), { caseAccessToken: created.caseAccessToken }, 'grant-two', other)).status, 404, 'another extension install');
    assert.equal((await ext(`/extension/cases/${created.caseId}/panel-ask`, { caseAccessToken: created.caseAccessToken, message: 'What happened?' })).status, 403, 'the extension has no question route');

    // An operator's own case is never readable by the extension.
    const own = (await operator('/cases', { target: 'http://private.example.test/' })).body;
    assert.equal((await ext(status(own), { caseAccessToken: own.caseAccessToken })).status, 404);
    // The grant still cannot start or control anything.
    for (const path of [`/cases/${created.caseId}/live-inspect`, `/cases/${created.caseId}/ai-investigation`, `/cases/${created.caseId}/ai-investigation/chat`, `/cases/${created.caseId}/ai-investigation/ask`, '/cases']) assert.equal((await ext(path, { consentConfirmed: true })).status, 403, path);

    // The Console's follow-on case is linked only with access to the original and the same URL.
    const cookie = `trustlayer_case_${created.caseId}=${created.caseAccessToken}`;
    const wrongUrl = (await operator('/cases', { target: 'http://elsewhere.example.test/', continuesCaseId: created.caseId }, cookie)).body;
    const noAccess = (await operator('/cases', { target: 'http://shop.example.test/login', continuesCaseId: created.caseId })).body;
    assert.equal((await ext(status(created), { caseAccessToken: created.caseAccessToken })).body.activeCaseId, created.caseId);
    const next = (await operator('/cases', { target: 'http://shop.example.test/login', continuesCaseId: created.caseId }, cookie)).body;
    assert.equal((await ext(status(created), { caseAccessToken: created.caseAccessToken })).body.activeCaseId, next.caseId);
    assert.ok(cases.has(wrongUrl.caseId) && cases.has(noAccess.caseId));
  });
});

test('the extension contains no AI chat, no model input and no AI request', () => {
  const sources = ['sidepanel/sidepanel.html', 'sidepanel/sidepanel.js', 'background/service_worker.js', 'shared/panel_view.js'].map(file => read(`extension/${file}`)).join('\n');
  assert.doesNotMatch(sources, /panel-ask|ai-investigation\/(?:chat|ask)|ask-input|ask-form|11434|ollama|anthropic|\/api\/chat/i);
  assert.match(read('extension/sidepanel/sidepanel.html'), /This panel runs no AI/);
});

// ── panel status: stages, terminal states and history ─────────────────────
const fakeCase = (id, schema, runs = [], followOns = []) => ({ id, schema: { coverage: {}, lifecycleState: 'completed', completedAt: 1, status: 'COMPLETED', inspectionMode: 'URL_ONLY', ...schema }, _aiInvestigations: runs, _followOnCaseIds: followOns });
const run = (id, status, startedAt) => ({ id, status, startedAt, report: { investigationId: id, concernLevel: 'LOW_CONCERN', concernLevelNote: 'n', narrative: { deterministicSummary: `report ${id}` } } });
const statesOf = result => Object.fromEntries(result.stages.map(s => [s.key, s.state]));

test('a blocked Mode B probe, a stopped run and an ended session are never shown as completed', () => {
  const origin = fakeCase('A', {}, [], ['B']);
  const b = fakeCase('B', { inspectionMode: 'MODE_B', orchestrationResult: { taskResults: { task_comm: { output: { redirectAssessment: { status: 'BLOCKED', error: 'private address refused' } } } } } });
  let result = panelStatus(origin, new Map([['B', b]]));
  assert.equal(statesOf(result).http, 'BLOCKED');
  assert.match(result.stages[1].detail, /private address refused/);
  const c = fakeCase('C', { inspectionMode: 'ISOLATED_LIVE', lifecycleState: 'cancelled', status: 'INCOMPLETE' });
  assert.equal(statesOf(panelStatus(fakeCase('A', {}, [], ['C']), new Map([['C', c]]))).browser, 'STOPPED');
  const d = fakeCase('D', { inspectionMode: 'ISOLATED_LIVE', interactiveSession: { enabled: true, status: 'CANCELLED' } }, [run('AI-1', 'CANCELLED', 5)]);
  result = panelStatus(fakeCase('A', {}, [], ['D']), new Map([['D', d]]));
  assert.deepEqual([statesOf(result).browser, statesOf(result).ai], ['STOPPED', 'STOPPED']);
  const e = fakeCase('E', { inspectionMode: 'ISOLATED_LIVE', status: 'INCOMPLETE' });
  assert.equal(statesOf(panelStatus(fakeCase('A', {}, [], ['E']), new Map([['E', e]]))).browser, 'INTERRUPTED');
});

test('a later browser inspection does not rewrite the HTTP result', () => {
  const b = fakeCase('B', { inspectionMode: 'MODE_B', redirectAssessment: { status: 'BLOCKED', error: 'private address refused' } });
  const c = fakeCase('C', { inspectionMode: 'ISOLATED_LIVE', httpAnalysis: { statusCode: 200 } });
  const origin = fakeCase('A', { httpAnalysis: { error: 'Mode A is URL-only.' } }, [], ['B', 'C']);
  assert.equal(statesOf(panelStatus(origin, new Map([['B', b], ['C', c]]))).http, 'BLOCKED');
  assert.equal(statesOf(panelStatus(fakeCase('A', { httpAnalysis: { error: 'Mode A is URL-only.' } }), new Map())).http, 'NOT_STARTED');
});

test('a case upgraded from Mode B to Mode C keeps its HTTP result', () => {
  const upgraded = fakeCase('B', { inspectionMode: 'ISOLATED_LIVE', priorHttpRecon: { status: 'BLOCKED', error: 'private address refused' }, httpAnalysis: { statusCode: 200 } });
  assert.equal(statesOf(panelStatus(fakeCase('A', {}, [], ['B']), new Map([['B', upgraded]]))).http, 'BLOCKED');
});

test('a later stopped run keeps the finished report, earlier stages and history', () => {
  const origin = fakeCase('A', {}, [], ['B', 'D']);
  const b = fakeCase('B', { inspectionMode: 'MODE_B', httpAnalysis: { statusCode: 200 } });
  const d = fakeCase('D', { inspectionMode: 'ISOLATED_LIVE', interactiveSession: { enabled: true, status: 'ENDED' } }, [run('AI-1', 'COMPLETED', 1), run('AI-2', 'CANCELLED', 2)]);
  const result = panelStatus(origin, new Map([['B', b], ['D', d]]));
  assert.equal(statesOf(result).http, 'COMPLETED', 'the earlier HTTP result is still shown');
  assert.equal(statesOf(result).ai, 'STOPPED', 'the latest run is described as stopped');
  assert.equal(result.report.investigationId, 'AI-1');
  assert.deepEqual(result.analyst, { caseId: 'D', investigationId: 'AI-1' });
  assert.deepEqual(result.history.map(h => [h.investigationId, h.state, h.caseId]), [['AI-2', 'STOPPED', 'D'], ['AI-1', 'COMPLETED', 'D']]);
  assert.equal(JSON.stringify(result).includes('"inv"'), false);
});

test('an offline result names its model and never reads as safe', () => {
  assert.match(offlineNote({ modelVersion: '4.0.0', riskCategory: 'SUSPICIOUS' }), /URL model 4\.0\.0, not checked by the server\): suspicious/);
  assert.match(offlineNote({ modelVersion: '4.0.0', riskCategory: 'NO_MAJOR_INDICATORS' }), /not a statement that the site is safe/);
  assert.equal(offlineNote(null), '');
});


// ── offline estimates, made by the extension's own copy of URL model 4.0.0 ────────────────────────────────
const sandbox = { console, URL, URLSearchParams, TextEncoder, TextDecoder };
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
for (const file of ['extension/shared/url_intelligence_v2.js', 'extension/shared/analysis.js']) vm.runInContext(fs.readFileSync(file, 'utf8'), sandbox);
const offlineEntry = (url, over = {}) => ({ url, status: 'INSUFFICIENT_INFORMATION', source: 'LOCAL_NOT_PAIRED', assessment: sandbox.TrustLayerAnalysis.assessUrlLocally(url, { degraded: true }), offline: sandbox.TrustLayerAnalysis.assessUrlLocally(url, { degraded: true }), updatedAt: Date.now(), ...over });

test('without the Console an ordinary site gets a real offline assessment, not "No verdict"', () => {
  for (const url of ['https://chatgpt.com/', 'https://www.google.com/', 'https://github.com/', 'https://www.microsoft.com/']) {
    const view = quickView(offlineEntry(url));
    assert.equal(view.label, 'No major indicators detected', url);
    assert.equal(view.source, 'OFFLINE');
    assert.equal(view.modelVersion, '4.0.0');
    assert.doesNotMatch(`${view.label} ${view.headline}`, /No verdict|incomplete/i);
    assert.match(view.headline, /offline URL checks/);
    assert.match(view.offline.limits, /not proof that a site is safe/);
    assert.match(view.serverNote, /not connected to the Console/);
    assert.equal(view.canRetry, true);
  }
});

test('an offline estimate names the warning signals it found, tagged as offline', () => {
  const entryHigh = offlineEntry('http://paypa1-secure-login.example.top/verify?id=1');
  const view = quickView(entryHigh);
  assert.deepEqual([view.label, view.decision, view.source], ['High risk', 'HIGH_RISK', 'OFFLINE']);
  const list = offlineFindings(entryHigh);
  assert.ok(list.length >= 3 && list.every(f => f.basis === 'Offline estimate' && f.line));
  assert.ok(list.some(f => /sign in path without encryption/.test(f.title)));
  assert.deepEqual(offlineFindings(offlineEntry('https://chatgpt.com/', { source: 'BACKEND' })), [], 'a server answer lists server findings only');
});

test('when no category can be given the exact reason is shown', () => {
  const view = quickView(offlineEntry('https://anything.invalid/'));
  assert.equal(view.label, 'Insufficient evidence');
  assert.match(view.summary, /could not score this address|reserved or private-use/);
  assert.notEqual(view.headline, 'URL analysis incomplete. No verdict available.');
});

test('a server answer sits beside the offline estimate, never over it, and a difference is stated', () => {
  const local = offlineEntry('https://chatgpt.com/');
  const view = quickView({ ...local, source: 'BACKEND', status: 'CAUTION', assessment: { headline: 'Caution', summary: 'Server text', urlAssessment: { riskCategory: 'CAUTION', ml: { modelVersion: '4.0.0' } } } });
  assert.deepEqual([view.source, view.label, view.modelVersion], ['SERVER', 'Caution', '4.0.0']);
  assert.equal(view.offline.label, 'No major indicators detected');
  assert.match(view.comparison, /offline estimate.*No major indicators detected.*server says "Caution".*authoritative/s);
  const same = quickView({ ...local, source: 'BACKEND', status: 'LOW_CONCERN', assessment: { urlAssessment: { riskCategory: 'NO_MAJOR_INDICATORS', ml: { modelVersion: '4.0.0' } } } });
  assert.equal(same.comparison, null);
});

test('a failed server request leaves the offline estimate in place with the reason', () => {
  const view = quickView(offlineEntry('https://chatgpt.com/', { source: 'LOCAL_DEGRADED', error: 'Backend is unreachable.' }));
  assert.equal(view.label, 'No major indicators detected');
  assert.match(view.serverNote, /Server assessment unavailable: Backend is unreachable/);
  const checking = quickView(offlineEntry('https://chatgpt.com/', { status: 'ANALYZING', source: 'LOCAL_EARLY' }));
  assert.deepEqual([checking.checking, checking.label, checking.source], [true, 'No major indicators detected', 'OFFLINE']);
});

test('unpaired: ordinary navigation produces an offline assessment on its own, with no request to any server', async () => {
  const w = worker({ fetchImpl: async () => { throw new Error('no server is reachable'); } });
  w.local.extensionToken = '';
  await w.listeners.committed({ frameId: 0, tabId: 1, url: 'https://chatgpt.com/' });
  await settle();
  assert.equal(w.calls.fetch.length, 0, 'an unpaired extension contacts nothing');
  const entry = w.sw.tabAssessments.get(1);
  assert.deepEqual([entry.source, entry.offline.riskCategory, entry.offline.modelVersion], ['LOCAL_NOT_PAIRED', 'NO_MAJOR_INDICATORS', '4.0.0']);
  assert.equal(quickView(entry, { safeUrl: entry.url }).label, 'No major indicators detected');
  // Another page replaces it at once, and a single-page-app route change is assessed too.
  await w.listeners.committed({ frameId: 0, tabId: 1, url: 'http://paypa1-secure-login.example.top/verify' });
  assert.deepEqual([w.sw.tabAssessments.get(1).url, w.sw.tabAssessments.get(1).offline.riskCategory], ['http://paypa1-secure-login.example.top/verify', 'HIGH_RISK']);
  await w.listeners.history({ frameId: 0, tabId: 1, url: 'https://chatgpt.com/c/68a1b2c3-1234-5678-9abc-def012345678' });
  await settle();
  assert.deepEqual([w.sw.tabAssessments.get(1).url, w.sw.tabAssessments.get(1).offline.riskCategory], ['https://chatgpt.com/c/68a1b2c3-1234-5678-9abc-def012345678', 'NO_MAJOR_INDICATORS']);
  await new Promise(resolve => setTimeout(resolve, 200));
  assert.ok(JSON.stringify(w.session.tlTabAssessments || {}).includes('"offline"'), 'the estimate survives a service-worker restart');
});

test('paired: a failed or empty server answer never replaces the offline estimate, and a cached revisit keeps it', async () => {
  let down = true;
  const w = worker({ fetchImpl: async () => (down ? reply(503, { error: 'down' }) : reply(200, { assessment: { state: 'CAUTION', reasons: [], urlAssessment: { riskCategory: 'CAUTION', ml: { modelVersion: '4.0.0' } } }, evidence: [] })) });
  await w.listeners.committed({ frameId: 0, tabId: 1, url: 'https://github.com/' });
  await settle();
  let entry = w.sw.tabAssessments.get(1);
  assert.equal(entry.source, 'LOCAL_DEGRADED');
  assert.equal(quickView(entry, { safeUrl: entry.url }).label, 'No major indicators detected');
  down = false;
  await w.message({ type: 'TRUST_LAYER_RETRY_TAB_ASSESSMENT', tabId: 1, url: 'https://github.com/' });
  await settle();
  entry = w.sw.tabAssessments.get(1);
  const view = quickView(entry, { safeUrl: entry.url });
  assert.deepEqual([entry.source, view.source, view.label, view.offline?.label], ['BACKEND', 'SERVER', 'Caution', 'No major indicators detected']);
  await w.listeners.committed({ frameId: 0, tabId: 2, url: 'https://github.com/' });
  await settle();
  assert.equal(w.sw.tabAssessments.get(2).cached, true);
  assert.equal(w.sw.tabAssessments.get(2).offline?.modelVersion, '4.0.0', 'a cached server result still carries the offline estimate');
});

test('an address the model will not call either way is reported with its reason, not as "No verdict"', () => {
  const view = quickView(offlineEntry('https://chatgpt.com/c/abc'));
  assert.deepEqual([view.label, view.source, view.modelVersion], ['Insufficient evidence', 'OFFLINE', '4.0.0']);
  assert.match(view.summary, /does not separate this from legitimate sites|does not settle it/);
  assert.doesNotMatch(view.headline, /No verdict/);
});
