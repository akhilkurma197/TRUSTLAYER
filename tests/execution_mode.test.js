// Manual and autonomous cases are separate at the backend, one controller acts at a time, and the application map
// holds only what was observed. Real server and investigator; the browser is a local stand-in (no Docker, no model).
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import { test } from 'node:test';
import { createApp } from '../backend/server.js';
import { clickSelectedInteractiveTarget } from '../core/interactive_browser_actions.js';
import { createExecution, reconcile, transition, userMayAct, investigatorMayAct } from '../core/execution_mode.js';
import { ModelAdapter } from '../core/investigator/model_adapter.js';
import { routeInfo } from '../core/investigator/route_shape.js';

const ORIGIN = 'https://shop.invalid';
const TARGET = `${ORIGIN}/products/123/details`;

function fakeBrowser({ delayMs = 0, broken = false } = {}) {
  const calls = [];
  let url = TARGET;
  const link = (n, href) => ({ ref: `a#l${n}`, tag: 'a', name: `Product ${n}`, href, visible: true, point: { x: 1, y: 1 }, box: {} });
  const perception = () => ({ url, route: routeInfo(url), title: 'Product', lang: 'en', viewport: { width: 1280, height: 800, scrollY: 0, scrollHeight: 800 }, hiddenText: [], comments: [], skeleton: [],
    scripts: [], stylesheets: [], images: [], icons: [], resourceOrigins: [], openDialogs: 0, consentContainers: [], visibleTextExcerpt: 'Product details', challengeSignals: false,
    elements: [link(1, `${ORIGIN}/products/456/details`), link(2, `${ORIGIN}/orders/9`)] });
  return { calls, async interact(caseId, action) {
    calls.push({ caseId, type: action.type });
    if (delayMs) await new Promise(r => setTimeout(r, delayMs));
    if (broken) return { ok: false, errorCode: 'SESSION_UNAVAILABLE' };
    if (action.type === 'observe') return { ok: true, investigator: { ok: true, perception: perception(), domSemantics: null, visualHash: null } };
    if (action.type === 'navigate') { url = action.url; return { ok: true, url }; }
    if (action.type === 'variant_observe') return { ok: true, investigator: { ok: true, profileLabel: action.profile, visits: [{ ok: true, perception: perception(), navigation: { finalUrl: url, status: 200 }, requestOrigins: [] }] } };
    return { ok: true };
  } };
}

async function withServer(browser, run) {
  const apiToken = randomBytes(32).toString('base64url');
  const cases = new Map();
  let models = 0;
  const app = createApp({ apiToken, cases, investigateCase: async () => {}, investigatorController: browser, createModelAdapter: () => { models++; return new ModelAdapter({}); } });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const created = [];
  const open = async (extra = {}) => {
    const res = await fetch(`${base}/api/cases`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiToken}` },
      body: JSON.stringify({ target: TARGET, inspectionMode: 'ISOLATED_LIVE', consentConfirmed: true, interactive: true, ...extra }) });
    const data = await res.json();
    if (res.status !== 201) return { status: res.status, data };
    const call = async (path, body) => {
      const r = await fetch(`${base}${path.startsWith('/api') ? path : `/api/cases/${data.caseId}${path}`}`, { method: body === undefined ? 'GET' : 'POST',
        headers: { Authorization: `Bearer ${apiToken}`, 'X-TrustLayer-Case-Access': data.caseAccessToken, 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
      return { status: r.status, data: await r.json().catch(() => null) };
    };
    const icase = cases.get(data.caseId);
    created.push(icase);
    return { status: res.status, id: data.caseId, icase, call, ready: () => { icase.schema.interactiveSession.status = 'RUNNING'; return call(''); } };
  };
  try { await run({ open }); } finally {
    for (const icase of created) icase._aiInvestigator?.cancel?.();
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    // Only the files this test's own investigations wrote.
    for (const icase of created) for (const inv of icase._aiInvestigations || []) for (const dir of ['investigator_reports', 'investigator_maps']) fs.rmSync(new URL(`../data/${dir}/${inv.id}.json`, import.meta.url), { force: true });
  }
}
const until = async (check, label) => { for (let i = 0; i < 1200 && !(await check()); i++) await new Promise(r => setTimeout(r, 25)); assert.ok(await check(), label); };

test('state machine: modes cannot cross and only one controller exists', () => {
  const manual = createExecution('MANUAL');
  assert.equal(transition(manual, 'AUTONOMOUS_STARTING'), false);
  assert.equal(transition(manual, 'MANUAL_HANDOVER'), false);
  reconcile(manual, { sessionStatus: 'RUNNING' });
  assert.deepEqual([manual.state, userMayAct(manual), investigatorMayAct(manual)], ['MANUAL_BROWSER_ACTIVE', true, false]);
  reconcile(manual, { sessionStatus: 'RUNNING', investigator: { status: 'RUNNING' } });
  assert.equal(manual.state, 'MANUAL_BROWSER_ACTIVE');
  const auto = createExecution('AUTONOMOUS');
  reconcile(auto, { sessionStatus: 'RUNNING', investigator: { status: 'RUNNING' } });
  assert.deepEqual([auto.state, userMayAct(auto), investigatorMayAct(auto)], ['AUTONOMOUS_RUNNING', false, true]);
  assert.equal(transition(auto, 'MANUAL_HANDOVER', { actor: 'USER' }), false, 'no take-over from an autonomous run');
  assert.deepEqual([auto.state, userMayAct(auto), investigatorMayAct(auto)], ['AUTONOMOUS_RUNNING', false, true], 'the person never acts');
  assert.ok(auto.history.length >= 3 && auto.history.every(h => h.to && h.actor && h.at));
});

test('manual case: no investigator, no model, the person acts and the AI is refused', async () => {
  const browser = fakeBrowser();
  await withServer(browser, async ({ open }) => {
    const c = await open({ executionMode: 'MANUAL' });
    await c.ready();
    const refused = await c.call('/ai-investigation', { consentConfirmed: true });
    assert.deepEqual([refused.status, refused.data.errorCode], [409, 'MANUAL_MODE']);
    assert.equal(c.icase._aiInvestigator, undefined);
    assert.equal(c.icase.schema.aiInvestigation, undefined);
    assert.equal((await c.call('')).data.execution.state, 'MANUAL_BROWSER_ACTIVE');
    const scrolled = await c.call('/interactions', { action: { type: 'scroll', deltaY: 200 } });
    assert.notEqual(scrolled.data?.errorCode, 'NOT_IN_CONTROL');
    const map = await c.call('/ai-investigation/reconstruction');
    assert.deepEqual([map.data.available, map.data.executionMode], [false, 'MANUAL']);
    assert.equal((await c.call('/execution/handover', {})).status, 409);
    assert.ok(browser.calls.every(x => x.type !== 'observe'), 'nothing investigated the page');
  });
});

test('autonomous creation needs consent; unspecified interactive is manual', async () => {
  await withServer(fakeBrowser(), async ({ open }) => {
    assert.equal((await open({ executionMode: 'AUTONOMOUS' })).status, 400);
    assert.equal((await open({ executionMode: 'BOTH' })).status, 400);
    assert.equal((await open()).icase.schema.execution.mode, 'MANUAL');
  });
});

test('autonomous case: one controller, read-only for the person at every moment, map saved with the report', async () => {
  const browser = fakeBrowser({ delayMs: 150 });
  await withServer(browser, async ({ open }) => {
    const c = await open({ executionMode: 'AUTONOMOUS', aiConsentConfirmed: true });
    const other = await open({ executionMode: 'MANUAL' });
    await c.ready();
    assert.equal((await c.call('/ai-investigation', { consentConfirmed: true })).status, 202);
    assert.equal((await c.call('/ai-investigation', { consentConfirmed: true })).status, 409, 'never two investigators');
    assert.equal(c.icase._aiInvestigations.length, 1);
    const early = await c.call('/interactions', { action: { type: 'scroll', deltaY: 100 } });
    assert.deepEqual([early.status, early.data.errorCode], [409, 'NOT_IN_CONTROL']);

    // There is no take-over: the person's browser input is refused for the whole run, and the old routes say why.
    for (const route of ['/execution/handover', '/execution/resume']) {
      const refusedTakeover = await c.call(route, { confirm: true });
      assert.deepEqual([refusedTakeover.status, refusedTakeover.data.errorCode], [409, 'AUTONOMOUS_READ_ONLY'], route);
    }
    assert.notEqual((await c.call('')).data.execution.controller, 'USER');
    for (const action of [{ type: 'pointer_click', x: 100, y: 100 }, { type: 'type', selector: '#q', text: 'x' }, { type: 'navigate', url: 'https://shop.invalid/other' }, { type: 'scroll', direction: 'down', pixels: 100 }]) {
      const attempt = await c.call('/interactions', { action });
      assert.equal(attempt.status, 409, JSON.stringify(action));
      assert.equal(attempt.data.errorCode, 'NOT_IN_CONTROL');
    }
    assert.equal(browser.calls.filter(x => x.type === 'pointer_click' || x.type === 'type').length, 0, 'no person input reached the browser');

    await until(async () => (await c.call('')).data.execution.state === 'COMPLETED', 'investigation completes');
    const inv = c.icase._aiInvestigator;
    assert.ok(browser.calls.every(x => x.caseId === c.id), 'only this session was driven');
    const live = (await c.call('/ai-investigation/reconstruction')).data;
    assert.equal(live.caseId, c.id);
    const ids = new Set(inv.ledger.records.map(r => r.id));
    for (const item of [...live.graph.nodes, ...live.graph.edges]) {
      assert.ok((item.evidenceRefs || []).every(ref => ids.has(ref)), 'every cited record exists');
      assert.ok(item.evidenceRefs?.length || item.props?.basis || item.type === 'HAS_PAGE', 'every item has provenance');
    }
    for (const node of live.graph.nodes) assert.doesNotMatch(String(node.label), /undefined|\[object Object\]|\{seg\}|^null$/);
    assert.ok(live.graph.nodes.some(n => n.type === 'PAGE'));
    assert.equal(inv.report.applicationMap.sha256, createHash('sha256').update(inv.mapText).digest('hex'));
    const saved = await c.call(`/api/ai-investigations/${inv.id}/reconstruction`);
    assert.deepEqual([saved.status, saved.data.investigationId, saved.data.caseId], [200, inv.id, c.id]);
    assert.equal((await other.call('/ai-investigation/reconstruction')).data.available, false, 'another case sees no map');
    assert.equal((await c.call('/api/ai-investigations/nope/reconstruction')).status, 400);
  });
});

test('autonomous case: stopping the browser cancels the investigator, and a failed browser is not reported as running', async () => {
  const slow = fakeBrowser({ delayMs: 200 });
  await withServer(slow, async ({ open }) => {
    const c = await open({ executionMode: 'AUTONOMOUS', aiConsentConfirmed: true });
    await c.ready();
    await c.call('/ai-investigation', { consentConfirmed: true });
    assert.equal((await c.call('/cancel-live', {})).status, 200);
    await until(() => c.icase._aiInvestigator.status !== 'RUNNING', 'investigator ends');
    const after = slow.calls.length;
    await new Promise(r => setTimeout(r, 700));
    assert.equal(slow.calls.length, after);
    assert.equal((await c.call('')).data.execution.state, 'STOPPED');
  });
  await withServer(fakeBrowser({ broken: true }), async ({ open }) => {
    const c = await open({ executionMode: 'AUTONOMOUS', aiConsentConfirmed: true });
    await c.ready();
    await c.call('/ai-investigation', { consentConfirmed: true });
    await until(() => c.icase._aiInvestigator.status !== 'RUNNING', 'investigator ends');
    const state = (await c.call('')).data;
    assert.notEqual(state.execution.state, 'AUTONOMOUS_RUNNING');
    assert.equal(state.interactiveSession.status, 'RUNNING', 'the browser session is preserved');
    const map = c.icase._aiInvestigator.applicationMap;
    if (map) assert.equal(map.mapStatus.status, 'EMPTY');
  });
});

test('a browser that ends is never left handed over, running or completed', () => {
  const handed = createExecution('AUTONOMOUS');
  reconcile(handed, { sessionStatus: 'RUNNING', investigator: { status: 'RUNNING' } });
  assert.equal(transition(handed, 'MANUAL_HANDOVER', { actor: 'USER' }), false, 'a person can never be given an autonomous browser');
  reconcile(handed, { sessionStatus: 'CANCELLED', investigator: { status: 'RUNNING' } });
  assert.deepEqual([handed.state, handed.controller], ['STOPPED', 'NOBODY']);
  const lost = createExecution('AUTONOMOUS');
  reconcile(lost, { sessionStatus: 'RUNNING', investigator: { status: 'RUNNING' } });
  reconcile(lost, { sessionStatus: 'RUNNING', investigator: { status: 'STOPPED', stopReason: 'The isolated browser session ended.' } });
  assert.equal(lost.state, 'STOPPED');
});

test('a selector that matches nothing is refused at once, without waiting', async () => {
  let evaluated = 0;
  const page = { locator: () => ({ count: async () => 0, first: () => ({ evaluate: async () => { evaluated++; return new Promise(() => {}); } }) }) };
  await assert.rejects(clickSelectedInteractiveTarget(page, '#absent', { timeout: 1000 }), error => error.code === 'TARGET_UNAVAILABLE');
  assert.equal(evaluated, 0);
});
