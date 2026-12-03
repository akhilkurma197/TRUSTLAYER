// Regression tests: a final status is never visible without its report, and model context never cites what was not sent.
// Everything is local: synthetic driver, stand-in models, no model server.
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { chromium } from 'playwright';
import { createApp } from '../backend/server.js';
import { AutonomousInvestigator, INVESTIGATION_STATUS as STATUS } from '../core/investigator/autonomous_investigator.js';
import { verifySignedReport } from '../core/investigator/evidence_chain.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { ModelAdapter } from '../core/investigator/model_adapter.js';
import { fitContext } from '../core/investigator/model_context.js';
import { routeInfo } from '../core/investigator/route_shape.js';

const TARGET = 'https://shop.example/signin';
function driver({ failFirst = false } = {}) {
  const field = { ref: 'form#f>input', tag: 'input', type: 'password', name: 'Password', fieldName: 'password', visible: true, formRef: 'form#f', formMethod: 'POST', formAction: 'https://shop.example/session', point: { x: 5, y: 5 }, box: {} };
  const perception = { url: TARGET, route: routeInfo(TARGET), title: 'Sign in', viewport: { width: 1280, height: 800, scrollY: 0, scrollHeight: 800 }, hiddenText: [], comments: [], skeleton: [], scripts: [], stylesheets: [], images: [], icons: [],
    resourceOrigins: [], openDialogs: 0, consentContainers: [], visibleTextExcerpt: 'Sign in', challengeSignals: false, elements: [field] };
  return { async act(a) {
    if (a.type === 'observe') return failFirst ? { ok: false, errorCode: 'OBSERVE_FAILED' } : { ok: true, investigator: { ok: true, perception, domSemantics: null, visualHash: null } };
    if (a.type === 'canary_probe') return { ok: true, investigator: { ok: true, outcome: 'COMPLETED', fieldKind: 'password', markerId: 'm', encodingsChecked: [], pageSubmitAttemptsBlocked: 0, limitations: [], matches: [] } };
    if (a.type === 'variant_observe') return { ok: true, investigator: { ok: true, profileLabel: a.profile, visits: [{ ok: true, perception, navigation: { finalUrl: TARGET, status: 200 }, requestOrigins: [] }] } };
    return { ok: true };
  } };
}

/** A stand-in model whose summaries stay pending until released, like a slow local model. */
function slowModel() {
  const pending = [];
  return { pending, available: () => true, describe: () => ({ mode: 'LOCAL_MODEL', model: 'stand-in' }),
    complete: request => (request.task !== 'synthesise' ? Promise.resolve({ ok: false, error: 'SKIPPED' })
      : new Promise(resolve => pending.push({ signal: request.signal, release: () => resolve({ ok: false, code: 'STUB', error: 'STUB' }) }))) };
}

const TERMINAL = [STATUS.COMPLETED, STATUS.FAILED, STATUS.CANCELLED, STATUS.STOPPED, STATUS.NEEDS_HUMAN];
function build({ model = slowModel(), drv = driver(), publish } = {}) {
  const { privateKey } = generateKeyPairSync('ed25519');
  const violations = [];
  let inv;
  inv = new AutonomousInvestigator({ caseId: 'TL-LIFE', targetUrl: TARGET, driver: drv, memory: new InvestigatorMemory({ persist: false }), model, signingKeyLoader: () => privateKey,
    caseBridge: { publish: event => {
      // The invariant is checked at every moment the application is told anything.
      if (inv && TERMINAL.includes(inv.status) && inv.report?.status !== inv.status) violations.push(`${event.type}: ${inv.status} without its report`);
      publish?.(event);
    } } });
  return { inv, model, violations };
}
const until = async (check, label = 'condition') => { for (let i = 0; i < 400 && !check(); i++) await new Promise(r => setTimeout(r, 5)); assert.ok(check(), label); };
const writing = inv => inv.state().writingReport;

// ── Part A: lifecycle ──────────────────────────────────────────────────────

test('a final status is never visible before the matching report is attached', async () => {
  const { inv, model, violations } = build();
  const run = inv.run();
  await until(() => model.pending.length === 1, 'summary requested');
  const state = inv.state();
  assert.deepEqual([state.status, state.writingReport, state.liveStatus, state.reportAvailable, inv.report], [STATUS.RUNNING, true, 'WRITING_REPORT', false, null]);
  assert.equal(state.completion.reconstruction, 'WRITING_REPORT');
  model.pending[0].release();
  const report = await run;
  assert.deepEqual([inv.status, report.status, inv.report === report, inv.state().reportAvailable, writing(inv)], [STATUS.COMPLETED, STATUS.COMPLETED, true, true, false]);
  assert.equal(report.completion.execution, STATUS.COMPLETED);
  assert.equal(verifySignedReport(inv.signed).signatureValid, true);
  assert.deepEqual(violations, []);
});

test('failed and cancelled investigations also publish status and report together', async () => {
  const failed = build({ drv: driver({ failFirst: true }) });
  const failing = failed.inv.run();
  await until(() => failed.model.pending.length === 1);
  assert.equal(failed.inv.status, STATUS.RUNNING, 'the failure is not final before its report');
  failed.model.pending[0].release();
  assert.equal((await failing).status, STATUS.FAILED);
  assert.deepEqual(failed.violations, []);

  const cancelled = build({ model: new ModelAdapter({}) });
  const running = cancelled.inv.run();
  cancelled.inv.cancel();
  assert.equal((await running).status, STATUS.CANCELLED);
  assert.deepEqual(cancelled.violations, []);

  const deterministic = build({ model: new ModelAdapter({}) });
  assert.equal((await deterministic.inv.run()).status, STATUS.COMPLETED);
  assert.deepEqual(deterministic.violations, []);
});

test('a continuation or follow-up arriving while the report is written is refused and cannot alter it', async () => {
  const { inv, model, violations } = build();
  const run = inv.run();
  await until(() => model.pending.length === 1);
  const steps = inv.steps.length;
  assert.deepEqual(await inv.continueExploration(), { ok: false, error: 'The investigation is already running.' });
  assert.match((await inv.runAdditional({ type: 'VARIANT_COMPARE', target: { profile: 'mobile' } })).error, /report is being written/);
  assert.equal(inv.steps.length, steps);
  model.pending[0].release();
  const first = await run;
  assert.equal(first.steps.length, steps, 'the report holds exactly its own run');

  const continued = await inv.continueExploration();
  assert.equal(continued.ok, true);
  await until(() => model.pending.length === 2);
  assert.deepEqual([inv.status, inv.state().reportAvailable], [STATUS.RUNNING, false], 'the previous report is not offered as current');
  assert.equal(inv.report, first, 'and it is not replaced early');
  model.pending[1].release();
  const second = await continued.done;
  assert.notEqual(second, first);
  assert.equal(first.steps.length, steps, 'the earlier report is unchanged');
  assert.deepEqual(violations, []);
});

test('runAdditional follows the same lifecycle rules', async () => {
  const { inv, model, violations } = build();
  const run = inv.run();
  await until(() => model.pending.length === 1);
  model.pending[0].release();
  const first = await run;
  const follow = inv.runAdditional({ type: 'VARIANT_COMPARE', target: { profile: 'locale_alt' } });
  await until(() => model.pending.length === 2, 'follow-up reached report writing');
  assert.deepEqual([inv.status, writing(inv), inv.state().reportAvailable, inv.report === first], [STATUS.RUNNING, true, false, true]);
  assert.equal((await inv.continueExploration()).ok, false);
  assert.equal((await inv.runAdditional({ type: 'VARIANT_COMPARE', target: { profile: 'mobile' } })).ok, false);
  model.pending[1].release();
  assert.equal((await follow).ok, true);
  assert.deepEqual([inv.status, inv.report === first, inv.report.status], [STATUS.COMPLETED, false, STATUS.COMPLETED]);
  assert.ok(inv.report.steps.length > first.steps.length);
  assert.deepEqual(violations, []);
});

test('Stop during report writing cancels only the summary', async () => {
  // The stand-in ignores the abort until released; a real adapter returns at once (see model_adapter.test.js).
  let requests = 0;
  const model = new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'stand-in' }, { fetchImpl: async (_url, init) => {
    if (!JSON.parse(init.body).messages[1].content.startsWith('Write a concise')) return { ok: true, json: async () => ({ message: { content: '{"pagePurpose":"p","observations":[],"hypotheses":[]}' }, done: true }) };
    requests++;
    return new Promise(() => {});
  } });
  const { inv, violations } = build({ model });
  const run = inv.run();
  await until(() => requests === 1);
  const before = inv.board.snapshot().map(h => h.status);
  inv.cancel();
  const report = await run;
  assert.deepEqual([inv.status, report.status, report.stopCode === 'USER_STOPPED'], [STATUS.COMPLETED, STATUS.COMPLETED, false]);
  assert.equal(report.narrative.source, 'DETERMINISTIC');
  assert.match(report.narrative.modelNote, /stopped by the operator/);
  assert.deepEqual(inv.board.snapshot().map(h => h.status), before);
  assert.equal(verifySignedReport(inv.signed).signatureValid, true);
  assert.deepEqual(violations, []);
});

test('Pause is unavailable while the report is written, and the server routes agree', async () => {
  const { inv, model } = build();
  const cases = new Map();
  const apiToken = randomBytes(32).toString('base64url');
  const server = createApp({ apiToken, cases, investigateCase: async () => {}, orchestrator: { startDeepInvestigation: async () => {} } }).listen(0, '127.0.0.1');
  await new Promise(r => server.once('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const auth = { Authorization: `Bearer ${apiToken}` };
  try {
    const created = await (await fetch(`${base}/api/cases`, { method: 'POST', headers: { ...auth, 'Content-Type': 'application/json' }, body: JSON.stringify({ target: TARGET }) })).json();
    cases.get(created.caseId)._aiInvestigator = inv;
    const headers = { ...auth, Cookie: `trustlayer_case_${created.caseId}=${created.caseAccessToken}`, 'X-TrustLayer-Case-Token': created.caseAccessToken };
    const api = (path, method = 'GET') => fetch(`${base}/api/cases/${created.caseId}/ai-investigation${path}`, { method, headers });

    const run = inv.run();
    await until(() => model.pending.length === 1);
    inv.pause();
    assert.deepEqual([inv.state().paused, inv.status, writing(inv)], [false, STATUS.RUNNING, true]);
    assert.equal((await api('/pause', 'POST')).status, 409);
    assert.equal((await api('/report')).status, 404);
    model.pending[0].release();
    await run;
    assert.equal((await api('/report')).status, 200);

    const continued = await inv.continueExploration();
    await until(() => model.pending.length === 2);
    assert.equal((await api('/report')).status, 409, 'a stale report cannot be downloaded while it is being replaced');
    const stop = await (await api('/cancel', 'POST')).json();
    assert.match(stop.note, /Only the summary/);
    model.pending[1].release();
    await continued.done;
    assert.equal(inv.status, STATUS.COMPLETED);
    assert.equal((await api('/report')).status, 200);
  } finally { server.closeAllConnections(); await new Promise(r => server.close(r)); }
});

test('the console shows report writing, disables Pause, keeps polling, then offers the download', async t => {
  const server = createApp({ apiToken: randomBytes(32).toString('base64url'), localDevelopmentAuth: true, investigateCase: async () => {} }).listen(0, '127.0.0.1');
  await new Promise(r => server.once('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  let browser;
  try {
    try { browser = await chromium.launch({ headless: true }); }
    catch (error) { t.skip(`local Playwright browser unavailable: ${error.message}`); return; }
    const sample = build({ model: new ModelAdapter({}) });
    await sample.inv.run();
    const finished = JSON.parse(JSON.stringify(sample.inv.state()));
    const writingState = { ...finished, status: 'RUNNING', writingReport: true, liveStatus: 'WRITING_REPORT', reportAvailable: false, paused: false };
    let current = writingState, polls = 0;
    const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    await page.route('**/*', route => {
      const url = new URL(route.request().url());
      if (url.origin !== base) return route.abort();
      if (url.pathname.endsWith('/ai-investigation')) { polls++; return route.fulfill({ json: current }); }
      if (url.pathname.endsWith('/ai-investigation/conversations')) return route.fulfill({ json: { conversations: [] } });
      return route.continue();
    });
    await page.goto(`${base}/investigation.html`, { waitUntil: 'domcontentloaded' });
    await page.evaluate(() => { window.activeCase = { id: 'TL-UI', schema: { id: 'TL-UI', createdAt: 1, target: 'https://shop.example/' } }; switchView('autonomous'); });
    const text = id => page.locator(id).textContent();
    const disabled = id => page.locator(id).isDisabled();
    await page.waitForFunction(() => document.getElementById('ai-inv-status').textContent === 'WRITING REPORT');
    assert.deepEqual([await disabled('#aiw-pause'), await disabled('#ai-inv-cancel'), await disabled('#ai-inv-report')], [true, false, true]);
    assert.match(await text('#ai-inv-summary'), /Writing the report/);
    const seen = polls;
    await page.waitForTimeout(3000);
    assert.ok(polls > seen, 'the console keeps polling while the report is written');
    current = finished;
    await page.waitForFunction(() => document.getElementById('ai-inv-status').textContent === 'COMPLETED', null, { timeout: 8000 });
    assert.deepEqual([await disabled('#ai-inv-report'), await disabled('#ai-inv-cancel'), await disabled('#aiw-pause')], [false, true, true]);
  } finally {
    await browser?.close();
    server.closeAllConnections();
    await new Promise(r => server.close(r));
  }
});

// ── Part B: evidence trimming ──────────────────────────────────────────────

const OLD = [1, 25, 26, 38, 43].map(n => `IV-${String(n).padStart(3, '0')}`);

/** An investigation with 81 evidence records whose findings rest on early ones, as in the real failure. */
async function largeInvestigation() {
  const { inv } = build({ model: new ModelAdapter({}) });
  await inv.run();
  while (inv.ledger.records.length < 81) inv.ledger.append({ kind: 'observation', title: `Observed page copy ${inv.ledger.records.length}`, epistemic: 'DIRECTLY_OBSERVED', data: { summary: 'Fifteen interactive elements were visible and no dialog was open on this page.' } });
  const resolved = inv.board.all().filter(h => ['SUPPORTED', 'CONTRADICTED'].includes(h.status));
  assert.ok(resolved.length >= 2);
  resolved.forEach((h, i) => { const ref = OLD[i % OLD.length]; h.evidenceRefs = [ref]; for (const n of [...h.supporting, ...h.contradicting]) n.evidenceRef = ref; });
  return { inv, referenced: [...new Set(resolved.flatMap(h => h.evidenceRefs))] };
}
const blockOf = text => JSON.parse(/<untrusted_observation id="[0-9a-f]+">\n([\s\S]*?)\n<\/untrusted_observation/.exec(text)[1]);
async function summarise(inv, reply, env = {}) {
  let sent = null;
  inv.model = new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'stand-in', ...env }, { fetchImpl: async (_u, init) => {
    sent = JSON.parse(init.body).messages[1].content;
    return { ok: true, json: async () => ({ message: { content: JSON.stringify(reply(blockOf(sent))) }, done: true }) };
  } });
  inv.cancelled = false;
  const report = await inv._buildReport();
  return { narrative: report.narrative, sent };
}

test('81 records with most dropped: referenced evidence is kept whole and no removed id remains', async () => {
  const { inv, referenced } = await largeInvestigation();
  const { sent } = await summarise(inv, () => ({ summary: 'x', citedIds: [] }));
  assert.ok(sent, 'the request was sent');
  const trusted = JSON.parse(/Trusted investigation context \(produced by Trust Layer\):\n(.*)\n/.exec(sent)[1]);
  const block = blockOf(sent);
  const ids = new Set(block.evidence.map(e => e.id));
  assert.ok(81 - ids.size >= 40, `many records dropped (${81 - ids.size})`);
  for (const ref of referenced) assert.ok(ids.has(ref), `${ref} supports a resolved finding and was sent`);
  for (const h of trusted.hypotheses) for (const ref of h.evidenceRefs) assert.ok(ids.has(ref), `${h.id} lists ${ref}, which was sent`);
  for (const mentioned of new Set(sent.match(/IV-\d{3,}/g))) assert.ok(ids.has(mentioned), `${mentioned} is mentioned only if it was sent`);
  for (const record of block.evidence) {
    const original = inv.ledger.records.find(r => r.id === record.id);
    assert.deepEqual([record.id, record.title, record.summary], [original.id, original.title, original.data?.summary || ''], 'sent whole, under its own id');
  }
  for (const h of block.hypotheses) assert.equal(h.proposition, inv.board.byId(h.id).proposition);
});

test('retained evidence can be cited and removed evidence cannot', async () => {
  const { inv } = await largeInvestigation();
  const h = inv.board.all().find(x => x.status === 'CONTRADICTED');
  const kept = h.evidenceRefs[0];
  const good = await summarise(inv, () => ({ summary: `${h.id} is contradicted by ${kept}.`, citedIds: [h.id, kept] }));
  assert.equal(good.narrative.source, 'MODEL');
  assert.match(good.narrative.contextNote, /not sent/);
  let removed;
  const bad = await summarise(inv, block => {
    const ids = new Set(block.evidence.map(e => e.id));
    removed = inv.ledger.records.map(r => r.id).find(id => !ids.has(id));
    return { summary: `Fifteen interactive elements were visible with no dialog open [${removed}].`, citedIds: [removed] };
  });
  assert.ok(removed);
  assert.equal(bad.narrative.source, 'DETERMINISTIC');
  assert.match(bad.narrative.modelNote, new RegExp(`unknown reference.*${removed}`));
});

test('when required evidence cannot fit, nothing is sent and the deterministic summary is used', async () => {
  const { inv } = await largeInvestigation();
  const { narrative, sent } = await summarise(inv, () => ({ summary: 'x', citedIds: [] }), { TRUSTLAYER_AI_MAX_INPUT_TOKENS: '900' });
  assert.equal(sent, null);
  assert.equal(narrative.source, 'DETERMINISTIC');
  assert.match(narrative.modelNote, /CONTEXT_TOO_LARGE/);
});

test('references follow the records: pruned, masked, required with their hypothesis, and never cut', () => {
  const evidence = Array.from({ length: 12 }, (_, i) => ({ id: `IV-${String(i + 1).padStart(3, '0')}`, summary: `record ${i + 1} `.repeat(30) }));
  const hypotheses = [{ id: 'H-001', evidenceRefs: ['IV-001'], proposition: 'kept', notes: ['See IV-001.'] },
    { id: 'H-002', evidenceRefs: ['IV-002', 'IV-012'], proposition: 'other', notes: ['See IV-002 and IV-012.'] }];
  const out = fitContext({ trusted: { hypotheses: hypotheses.map(h => ({ id: h.id, evidenceRefs: h.evidenceRefs })) }, untrusted: { hypotheses, evidence, pageText: 'long page text '.repeat(200) },
    budgetTokens: 900, dropOrder: [{ key: 'evidence', from: 'start' }, { key: 'hypotheses' }], protect: ['H-001'] });
  assert.equal(out.ok, true);
  const sent = new Set(out.untrusted.evidence.map(e => e.id));
  assert.ok(sent.has('IV-001'), 'evidence of a required hypothesis is required, though it is the oldest');
  assert.ok(!sent.has('IV-002'));
  const second = out.untrusted.hypotheses.find(h => h.id === 'H-002');
  if (second) { assert.deepEqual(second.evidenceRefs, ['IV-012'].filter(id => sent.has(id))); assert.match(second.notes[0], /\(record not sent\)/); }
  assert.doesNotMatch(JSON.stringify([out.trusted, out.untrusted]), /IV-002/);
  for (const e of out.untrusted.evidence) assert.equal(e.summary, evidence.find(x => x.id === e.id).summary);
  assert.match(out.untrusted.pageText, /\[text cut\]$/, 'free text that is shortened says so');
  assert.deepEqual(out.report.retainedIds.sort(), [...sent, ...out.untrusted.hypotheses.map(h => h.id)].sort());
  for (const id of out.report.omittedIds) assert.ok(!out.report.retainedIds.includes(id));
});
