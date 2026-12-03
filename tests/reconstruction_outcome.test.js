// A site that answers but cannot be observed is never reported as a completed reconstruction, and a broken website is
// never reported as a suspicious one. Stand-in browser only (no Docker); the real-fixture runs are in the counterexample report.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { AutonomousInvestigator } from '../core/investigator/autonomous_investigator.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { ModelAdapter } from '../core/investigator/model_adapter.js';
import { assessReconstruction, pageQuality } from '../core/investigator/reconstruction_outcome.js';
import { routeInfo } from '../core/investigator/route_shape.js';
import { classifyNavigationFailure } from '../core/investigators/worker_result_status.js';

const health = (over = {}) => ({ documentStatus: 200, documentError: null, failed: [], failedCount: 0, errors: [], errorCount: 0, consoleErrors: 0, ...over });
const perception = (url, over = {}) => ({ url, route: routeInfo(url), title: '', lang: 'en', viewport: { width: 1280, height: 800, scrollY: 0, scrollHeight: 800 }, elements: [], hiddenText: [], comments: [], skeleton: [], scripts: [], stylesheets: [], images: [], icons: [],
  resourceOrigins: [], openDialogs: 0, consentContainers: [], visibleTextExcerpt: '', challengeSignals: false, regions: [], loadingSignals: { ariaBusy: 0, loadingText: false }, errorPage: false, health: health(), ...over });
const link = (n, href) => ({ ref: `a#l${n}`, tag: 'a', name: `Link ${n}`, href, visible: true, point: { x: 1, y: 1 }, box: {} });
const TARGET = 'https://shop.invalid/site/';

/** The investigator against a browser that always shows the given page. */
async function investigate(shown, { status } = {}) {
  const { privateKey } = generateKeyPairSync('ed25519');
  const driver = { async act(a) {
    if (a.type === 'observe') return { ok: true, investigator: { ok: true, perception: shown, domSemantics: null, visualHash: null } };
    if (a.type === 'variant_observe') return { ok: true, investigator: { ok: true, profileLabel: a.profile, visits: [{ ok: true, perception: shown, navigation: { finalUrl: TARGET, status: 200 }, requestOrigins: [] }] } };
    return { ok: true };
  } };
  const inv = new AutonomousInvestigator({ caseId: 'TL-OUTCOME', targetUrl: TARGET, driver, memory: new InvestigatorMemory({ persist: false }), model: new ModelAdapter({}), signingKeyLoader: () => privateKey,
    caseBridge: { caseFacts: () => ({ httpStatus: status ?? 200, renderStatus: null, failureCategory: null }) } });
  await inv.run();
  return inv;
}

/** The parts of an investigator that the assessment reads. */
function fake(pages, { barrier = false, differential = 0 } = {}) {
  const states = new Map(), observations = new Map();
  pages.forEach(([id, , shown]) => { states.set(id, { stateId: id, label: id, title: id }); observations.set(id, { first: { perception: shown }, latest: { perception: shown } }); });
  return { world: { states, frontier: new Map() }, stateObservations: observations, startStateId: pages[0][0], humanAssistance: barrier ? [{ label: 'sign-in' }] : [],
    ledger: { records: Array.from({ length: differential }, () => ({ kind: 'differential', data: { classification: 'STRUCTURE_DIFFERS' } })) } };
}

test('page quality tells a blank page, a loading screen, a crashed script, an error page and an HTTP error apart', () => {
  assert.equal(pageQuality(perception(TARGET)).kind, 'BLANK');
  assert.equal(pageQuality(perception(TARGET, { visibleTextExcerpt: 'Loading your workspace…', loadingSignals: { ariaBusy: 1, loadingText: true } })).kind, 'LOADING');
  assert.equal(pageQuality(perception(TARGET, { health: health({ errorCount: 1, errors: ['boom'] }) })).kind, 'SCRIPT_ERROR');
  assert.equal(pageQuality(perception('[chrome-error: URL omitted]', { errorPage: true, health: health({ documentStatus: 302, documentError: 'ERR_TOO_MANY_REDIRECTS' }) })).kind, 'ERROR_PAGE');
  const notFound = pageQuality(perception(TARGET, { visibleTextExcerpt: 'Not found', health: health({ documentStatus: 404 }) }));
  assert.deepEqual([notFound.kind, notFound.httpStatus], ['HTTP_ERROR', 404]);
  const ok = pageQuality(perception(TARGET, { visibleTextExcerpt: 'Welcome to the shop and its catalogue', elements: [link(1, `${TARGET}a`)], health: health({ failedCount: 3, failed: [{ type: 'stylesheet', status: 404 }] }) }));
  assert.deepEqual([ok.kind, ok.failedResources], ['RENDERED', 3], 'a page with missing resources still rendered');
});

test('A blank website: HTTP 200, nothing observable, no map and no reassuring concern level', async () => {
  const inv = await investigate(perception(TARGET));
  const outcome = inv.reconstructionOutcome();
  assert.deepEqual([outcome.kind, outcome.stage, outcome.mapPossibility], ['NOT_OBSERVABLE', 'BROWSER_RENDERING', 'NONE']);
  assert.match(outcome.headline, /answered \(HTTP 200\), but nothing meaningful could be observed/);
  assert.match(outcome.explanation, /not a finding about whether the address is safe or unsafe/);
  assert.equal(inv.completion().reconstruction, 'NOT_OBSERVABLE');
  assert.equal(inv.report.concernLevel, 'INSUFFICIENT_INFORMATION');
  assert.match(inv.report.concernLevelNote, /no concern level can be given/);
  assert.equal(inv.applicationMap.mapStatus.status, 'EMPTY');
  assert.equal(inv.applicationMap.reconstruction.kind, 'NOT_OBSERVABLE');
  assert.equal(inv.report.reconstructionOutcome.mapPossibility, 'NONE');
});

test('B script crash and D infinite loading are distinguished from a successful render, and say why', async () => {
  const crash = (await investigate(perception(TARGET, { health: health({ errorCount: 2, errors: ['fixture: main bundle failed to start'] }) }))).reconstructionOutcome();
  assert.deepEqual([crash.kind, crash.mapPossibility], ['NOT_OBSERVABLE', 'NONE']);
  assert.match(crash.failed[0], /script failed \("fixture: main bundle failed to start"\)/);
  const loading = (await investigate(perception(TARGET, { visibleTextExcerpt: 'Loading your workspace…', loadingSignals: { ariaBusy: 1, loadingText: true } }))).reconstructionOutcome();
  assert.deepEqual([loading.kind, loading.mapPossibility], ['NOT_OBSERVABLE', 'NONE']);
  assert.match(loading.failed[0], /stayed on a loading message/);
});

test('I redirect loop: the browser could not load the address, and that is the stage that failed', async () => {
  const loop = await investigate(perception('[chrome-error: URL omitted]', { errorPage: true, health: health({ documentStatus: 302, documentError: 'ERR_TOO_MANY_REDIRECTS' }) }), { status: 302 });
  const outcome = loop.reconstructionOutcome();
  assert.deepEqual([outcome.kind, outcome.stage, outcome.mapPossibility], ['UNREACHABLE', 'HTTP_ACCESS', 'NONE']);
  assert.match(outcome.explanation, /redirects in a loop/);
  assert.equal(loop.completion().reconstruction, 'UNREACHABLE');
  assert.equal(loop.applicationMap.mapStatus.status, 'EMPTY');
});

test('a page that renders, with missing resources and a script error, is still reconstructed, with the problems named', async () => {
  const page = perception(TARGET, { title: 'Contoso', visibleTextExcerpt: 'Contoso Shop. Our catalogue is loading from app.js.', elements: [link(1, `${TARGET}a`)], regions: [{ kind: 'main', ref: 'main', label: '', box: { x: 0, y: 0, w: 1, h: 1 } }],
    health: health({ failedCount: 3, failed: [{ type: 'stylesheet', status: 404 }, { type: 'script', status: 404 }, { type: 'image', status: 404 }], errorCount: 1 }) });
  const outcome = (await investigate(page)).reconstructionOutcome();
  assert.equal(outcome.kind, 'OBSERVED');
  assert.equal(outcome.mapPossibility, 'UNRESOLVED');
  assert.ok(outcome.failed.some(f => /3 failed resources \(stylesheet HTTP 404, script HTTP 404, image HTTP 404\)/.test(f)));
  assert.ok(outcome.failed.some(f => /still said it was loading/.test(f)));
});

test('E broken navigation and G server errors: the observed page and the failed attempts are kept apart', () => {
  const inv = fake([['home', '/', perception(TARGET, { visibleTextExcerpt: 'Northwind home page with sections', elements: [link(1, `${TARGET}products`)] })],
    ['p1', '/products', perception(`${TARGET}products`, { visibleTextExcerpt: 'Not found', health: health({ documentStatus: 404 }) })],
    ['p2', '/pricing', perception(`${TARGET}pricing`, { visibleTextExcerpt: 'Service unavailable', health: health({ documentStatus: 503 }) })]]);
  const outcome = assessReconstruction(inv);
  assert.deepEqual([outcome.kind, outcome.stage, outcome.mapPossibility], ['PARTIAL', 'EXPLORATION', 'PARTIAL']);
  assert.match(outcome.headline, /1 page state observed; 2 navigation attempts failed \(HTTP 404, HTTP 503\)/);
  assert.ok(outcome.failed.some(f => /The server answered HTTP 404/.test(f)));
  assert.ok(outcome.unknown.some(u => /behind the failed navigation attempts/.test(u)));
});

test('J delayed rendering: an empty first look that filled in is delayed content, not a failure', () => {
  const inv = fake([['first', '/', perception(TARGET)], ['later', '/', perception(TARGET, { visibleTextExcerpt: 'Delayed app. Main content arrived.', elements: [link(1, `${TARGET}page2`)] })]]);
  const outcome = assessReconstruction(inv);
  assert.equal(outcome.kind, 'OBSERVED');
  assert.ok(outcome.observed.some(o => /appeared after a delay/.test(o)));
  assert.equal(outcome.failed.length, 0);
});

test('K session-dependent: fresh sessions that saw a different structure are stated, not merged away', () => {
  const inv = fake([['home', '/', perception(TARGET, { visibleTextExcerpt: 'Session site layout one', elements: [link(1, `${TARGET}a`)] })]], { differential: 2 });
  const outcome = assessReconstruction(inv);
  assert.equal(outcome.sessionVariants, 2);
  assert.ok(outcome.observed.some(o => /2 fresh sessions saw a different structure/.test(o)));
});

test('H access barrier is recorded and nothing behind it is claimed', () => {
  const inv = fake([['home', '/', perception(TARGET, { visibleTextExcerpt: 'Public information and a sign in link', elements: [link(1, `${TARGET}login`)] })]], { barrier: true });
  const outcome = assessReconstruction(inv);
  assert.ok(outcome.failed.some(f => /access barrier/.test(f)) && outcome.unknown.some(u => /behind the access barrier/.test(u)));
  assert.notEqual(outcome.mapPossibility, 'COMPLETE');
});

test('an empty document is reported as empty, not as a page that failed to finish loading', () => {
  assert.equal(classifyNavigationFailure({ httpStatus: 200, renderedText: '', domNodes: 4, renderStatus: 'RENDER_TIMEOUT' }).failureCategory, 'EMPTY_DOCUMENT');
  assert.equal(classifyNavigationFailure({ httpStatus: 200, renderedText: 'Loading your workspace…', domNodes: 12, renderStatus: 'RENDER_TIMEOUT' }).failureCategory, 'NAVIGATION_TIMEOUT');
  assert.notEqual(classifyNavigationFailure({ httpStatus: 302, renderedText: '', domNodes: 4, navigationError: 'net::ERR_TOO_MANY_REDIRECTS' })?.failureCategory, 'EMPTY_DOCUMENT');
});

test('H: links that lead to a sign-in page are recorded as a boundary; fresh-session variants are not failures', () => {
  const login = perception(`${TARGET}login`, { visibleTextExcerpt: 'Sign in with your email and password', elements: [{ ...link(9, '#'), tag: 'input', type: 'password', name: 'Password' }] });
  const inv = fake([['home', '/', perception(TARGET, { visibleTextExcerpt: 'Public information about the company', elements: [link(1, `${TARGET}dashboard`)] })], ['login', '/login', login]]);
  inv.world.graph = { links: ({ type }) => (type === 'TRANSITIONS_TO' ? [{ from: 'home', to: 'login', props: { label: 'Dashboard' } }] : []) };
  inv.world.states.set('variant', { stateId: 'variant', label: 'Home [variant:mobile]' });
  const outcome = assessReconstruction(inv);
  assert.ok(outcome.failed.some(f => /"Dashboard"\) led to a sign-in page\. No credentials were entered/.test(f)));
  assert.ok(outcome.unknown.some(u => /behind the access barrier or the sign-in page/.test(u)));
  assert.equal(outcome.states.some(s => s.stateId === 'variant'), false, 'a state with no observation in the main browser is a variant, not a failed page');
  assert.equal(outcome.sessionVariants, 1);
  assert.equal(outcome.kind, 'OBSERVED');
  assert.equal(outcome.mapPossibility, 'UNRESOLVED');
});

test('L: route changes made inside the page are reported as not tested when opened directly', () => {
  const inv = fake([['home', '/', perception(TARGET, { visibleTextExcerpt: 'Nested app with items to open', elements: [link(1, `${TARGET}app/items`)] })],
    ['items', '/app/items', perception(`${TARGET}app/items`, { visibleTextExcerpt: 'Items list shown by the client router', elements: [link(2, `${TARGET}app/items/1`)] })],
    ['about', '/about', perception(`${TARGET}about`, { visibleTextExcerpt: 'About page loaded from the server', elements: [link(3, TARGET)] })]]);
  inv.ledger.records.push({ id: 'IV-1', kind: 'navigation', data: { documentRequests: 0 } }, { id: 'IV-2', kind: 'navigation', data: { documentRequests: 1 } });
  inv.ledger.get = id => inv.ledger.records.find(r => r.id === id);
  inv.world.graph = { links: ({ type }) => (type === 'TRANSITIONS_TO' ? [{ from: 'home', to: 'items', evidenceRefs: ['IV-1'], props: { label: 'Items' } }, { from: 'home', to: 'about', evidenceRefs: ['IV-2'], props: { label: 'About' } }] : []) };
  const outcome = assessReconstruction(inv);
  assert.ok(outcome.unknown.some(u => /1 route change happened inside the page without a new document request; whether those addresses also work when opened directly was not tested/.test(u)));
  assert.equal(outcome.mapPossibility, 'COMPLETE');
});

test('failure wording: a crashed page is not described as HTTP 200, and a missing resource says what it was', () => {
  const inv = fake([['home', '/', perception(TARGET, { visibleTextExcerpt: 'Shell page with links to sections', elements: [link(1, `${TARGET}a`)], health: health({ failedCount: 2, failed: [{ type: 'stylesheet', status: 404 }, { type: 'image', error: 'ERR_CONNECTION_RESET' }] }) })],
    ['crash', '/reports', perception(`${TARGET}reports`, { health: health({ errorCount: 1, errors: ['router crashed'] }) })]]);
  const outcome = assessReconstruction(inv);
  assert.match(outcome.headline, /1 navigation attempt failed \(script error\)/);
  assert.doesNotMatch(outcome.headline, /HTTP 200/);
  assert.ok(outcome.failed.some(f => /2 failed resources \(stylesheet HTTP 404, image ERR_CONNECTION_RESET\)/.test(f)));
  assert.doesNotMatch(outcome.failed.join(' '), /undefined/);
});
