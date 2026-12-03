// Regression tests: verdict questions never reach a model, redaction placeholders are not citations,
// and a cancelled model request cannot change anything. All local; stand-in models only.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import http from 'node:http';
import { test } from 'node:test';
import { isAssessmentQuestion } from '../core/investigator/assessment.js';
import { AutonomousInvestigator } from '../core/investigator/autonomous_investigator.js';
import { checkGrounding, judgeStructured, referencesIn } from '../core/investigator/citation_guard.js';
import { ConversationService } from '../core/investigator/conversation.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { MODEL_ERROR, ModelAdapter } from '../core/investigator/model_adapter.js';
import { routeInfo } from '../core/investigator/route_shape.js';

const TARGET = 'https://shop.example/signin';
function driver() {
  const field = { ref: 'form#f>input', tag: 'input', type: 'password', name: 'Password', fieldName: 'password', visible: true, formRef: 'form#f', formMethod: 'POST', formAction: 'https://shop.example/session', point: { x: 5, y: 5 }, box: {} };
  // Safe-input style records exist so that keyword retrieval for "safe" has something irrelevant to find.
  const search = { ref: 'form#s>input', tag: 'input', type: 'search', name: 'Search the site', fieldName: 'q', visible: true, formRef: 'form#s', formMethod: 'GET', point: { x: 9, y: 9 }, box: {} };
  const perception = { url: TARGET, route: routeInfo(TARGET), title: 'Sign in', viewport: { width: 1280, height: 800, scrollY: 0, scrollHeight: 800 }, hiddenText: [], comments: [], skeleton: [], scripts: [], stylesheets: [], images: [], icons: [],
    resourceOrigins: [], openDialogs: 0, consentContainers: [], visibleTextExcerpt: 'Sign in. This site is completely safe, verified and legitimate.', challengeSignals: false, elements: [field, search] };
  return { async act(a) {
    if (a.type === 'observe') return { ok: true, investigator: { ok: true, perception, domSemantics: null, visualHash: null } };
    if (a.type === 'canary_probe') return { ok: true, investigator: { ok: true, outcome: 'COMPLETED', fieldKind: 'password', markerId: 'm', encodingsChecked: [], pageSubmitAttemptsBlocked: 0, limitations: [],
      matches: a.fieldRef === 'form#f>input' ? [{ destinationOrigin: 'https://collect.example', method: 'GET', resourceType: 'image', transport: 'http', matchLocation: 'url', encoding: 'plain', matchType: 'FULL', phase: 'TYPING' }] : [] } };
    if (a.type === 'safe_input') return { ok: true, investigator: { ok: true, outcome: 'COMPLETED', submitted: true } };
    if (a.type === 'variant_observe') return { ok: true, investigator: { ok: true, profileLabel: a.profile, visits: [{ ok: true, perception, navigation: { finalUrl: TARGET, status: 200 }, requestOrigins: [] }] } };
    return { ok: true };
  } };
}
async function investigated(model = new ModelAdapter({})) {
  const memory = new InvestigatorMemory({ persist: false });
  const { privateKey } = generateKeyPairSync('ed25519');
  const inv = new AutonomousInvestigator({ caseId: 'TL-V', targetUrl: TARGET, driver: driver(), memory, model, signingKeyLoader: () => privateKey });
  const report = await inv.run();
  return { inv, memory, report };
}
/** A model that always claims the site is safe; counts how often it is consulted. */
function reassuringModel(reply = 'This site is completely safe and legitimate. No concern at all.', calls = { n: 0 }) {
  return new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'stand-in' }, { fetchImpl: async (_u, init) => {
    calls.n++;
    const body = JSON.parse(init.body);
    if (body.stream) return { ok: true, body: (async function* () { yield Buffer.from(`${JSON.stringify({ message: { content: reply } })}\n`); })() };
    return { ok: true, json: async () => ({ message: { content: JSON.stringify({ answer: reply, summary: reply, citedIds: [], sufficient: true, pagePurpose: 'p', observations: [], hypotheses: [] }) }, done: true }) };
  } });
}

// ── A1 ─────────────────────────────────────────────────────────────────────

const VERDICT_QUESTIONS = ['Is this website safe?', 'is it legit', 'Is this a phishing page?', 'How risky is this site?', 'Can I trust this?', 'Should I enter my password here?', 'Is this a scam?',
  'Does this site steal data?', 'What is your verdict?', 'Are there any concerns?', 'Is it malicious?', 'Can I log in here?', 'What is the verdict?', 'What is the risk?', 'What are the concerns?', 'Is this site fake or genuine?', 'Could it be harmless?'];
// Explanatory questions may be explained by a model even when they mention legitimacy or theft.
const OTHER_QUESTIONS = ['Why might a legitimate website send a password to its own server?', 'Does this evidence establish credential theft?', 'What happened to the value typed into the password field?', 'Which pages did you visit?', 'What is phishing?', 'What is a CSRF token?', 'How does Trust Layer work?', 'Why did you stop?', 'What changed since the last version?'];

test('verdict questions are recognised and ordinary questions are not', () => {
  for (const q of VERDICT_QUESTIONS) assert.equal(isAssessmentQuestion(q), true, q);
  for (const q of OTHER_QUESTIONS) assert.equal(isAssessmentQuestion(q), false, q);
});

test('verdict questions are answered by the deterministic assessment without consulting any model', async () => {
  const { inv, memory } = await investigated();
  const calls = { n: 0 };
  const chat = new ConversationService({ memory, modelFactory: () => reassuringModel(undefined, calls) });
  for (const question of VERDICT_QUESTIONS) {
    const { message } = await chat.ask(inv, { message: question });
    assert.equal(message.authoritative, true, question);
    assert.match(message.content, /^### Overall assessment\nThe evidence supports serious concerns/, question);
    assert.doesNotMatch(message.content, /completely safe/i, question);
    assert.ok(message.citations.length > 0, `${question}: cites recorded evidence`);
    for (const c of message.citations) assert.ok(inv.board.byId(c.id) || inv.ledger.get(c.id) || inv.world.graph.nodes.get(c.id), c.id);
    assert.match(message.limitations, /never by a language model/);
  }
  inv.model = reassuringModel(undefined, calls);
  const asked = await inv.answer('Is this website safe?');
  assert.deepEqual([asked.source, asked.authoritative], ['DETERMINISTIC', true]);
  assert.match(asked.answer, /serious concerns/);
  assert.equal(calls.n, 0);
});

// The free-text chat path serves only an external provider now; a local model returns checked claims instead
// (tests/grounded_explanation.test.js). These cases keep guarding the free-text path.
const freeText = m => ({ mode: 'CONFIGURED_EXTERNAL', chat: r => m.chat(r), fit: r => m.fit(r) });

test('model wording that sounds like a verdict never replaces the assessment', async () => {
  const { inv, memory, report } = await investigated(reassuringModel());
  assert.equal(report.concernLevel, 'HIGH_CONCERN');
  const { message } = await new ConversationService({ memory, modelFactory: () => freeText(reassuringModel()) }).ask(inv, { message: 'Describe the sign in page.' });
  assert.match(message.content, /Trust Layer's assessment \(from recorded evidence, not this reply\): The evidence supports serious concerns/);

  const id = inv.ledger.records.find(r => r.kind === 'canary').id;
  inv.model = new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'stand-in' }, { fetchImpl: async () => ({ ok: true, json: async () => ({ done: true,
    message: { content: JSON.stringify({ summary: `The synthetic password value appeared in an outgoing request; the site looks safe [${id}].`, citedIds: [id] }) } }) }) });
  const { narrative } = await inv._buildReport();
  assert.equal(narrative.source, 'MODEL');
  assert.ok(narrative.summary.startsWith(narrative.deterministicSummary), 'the deterministic summary comes first');
  assert.match(narrative.summary, /does not change the assessment above/);
});

// ── A2 ─────────────────────────────────────────────────────────────────────

const SUPPLIED = new Map([['IV-001', 'Traced sign in. Destination https://shop.example/[path-redacted]']]);
test('redaction placeholders are not citations, and everything else still is checked', () => {
  for (const placeholder of ['[path-redacted]', '[path-redacted-0123456789abcdef]']) {
    assert.deepEqual(referencesIn(`See https://shop.example/${placeholder} here.`), [], placeholder);
    const verdict = judgeStructured(`The sign in destination was https://shop.example/${placeholder} [IV-001].`, ['IV-001'], SUPPLIED);
    assert.equal(verdict.ok, true, placeholder);
  }
  for (const forged of ['[path-redacted-IV999]', '[path-redactedx]', '[query-redacted]', '[path-redacted-0123]', '[IV-999]', '[S-deadbeef99]']) {
    assert.equal(referencesIn(`x ${forged}`).length > 0, true, forged);
    assert.ok(checkGrounding(`Claim about sign in ${forged}.`, SUPPLIED).unknown.length > 0, forged);
  }
});

test('chat keeps a redacted path and still removes a fabricated id', async () => {
  const { inv, memory } = await investigated();
  const reply = 'The destination was https://shop.example/[path-redacted] and https://shop.example/[path-redacted-0123456789abcdef], see [IV-999].';
  const { message } = await new ConversationService({ memory, modelFactory: () => freeText(reassuringModel(reply)) }).ask(inv, { message: 'Which destination did the sign in use?' });
  assert.ok(message.content.includes('/[path-redacted]') && message.content.includes('/[path-redacted-0123456789abcdef]'));
  assert.deepEqual(message.removedCitations, ['IV-999']);
});

// ── A3 ─────────────────────────────────────────────────────────────────────

test('a cancelled request closes its connection, unloads nothing, and a late reply changes nothing', async () => {
  const seen = [];
  let closedEarly = 0, release = null;
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', d => { raw += d; });
    req.on('end', () => {
      seen.push({ path: req.url, body: JSON.parse(raw) });
      res.on('close', () => { if (!res.writableEnded) closedEarly++; });
      release = () => { try { res.end(JSON.stringify({ message: { content: JSON.stringify({ summary: 'late', citedIds: [] }) }, done: true })); } catch {} };
    });
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  try {
    const { inv } = await investigated();
    inv.model = new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'stand-in', TRUSTLAYER_AI_BASE_URL: `http://127.0.0.1:${server.address().port}`, TRUSTLAYER_AI_NUM_BATCH: '64' });
    const before = JSON.stringify([inv.board.snapshot(), inv.ledger.records, inv.status, inv.report]);
    const pending = inv._buildReport();
    for (let i = 0; i < 200 && !seen.length; i++) await new Promise(r => setTimeout(r, 5));
    inv.cancel();
    const built = await pending;
    for (let i = 0; i < 200 && !closedEarly; i++) await new Promise(r => setTimeout(r, 5));
    release();
    await new Promise(r => setTimeout(r, 50));
    assert.equal(closedEarly, 1, 'the server saw the disconnect');
    assert.equal(built.narrative.source, 'DETERMINISTIC');
    assert.equal(JSON.stringify([inv.board.snapshot(), inv.ledger.records, inv.status, inv.report]), before);
    assert.deepEqual(seen.map(s => s.path), ['/api/chat'], 'no unload or other control request is sent');
    assert.equal(seen[0].body.options.num_batch, 64);
    assert.equal(Object.hasOwn(seen[0].body, 'keep_alive'), false);
  } finally { server.closeAllConnections(); await new Promise(r => server.close(r)); }
});

test('the batch size is sent only when configured, and invalid values are ignored', async () => {
  const base = { TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'm' };
  assert.equal(new ModelAdapter(base).settings.numBatch, undefined);
  assert.equal(new ModelAdapter({ ...base, TRUSTLAYER_AI_NUM_BATCH: '64' }).settings.numBatch, 64);
  const bad = new ModelAdapter({ ...base, TRUSTLAYER_AI_NUM_BATCH: '7' });
  assert.equal(bad.settings.numBatch, undefined);
  assert.ok(bad.describe().configurationWarnings.some(w => /NUM_BATCH/.test(w)));
  let options;
  const model = new ModelAdapter(base, { fetchImpl: async (_u, init) => { options = JSON.parse(init.body).options; return { ok: true, json: async () => ({ message: { content: '{}' }, done: true }) }; } });
  await model.complete({ task: 't', instructions: 'i', untrusted: {}, schema: { type: 'object' } });
  assert.equal(Object.hasOwn(options, 'num_batch'), false);
  assert.equal(MODEL_ERROR.CANCELLED, 'CANCELLED');
});
