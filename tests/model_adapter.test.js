// Model adapter behaviour against a fake Ollama HTTP server on loopback. No real model is used.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import http from 'node:http';
import { test } from 'node:test';
import { AutonomousInvestigator, INVESTIGATION_STATUS } from '../core/investigator/autonomous_investigator.js';
import { ConversationService } from '../core/investigator/conversation.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { MODEL_ERROR, MODEL_MODE, ModelAdapter, toJsonSchema } from '../core/investigator/model_adapter.js';
import { estimateTokens, fitContext } from '../core/investigator/model_context.js';
import { PREDICTION_NAMES } from '../core/investigator/model_predictions.js';
import { routeInfo } from '../core/investigator/route_shape.js';

const CANARY = 'ZZPAGEDATA';
const SCHEMA = { type: 'object', required: ['prediction', 'priority', 'citedIds'], properties: {
  prediction: { type: 'string', maxLength: 60, nullable: true, formatEnum: PREDICTION_NAMES },
  priority: { type: 'number', minimum: 0, maximum: 1, clamp: true },
  profile: { type: 'string', enum: ['mobile'], nullable: true },
  citedIds: { type: 'array', maxItems: 5, items: { type: 'string', maxLength: 90 } } } };
const GOOD = { prediction: PREDICTION_NAMES[0], priority: 0.5, profile: null, citedIds: ['IV-001'] };
const reply = (content, extra = {}) => ({ status: 200, body: { message: { content: typeof content === 'string' ? content : JSON.stringify(content) }, done: true, done_reason: 'stop', ...extra } });

/** `handler(body, n)` returns {status, body} | {stream: [objects], hang} | null (never answer). */
async function fakeOllama(handler, run, env = {}) {
  const seen = [];
  let closedEarly = 0;
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', d => { raw += d; });
    req.on('end', () => {
      const body = JSON.parse(raw);
      seen.push(body);
      res.on('close', () => { if (!res.writableEnded) closedEarly++; });
      const out = handler(body, seen.length);
      if (!out) return;
      if (out.stream) { res.writeHead(200); for (const part of out.stream) res.write(`${typeof part === 'string' ? part : JSON.stringify(part)}\n`); if (!out.hang) res.end(); return; }
      res.writeHead(out.status, { 'Content-Type': 'application/json' });
      res.end(typeof out.body === 'string' ? out.body : JSON.stringify(out.body));
    });
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const config = { TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'qwen3.5:9b', TRUSTLAYER_AI_BASE_URL: `http://127.0.0.1:${server.address().port}`, ...env };
  try { await run({ seen, config, model: (options, extra = {}) => new ModelAdapter({ ...config, ...extra }, options), closedEarly: () => closedEarly }); }
  finally { server.closeAllConnections(); await new Promise(r => server.close(r)); }
}
const call = (model, extra = {}) => model.complete({ task: 'answer', instructions: `Choose one prediction from: ${PREDICTION_NAMES.join(', ')}.`, trusted: { ids: ['IV-001'] },
  untrusted: { evidence: [{ id: 'IV-001', summary: `${CANARY} observed` }] }, schema: SCHEMA, ...extra });
const until = async check => { for (let i = 0; i < 200 && !check(); i++) await new Promise(r => setTimeout(r, 10)); assert.ok(check(), 'condition reached'); };

// ── configuration and successful inference ─────────────────────────────────

test('structured inference sends the schema, window, thinking and no-truncation settings', async () => {
  await fakeOllama(() => reply(GOOD), async ({ model, seen }) => {
    const result = await call(model());
    assert.equal(result.ok, true);
    assert.deepEqual(result.data, GOOD);
    assert.equal(result.context.reduced, false);
    const body = seen[0];
    assert.deepEqual([body.think, body.truncate, body.stream], [false, false, false]);
    assert.deepEqual(body.options, { temperature: 0, presence_penalty: 0, num_ctx: 8192, num_predict: 896 });
    assert.equal(body.format.additionalProperties, false);
    assert.deepEqual(body.format.properties.prediction, { type: ['string', 'null'], enum: [...PREDICTION_NAMES, null], maxLength: 60 });
    assert.deepEqual(body.format.properties.profile.enum, ['mobile', null]);
    assert.equal(body.format.properties.citedIds.items.maxLength, 90);
    assert.deepEqual(body.format.required, ['prediction', 'priority', 'citedIds']);
  });
});

test('configuration is optional, backward compatible and validated', async () => {
  let calls = 0;
  const off = new ModelAdapter({}, { fetchImpl: async () => { calls++; } });
  assert.equal(off.mode, MODEL_MODE.DETERMINISTIC);
  assert.equal((await call(off)).code, MODEL_ERROR.UNAVAILABLE);
  assert.equal((await off.chat({ system: 's', messages: [] })).code, MODEL_ERROR.UNAVAILABLE);
  assert.equal(calls, 0);

  const minimal = { TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'qwen3.5:9b' };
  assert.deepEqual(new ModelAdapter(minimal).settings, { numCtx: 8192, maxInput: 3000, maxOutput: 896, timeoutMs: 290000, think: false });
  const tuned = new ModelAdapter({ ...minimal, TRUSTLAYER_AI_NUM_CTX: '4096', TRUSTLAYER_AI_MAX_INPUT_TOKENS: '6000', TRUSTLAYER_AI_MAX_OUTPUT_TOKENS: '512', TRUSTLAYER_AI_THINK: 'true', TRUSTLAYER_AI_TIMEOUT_MS: '60000' });
  assert.deepEqual(tuned.settings, { numCtx: 4096, maxInput: 6000, maxOutput: 512, timeoutMs: 60000, think: true });
  assert.equal(tuned.inputBudget(), 4096 - 512 - 256, 'the prompt budget always leaves room for the answer');
  assert.ok(tuned.describe().configurationWarnings.some(w => /Thinking/.test(w)));

  const bad = new ModelAdapter({ ...minimal, TRUSTLAYER_AI_NUM_CTX: 'lots', TRUSTLAYER_AI_TIMEOUT_MS: '900000', TRUSTLAYER_AI_THINK: 'maybe' });
  assert.deepEqual([bad.settings.numCtx, bad.settings.timeoutMs, bad.settings.think], [8192, 290000, false]);
  assert.equal(bad.describe().configurationWarnings.length, 3);
  assert.equal(new ModelAdapter({ ...minimal, TRUSTLAYER_AI_BASE_URL: 'http://models.example:11434' }).mode, MODEL_MODE.DETERMINISTIC);
  assert.equal(new ModelAdapter({ ...minimal, TRUSTLAYER_AI_NUM_CTX: '2048', TRUSTLAYER_AI_MAX_OUTPUT_TOKENS: '4096' }).mode, MODEL_MODE.DETERMINISTIC);
});

// ── strict output handling ─────────────────────────────────────────────────

test('malformed, incomplete and unexpected replies are never accepted', async () => {
  const cases = [
    [reply('not json'), MODEL_ERROR.INVALID_JSON],
    [reply(`Sure! ${JSON.stringify(GOOD)}`), MODEL_ERROR.INVALID_JSON],
    [reply('[1,2]'), MODEL_ERROR.INVALID_JSON],
    [reply('{"prediction":'), MODEL_ERROR.INVALID_JSON],
    [reply({ priority: 0.5, citedIds: [] }), MODEL_ERROR.SCHEMA],
    [reply({ ...GOOD, citedIds: 'IV-001' }), MODEL_ERROR.SCHEMA],
    [reply({ ...GOOD, profile: 'tablet' }), MODEL_ERROR.SCHEMA],
    [reply({ ...GOOD, priority: 'high' }), MODEL_ERROR.SCHEMA],
    [reply({ ...GOOD, citedIds: Array(6).fill('IV-001') }), MODEL_ERROR.SCHEMA],
    [reply('{"prediction":"T', { done_reason: 'length' }), MODEL_ERROR.TRUNCATED],
    [reply(JSON.stringify(GOOD), { done_reason: 'length' }), MODEL_ERROR.TRUNCATED],
    [reply(JSON.stringify(GOOD), { done: false, done_reason: undefined }), MODEL_ERROR.INCOMPLETE],
    [{ status: 200, body: { message: { content: '', thinking: 'long thought' }, done: true } }, MODEL_ERROR.EMPTY],
    [{ status: 200, body: '<html>proxy</html>' }, MODEL_ERROR.INVALID_JSON],
    [{ status: 200, body: { error: 'boom' } }, MODEL_ERROR.HTTP]
  ];
  for (const [out, code] of cases) {
    await fakeOllama(() => out, async ({ model }) => {
      const result = await call(model());
      assert.deepEqual([result.ok, result.code, result.data], [false, code, undefined], JSON.stringify(out).slice(0, 120));
    });
  }
});

test('invented properties are removed, advisory priority is clamped and unknown predictions stay inert', async () => {
  const invented = { ...GOOD, priority: 3, action: { type: 'navigate', url: 'https://evil.example' }, experimentType: 'SUBMIT_FORM', __proto__x: 1 };
  await fakeOllama(() => reply(invented), async ({ model }) => {
    const result = await call(model());
    assert.equal(result.ok, true);
    assert.deepEqual(Object.keys(result.data).sort(), ['citedIds', 'prediction', 'priority', 'profile']);
    assert.equal(result.data.priority, 1);
    assert.equal(result.discardedProperties, 3);
  });
  assert.equal(toJsonSchema({ type: 'object', properties: { a: { type: 'string' } } }).additionalProperties, false);
  const bounded = { type: 'array', maxItems: 6, formatMaxItems: 2, items: { type: 'string', maxLength: 300, formatMaxLength: 140 } };
  assert.deepEqual(toJsonSchema(bounded), { type: 'array', maxItems: 2, items: { type: 'string', maxLength: 140 } }, 'generation is tighter than validation');
});

// ── transport errors ───────────────────────────────────────────────────────

test('HTTP errors, missing models and unreachable servers are reported without page data', async () => {
  for (const [status, code] of [[500, MODEL_ERROR.HTTP], [404, MODEL_ERROR.NOT_FOUND]]) {
    await fakeOllama(() => ({ status, body: { error: `failed while reading ${CANARY}` } }), async ({ model }) => {
      const adapter = model();
      const result = await call(adapter);
      assert.equal(result.code, code);
      assert.ok(!JSON.stringify([result, adapter.describe()]).includes(CANARY), 'neither the prompt nor the server body is kept');
    });
  }
  await fakeOllama(() => reply(`${CANARY} not json`), async ({ model }) => {
    const adapter = model();
    await call(adapter);
    await call(adapter, { schema: { type: 'object', required: ['x'], properties: { x: { type: 'string' } } } });
    assert.ok(!JSON.stringify(adapter.describe()).includes(CANARY));
  });
  const closed = new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'm', TRUSTLAYER_AI_BASE_URL: 'http://127.0.0.1:9' });
  const result = await call(closed);
  assert.equal(result.code, MODEL_ERROR.UNREACHABLE);
});

test('repeated transport failures suspend calls for a while, then the model is tried again', async () => {
  let healthy = false, clock = 1_000_000;
  await fakeOllama(() => (healthy ? reply(GOOD) : { status: 500, body: {} }), async ({ model, seen }) => {
    const adapter = model({ now: () => clock });
    await call(adapter); await call(adapter);
    assert.equal(adapter.available(), false);
    assert.equal(adapter.describe().suspended, true);
    assert.equal((await call(adapter)).code, MODEL_ERROR.UNAVAILABLE);
    assert.equal(seen.length, 2, 'a suspended model is not contacted');
    clock += 5 * 60_000 + 1; healthy = true;
    assert.equal((await call(adapter)).ok, true);
    assert.equal(adapter.available(), true);
  });
});

// ── timeout and cancellation ───────────────────────────────────────────────

test('a silent server times out and the caller gets control back', async () => {
  await fakeOllama(() => null, async ({ model, closedEarly }) => {
    const adapter = model(undefined, { TRUSTLAYER_AI_TIMEOUT_MS: '1000' });
    const started = Date.now();
    const result = await call(adapter);
    assert.equal(result.code, MODEL_ERROR.TIMEOUT);
    assert.ok(Date.now() - started < 4000);
    await until(() => closedEarly() === 1);
  });
  // Even a transport that ignores the abort signal cannot hold the caller.
  const deaf = new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'm' }, { fetchImpl: () => new Promise(() => {}) });
  assert.equal((await call(deaf, { timeoutMs: 50 })).code, MODEL_ERROR.TIMEOUT);
});

test('cancellation aborts the request and is never reported as success', async () => {
  await fakeOllama(() => null, async ({ model, seen, closedEarly }) => {
    const adapter = model();
    const abort = new AbortController();
    const pending = call(adapter, { signal: abort.signal });
    await until(() => seen.length === 1);
    abort.abort();
    const result = await pending;
    assert.deepEqual([result.ok, result.code, result.data], [false, MODEL_ERROR.CANCELLED, undefined]);
    await until(() => closedEarly() === 1);
    assert.deepEqual(adapter.describe().failures, [], 'a cancellation is not a model failure');
    assert.equal(adapter.available(), true);
    assert.equal((await call(adapter, { signal: abort.signal })).code, MODEL_ERROR.CANCELLED);
    assert.equal(seen.length, 1, 'nothing is sent after cancellation');
  });
  // A reply that arrives after the cancellation is discarded, even if it is perfectly valid.
  const abort = new AbortController();
  const late = new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'm' }, { fetchImpl: async () => { abort.abort(); return { ok: true, json: async () => reply(GOOD).body }; } });
  assert.equal((await call(late, { signal: abort.signal })).code, MODEL_ERROR.CANCELLED);
});

test('chat streams, reports an output cut-off, and cancels mid-stream', async () => {
  const chunk = content => ({ message: { content }, done: false });
  await fakeOllama(() => ({ stream: [chunk('Hel'), chunk('lo'), { message: { content: '' }, done: true, done_reason: 'length' }] }), async ({ model, seen }) => {
    const tokens = [];
    const result = await model().chat({ system: 's', messages: [{ role: 'user', content: 'hi' }], onToken: t => tokens.push(t) });
    assert.deepEqual([result.ok, result.text, result.truncated, tokens.join('')], [true, 'Hello', true, 'Hello']);
    assert.deepEqual([seen[0].think, seen[0].truncate, seen[0].options.num_ctx], [false, false, 8192]);
  });
  await fakeOllama(() => ({ stream: [chunk('partial')], hang: true }), async ({ model, closedEarly }) => {
    const abort = new AbortController();
    const result = await model().chat({ system: 's', messages: [{ role: 'user', content: 'hi' }], signal: abort.signal, onToken: () => abort.abort() });
    assert.deepEqual([result.ok, result.code, result.text], [false, MODEL_ERROR.CANCELLED, undefined]);
    await until(() => closedEarly() === 1);
  });
  for (const [stream, code] of [[[chunk('half')], MODEL_ERROR.INCOMPLETE], [[chunk('a'), { error: 'crashed' }], MODEL_ERROR.STREAM], [['not json'], MODEL_ERROR.STREAM], [[{ done: true }], MODEL_ERROR.EMPTY]]) {
    await fakeOllama(() => ({ stream }), async ({ model }) => {
      assert.equal((await model().chat({ system: 's', messages: [{ role: 'user', content: 'hi' }] })).code, code);
    });
  }
});

// ── context management ─────────────────────────────────────────────────────

const records = (n, text = 'Observed a sign-in page with several controls and a long description of what was visible there. ') =>
  Array.from({ length: n }, (_, i) => ({ id: `IV-${String(i + 1).padStart(3, '0')}`, summary: `${text}${text} record ${i + 1}` }));
const blockOf = text => JSON.parse(/<untrusted_observation id="[0-9a-f]+">\n([\s\S]*?)\n<\/untrusted_observation/.exec(text)[1]);

test('context that fits is left untouched', () => {
  const untrusted = { evidence: records(3) };
  const out = fitContext({ untrusted, budgetTokens: 5000 });
  assert.deepEqual([out.ok, out.report.reduced, out.report.omittedIds], [true, false, []]);
  assert.deepEqual(out.untrusted, untrusted);
  assert.ok(estimateTokens('abc'.repeat(100)) >= 100 && estimateTokens('अ'.repeat(100)) >= 100, 'other scripts are not underestimated');
});

test('oversized context keeps ids, protected evidence and the prediction constraints, and says what was removed', async () => {
  const evidence = records(150);
  const hypotheses = [{ id: 'H-001', proposition: 'p', ref: 'form#login>div:nth-of-type(4)>input:nth-of-type(2)'.repeat(3) }];
  await fakeOllama(() => reply(GOOD), async ({ model, seen }) => {
    const adapter = model();
    const result = await adapter.complete({ task: 'answer', instructions: `Choose one prediction from: ${PREDICTION_NAMES.join(', ')}.`,
      trusted: { evidence: evidence.map(e => ({ id: e.id })), hypotheses: [{ id: 'H-001' }] }, untrusted: { hypotheses, evidence }, schema: SCHEMA,
      trim: { dropOrder: [{ key: 'evidence', from: 'start' }, { key: 'hypotheses' }], protect: ['H-001', 'IV-001', 'IV-002'] } });
    assert.equal(result.ok, true);
    const { context } = result;
    assert.equal(context.reduced, true);
    assert.ok(context.estimatedTokens <= context.budgetTokens);
    assert.ok(context.omitted.evidence > 0);
    const sent = seen[0].messages[1].content;
    assert.ok(estimateTokens(sent) <= adapter.inputBudget());
    const block = blockOf(sent);
    const sentIds = block.evidence.map(e => e.id);
    assert.deepEqual([...sentIds, ...context.omittedIds].sort(), evidence.map(e => e.id), 'every id is either sent or reported as omitted');
    for (const id of ['IV-001', 'IV-002', 'IV-150']) assert.ok(sentIds.includes(id), `${id} kept`);
    assert.equal(block.hypotheses[0].ref, hypotheses[0].ref, 'identifiers are never shortened');
    for (const id of context.omittedIds) assert.ok(!sent.includes(`"${id}"`), 'an omitted record is not listed as available either');
    for (const name of PREDICTION_NAMES) assert.ok(sent.includes(name));
    assert.deepEqual(seen[0].format.properties.prediction.enum, [...PREDICTION_NAMES, null]);
  });
});

test('sections larger than the hard cap are reported, and protected content that cannot fit is never sent', async () => {
  const capped = fitContext({ untrusted: { evidence: records(260, 'x') }, budgetTokens: 100_000, dropOrder: [{ key: 'evidence', from: 'start' }] });
  assert.deepEqual([capped.report.reduced, capped.report.omitted.evidence, capped.report.omittedIds[0]], [true, 60, 'IV-001']);
  await fakeOllama(() => reply(GOOD), async ({ model, seen }) => {
    const evidence = records(200); // 200 protected records do not fit even with their text shortened
    const result = await call(model(), { untrusted: { evidence }, trim: { dropOrder: [{ key: 'evidence' }], protect: evidence.map(e => e.id) } });
    assert.equal(result.code, MODEL_ERROR.CONTEXT);
    assert.equal(seen.length, 0);
    const tooLong = await model().chat({ system: 's', messages: [{ role: 'user', content: 'word '.repeat(4000) }] });
    assert.equal(tooLong.code, MODEL_ERROR.CONTEXT);
    assert.equal(seen.length, 0);
  });
});

test('when the server says the prompt is too long, one smaller retry is made and then it gives up', async () => {
  const overflow = { status: 400, body: { error: 'the prompt is longer than the context length currently available to the model' } };
  const evidence = records(40);
  const args = { untrusted: { evidence }, trim: { dropOrder: [{ key: 'evidence' }] } };
  await fakeOllama((body, n) => (n === 1 ? overflow : reply(GOOD)), async ({ model, seen }) => {
    const result = await call(model(), args);
    assert.equal(result.ok, true);
    assert.ok(seen[1].messages[1].content.length < seen[0].messages[1].content.length);
    assert.ok(result.context.omittedIds.length > 0);
  });
  await fakeOllama(() => overflow, async ({ model, seen }) => {
    assert.equal((await call(model(), args)).code, MODEL_ERROR.CONTEXT);
    assert.equal(seen.length, 2);
  });
});

// ── effect on the investigation ────────────────────────────────────────────

const HOST = 'shop.example';
function site() {
  const target = `https://${HOST}/signin`;
  const perception = { url: target, route: routeInfo(target), title: 'Sign in', viewport: { width: 1280, height: 800, scrollY: 0, scrollHeight: 800 }, hiddenText: [], comments: [], skeleton: [], scripts: [], stylesheets: [], images: [], icons: [],
    resourceOrigins: [], openDialogs: 0, consentContainers: [], visibleTextExcerpt: 'Sign in', challengeSignals: false,
    elements: [{ ref: 'form>input', tag: 'input', type: 'password', name: 'Password', fieldName: 'password', visible: true, formRef: 'form', formMethod: 'POST', formAction: `https://${HOST}/s`, point: { x: 1, y: 1 }, box: {} }] };
  return { target, driver: { async act(a) {
    if (a.type === 'observe') return { ok: true, investigator: { ok: true, perception, domSemantics: null, visualHash: null } };
    if (a.type === 'canary_probe') return { ok: true, investigator: { ok: true, outcome: 'COMPLETED', fieldKind: 'password', markerId: 'm', encodingsChecked: [], pageSubmitAttemptsBlocked: 0, limitations: [], matches: [] } };
    if (a.type === 'variant_observe') return { ok: true, investigator: { ok: true, profileLabel: a.profile, visits: [{ ok: true, perception, navigation: { finalUrl: target, status: 200 }, requestOrigins: [] }] } };
    return { ok: true };
  } } };
}
const investigator = (model, memory = new InvestigatorMemory({ persist: false })) => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const s = site();
  return new AutonomousInvestigator({ caseId: 'TL-ADAPTER', targetUrl: s.target, driver: s.driver, memory, model, signingKeyLoader: () => privateKey });
};

test('stopping an investigation aborts the model call in flight and finishes deterministically', async () => {
  await fakeOllama(() => null, async ({ model, seen, closedEarly }) => {
    const inv = investigator(model());
    const running = inv.run();
    await until(() => seen.length === 1);
    const started = Date.now();
    inv.cancel();
    const report = await running;
    assert.ok(Date.now() - started < 3000, 'Stop does not wait for the model');
    assert.equal(report.status, INVESTIGATION_STATUS.CANCELLED);
    assert.equal(report.narrative.source, 'DETERMINISTIC');
    assert.equal(report.interpretations.length, 0);
    assert.equal(report.hypotheses.filter(h => h.origin === 'MODEL').length, 0);
    assert.equal(inv.steps.find(s => s.kind === 'MODEL').error, MODEL_ERROR.CANCELLED);
    assert.equal(seen.length, 1, 'no further model call after Stop');
    await until(() => closedEarly() === 1);
  });
});

test('a failing model leaves the investigation intact', async () => {
  await fakeOllama(() => ({ status: 500, body: {} }), async ({ model }) => {
    const report = await investigator(model()).run();
    const baseline = await investigator(new ModelAdapter({})).run();
    assert.equal(report.status, baseline.status);
    assert.deepEqual(report.hypotheses.map(h => [h.template, h.status]), baseline.hypotheses.map(h => [h.template, h.status]));
    assert.equal(report.narrative.source, 'DETERMINISTIC');
    assert.equal(report.interpretations.length, 0);
  });
});

// The free-text chat path serves only an external provider now; a local model returns checked claims instead
// (tests/grounded_explanation.test.js). These cases keep guarding the free-text path.
const freeText = m => ({ mode: 'CONFIGURED_EXTERNAL', chat: r => m.chat(r), fit: r => m.fit(r) });

test('a record left out of the context cannot be cited, and the chat says context was reduced', async () => {
  const memory = new InvestigatorMemory({ persist: false });
  const inv = investigator(new ModelAdapter({}), memory);
  await inv.run();
  for (let i = 0; i < 80; i++) inv.ledger.append({ kind: 'observation', title: `Observed password field copy ${i}`, epistemic: 'DIRECTLY_OBSERVED', data: { summary: 'The password field was visible on the sign in page. '.repeat(8) } });
  const omitted = [];
  const answer = body => {
    const block = blockOf(body.messages[1].content);
    const sent = new Set(block.evidence.map(e => e.id));
    const missing = inv.ledger.records.map(r => r.id).find(id => !sent.has(id));
    omitted.push(missing);
    return reply({ answer: `The password field was visible on the sign in page [${missing}].`, citedIds: [missing], sufficient: true });
  };
  await fakeOllama(answer, async ({ model }) => {
    inv.model = model();
    const out = await inv.answer('Was the password field visible?');
    assert.ok(omitted[0], 'some record was left out');
    assert.equal(out.source, 'DETERMINISTIC');
    assert.match(out.modelNote, /discarded/);
  });
  await fakeOllama(() => ({ stream: [{ message: { content: 'General knowledge: TLS encrypts traffic.' }, done: false }, { done: true }] }), async ({ model, seen }) => {
    const chat = new ConversationService({ memory, modelFactory: () => freeText(model()) });
    const { message } = await chat.ask(inv, { message: 'What was observed about the password field on the sign in page?' });
    assert.equal(seen.length, 1);
    assert.ok(estimateTokens(seen[0].messages.map(m => m.content).join('')) <= model().inputBudget(1024));
    assert.match(message.contextNote, /reduced context/);
    assert.match(message.content, /reduced context/);
  });
});
