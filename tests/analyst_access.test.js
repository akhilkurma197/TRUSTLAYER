// The website's analyst: which investigation a question reaches, saved reports, isolation, and the hosted option.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { createApp } from '../backend/server.js';
import { AutonomousInvestigator } from '../core/investigator/autonomous_investigator.js';
import { ConversationService } from '../core/investigator/conversation.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { ModelAdapter, MODEL_MODE } from '../core/investigator/model_adapter.js';
import { restoreInvestigation } from '../core/investigator/restore_report.js';
import { routeInfo } from '../core/investigator/route_shape.js';

const TARGET = 'https://shop.example/signin';
const driver = { async act(a) {
  const perception = { url: TARGET, route: routeInfo(TARGET), title: 'Sign in', viewport: { width: 1280, height: 800, scrollY: 0, scrollHeight: 800 }, hiddenText: [], comments: [], skeleton: [], scripts: [], stylesheets: [], images: [], icons: [],
    resourceOrigins: [], openDialogs: 0, consentContainers: [], visibleTextExcerpt: 'Sign in', challengeSignals: false, elements: [] };
  if (a.type === 'observe') return { ok: true, investigator: { ok: true, perception, domSemantics: null, visualHash: null } };
  if (a.type === 'variant_observe') return { ok: true, investigator: { ok: true, profileLabel: a.profile, visits: [{ ok: true, perception, navigation: { finalUrl: TARGET, status: 200 }, requestOrigins: [] }] } };
  return { ok: true };
} };
async function investigated(memory) {
  const { privateKey } = generateKeyPairSync('ed25519');
  const inv = new AutonomousInvestigator({ caseId: 'TL-AN', targetUrl: TARGET, driver, memory, model: new ModelAdapter({}), signingKeyLoader: () => privateKey });
  await inv.run();
  return inv;
}

test('a saved report is reopened only when its signature and chain verify, and it cannot act', async () => {
  const memory = new InvestigatorMemory({ persist: false });
  const original = await investigated(memory);
  const restored = restoreInvestigation(original.signed, memory);
  assert.equal(restored.id, original.id);
  assert.deepEqual(restored.board.snapshot().map(h => [h.id, h.status]), original.board.snapshot().map(h => [h.id, h.status]));
  assert.equal((await restored.driver.act({ type: 'observe' })).ok, false);
  const { message } = await new ConversationService({ memory, modelFactory: () => new ModelAdapter({}) }).ask(restored, { message: 'What did you observe?' });
  assert.ok(message.content.length > 0);
  const tampered = structuredClone(original.signed);
  tampered.report.hypotheses[0].status = 'SUPPORTED';
  assert.throws(() => restoreInvestigation(tampered, memory), /failed verification/);
});

test('a conversation never carries over to another investigation, even of the same case', async () => {
  const memory = new InvestigatorMemory({ persist: false });
  const first = await investigated(memory), second = await investigated(memory);
  const chat = new ConversationService({ memory, modelFactory: () => new ModelAdapter({}) });
  const a = await chat.ask(first, { message: 'What did you observe?' });
  const b = await chat.ask(second, { conversationId: a.conversationId, message: 'And now?' });
  assert.notEqual(b.conversationId, a.conversationId);
  assert.equal(memory.getConversation(a.conversationId).messages.length, 2);
});

test('the case chat answers only for an investigation of that case', async () => {
  const apiToken = randomBytes(32).toString('base64url');
  const cases = new Map(), memory = new InvestigatorMemory({ persist: false });
  const server = createApp({ apiToken, cases, investigatorMemory: memory, createModelAdapter: () => new ModelAdapter({}), investigateCase: async () => {} }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (path, body, extra = {}) => fetch(`${base}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiToken}`, ...extra }, body: JSON.stringify(body) });
  try {
    const created = await (await post('/api/cases', { target: 'https://shop.example/signin' })).json();
    const access = { 'x-trustlayer-case-access': created.caseAccessToken };
    const earlier = await investigated(memory), later = await investigated(memory), foreign = await investigated(memory);
    Object.assign(cases.get(created.caseId), { _aiInvestigations: [earlier, later], _aiInvestigator: later });
    const chat = async investigationId => { const res = await post(`/api/cases/${created.caseId}/ai-investigation/chat`, { message: 'What did you observe?', investigationId }, access); return { status: res.status, text: await res.text() }; };
    assert.match((await chat(earlier.id)).text, /event: done/);
    assert.equal(memory.listConversations({}).at(-1).investigationId ?? memory.listConversations({})[0].investigationId, earlier.id);
    assert.equal((await chat(foreign.id)).status, 404);
    assert.equal((await post('/api/ai-investigations/AI-00000000/chat', { message: 'x' })).status, 404);
    assert.equal((await fetch(`${base}/api/ai-investigations/${earlier.id}/chat`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"message":"x"}' })).status, 401, 'operator only');
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});

test('a hosted provider needs consent, https and a key, is never used during an investigation, and never shows the key', async () => {
  const env = { TRUSTLAYER_AI_PROVIDER: 'openai', TRUSTLAYER_AI_MODEL: 'some-model', TRUSTLAYER_AI_BASE_URL: 'https://api.example.test/v1', TRUSTLAYER_AI_API_KEY: 'sk-test-secret-value', TRUSTLAYER_AI_EXTERNAL_CONSENT: '1' };
  for (const missing of ['TRUSTLAYER_AI_MODEL', 'TRUSTLAYER_AI_API_KEY', 'TRUSTLAYER_AI_EXTERNAL_CONSENT']) assert.equal(new ModelAdapter({ ...env, [missing]: '' }).mode, MODEL_MODE.DETERMINISTIC, missing);
  assert.equal(new ModelAdapter({ ...env, TRUSTLAYER_AI_BASE_URL: 'http://api.example.test/v1' }).mode, MODEL_MODE.DETERMINISTIC);
  const seen = [];
  const adapter = new ModelAdapter(env, { fetchImpl: async (url, init) => { seen.push({ url, init }); return { ok: true, json: async () => ({ choices: [{ message: { content: '{"answer":"ok"}' } }], usage: { prompt_tokens: 3, completion_tokens: 2 } }) }; } });
  assert.equal(adapter.available(), false, 'the investigator never calls it');
  assert.equal(JSON.stringify([adapter.describe(), adapter]).includes('sk-test-secret-value'), false);
  const reply = await adapter.structured({ system: 's', messages: [{ role: 'user', content: 'q' }], schema: { type: 'object', required: ['answer'], properties: { answer: { type: 'string' } } } });
  assert.equal(reply.ok, true);
  assert.equal(seen[0].url, 'https://api.example.test/v1/chat/completions');
  assert.equal(seen[0].init.headers.Authorization, 'Bearer sk-test-secret-value');
  assert.equal(seen[0].init.redirect, 'error');
  assert.equal(fs.readFileSync(new URL('../investigation.html', import.meta.url), 'utf8').includes('External model'), true);
});
