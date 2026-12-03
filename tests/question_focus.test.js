// The right records and lists are chosen for a question; the model still words the answer.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { topicsOf } from '../core/investigator/evidence_context.js';
import { focusIds, intentsOf, requiredSections } from '../core/investigator/question_focus.js';
import { ModelAdapter } from '../core/investigator/model_adapter.js';

const fact = (id, kind, text, extra = {}) => [id, { id, kind, texts: [text], topics: topicsOf(text), flows: [], status: null, ...extra }];
const context = { facts: new Map([
  fact('IV-001', 'OBSERVED', 'The password value was put into a request.', { flows: [{ field: 'password', sent: true }] }),
  fact('IV-002', 'OBSERVED', 'The consent comparison found no extra tracking.'),
  fact('A-2', 'ACTION', 'Trust Layer never submitted a password form.'),
  fact('A-4', 'UNKNOWN', 'Not established: server storage.'),
  fact('H-009', 'HYPOTHESIS', 'Rejecting consent is respected.', { status: 'SUPPORTED' })
]) };

test('different questions bring different records, not always the password finding', () => {
  assert.equal(focusIds('What did the consent test show?', context)[0] === 'IV-001', false);
  assert.ok(focusIds('What did the consent test show?', context).includes('IV-002'));
  assert.equal(focusIds('Did Trust Layer submit the form?', context)[0], 'A-2');
  assert.equal(focusIds('What remains unknown?', context)[0], 'A-4');
  assert.equal(focusIds('Which findings are confirmed?', context)[0], 'H-009');
});

test('a follow-up keeps the subject of the previous answer', () => {
  const ids = focusIds('Was that before I clicked anything?', context, { previousQuestion: 'What happened to the password?', previousIds: ['IV-001'] });
  assert.equal(ids[0], 'IV-001');
});

test('lists the question calls for are required, at most two', () => {
  assert.deepEqual(requiredSections('Which hypotheses were contradicted and which remain inconclusive?'), ['ALL_HYPOTHESES']);
  assert.deepEqual(requiredSections('What does the evidence not establish?'), ['NOT_ESTABLISHED']);
  assert.deepEqual(requiredSections('Did Trust Layer submit the form?'), ['TRUST_LAYER_ACTIONS']);
  assert.deepEqual(requiredSections('Was the destination first-party or third-party?'), ['DESTINATIONS']);
  assert.deepEqual(requiredSections('What happened to the password?'), []);
  assert.ok(intentsOf('Explain the difference between an observed fact and an inference.').has('concept'));
});

test('warming is local only and asks for a single token', async () => {
  const sent = [];
  const local = new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'stand-in' }, { fetchImpl: async (_u, init) => { sent.push(JSON.parse(init.body)); return { ok: true, json: async () => ({}) }; } });
  assert.equal((await local.warm({ system: 's', messages: [{ role: 'user', content: 'facts' }] })).ok, true);
  assert.equal(sent[0].options.num_predict, 1);
  const hosted = new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'openai', TRUSTLAYER_AI_MODEL: 'm', TRUSTLAYER_AI_BASE_URL: 'https://api.example.test/v1', TRUSTLAYER_AI_API_KEY: 'k', TRUSTLAYER_AI_EXTERNAL_CONSENT: '1' }, { fetchImpl: async () => { throw new Error('must not be called'); } });
  assert.equal((await hosted.warm({ system: 's', messages: [] })).ok, false);
});
