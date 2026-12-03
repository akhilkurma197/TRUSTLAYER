// Provenance-based citation checks: a hypothesis/evidence statement is verified against application records.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { AutonomousInvestigator } from '../core/investigator/autonomous_investigator.js';
import { checkGrounding, judgeStructured, provenanceFrom, readLink } from '../core/investigator/citation_guard.js';
import { ConversationService } from '../core/investigator/conversation.js';
import { H_STATUS, HypothesisBoard } from '../core/investigator/hypotheses.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { ModelAdapter } from '../core/investigator/model_adapter.js';
import { routeInfo } from '../core/investigator/route_shape.js';

// Built with the real hypothesis board, so the stored shape is the application's own.
function records() {
  const board = new HypothesisBoard();
  const add = (key, proposition, status, side, ref, note, basis = 'Experiment result') => {
    board.propose({ key, template: 'T', proposition });
    if (status) board.evaluate(key, { status, basis, [side]: [{ note, evidenceRef: ref }] });
  };
  add('a', 'The form requesting password is configured to submit to another site.', H_STATUS.CONTRADICTED, 'contradict', 'IV-001',
    'Configured destination: https://shop.example (FIRST_PARTY).', 'Form action attribute (configuration, not an observed submission)');
  add('b', 'Information typed into "Password" is sent to another site before the form is submitted.', H_STATUS.SUPPORTED, 'support', 'IV-003', 'The synthetic value appeared in an outgoing request to https://collect.example.');
  add('c', 'Mobile visitors are shown different content.', H_STATUS.CONTRADICTED, 'contradict', 'IV-009', 'NO_DIFFERENCE_OBSERVED: no differences');
  add('d', 'Rejecting is as easy as accepting.', H_STATUS.PARTIALLY_SUPPORTED, 'support', 'IV-010', 'Only part of the choice comparison completed.');
  const supplied = new Map([
    ['IV-001', 'Observed Sign in. 3 interactive elements, 0 open dialogs.'],
    ['IV-003', 'Typed-information watch: Password. The synthetic value appeared in an outgoing request to https://collect.example before submission.'],
    ['IV-009', 'Differential visit: mobile. NO_DIFFERENCE_OBSERVED'],
    ['IV-010', 'Consent choice comparison']]);
  for (const h of board.snapshot()) supplied.set(h.id, `${h.proposition} ${[...h.supporting, ...h.contradicting].map(n => n.note).join(' ')}`);
  return { supplied, provenance: provenanceFrom(board.snapshot()) };
}
const judge = (text, ids, { supplied, provenance } = records()) => judgeStructured(text, ids, supplied, provenance);
const rejected = (text, ids, reason) => {
  const verdict = judge(text, ids);
  assert.equal(verdict.ok, false, `should be rejected: ${text}`);
  if (reason) assert.match(verdict.reason, reason, text);
};

test('a valid direct evidence citation is accepted as before', () => {
  const text = 'The synthetic password value appeared in an outgoing request before submission [IV-003].';
  assert.equal(judge(text, ['IV-003']).ok, true);
  const { supplied } = records();
  assert.equal(judgeStructured(text, ['IV-003'], supplied).ok, true, 'direct validation needs no provenance');
});

test('a recorded hypothesis link is accepted although the evidence shares no words with the sentence', () => {
  const live = 'H-001 is contradicted by IV-001 showing the form action is first-party.';
  const { supplied } = records();
  assert.match(judgeStructured(live, ['H-001', 'IV-001'], supplied).reason, /unrelated.*IV-001/, 'this is the rejection being fixed');
  const verdict = judge(live, ['H-001', 'IV-001']);
  assert.equal(verdict.ok, true);
  assert.match(verdict.qualification, /not a verified finding/);
  for (const [text, ids] of [['H-002 is supported by IV-003.', ['H-002', 'IV-003']], ['**Hypothesis [H-001]** is contradicted by evidence [IV-001].', ['IV-001']],
    ['- H-003 is contradicted by IV-009.', ['H-003', 'IV-009']], ['H-004 is partially supported by IV-010.', ['H-004', 'IV-010']]]) assert.equal(judge(text, ids).ok, true, text);
});

test('unknown hypotheses, unassociated evidence and fabricated ids are refused', () => {
  rejected('H-099 is contradicted by IV-001 showing the form action is first-party.', ['H-099', 'IV-001'], /unknown.*H-099/);
  rejected('H-001 is contradicted by IV-003 showing the form action is first-party.', ['H-001', 'IV-003'], /not recorded.*IV-003/);
  // Short enough that the word check would not judge it: the record still decides.
  rejected('H-001 is contradicted by IV-009.', ['H-001', 'IV-009'], /not recorded.*IV-009/);
  rejected('H-001 is contradicted by IV-001 and IV-009.', ['H-001', 'IV-001', 'IV-009'], /not recorded.*IV-009/);
  rejected('H-001 is contradicted by IV-999 showing the form action is first-party.', ['H-001', 'IV-999'], /unknown.*IV-999/);
});

test('the stated direction and status must match the record', () => {
  rejected('H-001 is supported by IV-001.', ['H-001', 'IV-001'], /not recorded/);
  rejected('H-002 is contradicted by IV-003.', ['H-002', 'IV-003'], /not recorded/);
  rejected('H-004 is supported by IV-010.', ['H-004', 'IV-010'], /not recorded/);
});

test('a recorded link cannot carry an unrelated or inverted claim', () => {
  for (const detail of ['the operators are criminals running phishing campaigns', 'the form submits to another site', 'the destination is a third party',
    'the form action is not first-party', 'the website is a dangerous scam']) {
    rejected(`H-001 is contradicted by IV-001 showing ${detail}.`, ['H-001', 'IV-001']);
  }
  rejected('H-001 is contradicted by IV-001 and the operators sell stolen passwords abroad.', ['H-001', 'IV-001']);
  // A hypothesis id elsewhere in the sentence gives the evidence id no standing.
  rejected('Cryptocurrency miners drain wallets overnight, unlike H-001 [IV-001].', ['H-001', 'IV-001'], /unrelated|unknown/);
  rejected('The operators distribute cryptocurrency miners [H-001] [IV-001].', ['H-001', 'IV-001'], /unrelated/);
  // The record says "not an observed submission": that word must not become available to assert one.
  rejected('H-001 is contradicted by IV-001 showing a first-party form submission.', ['H-001', 'IV-001']);
  assert.equal(readLink('H-001 is contradicted by IV-001 and the operators sell stolen passwords.'), null);
  assert.equal(readLink('IV-001 proves H-001 false.'), null);
});

test('several claims are each judged against their own references', () => {
  const good = 'H-002 is supported by IV-003. H-001 is contradicted by IV-001 showing the form action is first-party. H-003 is contradicted by IV-009.';
  assert.equal(judge(good, ['H-001', 'H-002', 'H-003', 'IV-001', 'IV-003', 'IV-009']).ok, true);
  rejected(`${good} H-004 is partially supported by IV-009.`, ['H-001', 'IV-001', 'IV-009'], /not recorded.*IV-009/);
  rejected(`${good} Cryptocurrency miners drain visitor wallets [IV-001].`, ['H-001', 'IV-001'], /unrelated.*IV-001/);
  const partial = judge(`${good} The operators are criminals.`, ['H-001', 'IV-001']);
  assert.equal(partial.ok, true);
  assert.equal(partial.uncited.length, 1, 'an unsupported explanation stays counted and labelled');
  assert.match(partial.qualification, /1 statement\(s\) cite no evidence/);
});

test('a hypothesis or record that was not supplied to the model cannot form a link', () => {
  const { supplied, provenance } = records();
  supplied.delete('H-001');
  assert.equal(checkGrounding('H-001 is contradicted by IV-001.', supplied, ['IV-001'], provenance).unlinked.includes('IV-001'), true);
});

// ── end to end ─────────────────────────────────────────────────────────────

const target = 'https://shop.example/signin';
function site() {
  const field = (ref, type, name) => ({ ref, tag: 'input', type, name, fieldName: name.toLowerCase(), visible: true, formRef: 'form#f', formMethod: 'POST', formAction: 'https://shop.example/session', point: { x: 5, y: 5 }, box: {} });
  const perception = { url: target, route: routeInfo(target), title: 'Sign in', viewport: { width: 1280, height: 800, scrollY: 0, scrollHeight: 800 }, hiddenText: [], comments: [], skeleton: [], scripts: [], stylesheets: [], images: [], icons: [],
    resourceOrigins: [], openDialogs: 0, consentContainers: [], visibleTextExcerpt: 'Sign in', challengeSignals: false, elements: [field('form#f>input', 'password', 'Password')] };
  return { async act(a) {
    if (a.type === 'observe') return { ok: true, investigator: { ok: true, perception, domSemantics: null, visualHash: null } };
    if (a.type === 'canary_probe') return { ok: true, investigator: { ok: true, outcome: 'COMPLETED', fieldKind: 'password', markerId: 'm', encodingsChecked: [], pageSubmitAttemptsBlocked: 0, limitations: [], matches: [] } };
    if (a.type === 'variant_observe') return { ok: true, investigator: { ok: true, profileLabel: a.profile, visits: [{ ok: true, perception, navigation: { finalUrl: target, status: 200 }, requestOrigins: [] }] } };
    return { ok: true };
  } };
}
const modelReturning = reply => new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: 'stand-in' }, { fetchImpl: async (_u, init) => {
  const body = JSON.parse(init.body);
  if (body.stream) return { ok: true, body: (async function* () { yield Buffer.from(`${JSON.stringify({ message: { content: reply() } })}\n`); })() };
  return { ok: true, json: async () => ({ message: { content: JSON.stringify(reply()) } }) };
} });

// The free-text chat path serves only an external provider now; a local model returns checked claims instead
// (tests/grounded_explanation.test.js). These cases keep guarding the free-text path.
const freeText = m => ({ mode: 'CONFIGURED_EXTERNAL', chat: r => m.chat(r), fit: r => m.fit(r) });

test('summary, answer and chat accept a recorded link and fall back when the link is not recorded', async () => {
  const memory = new InvestigatorMemory({ persist: false });
  const { privateKey } = generateKeyPairSync('ed25519');
  const inv = new AutonomousInvestigator({ caseId: 'TL-PROV', targetUrl: target, driver: site(), memory, model: new ModelAdapter({}), signingKeyLoader: () => privateKey });
  await inv.run();
  const h = inv.board.all().find(x => x.template === 'FORM_DESTINATION_OFFSITE');
  assert.equal(h.status, H_STATUS.CONTRADICTED);
  const own = h.contradicting[0].evidenceRef;
  const other = inv.ledger.records.find(r => !h.evidenceRefs.includes(r.id)).id;
  const sentence = ref => `${h.id} is contradicted by ${ref} showing the form action is first-party.`;

  for (const [ref, expected] of [[own, 'MODEL'], [other, 'DETERMINISTIC']]) {
    inv.model = modelReturning(() => ({ summary: sentence(ref), citedIds: [h.id, ref] }));
    const report = await inv._buildReport();
    assert.equal(report.narrative.source, expected, `summary citing ${ref}`);
    if (expected === 'MODEL') assert.match(report.narrative.summary, /not a verified finding/);
    else assert.match(report.narrative.modelNote, /discarded/);
    inv.model = modelReturning(() => ({ answer: sentence(ref), citedIds: [h.id, ref], sufficient: true }));
    const answer = await inv.answer('Is the password form configured to submit to another site?');
    assert.equal(answer.source, expected, `answer citing ${ref}`);
  }

  // Chat counts bracketed ids as citations, which is the form its instructions ask for.
  const bracketed = ref => `[${h.id}] is contradicted by [${ref}] showing the form action is first-party.`;
  const ask = async (ref, message = 'On the observed sign in page with its interactive elements and open dialogs, is the password form configured to submit to another site?') =>
    (await new ConversationService({ memory, modelFactory: () => freeText(modelReturning(() => bracketed(ref))) }).ask(inv, { message })).message;
  // A recorded link does not make a record citable if it was not retrieved for the question.
  const unretrieved = await ask(own, 'Configured destination form?');
  assert.deepEqual(unretrieved.removedCitations, [own]);
  const good = await ask(own);
  assert.deepEqual(good.citations.map(c => c.id).sort(), [h.id, own].sort());
  assert.match(good.content, /Model-written reply/);
  const bad = await ask(other);
  assert.ok(!bad.citations.some(c => c.id === other), 'the unrecorded link loses its evidence citation');
});
