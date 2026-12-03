// Behavioural pattern discovery: unit tests of the pure engine and integration tests through the real service-worker code.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { createPipeline } from './helpers/oracle_pipeline.mjs';

const require = createRequire(import.meta.url);
const DEV = require('./fixtures/discovery_site/dev_scenarios.cjs');
const base = createPipeline(); const D = base.ctx.TrustLayerOracleDiscovery, O = base.ctx.TrustLayerOracle;
const j = x => JSON.parse(JSON.stringify(x));
const journey = (ids, hop = 0) => { const jr = O.createJourney(); O.addEvidence(jr, ids.map(i => ({ id: i, type: i.startsWith('form.') ? 'FORM' : i.startsWith('url.') ? 'URL' : i.startsWith('clipboard.') ? 'CLIPBOARD' : 'TEXT', source: 't', strength: 0.8 }))); return jr; };

for (const s of DEV) test(`development scenario ${s.id} (${s.kind})`, async () => {
  const r = await createPipeline().run(s);
  if (s.min) { assert.ok(r.level >= s.min, `level ${r.level}`); const top = r.findings[0]; assert.equal(top.playbookId, 'unfamiliar', `reported without a scam category, got ${top.playbookId}`); assert.ok(r.cards.length >= 1); }
  if (s.max !== undefined) { assert.ok(r.level <= s.max, `level ${r.level}: ${r.findings.map(f => f.playbookId + ' ' + f.evidence.map(e => e.id)).join(' | ')}`); assert.equal(r.cards.length, 0); }
});

test('observed, relationship, inference and prediction are kept apart', async () => {
  const r = await createPipeline().run(DEV[0]); const f = r.findings[0];
  assert.ok(f.evidence.every(e => e.provenance === 'OBSERVED' && e.sources.length));
  assert.ok(f.relationships.length >= 1); assert.equal(f.inferences[0].kind, 'INFERRED'); assert.ok(f.predictions.every(p => p.kind === 'PREDICTED' && p.phrase === 'Possible next step' && /not (?:something )?observed/.test(p.why)));
  assert.match(f.support, /not a probability/);
});

test('wording alone, with nothing actually asked for, is never more than a hypothesis', () => {
  const f = D.assess(journey(['act.time_limit', 'act.loss', 'act.pay', 'url.deception'])); assert.ok(f.level <= D.LEVEL.HYPOTHESIS);
});

test('repeating an observation changes nothing', () => {
  const a = journey(['act.loss', 'form.payment_field', 'form.unknown_destination']); const first = D.assess(a);
  for (let i = 0; i < 30; i++) O.addEvidence(a, [{ id: 'act.loss', type: 'TEXT', source: 't', strength: 0.8 }]);
  const again = D.assess(a); assert.equal(again.level, first.level); assert.equal(again.fingerprint, first.fingerprint); assert.equal(again.evidence.length, first.evidence.length);
});

test('a legitimate explanation holds a pattern at hypothesis; a copied command under pressure is immediate', () => {
  assert.equal(D.assess(journey(['act.loss', 'form.payment_field', 'form.unknown_destination', 'act.safety_advice'])).level, D.LEVEL.HYPOTHESIS);
  assert.equal(D.assess(journey(['act.problem', 'clipboard.command_powershell'])).level, D.LEVEL.IMMEDIATE);
  assert.equal(D.assess(journey(['clipboard.command_powershell'])), null, 'a copied command with nothing around it is ordinary');
});

test('pattern memory: provisional first, recurring only across distinct sites, and it never changes a level', () => {
  const finding = D.assess(journey(['act.loss', 'form.password_field', 'form.unknown_destination'])); const m = D.emptyMemory();
  assert.equal(D.recall(m, finding, 'aaaaaa').status, 'new');
  for (let i = 0; i < 50; i++) D.remember(m, finding, 'aaaaaa');
  assert.equal(D.recall(m, finding, 'aaaaaa').status, 'provisional', 'one site, however often, is one site'); assert.equal(D.recall(m, finding, 'aaaaaa').otherSites, 0);
  D.remember(m, finding, 'bbbbbb'); D.remember(m, finding, 'cccccc');
  assert.equal(D.recall(m, finding, 'dddddd').status, 'recurring');
  assert.equal(D.assess(journey(['act.loss', 'form.password_field', 'form.unknown_destination'])).level, finding.level);
});

test('pattern memory resists one site, expires and is bounded', () => {
  const m = D.emptyMemory(); const fake = n => ({ level: 2, fingerprint: n.toString(16).padStart(8, '0'), sequence: ['R:secret'] });
  for (let i = 0; i < 40; i++) D.remember(m, fake(i), 'aaaaaa'); assert.equal(Object.keys(m.patterns).length, 3, 'one site introduces only a few patterns a day');
  for (let i = 100; i < 600; i++) D.remember(m, fake(i), `s${i}`); assert.ok(Object.keys(m.patterns).length <= D.MAX_PATTERNS);
  D.prune(m, Date.now() + D.MEMORY_TTL_MS + 1000); assert.equal(Object.keys(m.patterns).length, 0);
  D.remember(m, { level: 1, fingerprint: 'abcdef01', sequence: [] }, 'x'); assert.equal(Object.keys(m.patterns).length, 0, 'hypotheses are not remembered as patterns');
});

test('a next step is predicted from memory only when other sites showed it', () => {
  const short = D.assess(journey(['act.loss', 'form.password_field', 'form.unknown_destination'])); const long = D.assess(journey(['act.loss', 'form.password_field', 'form.unknown_destination', 'act.install']));
  const m = D.emptyMemory(); D.remember(m, long, 'aaaaaa'); assert.equal(D.recall(m, short, 'zzzzzz').next, null, 'one site is not enough');
  D.remember(m, long, 'bbbbbb'); assert.equal(D.recall(m, short, 'zzzzzz').next, 'REQUEST:install');
});

test('integration: memory survives a worker restart, is recalled on a new site, holds no address, and can be erased', async () => {
  const storage = { local: {}, session: {} }; const first = createPipeline({ storage });
  const at = host => ({ pages: [{ ...DEV[0].pages[0], url: `https://${host}/notice` }] });
  await first.run(at('city-permit-desk.org')); await first.run(at('harbour-permit-office.org')); await new Promise(r => setTimeout(r, 900));
  const restarted = createPipeline({ storage }); const r = await restarted.run(at('north-permit-bureau.org'));
  const found = r.findings.find(f => f.playbookId === 'unfamiliar'); assert.equal(found.memory.otherSites, 2); assert.ok(found.inferences.some(i => /other sites on this device/.test(i.text)));
  await new Promise(r2 => setTimeout(r2, 900));
  const kept = JSON.stringify(storage.local); for (const secret of ['permit', 'https://', 'impounded', '.org']) assert.equal(kept.includes(secret), false, `memory holds ${secret}`);
  await restarted.panel({ type: 'TL_ORACLE_FORGET_PATTERNS' }); assert.equal('tlPatterns' in storage.local, false);
});

test('integration: a named playbook speaks for itself and is not doubled by discovery', async () => {
  const { SCENARIOS } = require('./fixtures/oracle_site/scenarios.cjs'); const s = SCENARIOS.find(x => x.id === 'parcel-scam');
  const r = await createPipeline().run({ pages: s.pages.map(p => ({ ...p, url: `https://${s.host}${p.path}` })) });
  assert.equal(r.findings[0].playbookId, 'parcel-fee'); assert.equal(r.cards.filter(c => c.key.startsWith('oracle|')).length, 1);
});

test('integration: the playbooks’ lookalikes, partials and contradictions stay quiet with discovery running beside them', async () => {
  const { SCENARIOS } = require('./fixtures/oracle_site/scenarios.cjs'); const noisy = [];
  for (const s of SCENARIOS.filter(x => ['legit', 'partial', 'contradictory'].includes(x.kind))) {
    const r = await createPipeline().run({ pages: s.pages.map(p => ({ ...p, url: `https://${s.host}${p.path}` })) });
    if (r.level > 1) noisy.push(`${s.id}: ${r.findings.map(f => f.playbookId + ' ' + f.evidence.map(e => e.id).join(','))}`);
  }
  assert.deepEqual(noisy, []);
});

test('integration: hostile messages are refused or bounded', async () => {
  const p = createPipeline(); const sender = p.pageSender(7, 'https://x.org/');
  const res = await p.send({ type: 'TL_ORACLE_SIGNALS', pageUrl: 'https://x.org/', concepts: [{ id: 'form.password_field' }, { id: '__proto__' }, ...Array.from({ length: 500 }, () => ({ id: 'act.loss', count: 1e9 }))], forms: { password: 'lots' }, actionOrigins: Array(99).fill('javascript:alert(1)'), downloads: { count: -4, origins: 'x' }, memory: 'poison' }, sender);
  assert.equal(res.ok, true); const state = await p.panel({ type: 'TL_ORACLE_STATE', tabId: 7 }); assert.ok(state.evidenceCount <= 2);
  assert.equal(await p.send({ type: 'TL_ORACLE_FORGET_PATTERNS' }, sender), null, 'a page cannot erase memory');
});
