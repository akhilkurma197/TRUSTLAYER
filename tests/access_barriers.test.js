// Barriers are recognised and waited at, never bypassed.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { BARRIER, classifyBarrier } from '../core/investigator/access_barriers.js';
import { AutonomousInvestigator } from '../core/investigator/autonomous_investigator.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { ModelAdapter } from '../core/investigator/model_adapter.js';
import { routeInfo } from '../core/investigator/route_shape.js';

test('barriers are classified from what was rendered, and an article about them is not one', () => {
  for (const [page, type] of [[{ text: 'Verify you are human' }, BARRIER.HUMAN_VERIFICATION], [{ text: 'Complete the CAPTCHA to continue' }, BARRIER.CAPTCHA],
    [{ title: 'Just a moment...', text: '' }, BARRIER.BOT_PROTECTION], [{ text: 'Please sign in to view this document' }, BARRIER.LOGIN_REQUIRED],
    [{ text: 'Two-factor authentication. Enter the code we sent.' }, BARRIER.MFA], [{ text: 'Create an account to continue' }, BARRIER.REGISTRATION_REQUIRED],
    [{ text: 'x', status: 429 }, BARRIER.RATE_LIMITED], [{ text: 'Forbidden', status: 403 }, BARRIER.ACCESS_DENIED]]) assert.equal(classifyBarrier(page)?.type, type, JSON.stringify(page));
  assert.equal(classifyBarrier({ title: 'Home', text: 'Sign in. Products. About us.' }), null, 'a sign-in link is not a barrier');
  assert.equal(classifyBarrier({ title: 'How CAPTCHAs work', text: `Sites ask you to complete the captcha. ${'More about their history. '.repeat(80)}` }), null);
});

const TARGET = 'https://shop.example/';
const perception = text => ({ url: TARGET, route: routeInfo(TARGET), title: 'Check', viewport: { width: 1280, height: 800, scrollY: 0, scrollHeight: 800 }, hiddenText: [], comments: [], skeleton: [], scripts: [], stylesheets: [], images: [], icons: [],
  resourceOrigins: [], openDialogs: 0, consentContainers: [], visibleTextExcerpt: text, challengeSignals: false, elements: [] });

test('with a person present the investigator waits at a barrier and looks again only when told to', async () => {
  let observed = 0;
  const driver = { async act(a) {
    if (a.type === 'observe') { observed++; return { ok: true, investigator: { ok: true, perception: perception(observed === 1 ? 'Verify you are human' : 'Welcome to the shop'), domSemantics: null, visualHash: null } }; }
    if (a.type === 'variant_observe') return { ok: true, investigator: { ok: true, profileLabel: a.profile, visits: [{ ok: true, perception: perception('Welcome'), navigation: { finalUrl: TARGET, status: 200 }, requestOrigins: [] }] } };
    return { ok: true };
  } };
  const { privateKey } = generateKeyPairSync('ed25519');
  const inv = new AutonomousInvestigator({ caseId: 'TL-B', targetUrl: TARGET, driver, memory: new InvestigatorMemory({ persist: false }), model: new ModelAdapter({}), signingKeyLoader: () => privateKey });
  inv.humanInTheLoop = true;
  const done = inv.run();
  await new Promise(r => setTimeout(r, 600));
  assert.equal(inv.state().barrier?.type, BARRIER.HUMAN_VERIFICATION);
  assert.equal(inv.state().liveStatus, 'WAITING_FOR_HUMAN');
  assert.equal(observed, 1, 'nothing runs while waiting');
  inv.resume();
  await done;
  assert.ok(observed >= 2);
  assert.equal(inv.barrier, null);
  assert.equal(inv.humanAssistance.length, 1);
  assert.equal(inv.ledger.records.filter(r => r.kind === 'access_barrier').length, 2);
});
