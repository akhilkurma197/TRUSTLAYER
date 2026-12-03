import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { createApp } from '../backend/server.js';
import { BoundedAnalysisCache, analyzeExtensionUrl, extensionUrlIdentity, validateExtensionTarget } from '../core/extension_intelligence.js';

const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

// An orchestrator whose investigations stay in flight until the test releases them, so that whether a case
// is still active never depends on how quickly the real pipeline happens to finish.
function heldOrchestrator() {
  const started = [];
  let release;
  const held = new Promise(resolve => { release = resolve; });
  return { started, release, startDeepInvestigation: request => { started.push(request); return held; } };
}

async function withApi(run, options = {}) {
  const apiToken = randomBytes(32).toString('base64url');
  const cases = new Map();
  const app = createApp({ apiToken, cases, investigateCase: async icase => { icase.schema.status = 'RUNNING'; await wait(1); }, ...options });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try { await run({ apiToken, base, cases }); }
  finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}

async function pair({ apiToken, base, extensionId = 'abcdefghijklmnopabcdefghijklmnop' }) {
  const operatorPair = await fetch(`${base}/api/extension/pair`, { method: 'POST', headers: { Authorization: `Bearer ${apiToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ extensionId }) });
  assert.equal(operatorPair.status, 200);
  const { code } = await operatorPair.json();
  const origin = `chrome-extension://${extensionId}`;
  const exchanged = await fetch(`${base}/api/extension/exchange`, { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
  assert.equal(exchanged.status, 200);
  return { origin, code, token: (await exchanged.json()).token };
}

test('production URL model and URL rules produce an evidence-bounded response', () => {
  const result = analyzeExtensionUrl('https://secure-login.example.invalid/auth?campaign=spring#form', 1000);
  assert.equal(result.status, 'COMPLETED');
  assert.ok(['PHISHING', 'UNDER_REVIEW', 'SAFE-looking', 'UNKNOWN'].includes(result.classification));
  assert.equal(result.analyzedAt, 1000);
  assert.equal(typeof result.rules.classification, 'string');
  assert.equal(typeof result.model.prediction, 'string');
  assert.equal(result.relevantCharacteristics.hostname, 'secure-login.example.invalid');
  assert.ok(result.limitations.some(item => /not a safety guarantee/i.test(item)));
  const lowEvidence = analyzeExtensionUrl('https://example.org/');
  if (lowEvidence.model.abstained || lowEvidence.rules.classification !== 'SAFE') assert.notEqual(lowEvidence.classification, 'SAFE-looking');
});

test('URL validation, URL identity, and bounded cache keep material query differences distinct', async () => {
  assert.equal(validateExtensionTarget('javascript:alert(1)'), null);
  assert.equal(validateExtensionTarget('https://user:pass@example.org/'), null);
  assert.notEqual(extensionUrlIdentity('https://example.org/path?a=1'), extensionUrlIdentity('https://example.org/path?a=2'));
  let now = 10, calls = 0;
  const cache = new BoundedAnalysisCache({ maxEntries: 1, ttlMs: 50, now: () => now });
  const [a, b] = await Promise.all([cache.getOrAnalyze('a', async () => { calls++; await wait(5); return { n: 1 }; }),
    cache.getOrAnalyze('a', async () => { calls++; return { n: 2 }; })]);
  assert.equal(calls, 1);
  assert.deepEqual(a.result, b.result);
  assert.equal((await cache.getOrAnalyze('a', () => ({ n: 3 }))).cached, true);
  now = 100;
  assert.equal((await cache.getOrAnalyze('a', () => ({ n: 4 }))).result.n, 4);
});

test('console pairing creates a one-use extension-scoped credential with CORS origin binding', async () => {
  await withApi(async ({ apiToken, base }) => {
    const { origin, code, token } = await pair({ apiToken, base });
    assert.match(token, /^[A-Za-z0-9_-]{43}$/);
    const replay = await fetch(`${base}/api/extension/exchange`, { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
    assert.equal(replay.status, 401, 'a pairing code can only be exchanged once');
    const wrongOrigin = await fetch(`${base}/api/extension/intelligence`, { method: 'POST', headers: { Origin: 'chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba',
      Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ url: 'https://example.org/' }) });
    assert.equal(wrongOrigin.status, 403);
    const cors = await fetch(`${base}/api/extension/intelligence`, { method: 'OPTIONS', headers: { Origin: origin } });
    assert.equal(cors.status, 204);
    assert.equal(cors.headers.get('access-control-allow-origin'), origin);
    const response = await fetch(`${base}/api/extension/intelligence`, { method: 'POST', headers: { Origin: origin, Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://secure-login.example.invalid/auth?token=private-canary&campaign=spring' }) });
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.ok(result.model && result.rules && result.classification);
    assert.equal(result.model.name, 'trustlayer-url-model', 'the approved production model is used');
    assert.equal(result.model.version, '4.0.0');
    assert.equal(JSON.stringify(result).includes('private-canary'), false);
    const cached = await fetch(`${base}/api/extension/intelligence`, { method: 'POST', headers: { Origin: origin, Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://secure-login.example.invalid/auth?token=private-canary&campaign=spring' }) });
    assert.equal((await cached.json()).cache, 'HIT');
    const invalid = await fetch(`${base}/api/extension/intelligence`, { method: 'POST', headers: { Origin: origin, Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1:8080/' }) });
    assert.equal(invalid.status, 200, 'URL-only analysis does not fetch the target and does not create SSRF');
    const privilegedRoute = await fetch(`${base}/api/cases`, { method: 'POST', headers: { Origin: origin, Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: 'https://example.org/' }) });
    assert.equal(privilegedRoute.status, 403);
  });
});

test('extension investigation is URL-only, reuses active case, redacts sensitive query keys, and adopts case access', async () => {
  const orchestrator = heldOrchestrator();
  await withApi(async ({ apiToken, base, cases }) => {
    const { origin, token } = await pair({ apiToken, base });
    const create = () => fetch(`${base}/api/extension/cases`, { method: 'POST', headers: { Origin: origin, Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.org/login?campaign=spring&token=private-canary', sourceObservation: {
        kind: 'field', elementType: 'input:password', enabled: true, accessibleName: 'Password', label: '', pageOrigin: 'https://fixture.example', context: 'Sign in',
        form: { method: 'POST', actionConfigured: true, actionOrigin: 'https://identity.example', fields: [{ type: 'password', label: 'Password', required: true, disabled: false }] }
      } }) });
    const firstResponse = await create();
    assert.equal(firstResponse.status, 201);
    const first = await firstResponse.json();
    const icase = cases.get(first.caseId);
    assert.equal(icase.schema.inspectionMode, 'URL_ONLY');
    assert.equal(icase.schema.autonomousInspection, undefined);
    assert.equal(icase.schema.interactiveSession, undefined);
    assert.equal(new URL(icase.target).pathname, '/login');
    assert.equal(new URL(icase.target).searchParams.get('campaign'), 'spring');
    assert.equal(new URL(icase.target).searchParams.has('token'), false);
    assert.equal(JSON.stringify(icase.schema.extensionSourceObservation).includes('private-canary'), false);
    assert.equal(icase.schema.extensionSourceObservation.form.fields[0].label, 'Password');
    assert.ok(icase.schema.extensionPageIntent.requestedActions.some(item => item.classification === 'SIGN_IN'));
    assert.ok(icase.schema.extensionPageIntent.requestedInformation.some(item => item.classification === 'PASSWORD'));
    assert.equal(icase.schema.extensionActionTrace.transient, true);
    assert.ok(icase.schema.extensionActionTrace.steps.some(item => item.knowledge === 'PREDICTED'));
    assert.ok(icase.schema.extensionActionTrace.steps.some(item => item.title === 'Not activated'));
    const reusedResponse = await create();
    assert.equal(reusedResponse.status, 200);
    const reused = await reusedResponse.json();
    assert.equal(reused.caseId, first.caseId);
    assert.equal(reused.reused, true);
    const adopted = await fetch(`${base}/api/extension/cases/${first.caseId}/adopt`, { method: 'POST', headers: { Origin: new URL(base).origin, 'Content-Type': 'application/json' },
      body: JSON.stringify({ caseAccessToken: reused.caseAccessToken }) });
    assert.equal(adopted.status, 204);
    assert.match(adopted.headers.get('set-cookie'), new RegExp(`trustlayer_case_${first.caseId}=`));
    const unauthorizedAdopt = await fetch(`${base}/api/extension/cases/${first.caseId}/adopt`, { method: 'POST', headers: { Origin: new URL(base).origin, 'Content-Type': 'application/json' },
      body: JSON.stringify({ caseAccessToken: randomBytes(32).toString('base64url') }) });
    assert.equal(unauthorizedAdopt.status, 404);

    const userCaseResponse = await fetch(`${base}/api/cases`, { method: 'POST', headers: { Authorization: `Bearer ${apiToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: 'https://example.org/path?campaign=one' }) });
    assert.equal(userCaseResponse.status, 201);
    const userCase = await userCaseResponse.json();
    assert.equal(orchestrator.started.length, 2, 'both cases are being investigated by the controlled orchestrator');
    assert.equal(cases.get(userCase.caseId).schema.completedAt ?? null, null, 'the Console case is still active when reuse is requested');
    const reusedExisting = await fetch(`${base}/api/extension/cases`, { method: 'POST', headers: { Origin: origin, Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.org/path?campaign=one', sourceObservation: { kind: 'button', elementType: 'button:submit', enabled: true,
        accessibleName: 'View invoice', label: 'View invoice', pageOrigin: 'https://portal.example', context: 'Billing', form: null } }) });
    assert.equal(reusedExisting.status, 200);
    assert.equal((await reusedExisting.json()).caseId, userCase.caseId, 'equivalent active Console cases are reused');
    assert.equal(cases.get(userCase.caseId).schema.extensionSourceObservation.pageOrigin, 'https://portal.example');
    assert.ok(cases.get(userCase.caseId).schema.extensionActionTrace.steps.length > 0);
    assert.equal(cases.size, 2);

    const defaultFormResponse = await fetch(`${base}/api/extension/cases`, { method: 'POST', headers: { Origin: origin, Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://default-action.example/', sourceObservation: { kind: 'field', elementType: 'input:password', enabled: true,
        accessibleName: 'Password', label: '', pageOrigin: 'https://default-action.example', form: { method: 'POST', actionConfigured: false, actionOrigin: null,
          fields: [{ type: 'password', label: 'Password', required: true, disabled: false }] } } }) });
    assert.equal(defaultFormResponse.status, 201);
    const defaultFormId = (await defaultFormResponse.json()).caseId;
    const defaultFormCase = cases.get(defaultFormId);
    assert.equal(defaultFormCase.schema.extensionPageIntent.actualObservedBehaviour.configuredDestinations[0].status, 'NOT_EXPLICITLY_CONFIGURED');
    assert.equal(defaultFormCase.schema.extensionActionTrace.steps.find(item => item.title === 'Possible consequence').knowledge, 'UNKNOWN');
  }, { orchestrator }).finally(() => orchestrator.release());
});
