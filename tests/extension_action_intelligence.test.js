import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { createApp } from '../backend/server.js';
import { analyzeExtensionAction, normalizeExtensionActionObservation } from '../core/extension_action_intelligence.js';

const login = { kind: 'button', label: 'Sign in', accessibleName: 'Sign in', elementType: 'button:submit', enabled: true,
  pageOrigin: 'https://portal.example', context: 'Sign in', form: { method: 'POST', actionConfigured: true, actionOrigin: 'https://identity.example', fields: [
    { type: 'email', label: 'Email address', required: true }, { type: 'password', label: 'Password', required: true }
  ] } };

async function withApi(run) {
  const apiToken = randomBytes(32).toString('base64url');
  const app = createApp({ apiToken, localDevelopmentAuth: true, cases: new Map(), investigateCase: async () => {} });
  const server = app.listen(0, '127.0.0.1'); await new Promise(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try { await run({ apiToken, base }); } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}

async function extensionGrant(apiToken, base) {
  const extensionId = 'abcdefghijklmnopabcdefghijklmnop';
  const origin = `chrome-extension://${extensionId}`;
  const pair = await fetch(`${base}/api/extension/pair`, { method: 'POST', headers: { Authorization: `Bearer ${apiToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ extensionId }) });
  const { code } = await pair.json();
  const response = await fetch(`${base}/api/extension/exchange`, { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
  return { origin, token: (await response.json()).token };
}

test('Page Intent and Action Trace derive account login, requested information, cross-origin destination, and unknown outcome', () => {
  const result = analyzeExtensionAction({ ...login, value: 'DO_NOT_COLLECT_CANARY', form: { ...login.form,
    fields: [...login.form.fields, { type: 'hidden', label: 'csrf token', value: 'SECRET_CANARY' }] } });
  assert.equal(result.pagePurpose.primary, 'LOGIN');
  assert.ok(result.requestedActions.some(item => item.classification === 'SIGN_IN'));
  assert.deepEqual(result.requestedInformation.map(item => item.classification), ['EMAIL', 'PASSWORD']);
  assert.equal(result.form.relation, 'cross-origin');
  assert.equal(result.form.submission, 'NOT_OBSERVED');
  assert.ok(result.actionTrace.steps.some(item => item.knowledge === 'OBSERVED'));
  assert.ok(result.actionTrace.steps.some(item => item.knowledge === 'INFERRED'));
  assert.ok(result.actionTrace.steps.some(item => item.knowledge === 'PREDICTED'));
  assert.ok(result.actionTrace.steps.some(item => item.knowledge === 'UNKNOWN'));
  assert.equal(JSON.stringify(result).includes('DO_NOT_COLLECT_CANARY'), false);
  assert.equal(JSON.stringify(result).includes('SECRET_CANARY'), false);
});

test('Page Intent reuses evidence for registration, payment, SVG-link navigation, and abstains on an unknown control', () => {
  const registration = analyzeExtensionAction({ ...login, label: 'Create account', accessibleName: 'Create account', context: 'Register', form: { ...login.form,
    fields: [{ type: 'text', label: 'Full name' }, { type: 'email', label: 'Email address' }, { type: 'password', label: 'Create password' }] } });
  assert.ok(registration.requestedActions.some(item => item.classification === 'REGISTER'));

  const payment = analyzeExtensionAction({ ...login, label: 'Pay now', accessibleName: 'Pay now', context: 'Payment', form: { ...login.form,
    fields: [{ type: 'text', label: 'Card number' }, { type: 'text', label: 'CVV' }] } });
  assert.ok(payment.requestedActions.some(item => item.classification === 'MAKE_PAYMENT'));
  assert.equal(payment.form.relation, 'cross-origin', 'cross-origin is described as routing context, not a risk verdict');
  const recents = analyzeExtensionAction({ ...login, label: 'Recents', accessibleName: 'Recents', context: 'Drag items here to upload your documents', form: null });
  assert.deepEqual(recents.requestedActions.map(item => item.classification), ['UNKNOWN'], 'unrelated context cannot establish a button action');

  const svgLink = analyzeExtensionAction({ kind: 'link', label: 'Open invoice', accessibleName: 'Open invoice', elementType: 'a', enabled: true,
    pageOrigin: 'https://portal.example', destinationOrigin: 'https://files.example' });
  assert.ok(svgLink.requestedActions.some(item => item.classification === 'NAVIGATE'));
  assert.equal(svgLink.actionTrace.steps.find(item => item.title === 'Observed destination').knowledge, 'OBSERVED');
  const download = analyzeExtensionAction({ kind: 'link', label: 'Manual', accessibleName: 'Manual', elementType: 'a', enabled: true,
    pageOrigin: 'https://portal.example', destinationOrigin: 'https://portal.example', download: true });
  assert.ok(download.requestedActions.some(item => item.classification === 'DOWNLOAD_FILE'));
  assert.match(download.actionTrace.steps.find(item => item.title === 'Possible consequence').explanation, /offer a download/);

  const unknown = analyzeExtensionAction({ kind: 'button', label: 'Control', accessibleName: 'Control', elementType: 'button:button', enabled: true, pageOrigin: 'https://portal.example' });
  assert.equal(unknown.requestedActions[0].classification, 'UNKNOWN');
  assert.equal(unknown.pagePurpose.primary, 'UNKNOWN');
  assert.ok(unknown.actionTrace.steps.some(item => item.knowledge === 'UNKNOWN'));
});

test('action metadata normalization allows only bounded non-value fields and safe HTTP origins', () => {
  const normalized = normalizeExtensionActionObservation({ ...login, pageUrl: 'https://portal.example/private?token=secret',
    form: { ...login.form, fields: [{ ...login.form.fields[0], value: 'private-canary' }] } });
  assert.equal(normalized.pageUrl, undefined);
  assert.equal(JSON.stringify(normalized).includes('private-canary'), false);
  assert.equal(normalizeExtensionActionObservation({ ...login, pageOrigin: 'javascript:alert(1)' }), null);
  assert.equal(normalizeExtensionActionObservation({ ...login, form: { ...login.form, fields: Array(25).fill({ type: 'text', label: '' }) } }), null);
});

test('action intelligence is authenticated, extension-origin scoped, rate-limited, and returns reused Page Intent/Action Trace', async () => {
  await withApi(async ({ apiToken, base }) => {
    const { origin, token } = await extensionGrant(apiToken, base);
    const request = (metadata, requestOrigin = origin, bearer = token) => fetch(`${base}/api/extension/action-intelligence`, {
      method: 'POST', headers: { Origin: requestOrigin, Authorization: `Bearer ${bearer}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ observation: metadata })
    });
    assert.equal((await request(login, 'chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba')).status, 403);
    const response = await request({ ...login, secret: 'server-must-ignore-this' });
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.equal(result.pagePurpose.primary, 'LOGIN');
    assert.ok(result.requestedActions.some(item => item.classification === 'SIGN_IN'));
    assert.ok(result.actionTrace.steps.some(item => item.knowledge === 'PREDICTED'));
    assert.equal(JSON.stringify(result).includes('server-must-ignore-this'), false);
    const privileged = await fetch(`${base}/api/cases`, { method: 'GET', headers: { Origin: origin, Authorization: `Bearer ${token}` } });
    assert.equal(privileged.status, 403, 'the action scope cannot access operator case APIs');
    const invalid = await request({ ...login, pageOrigin: 'file:///etc/passwd' });
    assert.equal(invalid.status, 400);
  });
});
