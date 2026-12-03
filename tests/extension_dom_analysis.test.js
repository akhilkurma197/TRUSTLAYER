import assert from 'node:assert/strict';
import { test } from 'node:test';
import '../extension/shared/analysis.js';

const analyze = globalThis.TrustLayerAnalysis.analyze;

test('form control observations distinguish an explicit action from the browser default and never read entered values', () => {
  const defaultAction = analyze({ kind: 'field', label: '', accessibleName: 'Password', buttonType: 'input:password', enabled: true,
    value: 'FORM_VALUE_CANARY', pageUrl: 'https://shop.example/account?session=private', pageOrigin: 'https://shop.example', context: 'Sign in',
    form: { method: 'POST', actionConfigured: false, action: 'https://shop.example', fields: [{ type: 'password', label: 'Password', required: true, disabled: false }] } });
  assert.equal(defaultAction.status, 'OBSERVED');
  assert.equal(defaultAction.form.actionConfigured, false);
  assert.match(defaultAction.concern, /no explicit action attribute/i);
  assert.match(defaultAction.concern, /UNKNOWN: No submission/i);
  assert.doesNotMatch(defaultAction.concern, /configured destination origin/i);
  assert.equal(JSON.stringify(defaultAction).includes('FORM_VALUE_CANARY'), false);
  assert.equal(defaultAction.destination, 'https://shop.example');

  const explicitAction = analyze({ kind: 'button', label: 'Sign in', accessibleName: 'Sign in', buttonType: 'button:submit', enabled: true,
    pageUrl: 'https://shop.example/account', pageOrigin: 'https://shop.example', context: 'Sign in',
    form: { method: 'POST', actionConfigured: true, action: 'https://identity.example/session?token=private', fields: [{ type: 'password', label: 'Password', required: true, disabled: false }] } });
  assert.equal(explicitAction.destination, 'https://identity.example');
  assert.equal(explicitAction.form.actionOrigin, 'https://identity.example');
  assert.match(explicitAction.concern, /explicit action attribute resolves/i);
  assert.match(explicitAction.concern, /PREDICTED:/);
  assert.match(explicitAction.concern, /UNKNOWN: No submission/i);
  assert.equal(JSON.stringify(explicitAction).includes('private'), false);
});

test('local URL handoff removes credentials, fragments, and sensitive query parameters while preserving other query identity', () => {
  assert.equal(globalThis.TrustLayerAnalysis.sanitizeTarget('https://user:pass@example.org/login?campaign=spring&access_token=secret#section'),
    'https://example.org/login?campaign=spring');
});
