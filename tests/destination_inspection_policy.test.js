import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assessDestinationEligibility } from '../core/destination_inspection_policy.js';

const sourceUrl = 'https://service.example.test/start';
const link = (label, overrides = {}) => ({ elementId: 'ACT-123', kind: 'link', label, visible: true, enabled: true, ...overrides });

test('allows a clearly informational same-origin destination only for autonomous observation', () => {
  const result = assessDestinationEligibility({ element: link('Read service information'),
    rawDestinationUrl: '/information', sourceUrl, autonomous: true });
  assert.equal(result.eligible, true);
  assert.equal(result.destinationUrl, 'https://service.example.test/information');
  assert.equal(assessDestinationEligibility({ element: link('Read service information'), rawDestinationUrl: '/information', sourceUrl }).eligible, false);
});

test('excludes external, credentialed, query, fragment, unsupported and malformed destinations', () => {
  for (const raw of ['https://other.example.test/help', 'https://u:p@service.example.test/help', '/help?next=/account', '/help#anchor', 'javascript:alert(1)', 'http://[']) {
    assert.equal(assessDestinationEligibility({ element: link('Help'), rawDestinationUrl: raw, sourceUrl, autonomous: true }).eligible, false, raw);
  }
});

test('excludes ambiguous, sensitive, stateful, disabled and download links', () => {
  for (const [element, raw] of [
    [link('Second page'), '/page-two'], [link('Sign in for more information'), '/information'],
    [link('Unsubscribe'), '/help'], [link('Read the PDF information', { download: true }), '/information.pdf'],
    [link('Help', { enabled: false }), '/help']
  ]) assert.equal(assessDestinationEligibility({ element, rawDestinationUrl: raw, sourceUrl, autonomous: true }).eligible, false);
});
