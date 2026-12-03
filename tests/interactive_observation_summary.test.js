import assert from 'node:assert/strict';
import test from 'node:test';
import { buildInteractiveObservationSummary, createInteractiveObservationPublisher } from '../core/interactive_observation_summary.js';

const caseId = 'TL-2026-1107-1200-INT';
function event(sequence, type, observation = '', extra = {}) {
  return { version: 1, investigationId: caseId, eventId: `event-${sequence}`, timestamp: 1_800_000_000_000 + sequence,
    sequence, type, source: type === 'user_action' ? 'operator' : 'browser', collectionStatus: 'complete',
    limitations: [], freshness: 'live', kind: 'observed', evidenceRefs: [], observation, ...extra };
}

test('summarizes accepted case-scoped observations without changing an initial report', () => {
  const initial = Object.freeze({ websiteClaims: Object.freeze([{ text: 'synthetic claim' }]), claimComparisons: Object.freeze([]) });
  const before = JSON.stringify(initial);
  const summary = buildInteractiveObservationSummary(caseId, [
    event(1, 'user_action', 'Investigator click action accepted for worker validation.'),
    event(2, 'user_action', 'Investigator click action completed.', { url: 'https://fixture.test/next' })
  ]);
  assert.equal(summary.observationCount, 2);
  assert.deepEqual(summary.actions.map(item => item.acknowledgement), ['ACCEPTED_FOR_WORKER_VALIDATION', 'COMPLETED_RESPONSE']);
  assert.ok(summary.actions.every(item => item.operationOutcome === 'UNKNOWN'));
  assert.equal(JSON.stringify(initial), before);
});

test('records observed navigation, DOM metadata and unknown network outcome without success or receipt claims', () => {
  const summary = buildInteractiveObservationSummary(caseId, [
    event(1, 'redirect', 'redirect observed', { url: 'https://fixture.test/path' }),
    event(2, 'dom_change', 'DOM changed'),
    event(3, 'network_observation', 'request was blocked?')
  ]);
  assert.equal(summary.navigation[0].status, 'OBSERVED');
  assert.equal(summary.pageStateChanges[0].status, 'INCOMPLETE');
  assert.match(summary.pageStateChanges[0].description, /exact content difference unavailable/);
  assert.equal(summary.blockedRequests.length, 0);
  assert.equal(summary.unknownOutcomes[0].status, 'UNKNOWN');
  assert.ok(!JSON.stringify(summary).toLowerCase().includes('server received'));
});

test('projects structured navigation, request, DOM, and explicit block telemetry with correlation and safe semantics', () => {
  const baseTime = 1_800_000_000_000;
  const events = [
    event(1, 'navigation_observation', 'navigation started', { url: 'https://fixture.test/[path-redacted]',
      telemetry: { category: 'navigation', phase: 'started', observedAt: baseTime, outcome: 'PENDING',
        actionCorrelationId: 'action-abc' } }),
    event(2, 'network_observation', 'Browser request observed.', { telemetry: { category: 'network', phase: 'request',
      observedAt: baseTime + 1, method: 'GET', resourceType: 'document', outcome: 'PENDING',
      url: 'https://fixture.test/[path-redacted]' } }),
    event(3, 'network_observation', 'Browser response observed.', { telemetry: { category: 'network', phase: 'response',
      observedAt: baseTime + 2, method: 'GET', resourceType: 'document', responseStatus: 200, outcome: 'UNKNOWN',
      url: 'https://fixture.test/[path-redacted]' } }),
    event(4, 'network_observation', 'Browser request completion observed.', { telemetry: { category: 'network', phase: 'completed',
      observedAt: baseTime + 2.5, method: 'GET', resourceType: 'document', responseStatus: 200, outcome: 'COMPLETED',
      url: 'https://fixture.test/[path-redacted]' } }),
    event(5, 'dom_change', 'DOM mutation metadata observed.', { telemetry: { category: 'dom_change', phase: 'mutation',
      observedAt: baseTime + 3, mutationCount: 4, elementCategories: ['form', 'input'] } }),
    event(6, 'blocked_request', 'Request blocked by the worker route policy.', { telemetry: { category: 'blocked_request',
      phase: 'blocked', observedAt: baseTime + 4, method: 'POST', resourceType: 'fetch',
      url: 'https://fixture.test/[path-redacted]', blocked: true, blockingSource: 'WORKER_ROUTE_POLICY',
      blockingReason: 'NON_READ_METHOD' } }),
    event(7, 'network_observation', 'Browser request failed; blocking was not established.', { telemetry: {
      category: 'network', phase: 'failed', observedAt: baseTime + 5, method: 'GET', resourceType: 'image', outcome: 'FAILED' } })
  ];
  const summary = buildInteractiveObservationSummary(caseId, events);
  assert.equal(summary.navigation[0].phase, 'started');
  assert.equal(summary.navigation[0].actionCorrelationId, 'action-abc');
  assert.deepEqual(summary.networkRequests.map(item => [item.phase, item.outcome]), [
    ['request', 'PENDING'], ['response', 'UNKNOWN'], ['completed', 'COMPLETED'], ['failed', 'FAILED']
  ]);
  assert.equal(summary.pageStateChanges[0].mutationCount, 4);
  assert.deepEqual(summary.pageStateChanges[0].elementCategories, ['form', 'input']);
  assert.equal(summary.blockedRequests[0].status, 'BLOCKED_BY_POLICY');
  assert.equal(summary.blockedRequests[0].blockingReason, 'NON_READ_METHOD');
  assert.equal(summary.unknownOutcomes.length, 0, 'a network failure is not mislabeled blocked');
});

test('ignores duplicates, malformed records, invalid types and events belonging to another case', () => {
  const valid = event(1, 'redirect', 'redirect observed');
  const duplicate = { ...valid };
  const malformed = { ...event(2, 'user_action', 'valid'), sequence: '2' };
  const wrongCase = { ...event(3, 'redirect'), investigationId: 'other-case' };
  const invalidType = { ...event(4, 'redirect'), type: 'made_up' };
  const summary = buildInteractiveObservationSummary(caseId, [valid, duplicate, malformed, wrongCase, invalidType]);
  assert.equal(summary.observationCount, 1);
  assert.deepEqual(summary.navigation.map(item => item.sequence), [1]);
});

test('orders entries by sequence and preserves event time while malformed collections stay empty', () => {
  const summary = buildInteractiveObservationSummary(caseId, [
    event(3, 'screenshot'), event(1, 'redirect'), event(2, 'dom_change')
  ], 1234);
  assert.deepEqual([...summary.navigation, ...summary.pageStateChanges].sort((a, b) => a.sequence - b.sequence).map(item => item.sequence), [1, 2]);
  assert.equal(summary.latestObservationAt, event(3, 'screenshot').timestamp);
  assert.equal(summary.updatedAt, 1234);
  assert.equal(buildInteractiveObservationSummary(caseId, null).observationCount, 0);
  assert.equal(buildInteractiveObservationSummary('other-case', [event(1, 'redirect')]).observationCount, 0);
});

test('bounds projected summary detail while preserving the accepted observation count', () => {
  const events = Array.from({ length: 80 }, (_, index) => event(index + 1, 'user_action', '', { telemetry: {
    category: 'action', phase: 'completed', actionType: 'click', observedAt: 1_800_000_000_000 + index
  } }));
  const summary = buildInteractiveObservationSummary(caseId, events);
  assert.equal(summary.observationCount, 80);
  assert.equal(summary.actions.length, 64);
  assert.equal(summary.actions[0].sequence, 17);
});

test('the accepted-event publisher updates only after validation and persists before broadcasting', () => {
  const initialReport = { websiteClaims: [{ text: 'initial only' }], claimComparisons: [] };
  const icase = { id: caseId, schema: { evidence: [], investigationIntelligence: initialReport,
    interactiveSession: { events: [] } }, broadcasts: [], emit(name, value) {
    assert.equal(this.schema.interactiveSession.events.at(-1), value, 'persist before broadcast');
    this.broadcasts.push({ name, value });
  } };
  const publish = createInteractiveObservationPublisher(icase);
  assert.equal(publish({ type: 'action_accepted', observation: 'Investigator navigate action accepted for worker validation.' }), true);
  assert.equal(publish({ type: 'redirect', url: 'https://fixture.test/path', evidenceRefs: ['not-in-this-case'],
    telemetry: { category: 'navigation', phase: 'redirect', observedAt: Date.now() } }), false);
  assert.equal(publish({ type: 'action_click', observation: 'Investigator click action completed.' }), true);
  assert.equal(icase.schema.interactiveSession.events.length, 2);
  assert.equal(icase.schema.interactiveObservationSummary.observationCount, 2);
  assert.equal(icase.schema.interactiveObservationSummary.actions[0].operationOutcome, 'UNKNOWN');
  assert.equal(icase.broadcasts.length, 2);
  assert.equal(icase.schema.investigationIntelligence, initialReport);
  assert.equal(icase.schema.interactiveSession.events[0].sequence, 1);
  assert.equal(icase.schema.interactiveSession.events[1].sequence, 2, 'rejected records do not consume accepted sequence positions');
});

test('publisher redacts destination URLs and persists only allowlisted, case-scoped telemetry', () => {
  const icase = { id: caseId, schema: { evidence: [], interactiveSession: { events: [] } }, emit() {} };
  const publish = createInteractiveObservationPublisher(icase);
  assert.equal(publish({ type: 'request_started', url: 'https://user:pass@fixture.test/private/path?token=URL_SECRET#frag',
    observation: 'Browser request observed.', telemetry: { category: 'network', phase: 'request', observedAt: Date.now(),
      method: 'GET', resourceType: 'document', outcome: 'PENDING',
      url: 'https://user:pass@fixture.test/private/path?token=URL_SECRET#frag' } }), true);
  const serialized = JSON.stringify(icase.schema.interactiveSession.events[0]);
  assert.equal(serialized.includes('URL_SECRET'), false);
  assert.equal(serialized.includes('user:pass'), false);
  assert.equal(serialized.includes('/private/path'), false);
  assert.equal(serialized.includes('#frag'), false);
  assert.equal(icase.schema.interactiveSession.events[0].type, 'network_observation');
  assert.equal(icase.schema.interactiveSession.events[0].telemetry.url, 'https://fixture.test/[path-redacted]');
  assert.equal(icase.schema.interactiveObservationSummary.networkRequests[0].outcome, 'PENDING');
});

