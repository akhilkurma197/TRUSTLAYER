import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LiveObservationAdapter } from '../core/intelligence/live_observation_adapter.js';

// Synthetic input fixtures mirror existing API result and Evidence Event v1 shapes.
const fixtureCase = (overrides = {}) => ({
  id: 'TL-2026-1106-1234-ABC',
  target: 'https://merchant.example/start',
  inspectionMode: 'ISOLATED_LIVE',
  pageAnalysis: { status: 'COMPLETED', title: 'Example', headings: ['Welcome'], buttons: ['Continue'], links: [], forms: [], scripts: [], iframes: [], externalDomains: [] },
  evidence: [],
  ...overrides
});

const fixtureLive = (overrides = {}) => ({
  status: 'SUCCESS',
  finalUrl: 'https://merchant.example/final',
  correlationId: 'job-fixture-01',
  renderStatus: 'RENDER_COMPLETE',
  limitations: [],
  errors: [],
  redirectChain: [],
  networkEvents: [],
  blockedRequests: [],
  pageExtraction: {
    status: 'COMPLETED', renderStatus: 'RENDER_COMPLETE', title: 'Example',
    headings: ['Welcome'], buttons: ['Continue'], links: [], forms: [],
    scripts: [], iframes: [], externalDomains: [],
    screenshotMetadata: { capturedAt: 1793980800000 }
  },
  ...overrides
});

const fixtureEvent = (overrides = {}) => ({
  version: 1,
  investigationId: 'TL-2026-1106-1234-ABC',
  eventId: 'evt_fixture_1',
  timestamp: 1793980800000,
  sequence: 1,
  type: 'user_action',
  source: 'operator',
  collectionStatus: 'complete',
  limitations: [],
  freshness: 'live',
  kind: 'observed',
  evidenceRefs: [],
  observation: 'Investigator click action completed.',
  ...overrides
});

test('normalizes available initial page metadata with source provenance', () => {
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection: fixtureLive() });
  assert.equal(result.caseId.value, 'TL-2026-1106-1234-ABC');
  assert.equal(result.pageTitle.value, 'Example');
  assert.deepEqual(result.headings.value, ['Welcome']);
  assert.equal(result.pageTitle.status, 'OBSERVED');
  assert.equal(result.pageTitle.provenance[0].path, 'pageExtraction.title');
  assert.equal(result.responseBodyEvidence.status, 'UNAVAILABLE');
  assert.match(result.responseBodyEvidence.limitations.join(' '), /not collected/i);
  assert.equal(result.completeness.value.status, 'PARTIAL');
});

test('marks partial page extraction incomplete rather than complete', () => {
  const liveInspection = fixtureLive({ status: 'PARTIAL', renderStatus: 'RENDER_PARTIAL', pageExtraction: { title: 'Partial', headings: [] } });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection });
  assert.equal(result.pageTitle.status, 'INCOMPLETE');
  assert.match(result.pageTitle.limitations.join(' '), /partial/i);
  assert.equal(result.completeness.value.status, 'PARTIAL');
});

test('preserves blocked request evidence without claiming server receipt', () => {
  const liveInspection = fixtureLive({ blockedRequests: [{ method: 'POST', url: 'https://collect.example/send?token=fixture', resourceType: 'fetch', reason: 'Blocked by policy.' }] });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection });
  assert.equal(result.blockedRequests.status, 'OBSERVED');
  assert.equal(result.blockedRequests.value[0].method, 'POST');
  assert.match(result.blockedRequests.value[0].url, /path-redacted/);
  assert.match(result.blockedRequests.limitations.join(' '), /not a server receipt/i);
});

test('marks configured external form action as configuration, not submission', () => {
  const liveInspection = fixtureLive({ pageExtraction: { ...fixtureLive().pageExtraction, forms: [{
    action: 'https://collector.example/collect?key=fixture', method: 'POST', destinationHost: 'collector.example',
    isExternal: true, inputs: [{ name: 'email', type: 'email', placeholder: 'Email', isUserEditable: true }]
  }] } });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection });
  assert.match(result.forms.value[0].action, /path-redacted/);
  assert.equal(result.forms.value[0].actionConfigured, true);
  assert.equal(result.forms.value[0].submissionStatus, 'NOT_OBSERVED');
  assert.equal(result.requestedInformation.status, 'DERIVED');
  assert.equal(result.requestedInformation.value[0].value, 'NOT_COLLECTED');
});

test('preserves observed link labels and input-control flags while distinguishing implicit form destinations', () => {
  const liveInspection = fixtureLive({ pageExtraction: { ...fixtureLive().pageExtraction,
    links: [{ href: 'https://merchant.example/report.pdf', text: 'Download report', isExternal: false }],
    forms: [
      { action: '(same-origin)', method: 'POST', inputs: [{ name: 'query', type: 'search', isUserEditable: true }] },
      { action: 'https://merchant.example/submit', method: 'POST', inputs: [{ name: 'csrf', type: 'hidden', isHidden: true, isSystemParam: true, isUserEditable: false }] }
    ]
  } });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection });
  assert.match(result.links.value[0].href, /path-redacted/);
  assert.equal(result.links.value[0].text, 'Download report');
  assert.equal(result.links.value[0].isExternal, false);
  assert.equal(result.forms.value[0].actionConfigured, false);
  assert.equal(result.forms.value[0].action, null);
  assert.equal(result.forms.value[1].actionConfigured, true);
  assert.equal(result.forms.value[1].fields[0].isHidden, true);
  assert.equal(result.forms.value[1].fields[0].isSystemParam, true);
  assert.equal(result.forms.value[1].fields[0].isUserEditable, false);
});

test('normalizes only observed redirect-chain hops', () => {
  const liveInspection = fixtureLive({ redirectChain: [{ url: 'https://start.example/private?token=x', status: 302, location: 'https://end.example/path?secret=x', final: false }, { url: 'https://end.example/home', status: 200, location: null, final: true }] });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection });
  assert.equal(result.redirects.status, 'OBSERVED');
  assert.equal(result.redirects.value.length, 2);
  assert.equal(result.redirects.value[0].status, 302);
  assert.doesNotMatch(JSON.stringify(result.redirects.value), /token=x|secret=x|private/);
});

test('accepts wrapped SSE interactive navigation events and marks navigation partial', () => {
  const event = fixtureEvent({ type: 'network_observation', observation: 'Main frame navigation committed.', url: 'https://merchant.example/path' });
  const networkEvent = fixtureEvent({ eventId: 'evt_network_2', sequence: 2, type: 'network_observation', observation: 'HTTP 200 script', url: 'https://cdn.example/script.js' });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection: fixtureLive(), interactiveEvents: [
    { event: 'evidence_event', data: event }, { event: 'evidence_event', data: networkEvent }
  ] });
  assert.equal(result.navigation.status, 'INCOMPLETE');
  assert.equal(result.currentUrl.status, 'DERIVED');
  assert.equal(new URL(result.currentUrl.value).hostname, 'merchant.example');
  assert.equal(result.navigation.value.events[0].eventId, event.eventId);
  assert.deepEqual(result.networkDestinations.value, ['https://cdn.example']);
});

test('does not treat accepted action response as proof of page operation success', () => {
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection: fixtureLive(), actionResponses: [{ ok: true, action: 'click', url: 'https://merchant.example/', targetKind: 'button' }] });
  assert.equal(result.interactions.value[0].operationOutcome, 'ACTION_ACKNOWLEDGEMENT_DOES_NOT_PROVE_PAGE_OPERATION_SUCCESS');
  assert.equal(result.currentUrl.provenance[0].source, 'interactionResponses');
  assert.match(result.interactions.limitations.join(' '), /does not prove/i);
  const wrapped = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), actionResponses: [{ body: { ok: true, action: 'navigate', url: 'https://merchant.example/next' } }] });
  assert.equal(wrapped.currentUrl.provenance[0].path, 'body.url');
  const incompleteResponse = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), actionResponses: [{ action: 'click' }] });
  assert.equal(incompleteResponse.interactions.value[0].actionAcknowledged, null);
});

test('does not treat a completed click as a navigation-history event', () => {
  const event = fixtureEvent({ observation: 'Investigator click action completed.', url: 'https://merchant.example/' });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), interactiveEvents: [event] });
  assert.equal(result.navigation.status, 'UNAVAILABLE');
  assert.equal(result.currentUrl.status, 'DERIVED');
});

test('labels dom_change as coarse metadata rather than a DOM diff', () => {
  const event = fixtureEvent({ type: 'dom_change', observation: 'Page state metadata: {"titleLength":8,"visibleTextLength":25,"formCount":1,"inputTypes":["text"]}.' });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection: fixtureLive(), interactiveEvents: [event] });
  assert.equal(result.resultingStateChange.status, 'INCOMPLETE');
  assert.deepEqual(result.resultingStateChange.value[0].inputTypes, ['text']);
  assert.match(result.resultingStateChange.limitations.join(' '), /not a DOM diff/i);
});

test('normalizes screenshot evidence as metadata references only', () => {
  const caseSchema = fixtureCase({ evidence: [{ id: 'E-SHOT-1', category: 'screenshot', data: { artifactId: 'a'.repeat(32), bytes: 2048, sha256: 'abc123' } }] });
  const result = LiveObservationAdapter.normalize({ caseSchema, liveInspection: fixtureLive(), evidenceRefs: ['E-SHOT-1'] });
  assert.equal(result.screenshots.value[0].artifactId, 'a'.repeat(32));
  assert.equal(result.screenshots.value[0].bytes, 2048);
  assert.deepEqual(result.evidenceRefs.value, ['E-SHOT-1']);
  assert.match(result.screenshots.limitations.join(' '), /hidden DOM/i);
});

test('requires artifact metadata to be linked to current-case evidence', () => {
  const caseSchema = fixtureCase({ evidence: [{ id: 'E-SHOT-2', category: 'screenshot' }] });
  assert.throws(() => LiveObservationAdapter.normalize({ caseSchema, artifacts: [{ artifactId: 'c'.repeat(32) }] }), /case-scoped evidence reference/);
  assert.throws(() => LiveObservationAdapter.normalize({ caseSchema, artifacts: [{ evidenceId: 'E-SHOT-2', caseId: 'TL-OTHER', artifactId: 'c'.repeat(32) }] }), /different case/);
  const linked = LiveObservationAdapter.normalize({ caseSchema, artifacts: [{ evidenceId: 'E-SHOT-2', caseId: caseSchema.id, artifactId: 'c'.repeat(32) }] });
  assert.equal(linked.screenshots.value[0].evidenceId, 'E-SHOT-2');
});

test('separates missing and failed observation results', () => {
  const missing = LiveObservationAdapter.normalize({ caseSchema: fixtureCase({ pageAnalysis: { status: 'NOT_RUN' } }) });
  const failed = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection: fixtureLive({ status: 'FAILED', errors: ['Worker failed.'], pageExtraction: null }) });
  assert.equal(missing.pageTitle.status, 'UNAVAILABLE');
  assert.equal(missing.completeness.value.status, 'UNAVAILABLE');
  assert.equal(failed.completeness.value.status, 'FAILED');
  assert.equal(failed.errors.status, 'INCOMPLETE');
});

test('does not equate Evidence Event collectionStatus complete with full observation', () => {
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection: fixtureLive(), interactiveEvents: [fixtureEvent()] });
  assert.equal(result.completeness.value.collectionStatusClaim, 'EVENT_WRAPPER_SAYS_COMPLETE');
  assert.equal(result.completeness.value.status, 'PARTIAL');
});

test('requires the expected next sequence for a standalone SSE event', () => {
  const event = fixtureEvent({ eventId: 'evt_later', sequence: 2 });
  assert.throws(() => LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), interactiveEvents: [event] }), /sequence does not match/);
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), interactiveEvents: [event], expectedSequence: 2 });
  assert.equal(result.interactions.value[0].eventId, 'evt_later');
});

test('redacts URL credentials, path, query, and credential-like text', () => {
  const liveInspection = fixtureLive({ finalUrl: 'https://user:pass@example.invalid/private?token=fixture', pageExtraction: { ...fixtureLive().pageExtraction, buttons: ['Authorization: Bearer fixture-secret'] } });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection });
  const serialized = JSON.stringify(result);
  assert.doesNotMatch(serialized, /user:pass|private|token=fixture|fixture-secret/);
  assert.match(serialized, /path-redacted/);
});

test('redacts URL details without changing hosts or collapsing distinct source URLs', () => {
  const liveInspection = fixtureLive({
    finalUrl: 'https://EXAMPLE.invalid/private/one?token=first#fragment-a',
    redirectChain: [
      { url: 'https://EXAMPLE.invalid/private/one?token=first', status: 302 },
      { url: 'https://EXAMPLE.invalid/private/two?token=second', status: 200 }
    ]
  });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection });
  const [first, second] = result.redirects.value.map(hop => new URL(hop.url));
  assert.equal(first.hostname, 'example.invalid');
  assert.equal(second.hostname, 'example.invalid');
  assert.notEqual(first.pathname, second.pathname);
  assert.doesNotMatch(JSON.stringify(result.redirects.value), /private|token=|fragment/);
  assert.equal(result.finalUrl.status, 'DERIVED');
});

test('preserves distinction between redacted URLs embedded in observation text', () => {
  const event = fixtureEvent({
    type: 'dom_change',
    observation: 'Observed references https://same.example/one?token=a and https://same.example/two?token=b'
  });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), interactiveEvents: [event] });
  const summary = result.resultingStateChange.value[0].summary;
  const urls = summary.match(/https:\/\/same\.example\/\[path-redacted-[a-f0-9]+\]/g);
  assert.equal(urls.length, 2);
  assert.notEqual(urls[0], urls[1]);
  assert.doesNotMatch(summary, /token=a|token=b|\/one|\/two/);
});

test('rejects event evidence references outside this case', () => {
  const event = fixtureEvent({ evidenceRefs: ['E-CROSS-CASE'] });
  assert.throws(() => LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection: fixtureLive(), interactiveEvents: [event] }), /Invalid interactive evidence event/);
});

test('rejects cross-case events and separately supplied evidence references', () => {
  assert.throws(() => LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection: fixtureLive(), interactiveEvents: [fixtureEvent({ investigationId: 'TL-OTHER' })] }), /different case/);
  assert.throws(() => LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection: fixtureLive(), evidenceRefs: ['E-OTHER'] }), /outside case/);
});

test('rejects malformed evidence IDs even if a malformed ledger entry contains them', () => {
  const caseSchema = fixtureCase({ evidence: [{ id: 'E-BAD$ID' }] });
  assert.throws(() => LiveObservationAdapter.normalize({ caseSchema, liveInspection: fixtureLive(), evidenceRefs: ['E-BAD$ID'] }), /invalid or outside case/);
});

test('rejects explicitly cross-case evidence objects and ledger entries', () => {
  const evidence = [{ id: 'E-LOCAL-1' }];
  const caseSchema = fixtureCase({ evidence });
  assert.throws(() => LiveObservationAdapter.normalize({
    caseSchema, liveInspection: fixtureLive(), evidenceRefs: [{ id: 'E-LOCAL-1', caseId: 'TL-OTHER' }]
  }), /different case/);
  assert.throws(() => LiveObservationAdapter.normalize({
    caseSchema: fixtureCase({ evidence: [{ id: 'E-LOCAL-1', investigationId: 'TL-OTHER' }] }),
    liveInspection: fixtureLive(), evidenceRefs: ['E-LOCAL-1']
  }), /ledger contains an item from a different case/);
  assert.throws(() => LiveObservationAdapter.normalize({
    caseSchema, actionResponses: [{ caseId: 'TL-OTHER', ok: true }]
  }), /response belongs to a different case/);
});

test('deduplicates repeated evidence references in the normalized output', () => {
  const caseSchema = fixtureCase({ evidence: [{ id: 'E-LOCAL-1' }] });
  const event = fixtureEvent({ evidenceRefs: ['E-LOCAL-1', 'E-LOCAL-1'] });
  const result = LiveObservationAdapter.normalize({
    caseSchema, liveInspection: fixtureLive(), interactiveEvents: [event], evidenceRefs: ['E-LOCAL-1']
  });
  assert.deepEqual(result.evidenceRefs.value, ['E-LOCAL-1']);
});

test('uses the final event sequence timestamp and marks the selection as derived', () => {
  const first = fixtureEvent({ timestamp: 2000, eventId: 'evt_first', sequence: 1 });
  const second = fixtureEvent({ timestamp: 1000, eventId: 'evt_second', sequence: 2 });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), interactiveEvents: [first, second] });
  assert.equal(result.timestamp.value, 1000);
  assert.equal(result.timestamp.status, 'DERIVED');
  assert.match(result.timestamp.provenance[0].path, /events\[last\]/);
});

test('marks malformed page field shapes incomplete instead of returning misleading data', () => {
  const liveInspection = fixtureLive({ pageExtraction: { renderStatus: 'RENDER_COMPLETE', title: { text: 'not a title' }, headings: 'not an array', forms: null } });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection });
  assert.equal(result.pageTitle.status, 'INCOMPLETE');
  assert.equal(result.headings.status, 'INCOMPLETE');
  assert.equal(result.forms.status, 'UNAVAILABLE');
});

test('keeps empty or unavailable inspection results out of the partial bucket', () => {
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase({ pageAnalysis: { status: 'NOT_RUN' } }), liveInspection: { status: 'UNAVAILABLE' } });
  assert.equal(result.completeness.value.status, 'UNAVAILABLE');
  assert.notEqual(result.completeness.value.status, 'COMPLETE');
});

test('does not mutate input schemas, events, or action responses', () => {
  const caseSchema = fixtureCase({ evidence: [{ id: 'E-LOCAL-1', category: 'screenshot', data: { artifactId: 'b'.repeat(32) } }] });
  const event = fixtureEvent({ evidenceRefs: ['E-LOCAL-1'], url: 'https://merchant.example/private' });
  const actionResponse = { ok: true, action: 'navigate', url: 'https://merchant.example/path?token=value' };
  const before = structuredClone({ caseSchema, event, actionResponse });
  LiveObservationAdapter.normalize({ caseSchema, liveInspection: fixtureLive(), interactiveEvents: [event], actionResponses: [actionResponse] });
  assert.deepEqual({ caseSchema, event, actionResponse }, before);
});

test('reports access-denied extraction separately from failed or missing results', () => {
  const liveInspection = fixtureLive({ renderStatus: 'ACCESS_DENIED', pageExtraction: { renderStatus: 'ACCESS_DENIED', title: null } });
  const result = LiveObservationAdapter.normalize({ caseSchema: fixtureCase(), liveInspection });
  assert.equal(result.completeness.status, 'BLOCKED');
  assert.equal(result.pageTitle.status, 'UNAVAILABLE');
});
