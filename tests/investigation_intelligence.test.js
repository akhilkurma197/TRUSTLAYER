import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeInvestigationIntelligence } from '../core/intelligence/investigation_intelligence.js';

// Synthetic-only fixture: this is not a browser capture or evidence about a real site.
function syntheticInput({
  title = 'Example', headings = [], buttons = [], links = [], forms = [],
  liveStatus = 'SUCCESS', renderStatus = 'RENDER_COMPLETE', networkEvents = [],
  blockedRequests, events = [], actionResponses = [], evidence = []
} = {}) {
  const extraction = { title, headings, buttons, links, forms, renderStatus };
  const caseSchema = {
    id: 'CASE-SYNTHETIC-PIPELINE-01', target: 'https://example.test/page',
    inspectionMode: 'ISOLATED_LIVE', evidence,
    pageAnalysis: liveStatus === 'FAILED' ? { status: 'FAILED' } : { status: 'COMPLETED', ...extraction },
    liveInspection: {
      status: liveStatus, renderStatus, finalUrl: 'https://example.test/page',
      ...(liveStatus === 'FAILED' ? {} : { pageExtraction: extraction }), networkEvents,
      ...(blockedRequests === undefined ? {} : { blockedRequests })
    }
  };
  return { caseSchema, liveInspection: caseSchema.liveInspection, interactiveEvents: events, actionResponses };
}
const run = options => analyzeInvestigationIntelligence(syntheticInput(options));

test('normal complete synthetic case runs all three components in sequence', () => {
  const report = run({ headings: ['Sign in to your account'], buttons: ['Sign in'], forms: [{ inputs: [{ name: 'password', type: 'password' }] }] });
  assert.deepEqual(Object.values(report.components), ['COMPLETED', 'COMPLETED', 'COMPLETED']);
  assert.equal(report.caseId.value, 'CASE-SYNTHETIC-PIPELINE-01');
  assert.equal(report.pagePurpose.primary, 'LOGIN');
  assert.ok(report.websiteClaims);
});

test('partial page extraction keeps component results and partial completeness', () => {
  const report = run({ headings: ['Sign in'], renderStatus: 'RENDER_PARTIAL' });
  assert.equal(report.completeness.value.status, 'PARTIAL');
  assert.ok(report.limitations.some(item => /partial/i.test(item)));
  assert.equal(report.components.pageIntentInterpreter, 'COMPLETED');
});

test('failed live inspection remains failed and does not create observations', () => {
  const report = run({ liveStatus: 'FAILED', renderStatus: 'RENDER_FAILED' });
  assert.equal(report.completeness.value.status, 'FAILED');
  assert.equal(report.pagePurpose.primary, 'UNKNOWN');
  assert.equal(report.observedBehaviour.outcomes.status, 'UNKNOWN');
});

test('case with no interactive events still reports observed initial page', () => {
  const report = run({ headings: ['About this service'] });
  assert.equal(report.pagePurpose.primary, 'INFORMATIONAL');
  assert.deepEqual(report.observedBehaviour.attemptedInteractions, []);
});

test('multiple supported purposes remain represented by interpreter output', () => {
  const report = run({ headings: ['Banking login'], buttons: ['Sign in'] });
  assert.ok(['LOGIN', 'BANKING'].includes(report.pagePurpose.primary));
  assert.ok(report.pagePurpose.secondary.length > 0);
});

test('multiple requested actions are retained', () => {
  const report = run({ headings: ['Search and contact us'], buttons: ['Search', 'Send message'] });
  const actions = report.requestedActions.map(item => item.classification);
  assert.ok(actions.includes('SEARCH'));
  assert.ok(actions.includes('CONTACT'));
});

test('sensitive requested information is classified without entered values', () => {
  const report = run({ headings: ['Sign in'], forms: [{ inputs: [{ name: 'email', type: 'email', value: 'secret@example.test' }, { name: 'password', type: 'password', value: 'secret' }] }] });
  assert.ok(report.requestedInformation.some(item => item.classification === 'EMAIL'));
  assert.ok(report.requestedInformation.some(item => item.classification === 'PASSWORD'));
  assert.doesNotMatch(JSON.stringify(report), /secret@example|"value":"secret"/i);
});

test('configured external form action is not reported as a submission', () => {
  const report = run({ headings: ['Submit application'], forms: [{ action: 'https://submit.example/receive', method: 'POST', destinationHost: 'submit.example', isExternal: true, inputs: [{ name: 'name', type: 'text' }] }] });
  assert.equal(report.observedBehaviour.configuredFormDestinations[0].status, 'CONFIGURED_ONLY');
  assert.equal(report.observedBehaviour.outcomes.status, 'UNKNOWN');
});

test('blocked request stays separate from observed destinations and outcomes', () => {
  const report = run({ blockedRequests: [{ method: 'POST', url: 'https://collect.example/send', reason: 'policy' }] });
  assert.equal(report.observedBehaviour.blockedRequests.status, 'OBSERVED');
  assert.equal(report.observedBehaviour.outcomes.status, 'UNKNOWN');
});

test('third-party network destinations remain observations without a risk verdict', () => {
  const report = run({ networkEvents: [{ url: 'https://cdn.example/app.js', status: 200 }] });
  assert.ok(report.observedBehaviour.actualNetworkDestinations.value.includes('https://cdn.example'));
  assert.equal(report.safetyVerdict, undefined);
});

test('contradictory website claim is preserved with its comparison', () => {
  const report = run({ headings: ['We never ask for passwords'], forms: [{ inputs: [{ name: 'password', type: 'password' }] }] });
  assert.ok(report.websiteClaims.some(item => item.normalizedClaim.topic === 'PASSWORD_REQUEST'));
  assert.ok(report.claimComparisons.some(item => item.status === 'DISCREPANCY'));
});

test('ownership wording remains unverified', () => {
  const report = run({ headings: ['Official Government Portal'] });
  assert.ok(report.claimComparisons.some(item => item.status === 'UNVERIFIED'));
});

test('missing evidence references are represented without inventing evidence', () => {
  const report = run({ headings: ['Sign in'] });
  assert.deepEqual(report.evidenceReferences.adapter.value, []);
  assert.ok(report.evidenceReferences.provenance.length > 0);
});

test('unsupported page content remains insufficient rather than becoming a verdict', () => {
  const report = run({ headings: ['Unclassified synthetic wording'] });
  assert.equal(report.pagePurpose.status, 'INSUFFICIENT_EVIDENCE');
  assert.equal(report.evidenceStrength.pagePurpose, 'INSUFFICIENT');
});

test('malformed input returns component-scoped failure instead of throwing', () => {
  const report = analyzeInvestigationIntelligence({ caseSchema: { target: 'https://example.test' } });
  assert.equal(report.components.liveObservationAdapter, 'FAILED');
  assert.equal(report.components.pageIntentInterpreter, 'SKIPPED');
  assert.equal(report.errors[0].component, 'LiveObservationAdapter');
});

test('provenance from adapter, interpreter, and analyzer outputs is preserved', () => {
  const report = run({ headings: ['Submit application'], buttons: ['Submit application'] });
  assert.ok(report.componentOutputs.observation.pageTitle.provenance.length > 0);
  assert.ok(report.componentOutputs.pageIntent.pagePurpose.provenance.length > 0);
  assert.ok(report.componentOutputs.claimsAnalysis.claims[0].provenance.length > 0);
  assert.ok(report.evidenceReferences.provenance.length > 0);
});
