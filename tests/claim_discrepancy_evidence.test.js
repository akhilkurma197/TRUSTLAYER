import assert from 'node:assert/strict';
import test from 'node:test';
import { PageIntentEngine } from '../core/ml/page_intent_engine.js';
import { bindPageExtractionEvidence, mapPageExtractionEvidenceReferences } from '../core/claim_extraction_evidence_binding.js';
import { buildClaimDiscrepancyEvidence } from '../core/claim_discrepancy_evidence.js';
import { ClaimedVsObservedAnalyzer } from '../core/intelligence/claimed_vs_observed_analyzer.js';

const CASE_ID = 'CASE-SYNTHETIC-DISCREPANCY-1';
const snapshot = { title: 'Synthetic observed extraction', forms: [] };
const sourceRecord = { id: 'E-OBS-1', type: 'OBSERVED', category: 'page', data: snapshot, ts: 1000 };
const evidence = [sourceRecord];
const binding = bindPageExtractionEvidence({
  caseId: CASE_ID, snapshot, adapterSnapshot: snapshot, evidenceRecord: sourceRecord
});
const sourcePath = (path, field = 'forms') => ({
  source: 'liveInspection.pageExtraction', path: `pageExtraction.${path}`, field
});
const claim = (claimId = 'claim-1', topic = 'PURPOSE') => ({
  claimId, normalizedClaim: { topic }, provenance: [{ source: 'liveInspection.pageExtraction', path: 'pageExtraction.title', field: 'pageTitle' }]
});
const comparison = (claimRef = 'claim-1', overrides = {}) => ({
  claimRef, status: 'DISCREPANCY', evidenceStrength: 'MODERATE',
  relevantObservedEvidence: [{ signal: 'Observed extraction supports comparison', provenance: sourcePath('forms[0]') }],
  provenance: [sourcePath('title', 'pageTitle'), sourcePath('forms[0]')],
  limitations: ['This is an inferred discrepancy.'], ...overrides
});

function project(comparisons, claims = [claim()], bindings = binding, rows = evidence) {
  const mapped = mapPageExtractionEvidenceReferences({
    caseId: CASE_ID, claims, comparisons, evidence: rows,
    binding: bindings, adapterSnapshot: snapshot
  });
  const records = buildClaimDiscrepancyEvidence({
    caseId: CASE_ID, claims, comparisons: mapped, evidence: rows,
    sourceBinding: bindings, adapterSnapshot: snapshot, observedAt: 1200
  });
  return { mapped, records };
}

test('binds only the exact extraction object stored in an observed page evidence row', () => {
  assert.ok(binding);
  assert.equal(binding.caseId, CASE_ID);
  assert.equal(binding.evidenceId, sourceRecord.id);
  assert.equal(binding.sourceType, 'OBSERVED');
  assert.equal(binding.snapshot, snapshot);
  assert.equal(Object.hasOwn(binding, 'snapshotIdentity'), true);
  assert.equal(bindPageExtractionEvidence({ caseId: CASE_ID, snapshot, adapterSnapshot: structuredClone(snapshot), evidenceRecord: sourceRecord }), null);
  assert.equal(bindPageExtractionEvidence({ caseId: CASE_ID, snapshot, adapterSnapshot: snapshot,
    evidenceRecord: { ...sourceRecord, type: 'SIMULATED' } }), null);
  assert.equal(bindPageExtractionEvidence({ caseId: CASE_ID, snapshot, adapterSnapshot: snapshot,
    evidenceRecord: { ...sourceRecord, data: structuredClone(snapshot) } }), null);
});

function analyzeSynthetic(title, topic, pagePurpose = 'PAYMENT', information = []) {
  const path = sourcePath('forms[0]');
  const report = ClaimedVsObservedAnalyzer.analyze({
    observation: {
      pageTitle: { status: 'OBSERVED', value: title, provenance: [sourcePath('title', 'pageTitle')] },
      headings: { status: 'OBSERVED', value: [], provenance: [sourcePath('headings', 'headings')] },
      buttons: { status: 'OBSERVED', value: [], provenance: [sourcePath('buttons', 'buttons')] },
      links: { status: 'OBSERVED', value: [], provenance: [sourcePath('links', 'links')] },
      forms: { status: 'OBSERVED', value: [], provenance: [path] },
      completeness: { status: 'OBSERVED', value: { status: 'COMPLETE' }, provenance: [sourcePath('forms')] }
    },
    pageIntent: {
      pagePurpose: { primary: pagePurpose, secondary: [], ambiguity: false, evidence: [{ signal: 'purpose evidence', provenance: path }] },
      requestedInformation: information
    }
  });
  const found = report.comparisons.find(item => report.claims.find(claimItem =>
    claimItem.claimId === item.claimRef)?.normalizedClaim.topic === topic);
  assert.ok(found, `expected a ${topic} comparison`);
  return { claims: report.claims, comparison: found };
}

function bindAnalyzerComparison(result) {
  const comparisons = mapPageExtractionEvidenceReferences({
    caseId: CASE_ID, claims: result.claims, comparisons: [result.comparison], evidence,
    binding, adapterSnapshot: snapshot
  });
  return buildClaimDiscrepancyEvidence({
    caseId: CASE_ID, claims: result.claims, comparisons, evidence,
    sourceBinding: binding, adapterSnapshot: snapshot, observedAt: 1200
  });
}

test('PURPOSE discrepancy receives a reference to its exact observed extraction source', () => {
  const result = analyzeSynthetic('Banking service', 'PURPOSE', 'PAYMENT');
  assert.equal(result.comparison.status, 'DISCREPANCY');
  const records = bindAnalyzerComparison(result);
  assert.equal(records.length, 1);
  assert.equal(records[0].evidenceReferences[0].evidenceId, sourceRecord.id);
});

test('PASSWORD_REQUEST discrepancy receives a reference to observed form metadata', () => {
  const path = sourcePath('forms[0].fields[0]', 'forms');
  const result = analyzeSynthetic('We never request passwords', 'PASSWORD_REQUEST', 'UNKNOWN', [{
    classification: 'PASSWORD', evidence: [{ signal: 'password field observed', provenance: path }]
  }]);
  assert.equal(result.comparison.status, 'DISCREPANCY');
  const records = bindAnalyzerComparison(result);
  assert.equal(records.length, 1);
  assert.deepEqual(records[0].evidenceReferences[0].provenance, [path]);
});

test('PAYMENT_REQUIRED discrepancy receives its supporting observed field path', () => {
  const path = sourcePath('forms[0].fields[1]', 'forms');
  const result = analyzeSynthetic('No payment is required', 'PAYMENT_REQUIRED', 'UNKNOWN', [{
    classification: 'CARD_DETAILS', evidence: [{ signal: 'card field observed', provenance: path }]
  }]);
  assert.equal(result.comparison.status, 'DISCREPANCY');
  const records = bindAnalyzerComparison(result);
  assert.equal(records.length, 1);
  assert.deepEqual(records[0].evidenceReferences[0].provenance, [path]);
});

test('explicit form-destination discrepancy binds only the observed form extraction path', () => {
  const destinationClaim = claim('claim-1', 'FORM_DESTINATION_PROMISE');
  const formPath = sourcePath('forms[0]', 'forms');
  const input = comparison('claim-1', {
    provenance: [sourcePath('headings[0]', 'headings'), formPath],
    relevantObservedEvidence: [{ signal: 'configured form destination observed', provenance: formPath }]
  });
  const { mapped, records } = project([input], [destinationClaim]);
  assert.ok(mapped[0].relevantObservedEvidence[0].evidenceReference);
  assert.equal(mapped[0].relevantObservedEvidence[0].evidenceReference.evidenceId, sourceRecord.id);
  assert.deepEqual(records[0].evidenceReferences[0].provenance, [formPath]);
  assert.equal(records[0].originalComparisonStatus, 'DISCREPANCY');
});

test('form-destination discrepancy still rejects cross-case and non-observed source rows', () => {
  const destinationClaim = claim('claim-1', 'FORM_DESTINATION_PROMISE');
  const formPath = sourcePath('forms[0]', 'forms');
  const input = comparison('claim-1', {
    provenance: [sourcePath('headings[0]', 'headings'), formPath],
    relevantObservedEvidence: [{ signal: 'configured form destination observed', provenance: formPath }]
  });
  const mapped = project([input], [destinationClaim]).mapped;
  const crossCase = structuredClone(mapped);
  crossCase[0].relevantObservedEvidence[0].evidenceReference.caseId = 'CASE-OTHER';
  assert.deepEqual(buildClaimDiscrepancyEvidence({ caseId: CASE_ID, claims: [destinationClaim], comparisons: crossCase,
    evidence, sourceBinding: binding, adapterSnapshot: snapshot }), []);
  for (const type of ['INFERRED', 'SIMULATED']) {
    const row = { ...sourceRecord, type };
    const wrongBinding = { ...binding, sourceType: type };
    assert.deepEqual(buildClaimDiscrepancyEvidence({ caseId: CASE_ID, claims: [destinationClaim], comparisons: mapped,
      evidence: [row], sourceBinding: wrongBinding, adapterSnapshot: snapshot }), []);
  }
});

test('unrelated network, interaction, and identity provenance is never bound to page extraction', () => {
  for (const unrelated of [
    { source: 'liveInspection', path: 'networkEvents[].url', field: 'networkDestinations' },
    { source: 'interactiveSession.events', path: 'user_action/action response', field: 'interactions' },
    { source: 'caseSchema', path: 'identityAnalysis.observedEntity', field: 'identity' }
  ]) {
    const input = comparison('claim-1', {
      relevantObservedEvidence: [{ signal: 'unrelated fact', provenance: unrelated }],
      provenance: [sourcePath('title', 'pageTitle'), unrelated]
    });
    const { mapped, records } = project([input]);
    assert.equal(Object.hasOwn(mapped[0].relevantObservedEvidence[0], 'evidenceReference'), false);
    assert.deepEqual(records, []);
  }
});

test('multiple supporting paths to one ledger row are all retained', () => {
  const input = comparison('claim-1', {
    relevantObservedEvidence: [
      { signal: 'title support', provenance: sourcePath('title', 'pageTitle') },
      { signal: 'form support', provenance: sourcePath('forms[0]', 'forms') }
    ],
    provenance: [sourcePath('title', 'pageTitle'), sourcePath('forms[0]', 'forms')]
  });
  const { records } = project([input]);
  assert.equal(records.length, 1);
  assert.deepEqual(records[0].evidenceReferences[0].provenance, [
    sourcePath('title', 'pageTitle'), sourcePath('forms[0]', 'forms')
  ]);
});

test('malformed provenance arrays are rejected safely and invalid claim identities do not project', () => {
  const malformed = comparison('claim-1', {
    provenance: [sourcePath('title'), null],
    relevantObservedEvidence: [{ signal: 'bad refs', provenance: [sourcePath('forms[0]'), null] }]
  });
  assert.doesNotThrow(() => project([malformed]));
  assert.deepEqual(project([malformed]).records, []);
  assert.deepEqual(project([comparison('claim-missing')]).records, []);
  assert.deepEqual(project([comparison()], []).records, []);
  assert.deepEqual(project([comparison()], [claim(), claim()]).records, []);
});

test('projector rejects wrong-case, inferred, simulated, and unrelated ledger rows', () => {
  const mapped = project([comparison()]).mapped;
  const wrongCase = structuredClone(mapped);
  wrongCase[0].relevantObservedEvidence[0].evidenceReference.caseId = 'CASE-OTHER';
  assert.deepEqual(buildClaimDiscrepancyEvidence({ caseId: CASE_ID, claims: [claim()], comparisons: wrongCase,
    evidence, sourceBinding: binding, adapterSnapshot: snapshot }), []);
  for (const type of ['INFERRED', 'SIMULATED', 'DERIVED']) {
    const row = { ...sourceRecord, type };
    const wrongBinding = { ...binding, sourceType: type };
    assert.deepEqual(buildClaimDiscrepancyEvidence({ caseId: CASE_ID, claims: [claim()], comparisons: mapped,
      evidence: [row], sourceBinding: wrongBinding, adapterSnapshot: snapshot }), []);
  }
  assert.deepEqual(buildClaimDiscrepancyEvidence({ caseId: CASE_ID, claims: [claim()], comparisons: mapped,
    evidence: [{ ...sourceRecord, category: 'network' }], sourceBinding: binding, adapterSnapshot: snapshot }), []);
});

test('duplicate comparisons create one record with unambiguous length-prefixed identity', () => {
  const colonCase = 'CASE:WITH:COLONS';
  const colonSnapshot = {};
  const colonRow = { id: 'E-1', type: 'OBSERVED', category: 'page', data: colonSnapshot };
  const colonBinding = bindPageExtractionEvidence({ caseId: colonCase, snapshot: colonSnapshot,
    adapterSnapshot: colonSnapshot, evidenceRecord: colonRow });
  const item = comparison('claim:with:colons');
  item.provenance = [sourcePath('forms[0]')];
  item.relevantObservedEvidence = [{ signal: 'form', provenance: sourcePath('forms[0]') }];
  const colonClaim = claim('claim:with:colons');
  const mapped = mapPageExtractionEvidenceReferences({ caseId: colonCase, claims: [colonClaim],
    comparisons: [item, structuredClone(item)], evidence: [colonRow], binding: colonBinding, adapterSnapshot: colonSnapshot });
  const records = buildClaimDiscrepancyEvidence({ caseId: colonCase, claims: [colonClaim], comparisons: mapped,
    evidence: [colonRow], sourceBinding: colonBinding, adapterSnapshot: colonSnapshot });
  assert.equal(records.length, 1);
  assert.equal(records[0].id, `CD-${colonCase.length}-${colonCase}-${colonClaim.claimId.length}-${colonClaim.claimId}`);
  assert.equal(records[0].claimIdentityScope, 'CASE_REPORT_SNAPSHOT');
  assert.notEqual(records[0].id, `CD-${'CASE'.length}-CASE-${'WITH:COLONS:claim'.length}-WITH:COLONS:claim`);
});

test('non-DISCREPANCY statuses remain unchanged and unpromoted', () => {
  for (const status of ['UNVERIFIED', 'INSUFFICIENT_EVIDENCE', 'CONSISTENT', 'NOT_APPLICABLE']) {
    const original = comparison('claim-1', { status });
    const mapped = mapPageExtractionEvidenceReferences({ caseId: CASE_ID, claims: [claim()], comparisons: [original],
      evidence, binding, adapterSnapshot: snapshot });
    assert.equal(mapped[0], original);
    assert.deepEqual(buildClaimDiscrepancyEvidence({ caseId: CASE_ID, claims: [claim()], comparisons: mapped,
      evidence, sourceBinding: binding, adapterSnapshot: snapshot }), []);
  }
});

test('claim comparison and source objects are not mutated by mapping or projection', () => {
  const original = comparison();
  const originalBefore = structuredClone(original);
  const sourceBefore = structuredClone(sourceRecord);
  const { mapped, records } = project([original]);
  assert.equal(records.length, 1);
  assert.deepEqual(original, originalBefore);
  assert.deepEqual(sourceRecord, sourceBefore);
  assert.ok(mapped[0] !== original);
});

test('legacy purposeMismatch remains the existing independent Page Intent result', () => {
  const page = {
    title: 'Track your package', headings: ['Track your delivery'], buttons: ['Continue'],
    forms: [{ action: 'https://collector.example/receive', method: 'POST', destinationHost: 'collector.example', isExternal: true,
      inputs: [{ name: 'password', type: 'password', isPassword: true, isSensitive: true, isUserEditable: true }] }]
  };
  const legacy = PageIntentEngine.analyze(page, { hostname: 'service.example', normalizedUrl: 'https://service.example/' });
  assert.equal(legacy.purposeMismatch, true);
  assert.ok(legacy.dataFlow.some(item => item.transmissionObserved === false && item.isExternal && item.isSensitive));
});
