import assert from 'node:assert/strict';
import { test } from 'node:test';
import { InvestigationCase } from '../core/investigation_engine.js';
import { analyzeInvestigationIntelligence } from '../core/intelligence/investigation_intelligence.js';

// Synthetic schema fixtures follow InvestigationCase, backend interactiveSession,
// liveInspection, Evidence Event v1, and case evidence ledger structures.
const CASE_ID = 'CASE-SYNTHETIC-MAPPING-01';
const EVENT_TIME = 1_800_000_000_000;

function syntheticCase({ liveStatus = 'SUCCESS', renderStatus = 'RENDER_COMPLETE', partial = false } = {}) {
  const icase = new InvestigationCase(CASE_ID, 'https://merchant.example/start', 'URL', 'ISOLATED_LIVE');
  const pageExtraction = {
    status: partial ? 'PARTIAL' : 'COMPLETED',
    renderStatus,
    title: 'Merchant Account Sign In',
    headings: ['Sign in to your account'],
    buttons: ['Sign in'],
    links: [],
    forms: [{
      action: 'https://merchant.example/session', method: 'POST', destinationHost: 'merchant.example',
      isExternal: false,
      inputs: [{ name: 'password', type: 'password', isPassword: true, isUserEditable: true }]
    }],
    scripts: [], iframes: [], externalDomains: []
  };
  icase.schema.pageAnalysis = {
    ...icase.schema.pageAnalysis,
    status: partial ? 'RUNNING' : 'COMPLETED',
    title: pageExtraction.title,
    headings: pageExtraction.headings,
    buttons: pageExtraction.buttons,
    forms: pageExtraction.forms,
    links: pageExtraction.links,
    renderStatus
  };
  icase.schema.liveInspection = {
    status: liveStatus,
    finalUrl: 'https://merchant.example/account',
    correlationId: 'synthetic-live-job-01',
    renderStatus,
    limitations: partial ? ['Synthetic fixture contains partial rendered extraction.'] : [],
    errors: liveStatus === 'FAILED' ? ['Synthetic inspection failure.'] : [],
    redirectChain: [],
    networkEvents: [],
    blockedRequests: [],
    ...(liveStatus === 'FAILED' ? {} : { pageExtraction })
  };
  return icase;
}

function makeEvent(caseId, overrides = {}) {
  return {
    version: 1,
    investigationId: caseId,
    eventId: 'evt_synthetic_1',
    timestamp: EVENT_TIME,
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
  };
}

test('maps an InvestigationCase snapshot, case-scoped evidence, and its stored Evidence Event', () => {
  const icase = syntheticCase();
  const evidence = icase.addEvidence('OBSERVED', 'screenshot', 'Synthetic screenshot reference', 'Metadata only.', {
    artifactId: 'artifact_synthetic_1', bytes: 2048, sha256: 'a'.repeat(64)
  });
  icase.schema.interactiveSession = {
    enabled: true, status: 'RUNNING', startedAt: EVENT_TIME, currentUrl: 'https://merchant.example/account',
    maxDurationMs: 120000, maxActions: 20, actionCount: 1, screenshotCount: 0,
    maxScreenshots: 3, events: [makeEvent(icase.id, { evidenceRefs: [evidence.id] })],
    limitations: ['Sensitive controls and submissions are blocked.']
  };

  // Case schema and liveInspection are passed directly. The adapter reads the
  // interactive events from caseSchema.interactiveSession.events; the existing
  // ledger supplies the IDs against which the event reference is validated.
  const report = analyzeInvestigationIntelligence({ caseSchema: icase.schema });

  assert.equal(report.caseId.value, icase.id);
  assert.equal(report.componentOutputs.observation.pageTitle.value, 'Merchant Account Sign In');
  assert.equal(report.componentOutputs.observation.interactions.status, 'INCOMPLETE');
  assert.deepEqual(report.evidenceReferences.adapter.value, [evidence.id]);
  assert.equal(report.pagePurpose.primary, 'LOGIN');
  assert.ok(report.componentOutputs.observation.pageTitle.provenance.some(ref => ref.source === 'liveInspection.pageExtraction'));
  assert.ok(report.evidenceReferences.provenance.some(ref => ref.source === 'interactiveSession.events'));
  assert.ok(report.componentOutputs.observation.limitations.value.some(item => /configured form actions/i.test(item)));
  assert.equal(report.completeness.value.status, 'PARTIAL');
  assert.equal(report.componentOutputs.observation.screenshots.value[0].evidenceId, evidence.id);
});

test('partial extraction preserves missing fields and does not infer page content', () => {
  const icase = syntheticCase({ liveStatus: 'PARTIAL', renderStatus: 'RENDER_PARTIAL', partial: true });
  icase.schema.liveInspection.pageExtraction = { status: 'PARTIAL', renderStatus: 'RENDER_PARTIAL', title: 'Partial title' };
  const report = analyzeInvestigationIntelligence({ caseSchema: icase.schema });

  assert.equal(report.completeness.value.status, 'PARTIAL');
  assert.equal(report.componentOutputs.observation.pageTitle.value, 'Partial title');
  assert.equal(report.componentOutputs.observation.headings.status, 'UNAVAILABLE');
  assert.equal(report.pagePurpose.primary, 'UNKNOWN');
  assert.equal(report.websiteClaims.length, 0);
  assert.ok(report.limitations.some(item => /page extraction is partial/i.test(item)));
});

test('failed or unavailable live inspection produces no successful page-purpose classification', async t => {
  await t.test('failed inspection', () => {
    const icase = syntheticCase({ liveStatus: 'FAILED', renderStatus: 'RENDER_FAILED' });
    icase.schema.pageAnalysis.status = 'NOT_RUN';
    icase.schema.pageAnalysis.title = null;
    icase.schema.pageAnalysis.headings = [];
    icase.schema.pageAnalysis.buttons = [];
    icase.schema.pageAnalysis.forms = [];
    const report = analyzeInvestigationIntelligence({ caseSchema: icase.schema });
    assert.equal(report.completeness.value.status, 'FAILED');
    assert.equal(report.pagePurpose.primary, 'UNKNOWN');
    assert.equal(report.pagePurpose.status, 'INSUFFICIENT_EVIDENCE');
  });
  await t.test('unavailable inspection', () => {
    const icase = new InvestigationCase(CASE_ID, 'https://merchant.example/start', 'URL', 'URL_ONLY');
    const report = analyzeInvestigationIntelligence({ caseSchema: icase.schema });
    assert.equal(report.completeness.value.status, 'UNAVAILABLE');
    assert.equal(report.pagePurpose.primary, 'UNKNOWN');
  });
});

test('reads interactive events from the case schema and rejects a cross-case event all-or-nothing', () => {
  const icase = syntheticCase();
  const first = makeEvent(icase.id);
  const second = makeEvent(icase.id, { eventId: 'evt_synthetic_2', sequence: 2, investigationId: 'CASE-OTHER' });
  icase.schema.interactiveSession = { enabled: true, status: 'RUNNING', events: [first, second] };

  const report = analyzeInvestigationIntelligence({ caseSchema: icase.schema });
  assert.equal(report.components.liveObservationAdapter, 'FAILED');
  assert.equal(report.components.pageIntentInterpreter, 'SKIPPED');
  assert.equal(report.errors[0].component, 'LiveObservationAdapter');
  assert.match(report.errors[0].message, /different case/i);
  assert.equal(report.componentOutputs.observation, null);
});

test('evidence references map from case ledger IDs without passing entire records', () => {
  const icase = syntheticCase();
  const evidence = icase.addEvidence('OBSERVED', 'page', 'Synthetic page fact', 'Fixture only.');

  const ledgerIds = icase.schema.evidence.map(item => item.id);
  assert.deepEqual(ledgerIds, [evidence.id]);
  const valid = analyzeInvestigationIntelligence({ caseSchema: icase.schema, evidenceRefs: ledgerIds });
  assert.deepEqual(valid.evidenceReferences.adapter.value, [evidence.id]);
});

test('case schema does not persist actionResponses; omitting them is supported', () => {
  const icase = syntheticCase();
  icase.schema.interactiveSession = { enabled: true, status: 'RUNNING', events: [makeEvent(icase.id)] };
  assert.equal(Object.hasOwn(icase.schema, 'actionResponses'), false);

  const report = analyzeInvestigationIntelligence({ caseSchema: icase.schema });
  assert.equal(report.components.liveObservationAdapter, 'COMPLETED');
  assert.deepEqual(report.componentOutputs.observation.interactions.value, [{
    eventId: 'evt_synthetic_1', timestamp: EVENT_TIME, url: null,
    observation: 'Investigator click action completed.',
    operationOutcome: 'NOT_ESTABLISHED_BY_EVENT_SUMMARY'
  }]);
  assert.equal(report.observedBehaviour.attemptedInteractions[0].actionAcknowledged, undefined);
});

test('successful extraction currently remains PARTIAL because completeness has no COMPLETE branch', () => {
  const icase = syntheticCase({ renderStatus: 'RENDER_COMPLETE' });
  const report = analyzeInvestigationIntelligence({ caseSchema: icase.schema });

  assert.equal(icase.schema.liveInspection.status, 'SUCCESS');
  assert.equal(icase.schema.liveInspection.renderStatus, 'RENDER_COMPLETE');
  assert.equal(report.completeness.value.status, 'PARTIAL');
  assert.ok(report.limitations.some(item => /complete rendered text, DOM snapshots/i.test(item)));
  assert.ok(report.limitations.some(item => /complete browser navigation history/i.test(item)));
  // A future COMPLETE state needs an explicit adapter rule and a documented
  // completeness contract, including complete extraction and navigation scope;
  // the current RENDER_COMPLETE signal alone does not establish those capabilities.
});
