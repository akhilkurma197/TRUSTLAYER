import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { createApp } from '../backend/server.js';
import { createCaseAccessCredential } from '../core/case_access.js';
import { InvestigationEngine, EVIDENCE_PROVENANCE } from '../core/investigation_engine.js';
import { InvestigationIntelligence } from '../core/intelligence/investigation_intelligence.js';
import { DNSReconInvestigator } from '../core/investigators/dns_recon.js';

const syntheticDnsResult = hostname => ({
  status: 'SUCCESS', hostname, ipAddresses: ['203.0.113.20'], dnsRecords: [], nameservers: [],
  asn: null, tlsMetadata: null, source: 'synthetic integration fixture', timestamp: 1_800_000_000_000, error: null
});

async function runUrlOnlyCase({ prepare } = {}) {
  const originalResolve = DNSReconInvestigator.resolve;
  DNSReconInvestigator.resolve = async hostname => syntheticDnsResult(hostname);
  try {
    const icase = InvestigationEngine.createCase('https://pipeline-integration.example/', 'URL', 'URL_ONLY');
    prepare?.(icase);
    await InvestigationEngine.investigate(icase);
    return icase;
  } finally {
    DNSReconInvestigator.resolve = originalResolve;
  }
}

function syntheticEvent(caseId, evidenceId) {
  return {
    version: 1, investigationId: caseId, eventId: 'evt_pipeline_synthetic_1', timestamp: 1_800_000_000_000,
    sequence: 1, type: 'user_action', source: 'operator', collectionStatus: 'complete', limitations: [],
    freshness: 'live', kind: 'observed', evidenceRefs: [evidenceId],
    observation: 'Synthetic investigator action summary.'
  };
}

test('real orchestrator stores an initial report without live-page claims and exposes it through case GET and SSE', async () => {
  const icase = await runUrlOnlyCase();

  assert.equal(icase.schema.status, 'COMPLETED');
  assert.ok(icase.schema.pageAnalysis.intent, 'legacy Page Intent result remains present');
  assert.ok(icase.schema.intelligenceSummary, 'legacy eight-question summary remains present');
  assert.ok(icase.schema.investigationIntelligence, 'real orchestrator result is stored on the case schema');
  assert.equal(icase.schema.investigationIntelligence.components.liveObservationAdapter, 'COMPLETED');
  assert.equal(icase.schema.investigationIntelligence.completeness.value.status, 'UNAVAILABLE');
  assert.equal(icase.schema.investigationIntelligence.pagePurpose.primary, 'UNKNOWN');
  assert.equal(icase.schema.investigationIntelligence.snapshotSemantics.includesFutureInteractiveEvents, false);
  assert.match(icase.schema.investigationIntelligence.snapshotSemantics.limitation, /later interactive events are not included/i);
  assert.deepEqual(icase.schema.investigationIntelligence.evidenceReferences.adapter.value,
    icase.schema.evidence.map(item => item.id));

  const access = createCaseAccessCredential();
  icase._caseAccessVerifier = access.verifier;
  icase._caseAccessExpiresAt = Date.now() + 60_000;
  const apiToken = randomBytes(32).toString('base64url');
  const server = createApp({ apiToken, cases: new Map([[icase.id, icase]]) }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const headers = { Authorization: `Bearer ${apiToken}`, 'X-TrustLayer-Case-Access': access.token };
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const response = await fetch(`${base}/api/cases/${icase.id}`, { headers });
    assert.equal(response.status, 200);
    const returnedSchema = await response.json();
    assert.equal(returnedSchema.investigationIntelligence.snapshotSemantics.kind, 'INITIAL_INVESTIGATION_SNAPSHOT');

    const eventResponse = await fetch(`${base}/api/cases/${icase.id}/events`, { headers });
    assert.equal(eventResponse.status, 200);
    const reader = eventResponse.body.getReader();
    try {
      const firstChunk = await reader.read();
      assert.match(new TextDecoder().decode(firstChunk.value), /"investigationIntelligence"/);
      assert.match(new TextDecoder().decode(firstChunk.value), /INITIAL_INVESTIGATION_SNAPSHOT/);
    } finally {
      await reader.cancel();
    }
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
});

test('orchestrator receives the live case schema, valid ledger IDs, and stored interactive events', async () => {
  let received;
  const originalAnalyze = InvestigationIntelligence.analyze;
  InvestigationIntelligence.analyze = input => {
    received = input;
    assert.equal(input.caseSchema.completedAt, null, 'orchestration runs before terminal finalization');
    return { components: { liveObservationAdapter: 'COMPLETED' }, errors: [] };
  };
  try {
    const icase = await runUrlOnlyCase({ prepare: current => {
      const evidence = current.addEvidence(EVIDENCE_PROVENANCE.OBSERVED, 'page', 'Synthetic evidence', 'Fixture only.');
      current.schema.interactiveSession = {
        enabled: true, status: 'RUNNING', events: [syntheticEvent(current.id, evidence.id)],
        actionCount: 1, screenshotCount: 0
      };
    } });

    assert.equal(received.caseSchema, icase.schema);
    assert.deepEqual(received.evidenceRefs, icase.schema.evidence.map(item => item.id));
    assert.equal(Object.hasOwn(received, 'liveInspection'), false, 'case snapshot already carries liveInspection');
    assert.equal(Object.hasOwn(received, 'interactiveEvents'), false, 'adapter reads events from caseSchema');
    assert.equal(Object.hasOwn(received, 'actionResponses'), false, 'no response collection is fabricated');
    assert.equal(received.caseSchema.interactiveSession.events[0].evidenceRefs[0], icase.schema.evidence[0].id);
    assert.equal(icase.schema.investigationIntelligence.components.liveObservationAdapter, 'COMPLETED');
    assert.equal(icase.schema.investigationIntelligence.snapshotSemantics.includesFutureInteractiveEvents, false);
  } finally {
    InvestigationIntelligence.analyze = originalAnalyze;
  }
});

test('failed live inspection remains an inconclusive report with no fabricated purpose', async () => {
  const icase = await runUrlOnlyCase({ prepare: current => {
    current.schema.liveInspection = {
      status: 'FAILED', renderStatus: 'RENDER_FAILED', finalUrl: current.target,
      pageExtraction: null, networkEvents: [], blockedRequests: [], redirectChain: [], errors: ['Synthetic failure']
    };
  } });

  assert.equal(icase.schema.investigationIntelligence.completeness.value.status, 'FAILED');
  assert.equal(icase.schema.investigationIntelligence.pagePurpose.primary, 'UNKNOWN');
  assert.equal(icase.schema.investigationIntelligence.pagePurpose.status, 'INSUFFICIENT_EVIDENCE');
  assert.equal(icase.schema.investigationIntelligence.websiteClaims.length, 0);
});

test('unexpected orchestrator exception is isolated and does not fail the investigation', async () => {
  const originalAnalyze = InvestigationIntelligence.analyze;
  InvestigationIntelligence.analyze = () => { throw new Error('C:\\private\\runtime-secret-token'); };
  try {
    const icase = await runUrlOnlyCase();
    const failure = icase.schema.investigationIntelligence;
    assert.equal(icase.schema.status, 'COMPLETED');
    assert.equal(icase.schema.lifecycleState, 'completed');
    assert.equal(failure.status, 'INTEGRATION_FAILED');
    assert.match(failure.error, /investigation results were preserved/i);
    assert.doesNotMatch(JSON.stringify(failure), /runtime-secret|private|stack|investigation_engine\.js/i);
    assert.equal(failure.snapshotSemantics.includesFutureInteractiveEvents, false);
  } finally {
    InvestigationIntelligence.analyze = originalAnalyze;
  }
});

test('component-level failures returned by the orchestrator are preserved as report data', async () => {
  const returnedReport = {
    components: { liveObservationAdapter: 'FAILED', pageIntentInterpreter: 'SKIPPED', claimedVsObservedAnalyzer: 'SKIPPED' },
    errors: [{ component: 'LiveObservationAdapter', message: 'Synthetic component failure.' }],
    limitations: ['Synthetic component-level limitation.']
  };
  const originalAnalyze = InvestigationIntelligence.analyze;
  InvestigationIntelligence.analyze = () => returnedReport;
  try {
    const icase = await runUrlOnlyCase();
    assert.equal(icase.schema.status, 'COMPLETED');
    assert.notEqual(icase.schema.investigationIntelligence.status, 'INTEGRATION_FAILED');
    assert.deepEqual(icase.schema.investigationIntelligence.components, returnedReport.components);
    assert.deepEqual(icase.schema.investigationIntelligence.errors, returnedReport.errors);
    assert.deepEqual(icase.schema.investigationIntelligence.limitations, returnedReport.limitations);
    assert.equal(icase.schema.investigationIntelligence.snapshotSemantics.kind, 'INITIAL_INVESTIGATION_SNAPSHOT');
  } finally {
    InvestigationIntelligence.analyze = originalAnalyze;
  }
});
