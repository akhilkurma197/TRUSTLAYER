import assert from 'node:assert/strict';
import { test } from 'node:test';
import { InvestigationOrchestrator } from '../core/orchestrator/index.js';
import { InvestigationEngine } from '../core/investigation_engine.js';
import { globalJobController } from '../core/investigators/live_job_controller.js';
import { globalTrustMemoryStore } from '../core/memory/index.js';

function modeCCase() {
  const icase = InvestigationEngine.createCase('https://login.merge-fixture.example/signin', 'URL', 'ISOLATED_LIVE');
  const schema = icase.schema;
  schema.evidence = [
    { id: 'E-001', caseId: schema.id, type: 'OBSERVED', category: 'screenshot', title: 'Isolated browser screenshot', detail: 'PNG captured', epistemicTier: 'DIRECTLY_OBSERVED' },
    { id: 'E-002', caseId: schema.id, type: 'OBSERVED', category: 'page', title: 'Rendered page extraction', detail: 'DOM captured', epistemicTier: 'DIRECTLY_OBSERVED' }
  ];
  schema.assessment.headline = 'Mode C rendered-evidence assessment';
  schema.assessment.riskLevel = 'MODERATE';
  schema.interactiveSession = { enabled: true, status: 'RUNNING', actor: 'OPERATOR' };
  schema.liveInspection = {
    status: 'SUCCESS',
    pageExtraction: {
      status: 'COMPLETED', title: 'Sign in', headings: ['Sign in'], buttons: ['Sign in'], domNodes: 120,
      forms: [{ action: 'https://collector.other-site.test/post', method: 'POST', destinationHost: 'collector.other-site.test',
        fields: ['email', 'password'], inputs: [{ name: 'email', type: 'email' }, { name: 'password', type: 'password', isPassword: true }],
        hasPassword: true, hasSensitive: true, isExternal: true }],
      scripts: [], links: [], externalDomains: []
    },
    networkEvents: []
  };
  return icase;
}

test('Mode C observations are evaluated by the specialist services without re-running Mode C or losing evidence', async () => {
  const icase = modeCCase();
  const schema = icase.schema;
  const originalSubmit = globalJobController.submitJob;
  let browserJobs = 0;
  globalJobController.submitJob = async () => { browserJobs++; throw new Error('Mode C must not be launched again'); };
  try {
    const orchestrator = new InvestigationOrchestrator();
    await orchestrator.startDeepInvestigation({ caseSchema: schema, consentConfirmed: false, interactive: false, autonomous: false, mergeIntoExistingCase: true });
  } finally { globalJobController.submitJob = originalSubmit; }

  assert.equal(browserJobs, 0, 'no second isolated browser job');
  assert.equal(schema.assessment.headline, 'Mode C rendered-evidence assessment', 'rendered-evidence assessment is preserved');
  assert.equal(schema.assessment.riskLevel, 'MODERATE');
  assert.deepEqual(schema.evidence.slice(0, 2).map(e => e.id), ['E-001', 'E-002'], 'Mode C evidence is kept first and unchanged');
  const appended = schema.evidence.slice(2);
  assert.ok(appended.length > 0, 'specialist evidence is appended');
  assert.ok(appended.every(e => e.id.startsWith('OE-')), 'orchestrator evidence uses a distinct id namespace');
  assert.equal(new Set(schema.evidence.map(e => e.id)).size, schema.evidence.length, 'no evidence id collisions');
  assert.ok(schema.orchestrationResult?.assessment, 'orchestrator assessment is available alongside');
  assert.ok(schema.integrityAssessment, 'Website Integrity view data populated');
  assert.ok(schema.driftAssessment, 'Drift view data populated');
  assert.ok(schema.trustMemory, 'Trust Memory view data populated');
  assert.equal(schema.orchestrationMerge?.source, 'MODE_C_OBSERVATIONS');
  assert.equal(schema.interactiveSession.actor, 'OPERATOR', 'actor attribution is untouched');
  const page = schema.orchestrationResult.taskResults?.task_page ?? null;
  assert.ok(page === null || typeof page === 'object');
  globalTrustMemoryStore.deleteDomainMemory('local:default', 'merge-fixture.example');
});

test('engine runs the injected enrichment before finalising, and skips it for blocked runs', async () => {
  let calls = 0;
  const icase = InvestigationEngine.createCase('https://www.example.com/', 'URL', 'URL_ONLY');
  icase._postObservationEnrichment = async () => { calls++; assert.notEqual(icase.schema.completedAt > 0, true, 'enrichment precedes finalisation'); };
  await InvestigationEngine.investigate(icase);
  assert.equal(calls, 1);
  assert.ok(icase.schema.completedAt);

  const blocked = InvestigationEngine.createCase('https://www.example.com/', 'URL', 'URL_ONLY');
  blocked.schema.liveInspection = { status: 'BLOCKED' };
  let blockedCalls = 0;
  blocked._postObservationEnrichment = async () => { blockedCalls++; };
  await InvestigationEngine.investigate(blocked);
  assert.equal(blockedCalls, 0);
});

test('a failing enrichment never breaks the Mode C case', async () => {
  const icase = InvestigationEngine.createCase('https://www.example.com/', 'URL', 'URL_ONLY');
  icase._postObservationEnrichment = async () => { throw new Error('services unavailable'); };
  await InvestigationEngine.investigate(icase);
  assert.equal(icase.schema.orchestrationMerge.status, 'FAILED');
  assert.ok(icase.schema.completedAt);
});
