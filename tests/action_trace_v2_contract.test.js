/**
 * Action Trace 2.0 Contract Tests — Phase 1A-C Corrective Suite
 *
 * Covers all five audit areas:
 * 1. Legacy projection forensic integrity
 * 2. Privacy structural allowlist
 * 3. Transport and epistemic separation
 * 4. Partial journey and sequence handling
 * 5. Direct attribution restrictions
 */

import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import vm from 'node:vm';
import {
  ACTION_TRACE_JOURNEY_VERSION,
  CAUSAL_ATTRIBUTION_TIER,
  ACTION_EXECUTION_STATUS,
  OBSERVATION_CAPTURE_STATUS,
  EVIDENCE_INTEGRITY_STATUS,
  TRANSPORT_STATUS,
  REMOTE_APPLICATION_EPISTEMIC_STATUS,
  ACTOR_TYPE,
  validateActionJourney,
  validateActionStep,
  projectLegacyActionTraces
} from '../core/action_trace.js';

// ---- Legacy frontend validator (read-only) ----
const html = fs.readFileSync(new URL('../investigation.html', import.meta.url), 'utf8');
const start = html.indexOf('function verifiedActionTraces(schema) {');
const end = html.indexOf('\nfunction renderAutonomousInspection(schema)', start);
assert.ok(start >= 0 && end > start, 'verifiedActionTraces must be isolatable in investigation.html');
const frontendSource = `${html.slice(start, end)}\nthis.verifiedActionTraces = verifiedActionTraces;`;

function runFrontendVerifiedActionTraces(schema) {
  const context = {
    window: {},
    document: {
      getElementById: () => null,
      createElement: () => ({ appendChild() {}, style: {}, dataset: {} }),
      createTextNode: () => ({})
    }
  };
  vm.runInNewContext(frontendSource, context);
  return context.verifiedActionTraces(schema);
}

// ---- Canonical valid step factory ----
// Declares only allowlisted keys; uses corrected transport enum.
function makeValidStep(overrides = {}) {
  return {
    stepNumber: 1,
    actionId: 'ACT-001',
    actionType: 'click',
    actor: ACTOR_TYPE.OPERATOR,
    targetElement: {
      elementId: 'elem-btn-submit',
      kind: 'button',
      tag: 'button',
      role: 'button',
      label: 'Submit form',
      domPath: 'form#login > button.submit-btn'
    },
    timestamp: '2026-11-21T10:00:01.000Z',
    settledAt: '2026-11-21T10:00:02.000Z',
    executionStatus: ACTION_EXECUTION_STATUS.DISPATCHED_AND_RESOLVED,
    observationStatus: OBSERVATION_CAPTURE_STATUS.COMPLETE,
    integrityStatus: EVIDENCE_INTEGRITY_STATUS.INTACT,
    preState: { snapshotId: 'snap-001' },
    postState: { snapshotId: 'snap-002' },
    structuralDiff: {
      addedNodesCount: 1,
      removedNodesCount: 0,
      modifiedAttributes: ['aria-busy'],
      textChanged: true
    },
    correlatedRequests: [
      {
        requestId: 'req-001',
        method: 'POST',
        destinationOrigin: 'https://api.example.test',
        url: 'https://api.example.test/auth',
        transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
        attributionTier: CAUSAL_ATTRIBUTION_TIER.STRONGLY_CORRELATED
      }
    ],
    consequencePredictions: [
      {
        title: 'Form submission',
        explanation: 'Submitting may authenticate user or return an error.',
        knowledge: 'PREDICTED'
      }
    ],
    behavioralAssessment: {
      summary: 'Normal submission interaction',
      riskIndicators: []
    },
    evidenceRefs: ['E-DYN-001'],
    ...overrides
  };
}

function makeValidJourney(stepOverrides = {}, journeyOverrides = {}) {
  return {
    version: ACTION_TRACE_JOURNEY_VERSION,
    journeyId: 'JRN-2026-1121-001',
    caseId: 'TL-2026-1121-1200-AT',
    actor: ACTOR_TYPE.OPERATOR,
    mode: 'ISOLATED_LIVE',
    targetOrigin: 'https://example.test',
    startedAt: '2026-11-21T10:00:00.000Z',
    completedAt: '2026-11-21T10:00:05.000Z',
    evidenceRefs: ['E-DYN-001'],
    limitations: ['Sandbox live session bounded'],
    steps: [makeValidStep(stepOverrides)],
    ...journeyOverrides
  };
}

// ============================================================
// AREA 1 — Legacy Projection Forensic Integrity
// ============================================================

test('Area 1a: projectLegacyActionTraces requires an explicit evidenceId — no fallback fabrication', () => {
  const journey = makeValidJourney();
  // No sourceEvidenceId, no caseSchema.actionTraceEvidenceId
  const result = projectLegacyActionTraces({ journey, caseSchema: {}, sourceEvidenceId: undefined });
  assert.deepEqual(result, [], 'Must return [] when no evidenceId can be determined without fabrication');
});

test('Area 1b: Static page extraction ID is not attached to dynamic steps with different evidence refs', () => {
  const journey = makeValidJourney(); // step.evidenceRefs = ['E-DYN-001']
  const pageExtractionEvidenceId = 'E-PAGE-DOM-001';
  const result = projectLegacyActionTraces({
    journey,
    caseSchema: { id: 'TL-CASE-1', actionTraceEvidenceId: pageExtractionEvidenceId },
    sourceEvidenceId: pageExtractionEvidenceId
  });
  // The step has evidenceRefs: ['E-DYN-001'] which ≠ 'E-PAGE-DOM-001' → must be omitted
  assert.deepEqual(result, [], 'Dynamic step whose refs differ from static page extraction ID must be omitted, not fabricated');
});

test('Area 1c: No synthetic Execution Resolution step is created', () => {
  const journey = makeValidJourney({}, {});
  const evidenceId = 'E-DYN-001';
  // Make the step honestly reference the same evidenceId to allow projection
  journey.steps[0].evidenceRefs = [evidenceId];
  const result = projectLegacyActionTraces({
    journey,
    caseSchema: { id: 'TL-CASE-1', target: 'https://example.test', actionTraceEvidenceId: evidenceId },
    sourceEvidenceId: evidenceId
  });
  assert.equal(result.length, 1);
  const titles = result[0].steps.map(s => s.title);
  assert.ok(!titles.some(t => /execution resolution/i.test(t)), `No synthetic "Execution resolution" step must appear; got: ${JSON.stringify(titles)}`);
});

test('Area 1d: Step with zero evidence refs is omitted rather than fabricated', () => {
  const journey = makeValidJourney();
  journey.steps[0].evidenceRefs = []; // empty refs
  const evidenceId = 'E-PAGE-DOM-001';
  const result = projectLegacyActionTraces({
    journey,
    caseSchema: { id: 'TL-CASE-1', actionTraceEvidenceId: evidenceId },
    sourceEvidenceId: evidenceId
  });
  assert.deepEqual(result, [], 'Step with empty evidenceRefs must be omitted, not given a fabricated reference');
});

test('Area 1e: Step with multiple evidence refs is omitted — single-evidence constraint honoured', () => {
  const evidenceId = 'E-PAGE-DOM-001';
  const journey = makeValidJourney();
  journey.steps[0].evidenceRefs = [evidenceId, 'E-DYN-002']; // two refs — cannot be honestly projected
  const result = projectLegacyActionTraces({
    journey,
    caseSchema: { id: 'TL-CASE-1', actionTraceEvidenceId: evidenceId },
    sourceEvidenceId: evidenceId
  });
  assert.deepEqual(result, [], 'Step with multiple evidence refs must be omitted under single-evidence legacy constraint');
});

test('Area 1f: Projection is deterministic and does not mutate the input journey', () => {
  const evidenceId = 'E-PAGE-DOM-001';
  const journey = makeValidJourney();
  journey.steps[0].evidenceRefs = [evidenceId];
  const originalStepsJson = JSON.stringify(journey.steps);

  projectLegacyActionTraces({
    journey,
    caseSchema: { id: 'TL-CASE-1', target: 'https://example.test', actionTraceEvidenceId: evidenceId },
    sourceEvidenceId: evidenceId
  });

  assert.equal(JSON.stringify(journey.steps), originalStepsJson, 'Input journey must not be mutated by projection');
});

test('Area 1g: Projected trace passes legacy verifiedActionTraces when step genuinely references page extraction ID', () => {
  const caseId = 'TL-2026-1121-1200-AT';
  const evidenceId = 'E-PAGE-DOM-001';
  const elementId = 'elem-btn-submit';

  const extraction = {
    autonomousObservation: { source: 'RENDERED_BROWSER_DOM' },
    interactiveElements: [
      { elementId, kind: 'button', tag: 'button', type: 'button', label: 'Submit form', enabled: true, visible: true }
    ]
  };

  const journey = makeValidJourney();
  journey.caseId = caseId;
  journey.steps[0].evidenceRefs = [evidenceId]; // only the page extraction ref
  journey.steps[0].targetElement.elementId = elementId;

  const caseSchema = {
    id: caseId,
    target: 'https://example.test',
    inspectionMode: 'ISOLATED_LIVE',
    autonomousInspection: { enabled: true },
    actionTraceEvidenceId: evidenceId,
    liveInspection: { finalUrl: 'https://example.test', pageExtraction: extraction },
    evidence: [{ id: evidenceId, type: 'OBSERVED', category: 'page', caseId, data: structuredClone(extraction) }]
  };

  const projected = projectLegacyActionTraces({ journey, caseSchema, sourceEvidenceId: evidenceId });
  assert.equal(projected.length, 1);

  // Every step must bind strictly to the page extraction evidenceId
  for (const step of projected[0].steps) {
    assert.deepEqual(step.evidenceReferences, [evidenceId],
      `Step evidenceReferences must be exactly [evidenceId]; got ${JSON.stringify(step.evidenceReferences)}`);
  }

  // Limitations must acknowledge the constraint
  assert.ok(projected[0].limitations.some(l => /legacy/i.test(l) || /omitted/i.test(l)));

  // Frontend verifier must accept it
  caseSchema.actionTraces = projected;
  const verified = runFrontendVerifiedActionTraces(caseSchema);
  assert.equal(verified.length, 1, 'Projected trace must pass verifiedActionTraces');
  assert.equal(verified[0].element.elementId, elementId);
});

// ============================================================
// AREA 2 — Privacy: Structural Allowlist
// ============================================================

test('Area 2a: Undeclared property at step level is rejected', () => {
  const step = makeValidStep({ arbitraryMetadata: { anything: true } });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Undeclared property 'arbitraryMetadata'.*ActionStep/i.test(e)));
});

test('Area 2b: Undeclared property in targetElement is rejected', () => {
  const step = makeValidStep();
  step.targetElement.secretField = 'leaked';
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Undeclared property 'secretField'.*targetElement/i.test(e)));
});

test('Area 2c: Alternative sensitive property names are rejected (authorization, sessionToken, userInput)', () => {
  // 'authorization' is undeclared on targetElement → rejected by allowlist
  const stepAuth = makeValidStep();
  stepAuth.targetElement.authorization = 'Bearer xyz';
  const resAuth = validateActionStep(stepAuth);
  assert.equal(resAuth.valid, false);
  assert.ok(resAuth.errors.some(e => /Undeclared property 'authorization'.*targetElement/i.test(e)));

  // 'sessionToken' at step level
  const stepSess = makeValidStep({ sessionToken: 'tok-abc' });
  const resSess = validateActionStep(stepSess);
  assert.equal(resSess.valid, false);
  assert.ok(resSess.errors.some(e => /Undeclared property 'sessionToken'.*ActionStep/i.test(e)));

  // 'userInput' at step level
  const stepInput = makeValidStep({ userInput: 'my password' });
  const resInput = validateActionStep(stepInput);
  assert.equal(resInput.valid, false);
  assert.ok(resInput.errors.some(e => /Undeclared property 'userInput'.*ActionStep/i.test(e)));
});

test('Area 2d: Undeclared property in preState/postState is rejected', () => {
  const step = makeValidStep({ preState: { snapshotId: 'snap-001', rawHtml: '<html>...</html>' } });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Undeclared property 'rawHtml'.*preState/i.test(e)));
});

test('Area 2e: Undeclared property in structuralDiff is rejected', () => {
  const step = makeValidStep({ structuralDiff: { addedNodesCount: 0, removedNodesCount: 0, modifiedAttributes: [], textChanged: false, domSnapshot: 'full html here' } });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Undeclared property 'domSnapshot'.*structuralDiff/i.test(e)));
});

test('Area 2f: Undeclared property in correlatedRequest is rejected', () => {
  const step = makeValidStep();
  step.correlatedRequests[0].responseBody = '{"status":"ok"}';
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Undeclared property 'responseBody'.*correlatedRequests/i.test(e)));
});

test('Area 2g: Undeclared property in consequencePredictions is rejected', () => {
  const step = makeValidStep({
    consequencePredictions: [{ title: 'Pred', explanation: 'Exp', knowledge: 'PREDICTED', arbitraryScore: 0.9 }]
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Undeclared property 'arbitraryScore'.*consequencePredictions/i.test(e)));
});

test('Area 2h: URL with query parameters is rejected in targetElement.destinationUrl', () => {
  const step = makeValidStep();
  step.targetElement.destinationUrl = 'https://example.test/path?token=secret&user=abc';
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /must not contain query parameters/i.test(e)));
});

test('Area 2i: URL with credentials is rejected', () => {
  const step = makeValidStep();
  step.targetElement.destinationUrl = 'https://user:pass@example.test/path';
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /must not contain user credentials/i.test(e)));
});

test('Area 2j: URL with hash fragment is rejected', () => {
  const step = makeValidStep();
  step.targetElement.destinationUrl = 'https://example.test/page#section-secret';
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /must not contain hash fragments/i.test(e)));
});

test('Area 2k: DOM path with attribute value selector is rejected', () => {
  const step = makeValidStep();
  step.targetElement.domPath = 'input[value="secret_credit_card"]';
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /DOM path must not contain attribute value selectors/i.test(e)));
});

test('Area 2l: DOM path with placeholder selector is rejected', () => {
  const step = makeValidStep();
  step.targetElement.domPath = 'input[placeholder="Enter password"]';
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /DOM path must not contain attribute value selectors/i.test(e)));
});

test('Area 2m: Undeclared property in journey is rejected', () => {
  const journey = makeValidJourney({}, { extraMeta: { analyst: 'alice' } });
  const res = validateActionJourney(journey);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Undeclared property 'extraMeta'.*ActionJourney/i.test(e)));
});

test('Area 2n: Undeclared property in form.fields entry is rejected', () => {
  const step = makeValidStep();
  step.targetElement.form = {
    method: 'POST',
    actionConfigured: true,
    action: 'https://example.test/submit',
    destinationOrigin: 'https://example.test',
    fields: [{ type: 'email', label: 'Email', required: true, disabled: false, enteredValue: 'user@example.com' }]
  };
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Undeclared property 'enteredValue'.*form\.fields/i.test(e)));
});

test('Area 2o: Valid step with only allowlisted fields passes privacy checks', () => {
  const step = makeValidStep();
  const res = validateActionStep(step);
  assert.equal(res.valid, true, `Expected valid; got errors: ${res.errors.join(', ')}`);
});

// ============================================================
// AREA 3 — Transport and Epistemic Separation
// ============================================================

test('Area 3a: TRANSPORT_STATUS does not contain deprecated RESPONSE_RECEIVED', () => {
  assert.equal(TRANSPORT_STATUS.RESPONSE_RECEIVED, undefined,
    'RESPONSE_RECEIVED must be removed; use BROWSER_HTTP_RESPONSE_CAPTURED');
});

test('Area 3b: TRANSPORT_STATUS does not contain REMOTE_APPLICATION_STATE_UNKNOWN', () => {
  assert.equal(TRANSPORT_STATUS.REMOTE_APPLICATION_STATE_UNKNOWN, undefined,
    'REMOTE_APPLICATION_STATE_UNKNOWN belongs in REMOTE_APPLICATION_EPISTEMIC_STATUS, not TRANSPORT_STATUS');
});

test('Area 3c: BROWSER_HTTP_RESPONSE_CAPTURED is in TRANSPORT_STATUS', () => {
  assert.equal(TRANSPORT_STATUS.BROWSER_HTTP_RESPONSE_CAPTURED, 'BROWSER_HTTP_RESPONSE_CAPTURED');
});

test('Area 3d: REMOTE_APPLICATION_EPISTEMIC_STATUS is a separate export', () => {
  assert.equal(REMOTE_APPLICATION_EPISTEMIC_STATUS.UNKNOWN, 'UNKNOWN');
  assert.equal(REMOTE_APPLICATION_EPISTEMIC_STATUS.UNCONFIRMED, 'UNCONFIRMED');
});

test('Area 3e: Business completion cannot be inferred from BROWSER_HTTP_RESPONSE_CAPTURED', () => {
  const step = makeValidStep();
  step.correlatedRequests[0].transportStatus = TRANSPORT_STATUS.BROWSER_HTTP_RESPONSE_CAPTURED;
  step.correlatedRequests[0].attributionTier = CAUSAL_ATTRIBUTION_TIER.WEAKLY_CORRELATED;
  // remoteEpistemicStatus must be UNKNOWN or UNCONFIRMED — cannot claim processed or confirmed
  step.correlatedRequests[0].remoteEpistemicStatus = 'PROCESSED'; // invalid
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /remoteEpistemicStatus must be one of REMOTE_APPLICATION_EPISTEMIC_STATUS/i.test(e)));
});

test('Area 3f: BROWSER_HTTP_RESPONSE_CAPTURED with valid remoteEpistemicStatus UNKNOWN is accepted', () => {
  const step = makeValidStep();
  step.correlatedRequests[0].transportStatus = TRANSPORT_STATUS.BROWSER_HTTP_RESPONSE_CAPTURED;
  step.correlatedRequests[0].attributionTier = CAUSAL_ATTRIBUTION_TIER.WEAKLY_CORRELATED;
  step.correlatedRequests[0].remoteEpistemicStatus = REMOTE_APPLICATION_EPISTEMIC_STATUS.UNKNOWN;
  const res = validateActionStep(step);
  assert.equal(res.valid, true, `Expected valid; got: ${res.errors.join(', ')}`);
});

test('Area 3g: ENCRYPTED_TUNNEL_BYTES_WRITTEN does not confirm remote application receipt', () => {
  const step = makeValidStep();
  step.correlatedRequests[0].transportStatus = TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN;
  step.correlatedRequests[0].attributionTier = CAUSAL_ATTRIBUTION_TIER.WEAKLY_CORRELATED;
  step.correlatedRequests[0].remoteEpistemicStatus = 'CONFIRMED'; // invalid — not in enum
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /remoteEpistemicStatus must be one of REMOTE_APPLICATION_EPISTEMIC_STATUS/i.test(e)));
});

test('Area 3h: REQUEST_ABORTED_BY_CLIENT_POLICY cannot claim any remote processing status', () => {
  const step = makeValidStep();
  step.correlatedRequests[0].transportStatus = TRANSPORT_STATUS.REQUEST_ABORTED_BY_CLIENT_POLICY;
  step.correlatedRequests[0].attributionTier = CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED;
  step.correlatedRequests[0].remoteEpistemicStatus = REMOTE_APPLICATION_EPISTEMIC_STATUS.UNCONFIRMED; // invalid on blocked request
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Cannot claim remote processing on client-aborted or policy-rejected request/i.test(e)));
});

test('Area 3i: Correlated request URL with query parameters is rejected', () => {
  const step = makeValidStep();
  step.correlatedRequests[0].url = 'https://api.example.test/auth?session_key=abc123';
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /must not contain query parameters/i.test(e)));
});

test('Area 3j: Prediction masquerading as observation is rejected', () => {
  const step = makeValidStep({ consequencePredictions: [{ title: 'Auth', explanation: 'Was observed.', knowledge: 'OBSERVED' }] });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /consequence predictions must strictly have knowledge 'PREDICTED'/i.test(e)));
});

// ============================================================
// AREA 4 — Partial Journeys and Sequence Validation
// ============================================================

test('Area 4a: Partial journey with sequence gap is accepted when observationStatus is PARTIAL', () => {
  const step1 = makeValidStep({ stepNumber: 1, actionId: 'ACT-001' });
  const step3 = makeValidStep({ stepNumber: 3, actionId: 'ACT-003', timestamp: '2026-11-21T10:00:03.000Z', settledAt: '2026-11-21T10:00:04.000Z' });
  const journey = makeValidJourney({}, {
    observationStatus: OBSERVATION_CAPTURE_STATUS.PARTIAL,
    steps: [step1, step3]
  });
  const res = validateActionJourney(journey);
  assert.equal(res.valid, true, `Expected valid partial journey; got: ${res.errors.join(', ')}`);
});

test('Area 4b: Sequence gap without PARTIAL or SEQUENCE_GAP_DETECTED is rejected', () => {
  const step1 = makeValidStep({ stepNumber: 1, actionId: 'ACT-001' });
  const step3 = makeValidStep({ stepNumber: 3, actionId: 'ACT-003', timestamp: '2026-11-21T10:00:03.000Z', settledAt: '2026-11-21T10:00:04.000Z' });
  const journey = makeValidJourney({}, { steps: [step1, step3] });
  const res = validateActionJourney(journey);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Sequence gap detected/i.test(e)));
});

test('Area 4c: Individual step with SEQUENCE_GAP_DETECTED integrity allows gap in otherwise intact journey', () => {
  const step1 = makeValidStep({ stepNumber: 1, actionId: 'ACT-001' });
  const step3 = makeValidStep({
    stepNumber: 3,
    actionId: 'ACT-003',
    timestamp: '2026-11-21T10:00:03.000Z',
    settledAt: '2026-11-21T10:00:04.000Z',
    integrityStatus: EVIDENCE_INTEGRITY_STATUS.SEQUENCE_GAP_DETECTED
  });
  const journey = makeValidJourney({}, { steps: [step1, step3] });
  const res = validateActionJourney(journey);
  assert.equal(res.valid, true, `Expected valid; step declares gap. Got: ${res.errors.join(', ')}`);
});

test('Area 4d: Duplicate step numbers are rejected', () => {
  const step1a = makeValidStep({ stepNumber: 1, actionId: 'ACT-001' });
  const step1b = makeValidStep({ stepNumber: 1, actionId: 'ACT-001b' });
  const journey = makeValidJourney({}, {
    observationStatus: OBSERVATION_CAPTURE_STATUS.PARTIAL,
    steps: [step1a, step1b]
  });
  const res = validateActionJourney(journey);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Duplicate or decreasing stepNumber 1/i.test(e)));
});

test('Area 4e: Decreasing step numbers are rejected', () => {
  const step2 = makeValidStep({ stepNumber: 2, actionId: 'ACT-002' });
  const step1 = makeValidStep({ stepNumber: 1, actionId: 'ACT-001', timestamp: '2026-11-21T10:00:03.000Z', settledAt: '2026-11-21T10:00:04.000Z' });
  const journey = makeValidJourney({}, {
    observationStatus: OBSERVATION_CAPTURE_STATUS.PARTIAL,
    steps: [step2, step1]
  });
  const res = validateActionJourney(journey);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Duplicate or decreasing stepNumber 1/i.test(e)));
});

test('Area 4f: Worker terminated step preserves valid preState and allows null postState', () => {
  const step = makeValidStep({
    observationStatus: OBSERVATION_CAPTURE_STATUS.WORKER_TERMINATED,
    postState: null,
    preState: { snapshotId: 'snap-before-crash' }
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, true, `Expected valid worker-terminated step with preState preserved; got: ${res.errors.join(', ')}`);
});

test('Area 4g: Worker terminated step with valid preState and postStateUnavailableReason at step level is accepted', () => {
  // postState must be null; the reason belongs at the step level, not inside the snapshot.
  const step = makeValidStep({
    observationStatus: OBSERVATION_CAPTURE_STATUS.WORKER_TERMINATED,
    preState: { snapshotId: 'snap-001' },
    postState: null,
    postStateUnavailableReason: 'Worker process terminated before post-state capture'
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, true, `Expected valid; got: ${res.errors.join(', ')}`);
});

test('Area 4h: Malformed timestamp is rejected', () => {
  const step = makeValidStep({ timestamp: 'not-a-date' });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /timestamp must be a valid ISO date string/i.test(e)));
});

test('Area 4i: settledAt before timestamp is rejected', () => {
  const step = makeValidStep({
    timestamp: '2026-11-21T10:00:05.000Z',
    settledAt: '2026-11-21T10:00:01.000Z'
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Timestamp inversion: settledAt/i.test(e)));
});

test('Area 4j: Late-arriving step with higher stepNumber and earlier timestamp is accepted in PARTIAL journey', () => {
  // Step 1 dispatched at T1, Step 2 dispatched at T2, but step 2 settledAt arrives before step 1's settledAt.
  // The validator only checks stepNumber monotonicity, not timestamp ordering across steps.
  const step1 = makeValidStep({ stepNumber: 1, actionId: 'ACT-001', timestamp: '2026-11-21T10:00:01.000Z', settledAt: '2026-11-21T10:00:03.000Z' });
  const step2 = makeValidStep({ stepNumber: 2, actionId: 'ACT-002', timestamp: '2026-11-21T10:00:02.000Z', settledAt: '2026-11-21T10:00:02.500Z' });
  const journey = makeValidJourney({}, { steps: [step1, step2] });
  const res = validateActionJourney(journey);
  assert.equal(res.valid, true, `Late-settling async step must be accepted; got: ${res.errors.join(', ')}`);
});

test('Area 4k: Missing postState with postStateUnavailableReason at step level is accepted', () => {
  // postState must be null; reason is a step-level field, not a snapshot field.
  const step = makeValidStep({
    postState: null,
    postStateUnavailableReason: 'Settlement timeout; post-state not captured',
    observationStatus: OBSERVATION_CAPTURE_STATUS.SETTLEMENT_TIMEOUT
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, true, `Expected valid; got: ${res.errors.join(', ')}`);
});

// ============================================================
// AREA 5 — Direct Attribution Restrictions
// ============================================================

test('Area 5a: DIRECTLY_OBSERVED rejected when supportingEvidenceId is absent', () => {
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED
      // missing supportingEvidenceId
    }]
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /DIRECTLY_OBSERVED requires a valid supportingEvidenceId safe-ID string/i.test(e)));
});

test('Area 5b: DIRECTLY_OBSERVED rejected when supportingEvidenceId not in step.evidenceRefs', () => {
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: 'E-NOT-IN-REFS'
    }],
    evidenceRefs: ['E-DYN-001']
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /must be present in step\.evidenceRefs/i.test(e)));
});

test('Area 5c: Screenshot evidence ID rejected for DIRECTLY_OBSERVED', () => {
  // The registry must be supplied so the validator can check the category.
  // Screenshots are category 'screenshot', which is not in the allowed set.
  const screenshotId = 'screenshot-after-click-001';
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: screenshotId
    }],
    evidenceRefs: [screenshotId]
  });
  const caseSchema = { evidence: [{ id: screenshotId, type: 'OBSERVED', category: 'screenshot' }] };
  const res = validateActionStep(step, { caseSchema });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /category 'screenshot' cannot establish direct causality/i.test(e)));
});

test('Area 5d: Page extraction evidence ID rejected for DIRECTLY_OBSERVED', () => {
  // Page-extraction evidence has category 'page', which cannot establish direct causality.
  const pageExtractId = 'page-extraction-initial';
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: pageExtractId
    }],
    evidenceRefs: [pageExtractId]
  });
  const caseSchema = { evidence: [{ id: pageExtractId, type: 'OBSERVED', category: 'page' }] };
  const res = validateActionStep(step, { caseSchema });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /category 'page' cannot establish direct causality/i.test(e)));
});

test('Area 5e: Passive hover evidence ID rejected for DIRECTLY_OBSERVED', () => {
  // Hover-preview evidence has category 'hover', which cannot establish direct causality.
  const hoverId = 'hover-preview-btn-login';
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: hoverId
    }],
    evidenceRefs: [hoverId]
  });
  const caseSchema = { evidence: [{ id: hoverId, type: 'OBSERVED', category: 'hover' }] };
  const res = validateActionStep(step, { caseSchema });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /category 'hover' cannot establish direct causality/i.test(e)));
});

test('Area 5f: Cross-case evidence rejected when caseSchema provided', () => {
  const evidenceId = 'E-DYN-CROSSCASE';
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: evidenceId
    }],
    evidenceRefs: [evidenceId]
  });
  const journey = { caseId: 'TL-CASE-A' };
  const caseSchema = {
    evidence: [{ id: evidenceId, caseId: 'TL-CASE-B', type: 'OBSERVED', category: 'telemetry' }]
  };
  const res = validateActionStep(step, { caseSchema, journey });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Cross-case evidence.*cannot establish direct attribution/i.test(e)));
});

test('Area 5g: Evidence with category page rejected for DIRECTLY_OBSERVED when caseSchema provided', () => {
  const evidenceId = 'E-DYN-PAGECAT';
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: evidenceId
    }],
    evidenceRefs: [evidenceId]
  });
  const caseSchema = {
    evidence: [{ id: evidenceId, type: 'OBSERVED', category: 'page' }]
  };
  const res = validateActionStep(step, { caseSchema, journey: null });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /category 'page' cannot establish direct causality/i.test(e)));
});

test('Area 5h: Weaker attribution tier (WEAKLY_CORRELATED) accepted without supportingEvidenceId', () => {
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.WEAKLY_CORRELATED
      // No supportingEvidenceId — only required for DIRECTLY_OBSERVED
    }]
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, true, `Expected valid with weaker tier; got: ${res.errors.join(', ')}`);
});

test('Area 5i: ZERO_OBSERVABLE_EFFECT consistency: mutations present must be rejected', () => {
  const step = makeValidStep({
    observationStatus: OBSERVATION_CAPTURE_STATUS.ZERO_OBSERVABLE_EFFECT,
    structuralDiff: { addedNodesCount: 2, removedNodesCount: 0, modifiedAttributes: [], textChanged: false },
    correlatedRequests: []
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /ZERO_OBSERVABLE_EFFECT requires structuralDiff to have zero mutations/i.test(e)));
});

test('Area 5j: ZERO_OBSERVABLE_EFFECT consistency: correlated requests present must be rejected', () => {
  const step = makeValidStep({
    observationStatus: OBSERVATION_CAPTURE_STATUS.ZERO_OBSERVABLE_EFFECT,
    structuralDiff: { addedNodesCount: 0, removedNodesCount: 0, modifiedAttributes: [], textChanged: false },
    correlatedRequests: [{ requestId: 'req-x', method: 'GET', destinationOrigin: 'https://bg.test', transportStatus: TRANSPORT_STATUS.REQUEST_INTERCEPTED_BY_RENDERER, attributionTier: CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED }]
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /ZERO_OBSERVABLE_EFFECT requires correlatedRequests to be empty/i.test(e)));
});

// ============================================================
// BASELINE REGRESSION — Previously passing canonical tests
// ============================================================

test('Baseline: Valid journey (corrected schema) validates cleanly', () => {
  const journey = makeValidJourney();
  const res = validateActionJourney(journey);
  assert.equal(res.valid, true, `Expected valid; got: ${res.errors.join(', ')}`);
});

test('Baseline: Invalid journey version is rejected', () => {
  const journey = makeValidJourney({}, { version: 1 });
  const res = validateActionJourney(journey);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /version must be 2/i.test(e)));
});

test('Baseline: Journey completedAt before startedAt is rejected', () => {
  const journey = makeValidJourney({}, {
    startedAt: '2026-11-21T10:00:05.000Z',
    completedAt: '2026-11-21T10:00:00.000Z'
  });
  const res = validateActionJourney(journey);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /Timestamp inversion: completedAt/i.test(e)));
});


// ============================================================
// AREA 1-D — DIRECTLY_OBSERVED Fail-Closed (Phase 1A-D)
// ============================================================

test('Area 1D-a: DIRECTLY_OBSERVED rejected when caseSchema is absent (fail-closed)', () => {
  // Without a case evidence registry the validator cannot verify the evidence category
  // or caseId; it must reject rather than permit optimistically.
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: 'ev-dyn-network-001'
    }],
    evidenceRefs: ['ev-dyn-network-001']
  });
  // No caseSchema passed — validator must fail closed.
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some(e => /requires a case evidence registry/i.test(e)),
    `Expected registry-unavailable error; got: ${res.errors.join(', ')}`
  );
});

test('Area 1D-b: DIRECTLY_OBSERVED rejected when evidence ID is unknown in registry', () => {
  // The supportingEvidenceId is not present in caseSchema.evidence.
  const unknownId = 'ev-not-in-registry';
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: unknownId
    }],
    evidenceRefs: [unknownId]
  });
  const caseSchema = {
    evidence: [{ id: 'ev-different-id', type: 'OBSERVED', category: 'telemetry' }]
  };
  const res = validateActionStep(step, { caseSchema });
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some(e => /was not found in case evidence/i.test(e)),
    `Expected not-found error; got: ${res.errors.join(', ')}`
  );
});

test('Area 1D-c: DIRECTLY_OBSERVED with screenshot category evidence is rejected', () => {
  const evidenceId = 'ev-screenshot-post-click';
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: evidenceId
    }],
    evidenceRefs: [evidenceId]
  });
  const caseSchema = { evidence: [{ id: evidenceId, type: 'OBSERVED', category: 'screenshot' }] };
  const res = validateActionStep(step, { caseSchema });
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some(e => /category 'screenshot' cannot establish direct causality/i.test(e)),
    `Expected category error; got: ${res.errors.join(', ')}`
  );
});

test('Area 1D-d: DIRECTLY_OBSERVED with page category evidence is rejected', () => {
  const evidenceId = 'ev-page-extraction-baseline';
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: evidenceId
    }],
    evidenceRefs: [evidenceId]
  });
  const caseSchema = { evidence: [{ id: evidenceId, type: 'OBSERVED', category: 'page' }] };
  const res = validateActionStep(step, { caseSchema });
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some(e => /category 'page' cannot establish direct causality/i.test(e)),
    `Expected category error; got: ${res.errors.join(', ')}`
  );
});

test('Area 1D-e: DIRECTLY_OBSERVED with cross-case evidence is rejected', () => {
  // The evidence caseId differs from journey caseId → cross-case reference.
  const evidenceId = 'ev-telemetry-network-req';
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: evidenceId
    }],
    evidenceRefs: [evidenceId]
  });
  const journey = { caseId: 'TL-CASE-A' };
  const caseSchema = {
    evidence: [{ id: evidenceId, caseId: 'TL-CASE-B', type: 'OBSERVED', category: 'telemetry' }]
  };
  const res = validateActionStep(step, { caseSchema, journey });
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some(e => /Cross-case evidence.*cannot establish direct attribution/i.test(e)),
    `Expected cross-case error; got: ${res.errors.join(', ')}`
  );
});

test('Area 1D-f: DIRECTLY_OBSERVED with SIMULATED evidence type is rejected', () => {
  // Only OBSERVED type may support DIRECTLY_OBSERVED; SIMULATED evidence cannot.
  const evidenceId = 'ev-simulated-network-req';
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: evidenceId
    }],
    evidenceRefs: [evidenceId]
  });
  const caseSchema = { evidence: [{ id: evidenceId, type: 'SIMULATED', category: 'telemetry' }] };
  const res = validateActionStep(step, { caseSchema });
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some(e => /Non-OBSERVED evidence.*cannot establish direct causality/i.test(e)),
    `Expected non-OBSERVED error; got: ${res.errors.join(', ')}`
  );
});

test('Area 1D-g: Valid DIRECTLY_OBSERVED with telemetry category OBSERVED evidence is accepted', () => {
  // telemetry + OBSERVED + matching caseId → permitted tier.
  const evidenceId = 'ev-telemetry-network-match';
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      supportingEvidenceId: evidenceId
    }],
    evidenceRefs: [evidenceId]
  });
  const journey = { caseId: 'TL-CASE-A' };
  const caseSchema = {
    evidence: [{ id: evidenceId, caseId: 'TL-CASE-A', type: 'OBSERVED', category: 'telemetry' }]
  };
  const res = validateActionStep(step, { caseSchema, journey });
  assert.equal(res.valid, true, `Expected valid DIRECTLY_OBSERVED with telemetry; got: ${res.errors.join(', ')}`);
});

test('Area 1D-h: Weaker tier STRONGLY_CORRELATED accepted without caseSchema', () => {
  // Non-DIRECTLY_OBSERVED tiers do not require the evidence registry.
  const step = makeValidStep({
    correlatedRequests: [{
      requestId: 'req-001',
      method: 'POST',
      destinationOrigin: 'https://api.example.test',
      url: 'https://api.example.test/auth',
      transportStatus: TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN,
      attributionTier: CAUSAL_ATTRIBUTION_TIER.STRONGLY_CORRELATED
    }]
  });
  const res = validateActionStep(step); // No caseSchema — must still pass.
  assert.equal(res.valid, true, `Expected valid STRONGLY_CORRELATED without registry; got: ${res.errors.join(', ')}`);
});

// ============================================================
// AREA 2-D — String Field Length Limits (Phase 1A-D)
// ============================================================

test('Area 2D-a: label exceeding 180 chars is rejected', () => {
  const step = makeValidStep({
    targetElement: { elementId: 'e1', kind: 'button', tag: 'button', role: 'button', label: 'x'.repeat(181), domPath: 'button' }
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /label.*exceeds maximum/i.test(e)), `Got: ${res.errors.join(', ')}`);
});

test('Area 2D-b: context exceeding 240 chars is rejected', () => {
  const step = makeValidStep({
    targetElement: { elementId: 'e1', kind: 'button', tag: 'button', role: 'button', domPath: 'button', context: 'y'.repeat(241) }
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /context.*exceeds maximum/i.test(e)), `Got: ${res.errors.join(', ')}`);
});

test('Area 2D-c: explanation exceeding 1000 chars is rejected', () => {
  const step = makeValidStep({
    consequencePredictions: [{
      title: 'Test',
      explanation: 'z'.repeat(1001),
      knowledge: 'PREDICTED'
    }]
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /explanation.*exceeds maximum/i.test(e)), `Got: ${res.errors.join(', ')}`);
});

test('Area 2D-d: domPath exceeding 400 chars is rejected', () => {
  const step = makeValidStep({
    targetElement: { elementId: 'e1', kind: 'button', tag: 'button', role: 'button', domPath: 'div > ' + 'span > '.repeat(60) + 'button' }
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /domPath.*exceeds maximum/i.test(e)), `Got: ${res.errors.join(', ')}`);
});

test('Area 2D-e: DOM path with text() predicate is rejected', () => {
  const step = makeValidStep({
    targetElement: { elementId: 'e1', kind: 'button', tag: 'button', role: 'button', domPath: '//button[text()="Submit"]' }
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /DOM path must not contain/i.test(e)), `Got: ${res.errors.join(', ')}`);
});

test('Area 2D-f: DOM path with :contains() pseudo-class is rejected', () => {
  const step = makeValidStep({
    targetElement: { elementId: 'e1', kind: 'button', tag: 'button', role: 'button', domPath: 'button:contains("Submit")' }
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /DOM path must not contain/i.test(e)), `Got: ${res.errors.join(', ')}`);
});

test('Area 2D-g: DOM path with generic [attr=value] selector is rejected', () => {
  // Any [attr=value] comparison leaks content — only bare [attr] presence is allowed.
  const step = makeValidStep({
    targetElement: { elementId: 'e1', kind: 'input', tag: 'input', role: 'textbox', domPath: 'input[type=text]' }
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some(e => /DOM path must not contain/i.test(e)), `Got: ${res.errors.join(', ')}`);
});

// ============================================================
// AREA 3-D — Post-State Unavailability Representation (Phase 1A-D)
// ============================================================

test('Area 3D-a: postStateUnavailableReason set alongside non-null postState is rejected', () => {
  // If postState is provided, postStateUnavailableReason must not be set.
  const step = makeValidStep({
    postState: { snapshotId: 'snap-002' },
    postStateUnavailableReason: 'Should not be here'
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some(e => /postStateUnavailableReason must only be set when postState is null/i.test(e)),
    `Expected co-presence rejection; got: ${res.errors.join(', ')}`
  );
});

test('Area 3D-b: postState null with postStateUnavailableReason at step level is accepted and preState preserved', () => {
  // The canonical way to record a missing post-state is null postState + step-level reason.
  // preState must remain intact even when postState is unavailable.
  const step = makeValidStep({
    preState: { snapshotId: 'snap-before-crash' },
    postState: null,
    postStateUnavailableReason: 'Worker terminated before post-state capture'
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, true, `Expected valid; got: ${res.errors.join(', ')}`);
});

test('Area 3D-c: unavailableReason inside postState snapshot object is rejected as undeclared key', () => {
  // StateSnapshot does not have an unavailableReason field.
  // Embedding the reason inside the snapshot conflates the snapshot with its absence.
  const step = makeValidStep({
    postState: { unavailableReason: 'Crash before capture' }
    // Note: snapshotId is omitted — the object itself is invalid.
  });
  const res = validateActionStep(step);
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some(e => /Undeclared property 'unavailableReason'.*postState/i.test(e)),
    `Expected undeclared-property rejection on postState; got: ${res.errors.join(', ')}`
  );
});
