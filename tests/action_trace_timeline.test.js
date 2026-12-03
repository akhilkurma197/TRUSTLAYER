import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  ACTION_TRACE_JOURNEY_VERSION,
  ACTOR_TYPE,
  ACTION_EXECUTION_STATUS,
  OBSERVATION_CAPTURE_STATUS,
  EVIDENCE_INTEGRITY_STATUS,
  TRANSPORT_STATUS,
  CAUSAL_ATTRIBUTION_TIER,
  REMOTE_APPLICATION_EPISTEMIC_STATUS,
  validateActionJourney,
  validateActionStep
} from '../core/action_trace.js';
import {
  buildActionJourneysFromCase,
  syncActionJourneys
} from '../core/action_trace_builder.js';

describe('Action Trace 2.0: Evidence-Backed Live Action Timeline (Phase 2A)', () => {

  it('1. Journey creation from real supported event shapes', () => {
    const caseSchema = {
      id: 'case-real-shapes-1',
      target: 'https://example.com/login',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [
        { id: 'E-001', type: 'OBSERVED', category: 'screenshot', caseId: 'case-real-shapes-1' }
      ],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-real-shapes-1',
            eventId: 'ev-init-nav',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'navigation_observation',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            url: 'https://example.com/login',
            telemetry: { category: 'navigation', phase: 'completed', outcome: 'COMPLETED', url: 'https://example.com/login' }
          },
          {
            version: 1,
            investigationId: 'case-real-shapes-1',
            eventId: 'ev-act-start',
            sequence: 2,
            timestamp: 1700000002000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-btn-1' },
            observation: 'Investigator click action accepted for worker validation.'
          },
          {
            version: 1,
            investigationId: 'case-real-shapes-1',
            eventId: 'ev-act-end',
            sequence: 3,
            timestamp: 1700000003000,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-btn-1' },
            observation: 'Investigator click action completed.'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    assert.equal(journeys.length, 1, 'Should create exactly one journey for interactive session');
    const journey = journeys[0];

    assert.equal(journey.version, ACTION_TRACE_JOURNEY_VERSION);
    assert.equal(journey.caseId, 'case-real-shapes-1');
    assert.equal(journey.actor, ACTOR_TYPE.OPERATOR);
    assert.equal(journey.steps.length, 2, 'Should create 2 steps: initial navigation + click');
    assert.equal(journey.steps[0].actionType, 'navigate');
    assert.equal(journey.steps[1].actionType, 'click');

    const validation = validateActionJourney(journey, { caseSchema });
    assert.equal(validation.valid, true, `Validation errors: ${validation.errors.join('; ')}`);
  });

  it('2. Step creation, settlement, and failure outcomes', () => {
    const caseSchema = {
      id: 'case-settlement-1',
      target: 'https://example.com/portal',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          // Step 1: Dispatched & resolved
          {
            version: 1,
            investigationId: 'case-settlement-1',
            eventId: 'e1',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'scroll', actionCorrelationId: 'act-scroll' },
            observation: 'Investigator scroll action accepted.'
          },
          {
            version: 1,
            investigationId: 'case-settlement-1',
            eventId: 'e2',
            sequence: 2,
            timestamp: 1700000002000,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'scroll', actionCorrelationId: 'act-scroll' },
            observation: 'Investigator scroll action completed.'
          },
          // Step 2: Policy rejected
          {
            version: 1,
            investigationId: 'case-settlement-1',
            eventId: 'e3',
            sequence: 3,
            timestamp: 1700000003000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-blocked-click' },
            observation: 'Investigator click action accepted.'
          },
          {
            version: 1,
            investigationId: 'case-settlement-1',
            eventId: 'e4',
            sequence: 4,
            timestamp: 1700000004000,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'rejected', actionType: 'click', actionCorrelationId: 'act-blocked-click' },
            observation: 'Investigator click action rejected by policy.'
          },
          // Step 3: Dispatch failed
          {
            version: 1,
            investigationId: 'case-settlement-1',
            eventId: 'e5',
            sequence: 5,
            timestamp: 1700000005000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-failed-click' },
            observation: 'Investigator click action accepted.'
          },
          {
            version: 1,
            investigationId: 'case-settlement-1',
            eventId: 'e6',
            sequence: 6,
            timestamp: 1700000006000,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'failed', actionType: 'click', actionCorrelationId: 'act-failed-click' },
            observation: 'Investigator click action failed.'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    assert.equal(journeys.length, 1);
    const steps = journeys[0].steps;
    assert.equal(steps.length, 3);

    // Step 1 check
    assert.equal(steps[0].executionStatus, ACTION_EXECUTION_STATUS.DISPATCHED_AND_RESOLVED);
    assert.equal(steps[0].observationStatus, OBSERVATION_CAPTURE_STATUS.COMPLETE);
    assert.ok(steps[0].settledAt, 'Resolved step must have settledAt');

    // Step 2 check
    assert.equal(steps[1].executionStatus, ACTION_EXECUTION_STATUS.POLICY_REJECTED);
    assert.equal(steps[1].observationStatus, OBSERVATION_CAPTURE_STATUS.COMPLETE);

    // Step 3 check
    assert.equal(steps[2].executionStatus, ACTION_EXECUTION_STATUS.DISPATCH_FAILED);
    assert.equal(steps[2].observationStatus, OBSERVATION_CAPTURE_STATUS.COMPLETE);

    const validation = validateActionJourney(journeys[0], { caseSchema });
    assert.equal(validation.valid, true, `Validation errors: ${validation.errors.join('; ')}`);
  });

  it('3. Partial and interrupted in-flight actions', () => {
    // Case A: Action is currently in-flight while session is RUNNING
    const caseRunning = {
      id: 'case-inflight-1',
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-inflight-1',
            eventId: 'e-in-flight',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'navigate', actionCorrelationId: 'act-in-flight' },
            observation: 'Investigator navigate action accepted.'
          }
        ]
      }
    };

    const runningJourneys = syncActionJourneys(caseRunning);
    assert.equal(runningJourneys.length, 1);
    const stepInFlight = runningJourneys[0].steps[0];
    assert.equal(stepInFlight.executionStatus, ACTION_EXECUTION_STATUS.NOT_APPLICABLE);
    assert.equal(stepInFlight.observationStatus, OBSERVATION_CAPTURE_STATUS.PARTIAL);
    assert.equal(stepInFlight.settledAt, null);

    const valA = validateActionJourney(runningJourneys[0], { caseSchema: caseRunning });
    assert.equal(valA.valid, true, `Validation errors: ${valA.errors.join('; ')}`);

    // Case B: Session was cancelled / terminated before action completed
    const caseTerminated = {
      id: 'case-terminated-1',
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'CANCELLED',
        startedAt: 1700000000000,
        endedAt: 1700000005000,
        events: [
          {
            version: 1,
            investigationId: 'case-terminated-1',
            eventId: 'e-interrupted',
            sequence: 1,
            timestamp: 1700000002000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'started', actionType: 'click', actionCorrelationId: 'act-interrupted' },
            observation: 'Investigator action started.'
          }
        ]
      }
    };

    const termJourneys = syncActionJourneys(caseTerminated);
    assert.equal(termJourneys.length, 1);
    const stepTerm = termJourneys[0].steps[0];
    assert.equal(stepTerm.executionStatus, ACTION_EXECUTION_STATUS.DISPATCH_FAILED);
    assert.equal(stepTerm.observationStatus, OBSERVATION_CAPTURE_STATUS.WORKER_TERMINATED);
    assert.ok(stepTerm.settledAt, 'Terminated step has settledAt from session end');

    const valB = validateActionJourney(termJourneys[0], { caseSchema: caseTerminated });
    assert.equal(valB.valid, true, `Validation errors: ${valB.errors.join('; ')}`);
  });

  it('4. Duplicate event handling and idempotency', () => {
    const duplicateEvent = {
      version: 1,
      investigationId: 'case-dup-1',
      eventId: 'evt-dup-shared-id',
      sequence: 1,
      timestamp: 1700000001000,
      type: 'user_action',
      source: 'operator',
      collectionStatus: 'complete',
      limitations: [],
      freshness: 'live',
      kind: 'observed',
      telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-dup-1' },
      observation: 'Investigator click action accepted.'
    };

    const caseSchema = {
      id: 'case-dup-1',
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          duplicateEvent,
          duplicateEvent, // Exact duplicate eventId
          {
            ...duplicateEvent,
            sequence: 2,
            telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-dup-1' }
          }
        ]
      }
    };

    const j1 = syncActionJourneys(caseSchema);
    assert.equal(j1[0].steps.length, 1, 'Duplicate events must not create duplicate steps');

    // Run again to verify idempotency
    const j2 = syncActionJourneys(caseSchema);
    assert.equal(j2[0].steps.length, 1);
    assert.equal(j2[0].steps[0].stepNumber, 1);
  });

  it('5. Invalid or missing evidence references are strictly resolved', () => {
    const caseSchema = {
      id: 'case-ev-1',
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [
        { id: 'E-001', type: 'OBSERVED', category: 'screenshot', caseId: 'case-ev-1' },
        { id: 'E-002', type: 'OBSERVED', category: 'screenshot', caseId: 'OTHER_CASE_ID' } // Cross-case!
      ],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-ev-1',
            eventId: 'ev-shot',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'screenshot',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            evidenceRefs: ['E-001', 'E-002', 'E-NON-EXISTENT-999'],
            telemetry: { actionCorrelationId: 'act-shot' },
            observation: 'Screenshot captured.'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    // Only E-001 is a valid same-case evidence reference
    assert.deepEqual(step.evidenceRefs, ['E-001'], 'Must filter out non-existent and cross-case evidence IDs');
    assert.deepEqual(journeys[0].evidenceRefs, ['E-001']);

    const validation = validateActionJourney(journeys[0], { caseSchema });
    assert.equal(validation.valid, true, `Validation errors: ${validation.errors.join('; ')}`);
  });

  it('6. Unknown / Operator actor provenance', () => {
    const caseSchema = {
      id: 'case-actor-1',
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-actor-1',
            eventId: 'e-actor',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-op' },
            observation: 'Operator click action.'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    assert.equal(journeys[0].actor, ACTOR_TYPE.OPERATOR);
    assert.equal(journeys[0].steps[0].actor, ACTOR_TYPE.OPERATOR);
  });

  it('7. Unattributed network events remain UNATTRIBUTED — no proximity causality', () => {
    const caseSchema = {
      id: 'case-unattributed-1',
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-unattributed-1',
            eventId: 'e-click-start',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-click-xhr' },
            observation: 'Click action accepted.'
          },
          // Background XHR request occurring during the click action
          {
            version: 1,
            investigationId: 'case-unattributed-1',
            eventId: 'e-xhr',
            sequence: 2,
            timestamp: 1700000001050, // 50ms after click
            type: 'network_observation',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: {
              category: 'network',
              phase: 'response',
              method: 'GET',
              resourceType: 'fetch',
              responseStatus: 200,
              url: 'https://example.com/api/telemetry',
              actionCorrelationId: 'act-click-xhr'
            }
          },
          // Policy-blocked POST request occurring during the click action
          {
            version: 1,
            investigationId: 'case-unattributed-1',
            eventId: 'e-block',
            sequence: 3,
            timestamp: 1700000001090,
            type: 'blocked_request',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: {
              category: 'blocked_request',
              blocked: true,
              method: 'POST',
              resourceType: 'xhr',
              url: 'https://example.com/api/submit',
              blockingSource: 'client_route_policy',
              blockingReason: 'Disallowed HTTP method',
              actionCorrelationId: 'act-click-xhr'
            }
          },
          {
            version: 1,
            investigationId: 'case-unattributed-1',
            eventId: 'e-click-end',
            sequence: 4,
            timestamp: 1700000001200,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-click-xhr' },
            observation: 'Click action completed.'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];
    assert.equal(step.correlatedRequests.length, 2);

    // Request 1: 200 OK fetch
    assert.equal(step.correlatedRequests[0].attributionTier, CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED,
      'Network request must remain UNATTRIBUTED even with 50ms temporal proximity');
    assert.equal(step.correlatedRequests[0].transportStatus, TRANSPORT_STATUS.BROWSER_HTTP_RESPONSE_CAPTURED);
    assert.equal(step.correlatedRequests[0].remoteEpistemicStatus, REMOTE_APPLICATION_EPISTEMIC_STATUS.UNKNOWN);

    // Request 2: Blocked POST
    assert.equal(step.correlatedRequests[1].attributionTier, CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED);
    assert.equal(step.correlatedRequests[1].transportStatus, TRANSPORT_STATUS.REQUEST_ABORTED_BY_CLIENT_POLICY,
      'Blocked request must reflect client policy abort, never origin success');
    assert.equal(step.correlatedRequests[1].remoteEpistemicStatus, REMOTE_APPLICATION_EPISTEMIC_STATUS.UNKNOWN);

    const validation = validateActionJourney(journeys[0], { caseSchema });
    assert.equal(validation.valid, true, `Validation errors: ${validation.errors.join('; ')}`);
  });

  it('8. Privacy and sensitive-field exclusion', () => {
    const caseSchema = {
      id: 'case-privacy-1',
      target: 'https://example.com/checkout?secret_session=12345#auth-token',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          // Typing sensitive password
          {
            version: 1,
            investigationId: 'case-privacy-1',
            eventId: 'e-type',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'type', actionCorrelationId: 'act-type-pwd' },
            observation: 'Operator typing action.'
          },
          {
            version: 1,
            investigationId: 'case-privacy-1',
            eventId: 'e-type-done',
            sequence: 2,
            timestamp: 1700000002000,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'type', actionCorrelationId: 'act-type-pwd' },
            observation: 'Operator typing completed.'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    // Ensure targetElement does not contain any passwords or secret fields
    assert.ok(step.targetElement);
    assert.equal(step.targetElement.label.includes('secret'), false);
    assert.equal(step.targetElement.label.includes('12345'), false);
    assert.equal(step.targetElement.label, 'Input field (entered value redacted for security)');

    // Ensure targetOrigin and normalized URLs strip query parameters and hash fragments
    assert.equal(journeys[0].targetOrigin, 'https://example.com');

    const validation = validateActionJourney(journeys[0], { caseSchema });
    assert.equal(validation.valid, true, `Validation errors: ${validation.errors.join('; ')}`);
  });

  it('9. Legacy fallback behaviour when no interactive journey exists', () => {
    const staticCase = {
      id: 'case-static-legacy-1',
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      actionTraces: [
        {
          element: { elementId: 'elem-1', kind: 'link', label: 'About Us' },
          steps: [{ number: 1, title: 'Observed link', knowledge: 'OBSERVED', evidenceReferences: ['E-001'] }]
        }
      ]
    };

    const journeys = buildActionJourneysFromCase(staticCase);
    assert.deepEqual(journeys, [], 'Static non-interactive case must yield empty journeys array');
    assert.equal(staticCase.actionTraces.length, 1, 'Legacy actionTraces array is preserved');
  });

  it('10. Frontend timeline rendering and DOM safety without innerHTML', async () => {
    const fs = await import('node:fs');
    const vm = await import('node:vm');
    const html = fs.readFileSync('investigation.html', 'utf8');

    // Verify investigation.html action trace section contains ZERO innerHTML assignments
    const atStart = html.indexOf('function verifiedActionTraces(schema) {');
    const atEnd = html.indexOf('\nfunction renderAutonomousInspection(schema)', atStart);
    const atSection = html.slice(atStart, atEnd);
    assert.doesNotMatch(atSection, /\.innerHTML\s*=/, 'Action Trace rendering must strictly avoid innerHTML');

    // Mount and render interactive timeline in VM
    class MockElement {
      constructor(tag = 'div') {
        this.tagName = tag;
        this.children = [];
        this.style = {};
        this.dataset = {};
        this.attributes = {};
        this.textContent = '';
        this.className = '';
      }
      replaceChildren(...items) { this.children = items; this.textContent = ''; }
      append(...items) { this.children.push(...items); }
      appendChild(item) { this.children.push(item); return item; }
      addEventListener() {}
      setAttribute(k, v) { this.attributes[k] = String(v); }
    }

    const ids = ['action-trace-case-heading', 'action-trace-source-status', 'action-trace-identity',
      'action-trace-element-list', 'action-trace-steps', 'destination-investigation-list', 'action-trace-play'];
    const elements = new Map(ids.map(id => [id, new MockElement(id)]));

    const caseSchema = {
      id: 'case-ui-1',
      target: 'https://example.com/login',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [{ id: 'E-001', type: 'OBSERVED', category: 'screenshot', caseId: 'case-ui-1' }],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: Date.now() - 5000,
        events: [
          {
            version: 1,
            investigationId: 'case-ui-1',
            eventId: 'e-nav',
            sequence: 1,
            timestamp: Date.now() - 4000,
            type: 'navigation_observation',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            url: 'https://example.com/login',
            telemetry: { category: 'navigation', phase: 'completed', outcome: 'COMPLETED', url: 'https://example.com/login' }
          },
          {
            version: 1,
            investigationId: 'case-ui-1',
            eventId: 'e-click',
            sequence: 2,
            timestamp: Date.now() - 3000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-1' },
            observation: 'Click accepted.'
          },
          {
            version: 1,
            investigationId: 'case-ui-1',
            eventId: 'e-block',
            sequence: 3,
            timestamp: Date.now() - 2500,
            type: 'blocked_request',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'blocked_request', blocked: true, method: 'POST', resourceType: 'xhr', url: 'https://example.com/api', blockingSource: 'client_policy', blockingReason: 'Blocked', actionCorrelationId: 'act-1' }
          },
          {
            version: 1,
            investigationId: 'case-ui-1',
            eventId: 'e-done',
            sequence: 4,
            timestamp: Date.now() - 2000,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-1' },
            observation: 'Click completed.'
          }
        ]
      }
    };

    syncActionJourneys(caseSchema);

    const context = {
      window: { activeCase: { schema: caseSchema } },
      selectedActionTraceElementId: null,
      actionTraceActiveStep: 0,
      actionTraceTimer: null,
      actionTraceViewMode: 'timeline',
      safeActionOrigin: (url) => { try { return new URL(url).origin; } catch { return 'unknown'; } },
      document: {
        getElementById: id => elements.get(id) || new MockElement(id),
        createElement: tag => new MockElement(tag),
        createTextNode: text => new MockElement(String(text))
      }
    };

    const source = `${atSection}\nthis.renderActionTrace = renderActionTrace; this.renderActionTimeline = renderActionTimeline;`;
    vm.runInNewContext(source, context);
    context.renderActionTrace(caseSchema);

    // Verify heading and status pill
    const heading = elements.get('action-trace-case-heading');
    assert.match(heading.textContent, /CASE case-ui-1/);

    const status = elements.get('action-trace-source-status');
    assert.equal(status.textContent, 'LIVE EVIDENCE TIMELINE · v2');
    assert.equal(status.className, 'badge OBSERVED');

    // Verify steps were mounted
    const stepsRoot = elements.get('action-trace-steps');
    assert.ok(stepsRoot.children.length >= 2, 'Timeline summary strip and stepper mounted');
  });

});
