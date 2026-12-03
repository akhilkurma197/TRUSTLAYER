import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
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
  validateActionStep,
  projectActionTraceGraph,
  computeInvestigationCoverage
} from '../core/action_trace.js';
import {
  buildActionJourneysFromCase,
  syncActionJourneys
} from '../core/action_trace_builder.js';

describe('Trust Layer — Complete Action Trace 2.0 Implementation', () => {

  // --- PART 1 & 2: Behavioral Timeline & Actor Correctness ---
  it('Part 1 & 2: Correct actor provenance distinguishing operator, autonomous, and initial page observation', () => {
    const caseSchema = {
      id: 'case-at2-actor-1',
      target: 'https://bank.example/login',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          // Initial browser navigation by container
          {
            version: 1,
            investigationId: 'case-at2-actor-1',
            eventId: 'ev-init',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'navigation_observation',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            url: 'https://bank.example/login',
            telemetry: { category: 'navigation', phase: 'completed', outcome: 'COMPLETED', url: 'https://bank.example/login' }
          },
          // Human operator action
          {
            version: 1,
            investigationId: 'case-at2-actor-1',
            eventId: 'ev-op-click',
            sequence: 2,
            timestamp: 1700000002000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-op-1' },
            observation: 'Operator clicked login button.'
          },
          {
            version: 1,
            investigationId: 'case-at2-actor-1',
            eventId: 'ev-op-done',
            sequence: 3,
            timestamp: 1700000003000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-op-1' },
            observation: 'Operator click completed.'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    assert.equal(journeys.length, 1);
    const steps = journeys[0].steps;
    assert.equal(steps.length, 2);

    // Initial page load MUST NOT be marked as an operator action
    assert.equal(steps[0].actor, ACTOR_TYPE.AUTONOMOUS_SCRIPT, 'Initial page observation must be AUTONOMOUS_SCRIPT, not OPERATOR');
    assert.match(steps[0].targetElement.label, /Initial page observation/);

    // Manual operator action MUST be marked as OPERATOR
    assert.equal(steps[1].actor, ACTOR_TYPE.OPERATOR, 'Manual interaction must be OPERATOR');

    const validation = validateActionJourney(journeys[0], { caseSchema });
    assert.equal(validation.valid, true, `Validation errors: ${validation.errors.join('; ')}`);
  });

  // --- PART 3: Before/After Page-State Intelligence ---
  it('Part 3: Pre-action and post-action state snapshots with structural diff', () => {
    const caseSchema = {
      id: 'case-at2-state-1',
      target: 'https://shop.example',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-at2-state-1',
            eventId: 'e-act-start',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-modal-open' },
            observation: 'Open modal.'
          },
          // DOM mutation observed during modal opening
          {
            version: 1,
            investigationId: 'case-at2-state-1',
            eventId: 'e-dom',
            sequence: 2,
            timestamp: 1700000001500,
            type: 'dom_change',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: {
              category: 'dom_change',
              phase: 'mutation',
              mutationCount: 14,
              elementCategories: ['dialog', 'form', 'button'],
              actionCorrelationId: 'act-modal-open'
            }
          },
          {
            version: 1,
            investigationId: 'case-at2-state-1',
            eventId: 'e-act-end',
            sequence: 3,
            timestamp: 1700000002000,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-modal-open' },
            observation: 'Modal opened.'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    // Pre-state verification
    assert.ok(step.preState, 'Pre-state must be captured');
    assert.equal(step.preState.url, 'https://shop.example/');
    // domNodeCount is null — no measured DOM tree count in start-event telemetry at interaction boundary
    assert.equal(step.preState.domNodeCount, null, 'preState.domNodeCount is null — live DOM count not captured before dispatch');

    // Post-state verification
    assert.ok(step.postState, 'Post-state must be captured');
    assert.equal(step.postState.url, 'https://shop.example/');
    // domNodeCount is null — dom_change telemetry carries mutationCount/elementCategories, not a full tree count
    assert.equal(step.postState.domNodeCount, null, 'postState.domNodeCount is null — live DOM tree count not measured at snapshot boundary; mutation delta is in structuralDiff');

    // Structural diff verification
    assert.ok(step.structuralDiff, 'Structural diff must be captured');
    assert.equal(step.structuralDiff.addedNodesCount, 14);
    assert.deepEqual(step.structuralDiff.modifiedAttributes, ['dialog', 'form', 'button']);

    const validation = validateActionJourney(journeys[0], { caseSchema });
    assert.equal(validation.valid, true, `Validation errors: ${validation.errors.join('; ')}`);
  });

  // --- PART 4: Viewport and Screenshot Synchronization ---
  it('Part 4: Synchronized screenshot artifact binding without fabrication', () => {
    const caseSchema = {
      id: 'case-at2-vp-1',
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [
        { id: 'E-001', type: 'OBSERVED', category: 'screenshot', caseId: 'case-at2-vp-1', data: { artifactId: 'art-123' } }
      ],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-at2-vp-1',
            eventId: 'e-shot',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'screenshot',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            evidenceRefs: ['E-001'],
            telemetry: { actionCorrelationId: 'act-screenshot-1' },
            observation: 'Interactive screenshot captured.'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    assert.equal(step.actionType, 'screenshot');
    assert.deepEqual(step.evidenceRefs, ['E-001'], 'Must bind verified screenshot evidence');
    assert.equal(journeys[0].evidenceRefs.includes('E-001'), true);

    const validation = validateActionJourney(journeys[0], { caseSchema });
    assert.equal(validation.valid, true);
  });

  // --- PART 5: Network and Policy Intelligence ---
  it('Part 5: Distinguishing POLICY_BLOCKED, CLIENT_BLOCKED, and ORIGIN_RESPONSE', () => {
    const caseSchema = {
      id: 'case-at2-net-1',
      target: 'https://portal.example',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-at2-net-1',
            eventId: 'e-start',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-submit' },
            observation: 'Click submit.'
          },
          // Policy Blocked (e.g. POST disallowed)
          {
            version: 1,
            investigationId: 'case-at2-net-1',
            eventId: 'e-block',
            sequence: 2,
            timestamp: 1700000001100,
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
              resourceType: 'fetch',
              url: 'https://exfil.invalid/submit',
              blockingSource: 'worker_route_policy',
              blockingReason: 'Disallowed HTTP method',
              actionCorrelationId: 'act-submit'
            }
          },
          // Network Error / Upstream failed
          {
            version: 1,
            investigationId: 'case-at2-net-1',
            eventId: 'e-net-fail',
            sequence: 3,
            timestamp: 1700000001200,
            type: 'network_observation',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: {
              category: 'network',
              phase: 'failed',
              method: 'GET',
              resourceType: 'script',
              url: 'https://cdn.invalid/bundle.js',
              actionCorrelationId: 'act-submit'
            }
          },
          // Origin response captured
          {
            version: 1,
            investigationId: 'case-at2-net-1',
            eventId: 'e-resp',
            sequence: 4,
            timestamp: 1700000001300,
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
              resourceType: 'image',
              responseStatus: 200,
              url: 'https://portal.example/logo.png',
              actionCorrelationId: 'act-submit'
            }
          },
          {
            version: 1,
            investigationId: 'case-at2-net-1',
            eventId: 'e-end',
            sequence: 5,
            timestamp: 1700000001500,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-submit' },
            observation: 'Submit completed.'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];
    assert.equal(step.correlatedRequests.length, 3);

    // Request 1: Policy blocked
    assert.equal(step.correlatedRequests[0].transportStatus, TRANSPORT_STATUS.REQUEST_ABORTED_BY_CLIENT_POLICY);
    assert.equal(step.correlatedRequests[0].attributionTier, CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED);

    // Request 2: Network failure
    assert.equal(step.correlatedRequests[1].transportStatus, TRANSPORT_STATUS.UPSTREAM_CONNECTION_FAILED);

    // Request 3: Origin HTTP response
    assert.equal(step.correlatedRequests[2].transportStatus, TRANSPORT_STATUS.BROWSER_HTTP_RESPONSE_CAPTURED);

    const validation = validateActionJourney(journeys[0], { caseSchema });
    assert.equal(validation.valid, true);
  });

  // --- PART 6: Intent and Consequence Intelligence ---
  it('Part 6: Consequence predictions are strictly PREDICTED with truthful disclaimers', () => {
    const caseSchema = {
      id: 'case-at2-intent-1',
      target: 'https://example.com/checkout',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-at2-intent-1',
            eventId: 'e-click-pay',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-pay-now' },
            observation: 'Pay now clicked.'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    assert.ok(Array.isArray(step.consequencePredictions), 'Predictions must be array');
    assert.ok(step.consequencePredictions.length > 0);

    for (const pred of step.consequencePredictions) {
      assert.equal(pred.knowledge, 'PREDICTED', 'Every consequence prediction must have knowledge PREDICTED');
      assert.ok(pred.title, 'Prediction must have title');
      assert.ok(pred.explanation, 'Prediction must have explanation');
    }

    const validation = validateActionJourney(journeys[0], { caseSchema });
    assert.equal(validation.valid, true);
  });

  // --- PART 7: Causal Behavioural Graph Projection ---
  it('Part 7: projectActionTraceGraph builds valid nodes and attributed edges', () => {
    const caseSchema = {
      id: 'case-at2-graph-1',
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
            investigationId: 'case-at2-graph-1',
            eventId: 'e1',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-g1' },
            observation: 'Action 1'
          },
          {
            version: 1,
            investigationId: 'case-at2-graph-1',
            eventId: 'e2',
            sequence: 2,
            timestamp: 1700000001100,
            type: 'blocked_request',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'blocked_request', blocked: true, method: 'POST', url: 'https://example.com/api', actionCorrelationId: 'act-g1' }
          },
          {
            version: 1,
            investigationId: 'case-at2-graph-1',
            eventId: 'e3',
            sequence: 3,
            timestamp: 1700000001500,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-g1' },
            observation: 'Action 1 completed'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    const graph = projectActionTraceGraph(journeys[0]);

    assert.ok(Array.isArray(graph.nodes), 'Graph must have nodes array');
    assert.ok(Array.isArray(graph.edges), 'Graph must have edges array');

    // Action node
    const actionNode = graph.nodes.find(n => n.type === 'ACTION');
    assert.ok(actionNode, 'Must have an ACTION node');

    // Policy block node
    const blockNode = graph.nodes.find(n => n.type === 'POLICY_BLOCK');
    assert.ok(blockNode, 'Must have a POLICY_BLOCK node');

    // Edge check
    const blockEdge = graph.edges.find(e => e.relationship === 'BLOCKED_BY_POLICY');
    assert.ok(blockEdge, 'Must have a BLOCKED_BY_POLICY edge');
    assert.equal(blockEdge.attributionTier, CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED);
  });

  // --- PART 8: Investigation Evidence Explorer ---
  it('Part 8: Evidence explorer resolves strictly to real case ledger records', () => {
    const caseSchema = {
      id: 'case-at2-ev-1',
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [
        { id: 'E-001', type: 'OBSERVED', category: 'screenshot', caseId: 'case-at2-ev-1' },
        { id: 'E-002', type: 'OBSERVED', category: 'http', caseId: 'case-at2-ev-1' }
      ],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-at2-ev-1',
            eventId: 'e-shot',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'screenshot',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            evidenceRefs: ['E-001', 'FABRICATED_ID'],
            telemetry: { actionCorrelationId: 'act-ev-test' },
            observation: 'Screenshot'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    // FABRICATED_ID must be eliminated
    assert.deepEqual(step.evidenceRefs, ['E-001']);
    assert.deepEqual(journeys[0].evidenceRefs, ['E-001']);
  });

  // --- PART 9: Coverage & Uncertainty Assessment ---
  it('Part 9: computeInvestigationCoverage accurately tallies metrics and communicates uncertainty', () => {
    const caseSchema = {
      id: 'case-at2-cov-1',
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [
        { id: 'E-001', type: 'OBSERVED', category: 'screenshot', caseId: 'case-at2-cov-1' }
      ],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-at2-cov-1',
            eventId: 'e-cov-1',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-cov-1' },
            observation: 'Accepted'
          },
          {
            version: 1,
            investigationId: 'case-at2-cov-1',
            eventId: 'e-cov-block',
            sequence: 2,
            timestamp: 1700000001100,
            type: 'blocked_request',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'blocked_request', blocked: true, method: 'POST', url: 'https://example.com/api', actionCorrelationId: 'act-cov-1' }
          },
          {
            version: 1,
            investigationId: 'case-at2-cov-1',
            eventId: 'e-cov-2',
            sequence: 3,
            timestamp: 1700000001500,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'rejected', actionType: 'click', actionCorrelationId: 'act-cov-1' },
            observation: 'Rejected'
          }
        ]
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    const coverage = computeInvestigationCoverage(journeys[0], caseSchema);

    assert.equal(coverage.actionsObserved, 1);
    assert.equal(coverage.completedActions, 0);
    assert.equal(coverage.failedOrBlockedActions, 1);
    assert.equal(coverage.policyBlocks, 1);
    assert.equal(coverage.unattributedRequests, 1);
    assert.equal(coverage.screenshotArtifacts, 1);
    assert.ok(coverage.unexploredAreas.length >= 3, 'Must communicate unexplored uncertainty areas');
    assert.ok(coverage.unexploredAreas.some(u => u.includes('Unobserved behavior is NOT proof of harmlessness')));
  });

  // --- PART 10: Complete Console UI Sub-views Rendering ---
  it('Part 10: All 7 Action Trace 2.0 console sub-views render cleanly without innerHTML', async () => {
    const html = fs.readFileSync('investigation.html', 'utf8');

    // Verify zero innerHTML in Action Trace section
    const atStart = html.indexOf('function verifiedActionTraces(schema) {');
    const atEnd = html.indexOf('\nfunction renderAutonomousInspection(schema)', atStart);
    const atSection = html.slice(atStart, atEnd);
    assert.doesNotMatch(atSection, /\.innerHTML\s*=/, 'Action Trace console must strictly avoid innerHTML');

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
      id: 'case-at2-full-ui',
      target: 'https://target.example/app',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [
        { id: 'E-001', type: 'OBSERVED', category: 'screenshot', caseId: 'case-at2-full-ui', data: { artifactId: 'shot-art-1' } }
      ],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case-at2-full-ui',
            eventId: 'e1',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'navigation_observation',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            url: 'https://target.example/app',
            telemetry: { category: 'navigation', phase: 'completed', outcome: 'COMPLETED', url: 'https://target.example/app' }
          },
          {
            version: 1,
            investigationId: 'case-at2-full-ui',
            eventId: 'e2',
            sequence: 2,
            timestamp: 1700000002000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'accepted', actionType: 'click', actionCorrelationId: 'act-ui-click' },
            observation: 'Click'
          },
          {
            version: 1,
            investigationId: 'case-at2-full-ui',
            eventId: 'e3',
            sequence: 3,
            timestamp: 1700000002500,
            type: 'blocked_request',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'blocked_request', blocked: true, method: 'POST', resourceType: 'xhr', url: 'https://target.example/api', actionCorrelationId: 'act-ui-click' }
          },
          {
            version: 1,
            investigationId: 'case-at2-full-ui',
            eventId: 'e4',
            sequence: 4,
            timestamp: 1700000003000,
            type: 'screenshot',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            evidenceRefs: ['E-001'],
            telemetry: { actionCorrelationId: 'act-ui-click' },
            observation: 'Screenshot'
          },
          {
            version: 1,
            investigationId: 'case-at2-full-ui',
            eventId: 'e5',
            sequence: 5,
            timestamp: 1700000003500,
            type: 'user_action',
            source: 'browser',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-ui-click' },
            observation: 'Completed'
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
      selectedActionTraceStepIndex: 0,
      actionTraceStateInspectionMode: 'diff',
      safeActionOrigin: (url) => { try { return new URL(url).origin; } catch { return 'unknown'; } },
      document: {
        getElementById: id => elements.get(id) || new MockElement(id),
        createElement: tag => new MockElement(tag),
        createTextNode: text => new MockElement(String(text))
      }
    };

    const source = `${atSection}\nthis.renderActionTrace = renderActionTrace;`;
    vm.runInNewContext(source, context);

    // Test sub-view 1: Timeline
    context.actionTraceViewMode = 'timeline';
    context.renderActionTrace(caseSchema);
    assert.equal(elements.get('action-trace-source-status').textContent, 'LIVE EVIDENCE TIMELINE · v2');
    assert.ok(elements.get('action-trace-steps').children.length >= 2, 'Timeline mounted');

    // Test sub-view 2: State & Viewport
    context.actionTraceViewMode = 'state';
    context.renderActionTrace(caseSchema);
    assert.ok(elements.get('action-trace-steps').children.length >= 3, 'State Inspector mounted with stepper, mode bar, and card');

    // Test sub-view 3: Network & Traffic
    context.actionTraceViewMode = 'network';
    context.renderActionTrace(caseSchema);
    assert.ok(elements.get('action-trace-steps').children.length >= 1, 'Network view mounted');

    // Test sub-view 4: Intent & Consequences
    context.actionTraceViewMode = 'consequences';
    context.renderActionTrace(caseSchema);
    assert.ok(elements.get('action-trace-steps').children.length >= 1, 'Consequences view mounted');

    // Test sub-view 5: Behavioural Graph
    context.actionTraceViewMode = 'graph';
    context.renderActionTrace(caseSchema);
    assert.ok(elements.get('action-trace-steps').children.length >= 1, 'Graph view mounted');

    // Test sub-view 6: Evidence Explorer
    context.actionTraceViewMode = 'evidence';
    context.renderActionTrace(caseSchema);
    assert.ok(elements.get('action-trace-steps').children.length >= 1, 'Evidence view mounted');

    // Test sub-view 7: Coverage & Uncertainty
    context.actionTraceViewMode = 'coverage';
    context.renderActionTrace(caseSchema);
    assert.ok(elements.get('action-trace-steps').children.length >= 1, 'Coverage view mounted');
  });

});
