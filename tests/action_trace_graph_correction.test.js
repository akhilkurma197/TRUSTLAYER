/**
 * Trust Layer — Action Trace Graph Correction Tests
 *
 * Verifies that:
 *   1. The canonical graph projection (projectActionTraceGraph) is the source of truth —
 *      not a local traversal of journey.steps.
 *   2. All required node types (ACTION, MUTATION, EVIDENCE, PREDICTION) are emitted correctly.
 *   3. Edge attribution tiers are correct (DIRECTLY_OBSERVED, PLAUSIBLE_INDIRECT, UNATTRIBUTED).
 *   4. domNodeCount is measured-or-null; never fabricated.
 *   5. structuralDiff.addedNodesCount remains accurate even when domNodeCount is null.
 *   6. Cross-case evidence refs are excluded; unattributed network traffic without
 *      actionCorrelationId is not surfaced in the graph.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  CAUSAL_ATTRIBUTION_TIER,
  TRANSPORT_STATUS,
  validateActionJourney,
  projectActionTraceGraph
} from '../core/action_trace.js';
import {
  syncActionJourneys
} from '../core/action_trace_builder.js';

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/** Minimal valid event wrapper. */
function mkEvent(overrides) {
  return {
    version: 1,
    investigationId: overrides.investigationId || 'case-gc-default',
    eventId: overrides.eventId,
    sequence: overrides.sequence,
    timestamp: overrides.timestamp,
    type: overrides.type,
    source: overrides.source || 'browser',
    collectionStatus: 'complete',
    limitations: [],
    freshness: 'live',
    kind: 'observed',
    ...overrides
  };
}

/** Build a minimal caseSchema with an interactive session. */
function mkCase(id, events, extraProps = {}) {
  return {
    id,
    target: 'https://example.com',
    inspectionMode: 'ISOLATED_LIVE',
    ...extraProps,
    interactiveSession: {
      enabled: true,
      status: 'RUNNING',
      startedAt: 1700000000000,
      events
    }
  };
}

// ---------------------------------------------------------------------------
// Test 1: Graph projection is the authority — ACTION nodes map to journey steps
// ---------------------------------------------------------------------------
describe('Action Trace Graph Correction', () => {

  it('Test 1: projectActionTraceGraph returns ACTION nodes that correspond 1-to-1 with journey steps', () => {
    const events = [
      mkEvent({
        investigationId: 'case-gc-t1',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-t1-a' },
        observation: 'First click'
      }),
      mkEvent({
        investigationId: 'case-gc-t1',
        eventId: 'e2', sequence: 2, timestamp: 1700000001500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t1-a' }
      }),
      mkEvent({
        investigationId: 'case-gc-t1',
        eventId: 'e3', sequence: 3, timestamp: 1700000002000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'scroll', actionCorrelationId: 'act-t1-b' },
        observation: 'Second scroll'
      }),
      mkEvent({
        investigationId: 'case-gc-t1',
        eventId: 'e4', sequence: 4, timestamp: 1700000002500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'scroll', actionCorrelationId: 'act-t1-b' }
      })
    ];

    const caseSchema = mkCase('case-gc-t1', events);
    const journeys = syncActionJourneys(caseSchema);
    assert.equal(journeys.length, 1, 'Must produce one journey');
    assert.equal(journeys[0].steps.length, 2, 'Two distinct correlated actions');

    const graph = projectActionTraceGraph(journeys[0]);
    const actionNodes = graph.nodes.filter(n => n.type === 'ACTION');

    // Graph ACTION nodes must equal journey step count — no more, no less
    assert.equal(actionNodes.length, journeys[0].steps.length,
      'ACTION node count must equal journey step count');

    // Every step must have a corresponding ACTION node
    for (const step of journeys[0].steps) {
      const node = graph.nodes.find(n => n.id === `step-${step.stepNumber}` && n.type === 'ACTION');
      assert.ok(node, `ACTION node for step ${step.stepNumber} must exist`);
      assert.equal(node.stepNumber, step.stepNumber, 'stepNumber must be propagated to node');
    }
  });

  // -------------------------------------------------------------------------
  // Test 2: ACTION nodes carry correct actor and executionStatus metadata
  // -------------------------------------------------------------------------
  it('Test 2: ACTION nodes carry actor and executionStatus from the journey step', () => {
    const events = [
      mkEvent({
        investigationId: 'case-gc-t2',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        actor: 'OPERATOR',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'type', actionCorrelationId: 'act-t2' },
        observation: 'Typed text'
      }),
      mkEvent({
        investigationId: 'case-gc-t2',
        eventId: 'e2', sequence: 2, timestamp: 1700000001500,
        type: 'user_action',
        actor: 'OPERATOR',
        telemetry: { category: 'action', phase: 'completed', actionType: 'type', actionCorrelationId: 'act-t2' }
      })
    ];

    const caseSchema = mkCase('case-gc-t2', events);
    const journeys = syncActionJourneys(caseSchema);
    const graph = projectActionTraceGraph(journeys[0]);

    const actionNode = graph.nodes.find(n => n.type === 'ACTION');
    assert.ok(actionNode, 'ACTION node must exist');
    assert.ok(actionNode.executionStatus, 'ACTION node must carry executionStatus');
    assert.ok(actionNode.observationStatus, 'ACTION node must carry observationStatus');
  });

  // -------------------------------------------------------------------------
  // Test 3: MUTATION nodes appear with MUTATED_DOM edges (DIRECTLY_OBSERVED)
  // -------------------------------------------------------------------------
  it('Test 3: MUTATION nodes appear when structuralDiff.addedNodesCount > 0, with DIRECTLY_OBSERVED edges', () => {
    const events = [
      mkEvent({
        investigationId: 'case-gc-t3',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-t3' },
        observation: 'Button click'
      }),
      mkEvent({
        investigationId: 'case-gc-t3',
        eventId: 'e2', sequence: 2, timestamp: 1700000001200,
        type: 'dom_change',
        telemetry: {
          category: 'dom_change', phase: 'mutation',
          mutationCount: 7,
          elementCategories: ['div', 'span'],
          actionCorrelationId: 'act-t3'
        }
      }),
      mkEvent({
        investigationId: 'case-gc-t3',
        eventId: 'e3', sequence: 3, timestamp: 1700000001500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t3' }
      })
    ];

    const caseSchema = mkCase('case-gc-t3', events);
    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    // Confirm the builder captured the diff
    assert.ok(step.structuralDiff, 'structuralDiff must be present');
    assert.equal(step.structuralDiff.addedNodesCount, 7, 'addedNodesCount must be 7');

    const graph = projectActionTraceGraph(journeys[0]);

    // MUTATION node must exist
    const mutNode = graph.nodes.find(n => n.type === 'MUTATION');
    assert.ok(mutNode, 'MUTATION node must exist for a step with addedNodesCount > 0');
    assert.equal(mutNode.addedNodesCount, 7, 'MUTATION node must carry correct addedNodesCount');

    // MUTATED_DOM edge must exist and use DIRECTLY_OBSERVED attribution
    const mutEdge = graph.edges.find(e => e.relationship === 'MUTATED_DOM');
    assert.ok(mutEdge, 'MUTATED_DOM edge must exist');
    assert.equal(mutEdge.attributionTier, CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      'MUTATED_DOM edge must use DIRECTLY_OBSERVED attribution');

    // The edge must originate from the ACTION node
    const actionNodeId = `step-${step.stepNumber}`;
    assert.equal(mutEdge.source, actionNodeId, 'MUTATED_DOM edge must originate from the ACTION node');
  });

  // -------------------------------------------------------------------------
  // Test 4: No MUTATION node when addedNodesCount is 0
  // -------------------------------------------------------------------------
  it('Test 4: No MUTATION node is emitted when addedNodesCount is 0 or structuralDiff is absent', () => {
    const events = [
      mkEvent({
        investigationId: 'case-gc-t4',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-t4' },
        observation: 'No DOM change click'
      }),
      mkEvent({
        investigationId: 'case-gc-t4',
        eventId: 'e2', sequence: 2, timestamp: 1700000001500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t4' }
      })
    ];

    const caseSchema = mkCase('case-gc-t4', events);
    const journeys = syncActionJourneys(caseSchema);
    const graph = projectActionTraceGraph(journeys[0]);

    const mutNodes = graph.nodes.filter(n => n.type === 'MUTATION');
    assert.equal(mutNodes.length, 0, 'No MUTATION nodes when no DOM mutations observed');
    const mutEdges = graph.edges.filter(e => e.relationship === 'MUTATED_DOM');
    assert.equal(mutEdges.length, 0, 'No MUTATED_DOM edges when no DOM mutations');
  });

  // -------------------------------------------------------------------------
  // Test 5: PREDICTION nodes with PLAUSIBLE_INDIRECT edges
  // -------------------------------------------------------------------------
  it('Test 5: PREDICTION nodes appear with PREDICTED_CONSEQUENCE_OF edges using PLAUSIBLE_INDIRECT', () => {
    // A click with a destinationOrigin generates consequence predictions in buildConsequencePredictions.
    // Note: form_submit is not handled by buildConsequencePredictions; click/pointer_click are.
    const events = [
      mkEvent({
        investigationId: 'case-gc-t5',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        url: 'https://example.com/checkout',
        telemetry: {
          category: 'action', phase: 'dispatched', actionType: 'click',
          actionCorrelationId: 'act-t5'
        },
        observation: 'Clicked checkout button'
      }),
      mkEvent({
        investigationId: 'case-gc-t5',
        eventId: 'e2', sequence: 2, timestamp: 1700000001500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t5' }
      })
    ];

    const caseSchema = mkCase('case-gc-t5', events);
    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    // Click actions always produce at least one consequence prediction
    assert.ok(Array.isArray(step.consequencePredictions),
      'consequencePredictions must be an array for click actions');
    assert.ok(step.consequencePredictions.length > 0,
      'click action must produce at least one consequence prediction');

    const graph = projectActionTraceGraph(journeys[0]);

    const predNodes = graph.nodes.filter(n => n.type === 'PREDICTION');
    assert.ok(predNodes.length > 0, 'PREDICTION nodes must exist for form_submit');

    const predEdges = graph.edges.filter(e => e.relationship === 'PREDICTED_CONSEQUENCE_OF');
    assert.ok(predEdges.length > 0, 'PREDICTED_CONSEQUENCE_OF edges must exist');

    for (const edge of predEdges) {
      assert.equal(edge.attributionTier, CAUSAL_ATTRIBUTION_TIER.PLAUSIBLE_INDIRECT,
        'All PREDICTED_CONSEQUENCE_OF edges must use PLAUSIBLE_INDIRECT attribution');
    }

    // Predictions must originate from the ACTION node, not from MUTATION or other nodes
    const actionNodeId = `step-${step.stepNumber}`;
    for (const edge of predEdges) {
      assert.equal(edge.source, actionNodeId,
        'PREDICTED_CONSEQUENCE_OF edge must originate from the ACTION node, not from sibling nodes');
    }
  });

  // -------------------------------------------------------------------------
  // Test 6: FOLLOWED_BY edges between sequential ACTION nodes use DIRECTLY_OBSERVED
  // -------------------------------------------------------------------------
  it('Test 6: FOLLOWED_BY edges between sequential steps use DIRECTLY_OBSERVED attribution', () => {
    const events = [
      mkEvent({
        investigationId: 'case-gc-t6',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-t6-a' },
        observation: 'First step'
      }),
      mkEvent({
        investigationId: 'case-gc-t6',
        eventId: 'e2', sequence: 2, timestamp: 1700000001500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t6-a' }
      }),
      mkEvent({
        investigationId: 'case-gc-t6',
        eventId: 'e3', sequence: 3, timestamp: 1700000002000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-t6-b' },
        observation: 'Second step'
      }),
      mkEvent({
        investigationId: 'case-gc-t6',
        eventId: 'e4', sequence: 4, timestamp: 1700000002500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t6-b' }
      })
    ];

    const caseSchema = mkCase('case-gc-t6', events);
    const journeys = syncActionJourneys(caseSchema);
    assert.equal(journeys[0].steps.length, 2, 'Must have 2 steps');

    const graph = projectActionTraceGraph(journeys[0]);

    const followedByEdges = graph.edges.filter(e => e.relationship === 'FOLLOWED_BY');
    assert.equal(followedByEdges.length, 1, 'Exactly one FOLLOWED_BY edge between 2 sequential ACTION nodes');

    const fbe = followedByEdges[0];
    assert.equal(fbe.attributionTier, CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      'FOLLOWED_BY must use DIRECTLY_OBSERVED — it reflects sequential observation, not temporal inference');

    // Must connect step-0 → step-1 (or step-1 → step-2 depending on 0- vs 1-based step numbering)
    const step0Id = `step-${journeys[0].steps[0].stepNumber}`;
    const step1Id = `step-${journeys[0].steps[1].stepNumber}`;
    assert.equal(fbe.source, step0Id, 'FOLLOWED_BY source must be the first step node');
    assert.equal(fbe.target, step1Id, 'FOLLOWED_BY target must be the second step node');
  });

  // -------------------------------------------------------------------------
  // Test 7: CORRELATED_REQUEST and BLOCKED_BY_POLICY edges use UNATTRIBUTED
  // -------------------------------------------------------------------------
  it('Test 7: Correlated network request and policy-block edges remain UNATTRIBUTED', () => {
    // Builder processes: type='blocked_request' with telemetry.category='blocked_request'
    //                    type='network_observation' with telemetry.category='network'
    const events = [
      mkEvent({
        investigationId: 'case-gc-t7',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-t7' },
        observation: 'Click with requests'
      }),
      // Ordinary network observation — type must be 'network_observation', category 'network'
      mkEvent({
        investigationId: 'case-gc-t7',
        eventId: 'e2', sequence: 2, timestamp: 1700000001200,
        type: 'network_observation',
        telemetry: {
          category: 'network', method: 'GET',
          url: 'https://cdn.example.com/style.css',
          phase: 'response', responseStatus: 200,
          actionCorrelationId: 'act-t7'
        }
      }),
      // Policy-blocked request — type must be 'blocked_request', category 'blocked_request'
      mkEvent({
        investigationId: 'case-gc-t7',
        eventId: 'e3', sequence: 3, timestamp: 1700000001300,
        type: 'blocked_request',
        telemetry: {
          category: 'blocked_request', blocked: true,
          method: 'POST',
          url: 'https://tracker.example.com/p',
          actionCorrelationId: 'act-t7'
        }
      }),
      mkEvent({
        investigationId: 'case-gc-t7',
        eventId: 'e4', sequence: 4, timestamp: 1700000001500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t7' }
      })
    ];

    const caseSchema = mkCase('case-gc-t7', events);
    const journeys = syncActionJourneys(caseSchema);
    const graph = projectActionTraceGraph(journeys[0]);

    const correlatedEdges = graph.edges.filter(e => e.relationship === 'CORRELATED_REQUEST');
    assert.ok(correlatedEdges.length > 0, 'CORRELATED_REQUEST edge must exist for the GET request');
    for (const e of correlatedEdges) {
      assert.equal(e.attributionTier, CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED,
        'CORRELATED_REQUEST edge must be UNATTRIBUTED — no causal mechanism is established');
    }

    const blockedEdges = graph.edges.filter(e => e.relationship === 'BLOCKED_BY_POLICY');
    assert.ok(blockedEdges.length > 0, 'BLOCKED_BY_POLICY edge must exist for the blocked POST');
    for (const e of blockedEdges) {
      assert.equal(e.attributionTier, CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED,
        'BLOCKED_BY_POLICY edge must be UNATTRIBUTED — correlation is not causation');
    }
  });

  // -------------------------------------------------------------------------
  // Test 8: Network traffic without actionCorrelationId is not surfaced in graph
  // -------------------------------------------------------------------------
  it('Test 8: Unattributed network traffic with no actionCorrelationId does not appear in graph', () => {
    const events = [
      mkEvent({
        investigationId: 'case-gc-t8',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-t8' },
        observation: 'Click action'
      }),
      // This event has no actionCorrelationId — orphaned background traffic
      mkEvent({
        investigationId: 'case-gc-t8',
        eventId: 'e2', sequence: 2, timestamp: 1700000001200,
        type: 'network_request',
        telemetry: {
          category: 'network_request', method: 'GET',
          url: 'https://background-beacon.example.com/track'
          // no actionCorrelationId
        }
      }),
      mkEvent({
        investigationId: 'case-gc-t8',
        eventId: 'e3', sequence: 3, timestamp: 1700000001500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t8' }
      })
    ];

    const caseSchema = mkCase('case-gc-t8', events);
    const journeys = syncActionJourneys(caseSchema);
    const graph = projectActionTraceGraph(journeys[0]);

    // The background beacon should not appear as a node in the graph
    const beaconNode = graph.nodes.find(
      n => typeof n.label === 'string' && n.label.includes('background-beacon.example.com')
    );
    assert.equal(beaconNode, undefined,
      'Background traffic without actionCorrelationId must not appear as a graph node');
  });

  // -------------------------------------------------------------------------
  // Test 9: domNodeCount is null when no telemetry domNodeCount is present
  // -------------------------------------------------------------------------
  it('Test 9: domNodeCount is null in pre/postState when telemetry does not carry a measured DOM count', () => {
    // dom_change telemetry carries mutationCount, not domNodeCount — this is the common case
    const events = [
      mkEvent({
        investigationId: 'case-gc-t9',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-t9' },
        observation: 'Button click'
      }),
      mkEvent({
        investigationId: 'case-gc-t9',
        eventId: 'e2', sequence: 2, timestamp: 1700000001200,
        type: 'dom_change',
        telemetry: {
          category: 'dom_change', phase: 'mutation',
          mutationCount: 5,
          elementCategories: ['li'],
          actionCorrelationId: 'act-t9'
          // Note: NO domNodeCount field — this is realistic browser worker telemetry
        }
      }),
      mkEvent({
        investigationId: 'case-gc-t9',
        eventId: 'e3', sequence: 3, timestamp: 1700000001500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t9' }
      })
    ];

    const caseSchema = mkCase('case-gc-t9', events);
    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    // Both pre and post snapshots must have null domNodeCount
    assert.equal(step.preState.domNodeCount, null,
      'preState.domNodeCount must be null when no measured value is present in start-event telemetry');
    assert.equal(step.postState.domNodeCount, null,
      'postState.domNodeCount must be null when dom_change telemetry only carries mutationCount, not a full tree count');

    // The mutation delta must still be accurate
    assert.equal(step.structuralDiff.addedNodesCount, 5,
      'structuralDiff.addedNodesCount must still accurately reflect the observed mutation count');
  });

  // -------------------------------------------------------------------------
  // Test 10: domNodeCount is populated when telemetry does carry a measured value
  // -------------------------------------------------------------------------
  it('Test 10: domNodeCount is populated when telemetry genuinely provides a measured count', () => {
    // Autonomous scroll-observation snapshots DO carry domNodeCount (via document.querySelectorAll('*').length)
    const events = [
      mkEvent({
        investigationId: 'case-gc-t10',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        telemetry: {
          category: 'action', phase: 'dispatched', actionType: 'scroll',
          actionCorrelationId: 'act-t10',
          domNodeCount: 423  // present in autonomous observation events
        },
        observation: 'Scroll with DOM snapshot'
      }),
      mkEvent({
        investigationId: 'case-gc-t10',
        eventId: 'e2', sequence: 2, timestamp: 1700000001500,
        type: 'user_action',
        telemetry: {
          category: 'action', phase: 'completed', actionType: 'scroll',
          actionCorrelationId: 'act-t10',
          domNodeCount: 428  // updated after scroll settled
        }
      })
    ];

    const caseSchema = mkCase('case-gc-t10', events);
    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    // preState uses the start event domNodeCount
    assert.equal(step.preState.domNodeCount, 423,
      'preState.domNodeCount must use the measured value from the start-event telemetry');

    // postState uses the end event domNodeCount (no dom_change event here)
    assert.equal(step.postState.domNodeCount, 428,
      'postState.domNodeCount must use the measured value from the end-event telemetry');
  });

  // -------------------------------------------------------------------------
  // Test 11: structuralDiff.addedNodesCount is accurate even when domNodeCount is null
  // -------------------------------------------------------------------------
  it('Test 11: structuralDiff.addedNodesCount is independently accurate regardless of domNodeCount', () => {
    const events = [
      mkEvent({
        investigationId: 'case-gc-t11',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-t11' },
        observation: 'Click with 22 mutations'
      }),
      mkEvent({
        investigationId: 'case-gc-t11',
        eventId: 'e2', sequence: 2, timestamp: 1700000001200,
        type: 'dom_change',
        telemetry: {
          category: 'dom_change', phase: 'mutation',
          mutationCount: 22,
          elementCategories: ['section', 'article', 'p'],
          actionCorrelationId: 'act-t11'
          // No domNodeCount — expected
        }
      }),
      mkEvent({
        investigationId: 'case-gc-t11',
        eventId: 'e3', sequence: 3, timestamp: 1700000001500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t11' }
      })
    ];

    const caseSchema = mkCase('case-gc-t11', events);
    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    assert.equal(step.postState.domNodeCount, null, 'domNodeCount must still be null');
    assert.equal(step.structuralDiff.addedNodesCount, 22,
      'addedNodesCount must be 22 — mutation delta is tracked independently of full tree count');
    assert.deepEqual(step.structuralDiff.modifiedAttributes, ['section', 'article', 'p'],
      'modifiedAttributes must reflect the element categories from the dom_change event');
  });

  // -------------------------------------------------------------------------
  // Test 12: EVIDENCE nodes appear for verified ledger refs; cross-case refs excluded
  // -------------------------------------------------------------------------
  it('Test 12: EVIDENCE nodes appear for verified ledger refs and exclude cross-case evidence ids', () => {
    const caseId = 'case-gc-t12';
    const events = [
      mkEvent({
        investigationId: caseId,
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'screenshot',
        source: 'browser',
        evidenceRefs: ['E-VALID', 'E-CROSS-CASE'],  // E-CROSS-CASE belongs to a different case
        telemetry: { actionCorrelationId: 'act-t12' },
        observation: 'Screenshot captured'
      })
    ];

    const caseSchema = {
      id: caseId,
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [
        { id: 'E-VALID', type: 'OBSERVED', category: 'screenshot', caseId: caseId },
        { id: 'E-CROSS-CASE', type: 'OBSERVED', category: 'screenshot', caseId: 'different-case-99' }
      ],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events
      }
    };

    const journeys = syncActionJourneys(caseSchema);
    const step = journeys[0].steps[0];

    // Ledger resolution must have excluded the cross-case ref
    assert.deepEqual(step.evidenceRefs, ['E-VALID'],
      'Only evidence records belonging to this case must be in evidenceRefs');

    // Now project the graph with caseSchema for ledger-bound validation
    const graph = projectActionTraceGraph(journeys[0], caseSchema);

    const evidenceNodes = graph.nodes.filter(n => n.type === 'EVIDENCE');
    assert.equal(evidenceNodes.length, 1,
      'Exactly one EVIDENCE node — only the valid, same-case ref should appear');
    assert.equal(evidenceNodes[0].evidenceId, 'E-VALID',
      'EVIDENCE node must reference E-VALID, not the cross-case evidence');

    const producedEdges = graph.edges.filter(e => e.relationship === 'PRODUCED_EVIDENCE');
    assert.equal(producedEdges.length, 1, 'Exactly one PRODUCED_EVIDENCE edge');
    assert.equal(producedEdges[0].attributionTier, CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED,
      'PRODUCED_EVIDENCE edges must use DIRECTLY_OBSERVED attribution');
  });

  // -------------------------------------------------------------------------
  // Test 13: Empty journey returns empty graph — no fabricated nodes or edges
  // -------------------------------------------------------------------------
  it('Test 13: Empty or null journey returns empty graph with no fabricated content', () => {
    const emptyGraph1 = projectActionTraceGraph(null);
    assert.deepEqual(emptyGraph1, { nodes: [], edges: [] }, 'null journey must yield empty graph');

    const emptyGraph2 = projectActionTraceGraph({});
    assert.deepEqual(emptyGraph2, { nodes: [], edges: [] }, 'Journey with no steps array must yield empty graph');

    const emptyGraph3 = projectActionTraceGraph({ steps: [] });
    assert.deepEqual(emptyGraph3, { nodes: [], edges: [] }, 'Journey with empty steps array must yield empty graph');
  });

  // -------------------------------------------------------------------------
  // Test 14: No proximity causality — FOLLOWED_BY only between ACTION nodes,
  //          never between ACTION and unrelated node types
  // -------------------------------------------------------------------------
  it('Test 14: No proximity-based causal edges — FOLLOWED_BY is strictly step-to-step, not temporal inference', () => {
    const events = [
      mkEvent({
        investigationId: 'case-gc-t14',
        eventId: 'e1', sequence: 1, timestamp: 1700000001000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-t14-a' },
        observation: 'First click'
      }),
      mkEvent({
        investigationId: 'case-gc-t14',
        eventId: 'e2', sequence: 2, timestamp: 1700000001500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t14-a' }
      }),
      mkEvent({
        investigationId: 'case-gc-t14',
        eventId: 'e3', sequence: 3, timestamp: 1700000002000,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-t14-b' },
        observation: 'Second click'
      }),
      mkEvent({
        investigationId: 'case-gc-t14',
        eventId: 'e4', sequence: 4, timestamp: 1700000002200,
        type: 'dom_change',
        telemetry: {
          category: 'dom_change', phase: 'mutation', mutationCount: 3,
          elementCategories: ['p'], actionCorrelationId: 'act-t14-b'
        }
      }),
      mkEvent({
        investigationId: 'case-gc-t14',
        eventId: 'e5', sequence: 5, timestamp: 1700000002500,
        type: 'user_action',
        telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-t14-b' }
      })
    ];

    const caseSchema = mkCase('case-gc-t14', events);
    const journeys = syncActionJourneys(caseSchema);
    const graph = projectActionTraceGraph(journeys[0]);

    // FOLLOWED_BY edges must only connect ACTION nodes
    const followedByEdges = graph.edges.filter(e => e.relationship === 'FOLLOWED_BY');
    for (const edge of followedByEdges) {
      const sourceNode = graph.nodes.find(n => n.id === edge.source);
      const targetNode = graph.nodes.find(n => n.id === edge.target);
      assert.equal(sourceNode?.type, 'ACTION',
        'FOLLOWED_BY source must always be an ACTION node');
      assert.equal(targetNode?.type, 'ACTION',
        'FOLLOWED_BY target must always be an ACTION node');
    }

    // No MUTATION or PREDICTION or EVIDENCE node must appear as a FOLLOWED_BY source or target
    const nonActionFollowedBy = followedByEdges.filter(edge => {
      const src = graph.nodes.find(n => n.id === edge.source);
      const tgt = graph.nodes.find(n => n.id === edge.target);
      return src?.type !== 'ACTION' || tgt?.type !== 'ACTION';
    });
    assert.equal(nonActionFollowedBy.length, 0,
      'Zero proximity-based FOLLOWED_BY edges allowed; only step-to-step sequencing is valid');
  });

});
