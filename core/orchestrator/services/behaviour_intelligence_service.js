/**
 * Trust Layer — Behaviour Intelligence Service
 * Shared wrapper for Action Trace 2.0 journeys, causal behavioural graphs, and destination eligibility.
 */

import {
  buildActionJourneysFromCase,
  projectActionTraceGraph,
  computeInvestigationCoverage
} from '../..//action_trace_builder.js';
import { assessDestinationEligibility } from '../../destination_inspection_policy.js';
import { EXECUTION_PROFILE, SERVICE_COST, EPISTEMIC_TIER } from '../contracts.js';
import { EVIDENCE_PROVENANCE } from '../../case_schema.js';

export class BehaviourIntelligenceService {
  constructor() {
    this.id = 'behaviour_intelligence';
    this.name = 'Behaviour Intelligence';
    this.description = 'Action Trace 2.0 journey reconstruction, causal graph projection, and mutation tracking.';
    this.requiredInputs = [];
    this.consumedEvidence = ['action', 'navigation', 'dom_change'];
    this.producedEvidence = ['action_trace', 'behaviour'];
    this.executionCost = SERVICE_COST.LOW;
    this.applicableProfiles = [EXECUTION_PROFILE.QUICK_PROTECTION, EXECUTION_PROFILE.DEEP_INVESTIGATION];
    this.supportedConfidenceSemantics = ['LOW', 'MEDIUM', 'HIGH'];
    this.epistemicTier = EPISTEMIC_TIER.DIRECTLY_OBSERVED;
  }

  async execute({ caseSchema = null, interactiveEvents = [], pageExtraction = null, sourceUrl = null } = {}) {
    const evidenceItems = [];

    // If caseSchema with interactive session exists, build canonical Action Trace 2.0 journeys
    if (caseSchema && caseSchema.interactiveSession?.events?.length > 0) {
      const journeys = buildActionJourneysFromCase(caseSchema);
      const graph = journeys.length > 0 ? projectActionTraceGraph(journeys[0], caseSchema) : { nodes: [], edges: [] };
      const coverage = journeys.length > 0 ? computeInvestigationCoverage(journeys[0], caseSchema) : null;

      evidenceItems.push({
        type: EVIDENCE_PROVENANCE.OBSERVED,
        category: 'action_trace',
        title: 'Action Trace 2.0 Canonical Journey',
        detail: `Observed ${journeys[0]?.steps?.length || 0} interaction steps across ${graph.nodes?.length || 0} causal graph nodes.`,
        data: {
          journeyId: journeys[0]?.journeyId,
          stepCount: journeys[0]?.steps?.length || 0,
          graphNodeCount: graph.nodes?.length || 0
        }
      });

      return {
        status: 'COMPLETED',
        journeys,
        graph,
        coverage,
        stepCount: journeys[0]?.steps?.length || 0,
        evidenceItems,
        limitations: [
          'Only explicitly exercised UI controls were inspected; unclicked elements remain unexecuted.',
          'Correlation of network requests does not establish server-side execution.'
        ]
      };
    }

    // If pageExtraction is present, assess destination navigation eligibility for discovered links
    if (pageExtraction?.interactiveElements && sourceUrl) {
      const links = pageExtraction.interactiveElements.filter(el => el.kind === 'link');
      const assessments = links.slice(0, 10).map(element => {
        return {
          elementId: element.elementId,
          label: element.label,
          eligibility: assessDestinationEligibility({
            element,
            rawDestinationUrl: element.destinationUrl,
            sourceUrl,
            autonomous: true
          })
        };
      });

      return {
        status: 'COMPLETED',
        destinationLinkAssessments: assessments,
        eligibleCount: assessments.filter(a => a.eligibility?.eligible).length,
        evidenceItems: [],
        limitations: ['Passive link eligibility assessment only; links were not followed.']
      };
    }

    return this.getUnavailableState('No interactive events or link discoveries available.');
  }

  getUnavailableState(reason) {
    return {
      status: 'UNAVAILABLE',
      reason: reason || 'Behaviour intelligence unavailable',
      journeys: [],
      graph: { nodes: [], edges: [] },
      evidenceItems: [],
      limitations: ['Interactive behaviour was not executed.']
    };
  }
}
