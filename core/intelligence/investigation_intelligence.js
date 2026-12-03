import { LiveObservationAdapter } from './live_observation_adapter.js';
import { PageIntentInterpreter } from './page_intent_interpreter.js';
import { ClaimedVsObservedAnalyzer } from './claimed_vs_observed_analyzer.js';

function refsFrom(value, refs = []) {
  if (!value || typeof value !== 'object') return refs;
  if (Array.isArray(value)) {
    for (const item of value) refsFrom(item, refs);
    return refs;
  }
  if (Array.isArray(value.provenance)) {
    for (const ref of value.provenance) {
      if (ref && typeof ref === 'object' && !Array.isArray(ref)) refs.push(ref);
    }
  }
  for (const [key, item] of Object.entries(value)) if (key !== 'provenance') refsFrom(item, refs);
  return refs;
}

function uniqueRefs(...values) {
  const refs = values.flatMap(value => refsFrom(value));
  return [...new Map(refs.map(ref => [`${ref.source || ''}|${ref.path || ''}|${ref.field || ''}`, ref])).values()];
}

function limitationsFrom(value, found = []) {
  if (!value || typeof value !== 'object') return found;
  if (Array.isArray(value)) {
    for (const item of value) limitationsFrom(item, found);
    return found;
  }
  if (Array.isArray(value.limitations)) found.push(...value.limitations.filter(item => typeof item === 'string'));
  for (const [key, item] of Object.entries(value)) if (key !== 'limitations') limitationsFrom(item, found);
  return found;
}

function errorRecord(component, error) {
  return { component, message: error instanceof Error ? error.message : String(error) };
}

function strengthSummary(pageIntent, claimsAnalysis) {
  if (!pageIntent && !claimsAnalysis) return [];
  return {
    pagePurpose: pageIntent?.pagePurpose?.evidenceStrength || 'INSUFFICIENT',
    requestedActions: (pageIntent?.requestedActions || []).map(item => item.evidenceStrength || 'INSUFFICIENT'),
    requestedInformation: (pageIntent?.requestedInformation || []).map(item => item.evidenceStrength || 'INSUFFICIENT'),
    claimComparisons: (claimsAnalysis?.comparisons || []).map(item => item.evidenceStrength || 'INSUFFICIENT')
  };
}

/** Coordinates the existing intelligence components without adding interpretation rules. */
export class InvestigationIntelligence {
  static analyze({
    caseSchema = null,
    liveInspection = null,
    interactiveEvents = null,
    expectedSequence = null,
    actionResponses = [],
    evidenceRefs = [],
    artifacts = []
  } = {}) {
    const errors = [];
    let observation = null;
    let pageIntent = null;
    let claimsAnalysis = null;

    try {
      observation = LiveObservationAdapter.normalize({
        caseSchema, liveInspection, interactiveEvents, expectedSequence,
        actionResponses, evidenceRefs, artifacts
      });
    } catch (error) {
      errors.push(errorRecord('LiveObservationAdapter', error));
    }

    if (observation) {
      try {
        pageIntent = PageIntentInterpreter.interpret(observation);
      } catch (error) {
        errors.push(errorRecord('PageIntentInterpreter', error));
      }
      if (pageIntent) {
        try {
          claimsAnalysis = ClaimedVsObservedAnalyzer.analyze({ observation, pageIntent });
        } catch (error) {
          errors.push(errorRecord('ClaimedVsObservedAnalyzer', error));
        }
      }
    }

    const warnings = [
      ...limitationsFrom(observation),
      ...limitationsFrom(pageIntent),
      ...limitationsFrom(claimsAnalysis)
    ];
    const adapterErrors = observation?.errors?.value;
    if (Array.isArray(adapterErrors)) {
      for (const message of adapterErrors) errors.push({ component: 'LiveObservationAdapter', message });
    }

    return {
      caseId: observation?.caseId || { status: 'UNAVAILABLE', value: typeof caseSchema?.id === 'string' ? caseSchema.id : null, provenance: [] },
      observationSummary: observation ? {
        observationId: observation.observationId,
        timestamp: observation.timestamp,
        currentUrl: observation.currentUrl,
        finalUrl: observation.finalUrl,
        completeness: observation.completeness
      } : { completeness: { status: 'FAILED', value: null, provenance: [] } },
      pagePurpose: pageIntent?.pagePurpose || null,
      requestedActions: pageIntent?.requestedActions || null,
      requestedInformation: pageIntent?.requestedInformation || null,
      observedBehaviour: claimsAnalysis?.observedBehaviour || pageIntent?.actualObservedBehaviour || null,
      websiteClaims: claimsAnalysis?.claims || null,
      claimComparisons: claimsAnalysis?.comparisons || null,
      evidenceReferences: {
        adapter: observation?.evidenceRefs || null,
        provenance: uniqueRefs(observation, pageIntent, claimsAnalysis)
      },
      evidenceStrength: strengthSummary(pageIntent, claimsAnalysis),
      completeness: observation?.completeness || { status: 'FAILED', value: null, provenance: [] },
      limitations: [...new Set(warnings)],
      errors,
      components: {
        liveObservationAdapter: observation ? 'COMPLETED' : 'FAILED',
        pageIntentInterpreter: pageIntent ? 'COMPLETED' : observation ? 'FAILED' : 'SKIPPED',
        claimedVsObservedAnalyzer: claimsAnalysis ? 'COMPLETED' : pageIntent ? 'FAILED' : 'SKIPPED'
      },
      componentIdentifiers: {
        liveObservationAdapter: 'LiveObservationAdapter',
        pageIntentInterpreter: 'PageIntentInterpreter',
        claimedVsObservedAnalyzer: 'ClaimedVsObservedAnalyzer'
      },
      // Component outputs remain available in their original shapes and provenance.
      componentOutputs: { observation, pageIntent, claimsAnalysis }
    };
  }
}

export const analyzeInvestigationIntelligence = input => InvestigationIntelligence.analyze(input);
