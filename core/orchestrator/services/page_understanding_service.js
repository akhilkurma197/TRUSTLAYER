/**
 * Trust Layer — Page Understanding Service
 * Analyzes DOM structure, form definitions, and inferred user interaction intent.
 */

import { PageIntentInterpreter } from '../../intelligence/page_intent_interpreter.js';
import { PageIntentEngine } from '../../ml/page_intent_engine.js';
import { analyzeExtensionAction, normalizeExtensionActionObservation } from '../../extension_action_intelligence.js';
import { EXECUTION_PROFILE, SERVICE_COST, EPISTEMIC_TIER } from '../contracts.js';
import { EVIDENCE_PROVENANCE } from '../../case_schema.js';

export class PageUnderstandingService {
  constructor() {
    this.id = 'page_understanding';
    this.name = 'Page Understanding';
    this.description = 'Structural extraction of headings, forms, inputs, and semantic purpose classification.';
    this.requiredInputs = [];
    this.consumedEvidence = ['page'];
    this.producedEvidence = ['intent', 'page'];
    this.executionCost = SERVICE_COST.LOW;
    this.applicableProfiles = [EXECUTION_PROFILE.QUICK_PROTECTION, EXECUTION_PROFILE.DEEP_INVESTIGATION];
    this.supportedConfidenceSemantics = ['LOW', 'MEDIUM', 'HIGH'];
    this.epistemicTier = EPISTEMIC_TIER.INFERRED;
  }

  async execute({ profile, pageExtraction = null, passiveObservation = null, targetUrl = null } = {}) {
    const evidenceItems = [];

    // 1. Quick Protection profile with passive observation from extension
    if (profile === EXECUTION_PROFILE.QUICK_PROTECTION && passiveObservation) {
      const normalized = normalizeExtensionActionObservation(passiveObservation);
      if (normalized) {
        const actionResult = analyzeExtensionAction(normalized);
        if (actionResult) {
          evidenceItems.push({
            type: EVIDENCE_PROVENANCE.OBSERVED,
            category: 'page',
            title: `Passive Page Control Observation (${normalized.kind})`,
            detail: `Label: "${normalized.label}", Action: ${normalized.form?.method || 'N/A'} -> ${normalized.destinationOrigin || normalized.pageOrigin}`,
            data: actionResult
          });

          return {
            status: 'COMPLETED',
            source: 'PASSIVE_EXTENSION_OBSERVATION',
            pagePurpose: actionResult.pagePurpose?.primary || 'UNKNOWN',
            requestedActions: actionResult.requestedActions || [],
            requestedInformation: actionResult.requestedInformation || [],
            formConfigured: Boolean(actionResult.form),
            evidenceItems,
            limitations: ['Passive control inspection only; page was not fetched or rendered in sandbox.']
          };
        }
      }
    }

    // 2. Deep Investigation with extracted DOM
    if (pageExtraction) {
      let pageIntent = null;
      try {
        pageIntent = PageIntentEngine.evaluate(pageExtraction);
      } catch {
        pageIntent = { primary: 'UNKNOWN', confidence: 0 };
      }

      evidenceItems.push({
        type: EVIDENCE_PROVENANCE.OBSERVED,
        category: 'page',
        title: 'Extracted Page DOM Elements',
        detail: `Title: "${pageExtraction.title || ''}", Forms: ${pageExtraction.forms?.length || 0}, Links: ${pageExtraction.links?.length || 0}`,
        data: {
          title: pageExtraction.title,
          formsCount: pageExtraction.forms?.length || 0,
          interactiveElementsCount: pageExtraction.interactiveElements?.length || 0
        }
      });

      return {
        status: 'COMPLETED',
        source: 'RENDERED_BROWSER_DOM',
        pageTitle: pageExtraction.title || null,
        pagePurpose: pageIntent.primary || 'UNKNOWN',
        confidence: pageIntent.confidence || 0,
        forms: pageExtraction.forms || [],
        interactiveElements: pageExtraction.interactiveElements || [],
        evidenceItems,
        limitations: ['DOM extraction represents a single point in time; dynamic timed script alterations may remain unexecuted.']
      };
    }

    // If neither is available, honest unobserved state
    return this.getUnavailableState('No page extraction or passive observation provided.');
  }

  getUnavailableState(reason) {
    return {
      status: 'UNAVAILABLE',
      reason: reason || 'Page understanding unavailable',
      pagePurpose: 'UNKNOWN',
      evidenceItems: [],
      limitations: ['Page structure and intent could not be inspected.']
    };
  }
}
