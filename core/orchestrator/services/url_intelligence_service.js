/**
 * Trust Layer — URL Intelligence Service
 * Shared wrapper for CanonicalUrlParser, URLFeatureExtractor, MLInferenceEngine, URLRuleEngine,
 * and unified URLDecisionEngine.
 */

import { URLDecisionEngine } from '../../url/url_decision_engine.js';
import { URL_DECISION_STATE } from '../../url/url_contracts.js';
import { EXECUTION_PROFILE, SERVICE_COST, EPISTEMIC_TIER } from '../contracts.js';
import { EVIDENCE_PROVENANCE } from '../../case_schema.js';

export class UrlIntelligenceService {
  constructor() {
    this.id = 'url_intelligence';
    this.name = 'URL Intelligence';
    this.description = 'Deterministic lexical feature extraction, production ML classification, and anti-phishing rule evaluation.';
    this.requiredInputs = ['targetUrl'];
    this.consumedEvidence = [];
    this.producedEvidence = ['url', 'model', 'rules', 'reputation'];
    this.executionCost = SERVICE_COST.LOW;
    this.applicableProfiles = [EXECUTION_PROFILE.QUICK_PROTECTION, EXECUTION_PROFILE.DEEP_INVESTIGATION];
    this.supportedConfidenceSemantics = ['LOW', 'MEDIUM', 'HIGH'];
    this.epistemicTier = EPISTEMIC_TIER.PREDICTED;
  }

  async execute({ targetUrl } = {}) {
    if (typeof targetUrl !== 'string' || !targetUrl.trim()) {
      return this.getUnavailableState('Missing target URL');
    }

    const cleanTarget = targetUrl.trim();
    let assessment;
    try {
      assessment = URLDecisionEngine.evaluateUrl({ targetUrl: cleanTarget });
    } catch (err) {
      return this.getUnavailableState(`URL evaluation failed: ${err.message}`);
    }

    if (assessment.decision === URL_DECISION_STATE.ANALYSIS_FAILED) {
      return this.getUnavailableState(assessment.explanation || 'Malformed URL or parser failure');
    }

    // Map Canonical Decision to legacy classification strings for backwards compatibility
    let classification = 'UNDER_REVIEW';
    if (assessment.decision === URL_DECISION_STATE.HIGH_RISK) {
      classification = 'PHISHING';
    } else if (assessment.decision === URL_DECISION_STATE.LOW_CONCERN) {
      classification = 'SAFE-looking';
    } else if (assessment.decision === URL_DECISION_STATE.CAUTION) {
      classification = 'UNDER_REVIEW';
    } else {
      classification = 'UNDER_REVIEW';
    }

    const rules = assessment.rules || {};
    const ml = assessment.ml || {};
    const identity = assessment.identity || {};
    const reputation = assessment.reputation || {};

    const evidenceItems = [
      {
        type: EVIDENCE_PROVENANCE.DERIVED,
        category: 'url',
        title: 'URL Syntactic & Structural Analysis',
        detail: `Host: ${ml.hostname || cleanTarget}, Redacted: ${assessment.redactedUrl}`,
        data: {
          canonicalUrl: assessment.canonicalUrl,
          redactedUrl: assessment.redactedUrl,
          decision: assessment.decision,
          riskCategory: assessment.riskCategory,
          explanation: assessment.explanation
        }
      },
      {
        type: EVIDENCE_PROVENANCE.MODEL,
        category: 'model',
        title: `URL Machine Learning Prediction (${ml.modelName || 'Production'})`,
        detail: `Prediction: ${ml.prediction}, P(Phishing): ${ml.probabilityPhishing !== null ? (ml.probabilityPhishing * 100).toFixed(1) + '%' : 'N/A'}, Calibrated: ${ml.isCalibrated === true}, Abstained: ${ml.abstain === true}`,
        data: ml
      },
      {
        type: EVIDENCE_PROVENANCE.DERIVED,
        category: 'rules',
        title: 'Deterministic Anti-Phishing Rule Evaluation',
        detail: `Classification: ${rules.classification}, Score: ${rules.ruleScore ?? 0}, Triggered: ${rules.rulesTriggered?.length || 0}`,
        data: rules
      }
    ];

    if (reputation.status && reputation.status !== 'NOT_OBSERVED') {
      evidenceItems.push({
        type: EVIDENCE_PROVENANCE.OBSERVED,
        category: 'reputation',
        title: 'Reputation & Anchor Verification',
        detail: reputation.detail || `Source: ${reputation.source}`,
        data: reputation
      });
    }

    return {
      status: 'COMPLETED',
      classification,
      decision: assessment.decision,
      riskCategory: assessment.riskCategory,
      urlAssessment: assessment,
      riskScore: rules.ruleScore ?? 0,
      modelPrediction: ml.prediction,
      probabilityPhishing: ml.probabilityPhishing,
      modelConfidence: ml.confidenceLevel || 'UNKNOWN',
      modelAbstained: ml.abstain === true,
      ruleClassification: rules.classification,
      rulesTriggered: rules.rulesTriggered || [],
      identityFinding: identity,
      reputationFinding: reputation,
      relevantCharacteristics: {
        hostname: ml.hostname,
        protocol: ml.protocol,
        isIp: ml.rawFeatures?.has_ip_address === 1,
        isPunycode: ml.rawFeatures?.has_punycode === 1
      },
      evidenceItems,
      limitations: [
        'URL analysis inspects only the string address; destination page content and network behaviour were not executed.',
        'A SAFE-looking URL result is not a guarantee of safety.',
        ...(assessment.limitations || [])
      ]
    };
  }

  getUnavailableState(reason) {
    return {
      status: 'UNAVAILABLE',
      classification: 'UNKNOWN',
      reason: reason || 'URL intelligence unavailable',
      evidenceItems: [],
      limitations: ['URL intelligence could not be executed.']
    };
  }
}
