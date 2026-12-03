/**
 * Trust Layer — Unified Website Integrity Engine
 * Integrates Promise-Reality, Choice Integrity, Counterfactual Interaction,
 * and Self-Consistency analysis into a canonical, evidence-backed assessment.
 *
 * Epistemic & Case Isolation Invariants:
 * - Every important finding references verifiable evidence in the current case ledger.
 * - Stale, cross-case, or fabricated evidence references are rejected.
 * - Consequence predictions are strictly marked PREDICTED.
 * - Zero-credential privacy is strictly preserved.
 */

import {
  INTEGRITY_STATUS,
  INTEGRITY_CATEGORY,
  INTEGRITY_SEVERITY,
  createCanonicalIntegrityAssessment
} from './integrity_contracts.js';
import { PromiseRealityAnalyzer } from './promise_reality_analyzer.js';
import { ChoiceIntegrityAnalyzer } from './choice_integrity_analyzer.js';
import { CounterfactualAnalyzer } from './counterfactual_analyzer.js';
import { SelfConsistencyAnalyzer } from './self_consistency_analyzer.js';
import { parseDomainAnatomy } from '../identity/public_suffix.js';

export class IntegrityEngine {
  /**
   * Evaluates complete website integrity telemetry.
   *
   * @param {object} params
   * @param {string} params.targetUrl
   * @param {string} [params.pageText]
   * @param {Array<string>} [params.headings]
   * @param {Array<object>} [params.forms]
   * @param {Array<object>} [params.buttons]
   * @param {Array<object>} [params.links]
   * @param {Array<object>} [params.interactiveElements]
   * @param {Array<object>} [params.overlays]
   * @param {Array<string>} [params.externalDomains]
   * @param {object} [params.tlsMetadata]
   * @param {object} [params.identityObservation]
   * @param {string} [params.pagePurpose]
   * @param {object} [params.historicalBaseline]
   * @param {Array<object>} [params.evidenceLedger] Current case evidence pool items.
   * @param {string} [params.caseId] Current case ID for isolation enforcement.
   * @returns {object} Canonical IntegrityAssessment
   */
  static evaluateIntegrity({
    targetUrl = '',
    pageText = '',
    headings = [],
    forms = [],
    buttons = [],
    links = [],
    interactiveElements = [],
    overlays = [],
    externalDomains = [],
    tlsMetadata = null,
    identityObservation = null,
    pagePurpose = 'INFORMATIONAL',
    historicalBaseline = null,
    evidenceLedger = [],
    caseId = null
  } = {}) {
    const validEvidenceIds = new Set(
      Array.isArray(evidenceLedger)
        ? evidenceLedger
            .filter(e => e && e.id && (!caseId || !e.caseId || e.caseId === caseId))
            .map(e => e.id)
        : []
    );

    let origin = '';
    let registrableDomain = '';
    try {
      const u = new URL(targetUrl);
      origin = u.origin;
      const anatomy = parseDomainAnatomy(u.hostname);
      registrableDomain = anatomy.registrableDomain || u.hostname;
    } catch {}

    // 1. Run Promise-Reality Analysis
    const promiseResult = PromiseRealityAnalyzer.analyze({
      pageText,
      headings,
      forms,
      externalDomains,
      tlsMetadata,
      targetUrl,
      evidenceLedger
    });

    // 2. Run Choice Integrity Analysis
    const choiceResult = ChoiceIntegrityAnalyzer.analyze({
      interactiveElements,
      forms,
      overlays,
      evidenceLedger
    });

    // 3. Run Counterfactual Interaction Analysis
    const counterfactualResult = CounterfactualAnalyzer.analyze({
      buttons,
      links,
      forms,
      pageOrigin: origin,
      evidenceLedger
    });

    // 4. Run Self-Consistency Analysis
    const selfConsistencyResult = SelfConsistencyAnalyzer.analyze({
      identityObservation,
      pagePurpose,
      forms,
      claims: promiseResult.claims,
      historicalBaseline,
      evidenceLedger
    });

    // Combine all findings and validate evidence references
    const rawFindings = [
      ...promiseResult.findings,
      ...choiceResult.findings,
      ...counterfactualResult.findings,
      ...selfConsistencyResult.findings
    ];

    const validatedFindings = rawFindings.map(finding => {
      // Filter supporting evidence to only IDs present in current case ledger
      const validSupporting = (finding.supportingEvidence || []).filter(id => validEvidenceIds.has(id));
      const validContradicting = (finding.contradictingEvidence || []).filter(id => validEvidenceIds.has(id));

      return {
        ...finding,
        supportingEvidence: validSupporting,
        contradictingEvidence: validContradicting
      };
    });

    // Determine Overall Integrity Status
    const hasCritical = validatedFindings.some(f => f.severity === INTEGRITY_SEVERITY.CRITICAL);
    const hasChoiceManipulation = validatedFindings.some(f =>
      f.category === INTEGRITY_CATEGORY.CHOICE_INTEGRITY &&
      (f.severity === INTEGRITY_SEVERITY.HIGH || f.severity === INTEGRITY_SEVERITY.CRITICAL)
    );
    const hasCounterfactualRisk = validatedFindings.some(f =>
      f.category === INTEGRITY_CATEGORY.COUNTERFACTUAL_INTERACTION &&
      (f.severity === INTEGRITY_SEVERITY.HIGH || f.severity === INTEGRITY_SEVERITY.CRITICAL)
    );
    const hasDiscrepancy = validatedFindings.some(f =>
      f.category === INTEGRITY_CATEGORY.PROMISE_REALITY || f.category === INTEGRITY_CATEGORY.SELF_CONSISTENCY
    );

    let status = INTEGRITY_STATUS.CONSISTENT;
    if (hasCritical || hasDiscrepancy) {
      status = INTEGRITY_STATUS.DISCREPANCY_DETECTED;
    } else if (hasChoiceManipulation) {
      status = INTEGRITY_STATUS.CHOICE_MANIPULATION_OBSERVED;
    } else if (hasCounterfactualRisk) {
      status = INTEGRITY_STATUS.COUNTERFACTUAL_RISK_IDENTIFIED;
    } else if (promiseResult.claims.length === 0 && forms.length === 0) {
      status = INTEGRITY_STATUS.INSUFFICIENT_EVIDENCE;
    }

    // Synthesize headline summary
    let summary = 'Observable website behaviour, interface choices, and forms align with stated claims.';
    if (hasCritical) {
      const crit = validatedFindings.find(f => f.severity === INTEGRITY_SEVERITY.CRITICAL);
      summary = `Critical integrity violation: ${crit.explanation}`;
    } else if (hasChoiceManipulation) {
      summary = 'Choice architecture exhibits deceptive asymmetry or hidden rejection mechanisms.';
    } else if (hasCounterfactualRisk) {
      summary = 'Counterfactual interaction modeling identifies risk of unintended or misleading action outcomes.';
    } else if (validatedFindings.length > 0) {
      summary = `Observed ${validatedFindings.length} discrepancy finding(s) between stated promises and observable behaviour.`;
    } else if (status === INTEGRITY_STATUS.INSUFFICIENT_EVIDENCE) {
      // No claims and no forms were available: alignment cannot be asserted.
      summary = 'No website claims or forms were available to evaluate, so claim-to-behaviour integrity could not be assessed.';
    }

    const allLimitations = [
      ...promiseResult.limitations,
      ...choiceResult.limitations,
      ...counterfactualResult.limitations,
      ...selfConsistencyResult.limitations,
      'Website integrity observations reflect client-accessible interface telemetry; backend processing was not audited.'
    ];

    // Deduplicate limitations
    const uniqueLimitations = Array.from(new Set(allLimitations));

    return createCanonicalIntegrityAssessment({
      targetUrl,
      registrableDomain,
      status,
      claimsEvaluated: promiseResult.claims,
      choiceEvaluations: choiceResult.models,
      counterfactualPaths: counterfactualResult.paths,
      findings: validatedFindings,
      hasCriticalDiscrepancy: hasCritical,
      hasChoiceManipulation,
      summary,
      limitations: uniqueLimitations
    });
  }
}
