/**
 * Trust Layer — Investigation Intelligence Service
 * Cross-layer synthesis, claims vs. observation discrepancy analysis,
 * and Milestone 5 Website Integrity Intelligence.
 */

import { analyzeInvestigationIntelligence } from '../../intelligence/investigation_intelligence.js';
import { buildClaimDiscrepancyEvidence } from '../../claim_discrepancy_evidence.js';
import { IntegrityEngine } from '../../integrity/index.js';
import { EXECUTION_PROFILE, SERVICE_COST, EPISTEMIC_TIER } from '../contracts.js';
import { EVIDENCE_PROVENANCE } from '../../case_schema.js';

export class InvestigationIntelligenceService {
  constructor() {
    this.id = 'investigation_intelligence';
    this.name = 'Investigation Intelligence';
    this.description = 'Cross-layer synthesis identifying discrepancies between stated website claims and actual observed behaviour.';
    this.requiredInputs = [];
    this.consumedEvidence = ['page', 'entity', 'action_trace'];
    this.producedEvidence = ['breakpoint', 'entity'];
    this.executionCost = SERVICE_COST.MODERATE;
    this.applicableProfiles = [EXECUTION_PROFILE.DEEP_INVESTIGATION];
    this.supportedConfidenceSemantics = ['LOW', 'MEDIUM', 'HIGH'];
    this.epistemicTier = EPISTEMIC_TIER.INFERRED;
  }

  async execute({ caseSchema = null, evidenceRefs = [] } = {}) {
    if (!caseSchema) {
      return this.getUnavailableState('Case schema is required for cross-layer synthesis.');
    }

    const evidenceItems = [];
    let report = null;
    let discrepancies = [];
    let integrityAssessment = null;

    try {
      report = analyzeInvestigationIntelligence({
        caseSchema,
        evidenceRefs
      });

      if (report && report.claimComparisons) {
        discrepancies = buildClaimDiscrepancyEvidence({
          caseId: caseSchema.id,
          claims: report.websiteClaims,
          comparisons: report.claimComparisons,
          evidence: caseSchema.evidence || []
        });

        if (discrepancies.length > 0) {
          evidenceItems.push({
            type: EVIDENCE_PROVENANCE.INFERRED,
            category: 'breakpoint',
            title: 'Stated Claim vs. Observed Behaviour Discrepancy',
            detail: `Detected ${discrepancies.length} discrepancy finding(s) between claimed intent and observed behaviour.`,
            data: { discrepancies }
          });
        }
      }

      // Milestone 5: Website Integrity Intelligence
      const pageExtraction = caseSchema.liveInspection?.pageExtraction || null;
      const targetUrl = caseSchema.target || '';
      const forms = pageExtraction?.forms || [];
      const buttons = pageExtraction?.buttons || [];
      const links = pageExtraction?.links || [];
      const interactiveElements = pageExtraction?.interactiveElements || [];
      const overlays = pageExtraction?.overlays || [];
      const pageText = pageExtraction?.text || pageExtraction?.visibleText || '';
      const headings = pageExtraction?.headings || [];
      const tlsMetadata = caseSchema.domainAnalysis?.tlsMetadata || null;
      const identityObservation = caseSchema.identityAnalysis || null;
      const pagePurpose = caseSchema.pageIntent?.primary || 'INFORMATIONAL';
      const historicalBaseline = caseSchema.trustMemory?.baseline || null;
      const evidenceLedger = caseSchema.evidence || [];
      const caseId = caseSchema.id;

      integrityAssessment = IntegrityEngine.evaluateIntegrity({
        targetUrl,
        pageText,
        headings,
        forms,
        buttons,
        links,
        interactiveElements,
        overlays,
        tlsMetadata,
        identityObservation,
        pagePurpose,
        historicalBaseline,
        evidenceLedger,
        caseId
      });

      if (integrityAssessment.findings.length > 0) {
        for (const finding of integrityAssessment.findings) {
          if (finding.severity === 'CRITICAL' || finding.severity === 'HIGH') {
            evidenceItems.push({
              type: EVIDENCE_PROVENANCE.INFERRED,
              category: 'breakpoint',
              title: `Website Integrity Discrepancy (${finding.subtype})`,
              detail: finding.explanation,
              data: finding
            });
          }
        }
      }
    } catch (err) {
      return this.getUnavailableState(`Cross-layer synthesis failed: ${err.message}`);
    }

    return {
      status: 'COMPLETED',
      report,
      discrepanciesCount: discrepancies.length,
      integrityAssessment,
      evidenceItems,
      limitations: [
        'Discrepancy analysis correlates observed DOM/network signals with stated claims; intent is inferred, not proven.',
        ...(integrityAssessment?.limitations || [])
      ]
    };
  }

  getUnavailableState(reason) {
    return {
      status: 'UNAVAILABLE',
      reason: reason || 'Investigation intelligence unavailable',
      report: null,
      discrepanciesCount: 0,
      integrityAssessment: null,
      evidenceItems: [],
      limitations: ['Cross-layer investigation synthesis could not be completed.']
    };
  }
}
