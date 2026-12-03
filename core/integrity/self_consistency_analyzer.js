/**
 * Trust Layer — Website Self-Consistency Analyzer
 * Compares claims and behaviour across pages, policies, interface choices,
 * and historical Trust Memory observations to detect contradictions.
 *
 * Epistemic Guard:
 * - A website changing its behaviour or updating its interface over time
 *   does NOT automatically indicate compromise or malicious intent.
 */

import {
  INTEGRITY_CATEGORY,
  INTEGRITY_SEVERITY,
  createIntegrityFinding
} from './integrity_contracts.js';
import { EPISTEMIC_TIER } from '../orchestrator/contracts.js';

export class SelfConsistencyAnalyzer {
  /**
   * Evaluates self-consistency across page assertions, forms, identity, and historical memory.
   *
   * @param {object} params
   * @param {object} [params.identityObservation] Identity analysis results (claimed brand, official domain).
   * @param {string} [params.pagePurpose] Primary page intent / purpose.
   * @param {Array<object>} [params.forms] Form signatures.
   * @param {Array<object>} [params.claims] Extracted website claims.
   * @param {object} [params.historicalBaseline] Trust Memory baseline if available.
   * @param {Array<object>} [params.evidenceLedger] Full case evidence ledger.
   * @returns {{ findings: Array<object>, contradictions: Array<string>, limitations: Array<string> }}
   */
  static analyze({
    identityObservation = null,
    pagePurpose = 'INFORMATIONAL',
    forms = [],
    claims = [],
    historicalBaseline = null,
    evidenceLedger = []
  } = {}) {
    const findings = [];
    const contradictions = [];
    const limitations = [
      'Self-consistency analysis cross-checks observable declarations against current evidence.',
      'Historical baseline comparisons indicate change over time; website redesigns and operational updates do not imply compromise.'
    ];

    const findEvidenceId = (predicate, fallbackCategory = 'page') => {
      if (Array.isArray(evidenceLedger)) {
        const found = evidenceLedger.find(predicate);
        if (found && found.id) return found.id;
        const cat = evidenceLedger.find(e => e.category === fallbackCategory);
        if (cat && cat.id) return cat.id;
      }
      return null;
    };

    const pageEvidenceId = findEvidenceId(e => e.category === 'page' || e.category === 'entity', 'page');
    const supportingEvidence = pageEvidenceId ? [pageEvidenceId] : [];

    // ──────────────────────────────────────────────────────────────────────────
    // 1. Cross-Check Declared Purpose vs Form Requirements
    // ──────────────────────────────────────────────────────────────────────────
    const hasPassword = forms.some(f => f.hasPassword || f.hasPasswordField || (Array.isArray(f.fieldCategories) && f.fieldCategories.includes('password')));
    const hasPayment = forms.some(f => f.hasPayment || f.hasPaymentField || (Array.isArray(f.fieldCategories) && (f.fieldCategories.includes('payment') || f.fieldCategories.includes('payment_field'))));

    if (pagePurpose === 'INFORMATIONAL' && (hasPassword || hasPayment)) {
      const contradictionMsg = `Page classifies as strictly INFORMATIONAL, but structurally embeds ${hasPassword ? 'authentication credentials' : 'financial payment'} solicitation forms.`;
      contradictions.push(contradictionMsg);

      findings.push(createIntegrityFinding({
        category: INTEGRITY_CATEGORY.SELF_CONSISTENCY,
        subtype: 'INTERNAL_PURPOSE_FORM_CONTRADICTION',
        affectedTarget: 'Page Intent vs Forms',
        supportingEvidence,
        evidenceProvenance: { source: 'page.purpose', pagePurpose, hasPassword, hasPayment },
        epistemicTier: EPISTEMIC_TIER.INFERRED,
        severity: INTEGRITY_SEVERITY.HIGH,
        confidence: 'SUPPORTED',
        explanation: contradictionMsg,
        limitations: ['Page purpose inferred from heading and text semantics; form presence directly observed in DOM.']
      }));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 2. Identity Claims vs Stated Affiliation
    // ──────────────────────────────────────────────────────────────────────────
    if (identityObservation) {
      const claimedBrand = identityObservation.claimedBrand;
      const identityStatus = identityObservation.identityContinuity || identityObservation.identityStatus;

      if (claimedBrand && identityStatus === 'MISMATCH') {
        const contradictionMsg = `Website visibly claims brand affiliation '${claimedBrand}' but infrastructure and registration do not support this entity.`;
        contradictions.push(contradictionMsg);

        findings.push(createIntegrityFinding({
          category: INTEGRITY_CATEGORY.SELF_CONSISTENCY,
          subtype: 'IDENTITY_CLAIM_INFRASTRUCTURE_CONTRADICTION',
          affectedTarget: `Claimed Brand: ${claimedBrand}`,
          supportingEvidence,
          evidenceProvenance: { source: 'identity.analysis', claimedBrand, identityStatus },
          epistemicTier: EPISTEMIC_TIER.INFERRED,
          severity: INTEGRITY_SEVERITY.CRITICAL,
          confidence: 'STRONGLY_SUPPORTED',
          explanation: contradictionMsg,
          limitations: ['Brand claim extracted from DOM; entity continuity evaluated via public suffix and WHOIS/DNS metadata.']
        }));
      }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 3. Historical Consistency (Trust Memory cross-check)
    // ──────────────────────────────────────────────────────────────────────────
    if (historicalBaseline) {
      const baseSnap = historicalBaseline.normalizedSnapshot || historicalBaseline;
      const baseForms = baseSnap.page?.forms || baseSnap.forms || [];
      const hadPayment = baseForms.some(f => f.hasPayment || (Array.isArray(f.fieldCategories) && f.fieldCategories.includes('payment_field')));

      if (!hadPayment && hasPayment) {
        findings.push(createIntegrityFinding({
          category: INTEGRITY_CATEGORY.SELF_CONSISTENCY,
          subtype: 'HISTORICAL_TRANSACTIONAL_EVOLUTION',
          affectedTarget: 'Historical Consistency',
          supportingEvidence,
          evidenceProvenance: { source: 'trustMemory.baseline', previousVersion: historicalBaseline.version || 1 },
          epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
          severity: INTEGRITY_SEVERITY.MEDIUM,
          confidence: 'SUPPORTED',
          explanation: `Website previously functioned without transactional forms in baseline observation (v${historicalBaseline.version || 1}), but now collects payment information.`,
          limitations: ['Historical difference observed; website commercial expansion does NOT imply malicious intent.'],
          relatedHistoricalObservations: { baselineVersion: historicalBaseline.version || 1, observedAt: historicalBaseline.observedAt }
        }));
      }
    }

    return {
      findings,
      contradictions,
      limitations
    };
  }
}
