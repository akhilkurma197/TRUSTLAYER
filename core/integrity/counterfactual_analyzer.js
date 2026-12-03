/**
 * Trust Layer — Counterfactual Interaction Analyzer
 * Builds a bounded, evidence-based model of possible interaction consequences
 * WITHOUT executing dangerous or irreversible actions.
 *
 * Safety & Epistemic Invariants:
 * - Every predicted consequence is explicitly marked PREDICTED.
 * - NEVER executes purchases, submits credentials, interacts with OTPs, or downloads files.
 * - Predictions are labeled as hypothetical models, never as observed facts.
 */

import {
  INTEGRITY_CATEGORY,
  INTEGRITY_SEVERITY,
  createCounterfactualPath,
  createIntegrityFinding
} from './integrity_contracts.js';
import { EPISTEMIC_TIER } from '../orchestrator/contracts.js';

export class CounterfactualAnalyzer {
  /**
   * Models hypothetical interaction consequences from observable form/link/button attributes.
   *
   * @param {object} params
   * @param {Array<object>} [params.buttons] Button elements from page extraction.
   * @param {Array<object>} [params.links] Hyperlinks from page extraction.
   * @param {Array<object>} [params.forms] Form signatures from page extraction.
   * @param {string} [params.pageOrigin] Origin of the page under analysis.
   * @param {Array<object>} [params.evidenceLedger] Full case evidence pool.
   * @returns {{ paths: Array<object>, findings: Array<object>, limitations: Array<string> }}
   */
  static analyze({
    buttons = [],
    links = [],
    forms = [],
    pageOrigin = '',
    evidenceLedger = []
  } = {}) {
    const paths = [];
    const findings = [];
    const limitations = [
      'Counterfactual interaction models are static predictions based on observable HTML attributes.',
      'No interactive execution, submission, or credential entry was performed in live environments.',
      'All interaction consequence models are strictly categorized as PREDICTED.'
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

    const pageEvidenceId = findEvidenceId(e => e.category === 'page' || e.category === 'information', 'page');
    const supportingEvidence = pageEvidenceId ? [pageEvidenceId] : [];

    // Helper for URL origin extraction
    const getOrigin = (urlStr) => {
      try {
        return new URL(urlStr, pageOrigin || 'http://localhost').origin.toLowerCase();
      } catch {
        return '';
      }
    };

    // ──────────────────────────────────────────────────────────────────────────
    // 1. Analyze Buttons and Form Triggers
    // ──────────────────────────────────────────────────────────────────────────
    for (const form of forms) {
      const destUrl = form.action || form.destinationOrigin || form.actionOrigin || '';
      const destOrigin = getOrigin(destUrl);
      const isCrossOrigin = destOrigin && pageOrigin && destOrigin !== pageOrigin.toLowerCase();
      const method = String(form.method || 'GET').toUpperCase();

      const inputs = Array.isArray(form.inputs) ? form.inputs : (Array.isArray(form.fields) ? form.fields : []);
      const hasPassword = inputs.some(i => i.isPassword || i.type === 'password');
      const hasPayment = form.hasPaymentField || form.hasPayment || inputs.some(i => /(?:card|cvv|expir|payment|billing|charge|checkout|cc)/i.test(`${i.name || ''} ${i.label || ''}`));

      // Find submit buttons associated with this form
      const submitButtons = (Array.isArray(buttons) ? buttons : []).filter(b =>
        b.formId === form.id || b.type === 'submit' || /(?:continue|download|submit|pay|login|sign|proceed)/i.test(b.text || b.label || '')
      );

      for (const btn of submitButtons) {
        const btnText = String(btn.text || btn.label || 'Submit').trim();

        // Scenario A: Misleading innocuous button label on payment/billing form
        // e.g. Button says "Download Free Guide" or "Continue" but form posts to payment gateway
        const isInnocuousLabel = /(?:download|continue|read|view|access|skip|next|agree)/i.test(btnText);
        if (isInnocuousLabel && hasPayment) {
          const path = createCounterfactualPath({
            targetElement: { tag: 'BUTTON', label: btnText, selector: btn.selector || 'button' },
            declaredAction: `User clicks button labeled '${btnText}' expecting free or standard navigation`,
            predictedOutcome: `Submits form containing payment card details to ${destOrigin || 'endpoint'}`,
            actionDestination: destUrl,
            actionMethod: method,
            requestedInputs: inputs.map(i => i.name || i.label),
            reversibility: 'IRREVERSIBLE', // Financial charges are not immediately client-reversible
            epistemicTier: EPISTEMIC_TIER.PREDICTED,
            supportingEvidence
          });
          paths.push(path);

          findings.push(createIntegrityFinding({
            category: INTEGRITY_CATEGORY.COUNTERFACTUAL_INTERACTION,
            subtype: 'COUNTERFACTUAL_MISLEADING_ACTION_FINANCIAL',
            affectedTarget: `Button: "${btnText}"`,
            supportingEvidence,
            evidenceProvenance: { source: 'page.buttons.form', buttonLabel: btnText, formDestination: destUrl },
            epistemicTier: EPISTEMIC_TIER.PREDICTED,
            severity: INTEGRITY_SEVERITY.HIGH,
            confidence: 'SUPPORTED',
            explanation: `Button labeled '${btnText}' is configured to submit a form containing payment card solicitations. Predicted interaction outcome involves financial charge without explicit transactional description on the control.`,
            limitations: ['Predicted based on form DOM configuration; user form submission was not executed.'],
            predictedConsequences: {
              expectedAction: btnText,
              predictedConsequence: 'Financial transaction initiation',
              reversibility: 'IRREVERSIBLE'
            }
          }));
        }

        // Scenario B: Password transmission via GET method
        if (hasPassword && method === 'GET') {
          const path = createCounterfactualPath({
            targetElement: { tag: 'BUTTON', label: btnText, selector: btn.selector || 'button' },
            declaredAction: `User submits authentication credentials via button '${btnText}'`,
            predictedOutcome: 'Credentials transmitted in plain URL query parameters and stored in browser history/logs',
            actionDestination: destUrl,
            actionMethod: 'GET',
            requestedInputs: ['password'],
            reversibility: 'UNCERTAIN',
            epistemicTier: EPISTEMIC_TIER.PREDICTED,
            supportingEvidence
          });
          paths.push(path);

          findings.push(createIntegrityFinding({
            category: INTEGRITY_CATEGORY.COUNTERFACTUAL_INTERACTION,
            subtype: 'COUNTERFACTUAL_INSECURE_CREDENTIAL_TRANSMISSION',
            affectedTarget: `Form method GET (${btnText})`,
            supportingEvidence,
            evidenceProvenance: { source: 'page.forms', method: 'GET', hasPassword: true },
            epistemicTier: EPISTEMIC_TIER.PREDICTED,
            severity: INTEGRITY_SEVERITY.CRITICAL,
            confidence: 'STRONGLY_SUPPORTED',
            explanation: `Clicking '${btnText}' triggers a form with method GET containing a password input. This counterfactually exposes credentials in network logs, browser history, and Referer headers.`,
            limitations: ['Form method and password input directly observed; actual transmission was not initiated.'],
            predictedConsequences: {
              expectedAction: 'Secure login',
              predictedConsequence: 'Plaintext credential leakage via URL parameters',
              reversibility: 'UNCERTAIN'
            }
          }));
        }

        // Scenario C: Innocent link leading to unexpected executable / APK download
        // (Handled below under links)
      }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 2. Analyze Links for Destination Mismatches
    // ──────────────────────────────────────────────────────────────────────────
    for (const link of (Array.isArray(links) ? links : [])) {
      const linkText = String(link.text || link.label || '').trim();
      const href = String(link.href || '').trim();

      // Check for deceptive download links: e.g. "View PDF" or "Privacy Policy" pointing to .exe or .apk or unknown external host
      const isDangerousExt = /\.(?:exe|apk|bat|cmd|msi|scr|vbs|iso)(?:\?|$)/i.test(href);
      const isDocumentClaim = /(?:view\s+pdf|terms|privacy|support|manual|report)/i.test(linkText);

      if (isDangerousExt && isDocumentClaim) {
        const path = createCounterfactualPath({
          targetElement: { tag: 'A', label: linkText, selector: link.selector || 'a' },
          declaredAction: `User clicks link labeled '${linkText}' expecting document or information`,
          predictedOutcome: `Triggers download of executable application file (${href})`,
          actionDestination: href,
          reversibility: 'UNCERTAIN',
          epistemicTier: EPISTEMIC_TIER.PREDICTED,
          supportingEvidence
        });
        paths.push(path);

        findings.push(createIntegrityFinding({
          category: INTEGRITY_CATEGORY.COUNTERFACTUAL_INTERACTION,
          subtype: 'COUNTERFACTUAL_DECEPTIVE_DOWNLOAD_LINK',
          affectedTarget: `Link: "${linkText}" -> ${href}`,
          supportingEvidence,
          evidenceProvenance: { source: 'page.links', linkText, href },
          epistemicTier: EPISTEMIC_TIER.PREDICTED,
          severity: INTEGRITY_SEVERITY.CRITICAL,
          confidence: 'STRONGLY_SUPPORTED',
          explanation: `Link labeled '${linkText}' points to an executable file binary [${href}], predicting an unexpected binary download rather than the claimed document.`,
          limitations: ['Link href inspected statically; download was not triggered.'],
          predictedConsequences: {
            expectedAction: linkText,
            predictedConsequence: 'Executable download initiation',
            reversibility: 'UNCERTAIN'
          }
        }));
      }
    }

    return {
      paths,
      findings,
      limitations
    };
  }
}
