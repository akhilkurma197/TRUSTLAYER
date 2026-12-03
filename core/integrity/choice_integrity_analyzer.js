/**
 * Trust Layer — Choice Integrity Analyzer
 * Analyzes whether choices presented to users (cookie banners, consent prompts, opt-ins)
 * are meaningful, accessible, symmetrical, and free from obstructive or deceptive asymmetry.
 *
 * Epistemic Guard:
 * - Ordinary design differences, accessible multi-option menus, and standard banners
 *   are NOT classified as manipulation.
 * - Deterministic DOM structure and control attributes are evaluated first.
 */

import {
  INTEGRITY_CATEGORY,
  INTEGRITY_SEVERITY,
  CHOICE_PATTERN,
  createChoiceInterfaceModel,
  createIntegrityFinding
} from './integrity_contracts.js';
import { EPISTEMIC_TIER } from '../orchestrator/contracts.js';

export class ChoiceIntegrityAnalyzer {
  /**
   * Analyzes interactive elements, overlays, and form controls for choice asymmetry.
   *
   * @param {object} params
   * @param {Array<object>} [params.interactiveElements] Interactive elements from page extraction.
   * @param {Array<object>} [params.forms] Forms and input fields.
   * @param {Array<object>} [params.overlays] Modal dialogs or banners detected.
   * @param {Array<object>} [params.evidenceLedger] Case evidence pool.
   * @returns {{ models: Array<object>, findings: Array<object>, limitations: Array<string> }}
   */
  static analyze({
    interactiveElements = [],
    forms = [],
    overlays = [],
    evidenceLedger = []
  } = {}) {
    const models = [];
    const findings = [];
    const limitations = [
      'Visual hierarchy and contrast analysis relies on extracted DOM styles and classes; actual rendered rendering may vary by screen resolution.',
      'A choice asymmetry reflects interface design friction; it does not automatically establish malicious intent or legal non-compliance.'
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

    const pageEvidenceId = findEvidenceId(e => e.category === 'page' || e.category === 'breakpoint', 'page');
    const supportingEvidence = pageEvidenceId ? [pageEvidenceId] : [];

    // Combine elements
    const elements = Array.isArray(interactiveElements) ? interactiveElements : [];

    // ──────────────────────────────────────────────────────────────────────────
    // 1. Analyze Consent / Choice Banners (Accept vs Reject Asymmetry)
    // ──────────────────────────────────────────────────────────────────────────
    const acceptBtns = elements.filter(el =>
      /(?:accept\s+all|allow\s+all|agree|i\s+accept|enable\s+all)/i.test(el.text || el.label || el.ariaLabel || '')
    );
    const rejectBtns = elements.filter(el =>
      /(?:reject\s+all|decline\s+all|refuse|disagree|deny\s+all)/i.test(el.text || el.label || el.ariaLabel || '')
    );
    const manageBtns = elements.filter(el =>
      /(?:manage\s+cookies|cookie\s+settings|preferences|customi[zs]e)/i.test(el.text || el.label || el.ariaLabel || '')
    );

    if (acceptBtns.length > 0) {
      const acceptBtn = acceptBtns[0];
      const hasDirectReject = rejectBtns.length > 0;
      const rejectBtn = hasDirectReject ? rejectBtns[0] : null;

      const model = createChoiceInterfaceModel({
        context: 'COOKIE_CONSENT',
        acceptOption: {
          label: acceptBtn.text || acceptBtn.label,
          clicksRequired: 1,
          isPrimaryButton: Boolean(acceptBtn.isPrimary || /btn-(?:primary|success|accent)/i.test(acceptBtn.className || ''))
        },
        rejectOption: rejectBtn ? {
          label: rejectBtn.text || rejectBtn.label,
          clicksRequired: 1,
          isPrimaryButton: Boolean(rejectBtn.isPrimary)
        } : (manageBtns.length > 0 ? {
          label: manageBtns[0].text || manageBtns[0].label,
          clicksRequired: 2, // Requires navigating to sub-menu
          isPrimaryButton: false
        } : null)
      });

      // A. Severe Asymmetry: "Accept All" exists as 1-click primary button, but NO direct reject button exists
      // User must navigate into a multi-step "Manage Preferences" submenu
      if (!hasDirectReject && manageBtns.length > 0) {
        model.detectedPatterns.push(CHOICE_PATTERN.ACCEPT_REJECT_ASYMMETRY);
        model.detectedPatterns.push(CHOICE_PATTERN.HIDDEN_REJECTION_PATH);

        findings.push(createIntegrityFinding({
          category: INTEGRITY_CATEGORY.CHOICE_INTEGRITY,
          subtype: 'CHOICE_ASYMMETRY_HIDDEN_REJECTION',
          affectedTarget: 'Consent Banner',
          supportingEvidence,
          evidenceProvenance: {
            source: 'page.interactiveElements',
            acceptLabel: acceptBtn.text || acceptBtn.label,
            manageLabel: manageBtns[0].text || manageBtns[0].label
          },
          epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
          severity: INTEGRITY_SEVERITY.HIGH,
          confidence: 'STRONGLY_SUPPORTED',
          explanation: `Consent interface presents a 1-click '${acceptBtn.text || acceptBtn.label}' option while hiding the rejection mechanism inside a nested '${manageBtns[0].text || manageBtns[0].label}' multi-step dialog.`,
          limitations: ['Choice friction was observed in DOM structure; whether user preferences are honored once submitted was not simulated.']
        }));
      }
      // B. Symmetrical / Accessible Interface: Direct Accept and Direct Reject both available with 1 click
      else if (hasDirectReject) {
        model.detectedPatterns.push(CHOICE_PATTERN.STANDARD_ACCESSIBLE_INTERFACE);
      }

      models.push(model);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 2. Preselected Optional Categories (Pre-ticked checkboxes)
    // ──────────────────────────────────────────────────────────────────────────
    for (const form of forms) {
      const inputs = Array.isArray(form.inputs) ? form.inputs : (Array.isArray(form.fields) ? form.fields : []);
      for (const input of inputs) {
        const isCheckbox = input.type === 'checkbox';
        const isChecked = input.checked === true || input.defaultChecked === true;
        const nameOrLabel = String(input.name || input.label || '').toLowerCase();

        // Optional categories: marketing, newsletter, tracking, advertising, partner sharing
        const isOptionalMarketing = /(?:market|newsletter|promo|partner|advert|tracking|optin)/i.test(nameOrLabel);
        // Exclude strictly necessary / terms agreements
        const isTerms = /(?:terms|conditions|privacy|tos|agree)/i.test(nameOrLabel);

        if (isCheckbox && isChecked && isOptionalMarketing && !isTerms) {
          findings.push(createIntegrityFinding({
            category: INTEGRITY_CATEGORY.CHOICE_INTEGRITY,
            subtype: 'PRESELECTED_OPTIONAL_CHOICE',
            affectedTarget: input.name || input.label || 'Optional Checkbox',
            supportingEvidence,
            evidenceProvenance: { source: 'page.forms.inputs', inputName: input.name, label: input.label },
            epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
            severity: INTEGRITY_SEVERITY.MEDIUM,
            confidence: 'STRONGLY_SUPPORTED',
            explanation: `Form element for optional marketing/promotional consent ('${input.label || input.name}') is preselected (checked) by default prior to user interaction.`,
            limitations: ['Preselected state is verified directly from DOM attributes.']
          }));
        }
      }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 3. Obstructive Dismissal Mechanisms (Modal without close button)
    // ──────────────────────────────────────────────────────────────────────────
    const modalOverlays = Array.isArray(overlays) ? overlays : [];
    for (const overlay of modalOverlays) {
      if (overlay.isModal && overlay.hasCloseButton === false) {
        findings.push(createIntegrityFinding({
          category: INTEGRITY_CATEGORY.CHOICE_INTEGRITY,
          subtype: 'OBSTRUCTIVE_DISMISSAL_MECHANISM',
          affectedTarget: 'Modal Overlay',
          supportingEvidence,
          evidenceProvenance: { source: 'page.overlays', overlayId: overlay.id },
          epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
          severity: INTEGRITY_SEVERITY.MEDIUM,
          confidence: 'SUPPORTED',
          explanation: 'Modal dialog covers viewport content but contains no discernible close or dismiss button, compelling user interaction.',
          limitations: ['Dismissal via Escape key or backdrop click could not be determined without user simulation.']
        }));
      }
    }

    return {
      models,
      findings,
      limitations
    };
  }
}
