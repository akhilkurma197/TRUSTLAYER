/**
 * Trust Layer — Information Intelligence Service
 * Identifies requested sensitive fields, credentials traps, and potential exfiltration routes.
 */

import { EXECUTION_PROFILE, SERVICE_COST, EPISTEMIC_TIER } from '../contracts.js';
import { EVIDENCE_PROVENANCE } from '../../case_schema.js';

const SENSITIVE_INPUT_PATTERNS = /(?:password|passwd|pin|otp|secret|cvv|cvc|card.?num|account.?num|ssn|aadhar|pan|routing)/i;

export class InformationIntelligenceService {
  constructor() {
    this.id = 'information_intelligence';
    this.name = 'Information Intelligence';
    this.description = 'Classification of requested user information, sensitive credentials traps, and form exfiltration paths.';
    this.requiredInputs = [];
    this.consumedEvidence = ['page'];
    this.producedEvidence = ['information', 'breakpoint'];
    this.executionCost = SERVICE_COST.MINIMAL;
    this.applicableProfiles = [EXECUTION_PROFILE.QUICK_PROTECTION, EXECUTION_PROFILE.DEEP_INVESTIGATION];
    this.supportedConfidenceSemantics = ['LOW', 'MEDIUM', 'HIGH'];
    this.epistemicTier = EPISTEMIC_TIER.OBSERVED;
  }

  async execute({ forms = [], requestedFields = [], pageOrigin = null, sourceEvidence = null } = {}) {
    const evidenceItems = [];
    const sensitiveFieldsFound = [];
    let hasCredentialPrompt = false;
    let hasCrossDomainSensitiveForm = false;

    // Check provided fields list
    for (const field of requestedFields) {
      const fieldName = String(field.name || field.label || '').toLowerCase();
      const fieldType = String(field.type || '').toLowerCase();
      if (fieldType === 'password' || SENSITIVE_INPUT_PATTERNS.test(fieldName)) {
        sensitiveFieldsFound.push({ name: fieldName, type: fieldType });
        hasCredentialPrompt = true;
      }
    }

    // Check forms structure
    for (const form of forms) {
      const inputs = Array.isArray(form.inputs) ? form.inputs : (Array.isArray(form.fields) ? form.fields : []);
      const formHasSensitive = inputs.some(i => i.isPassword || i.type === 'password' || SENSITIVE_INPUT_PATTERNS.test(i.name || i.label || ''));
      if (formHasSensitive) {
        hasCredentialPrompt = true;
      }

      // Check cross-domain destination
      const formDestination = form.action || form.destinationOrigin || form.actionOrigin;
      if (formDestination && pageOrigin) {
        try {
          const destOrigin = new URL(formDestination, pageOrigin).origin;
          if (destOrigin !== pageOrigin && formHasSensitive) {
            hasCrossDomainSensitiveForm = true;
          }
        } catch {}
      }
    }

    if (hasCredentialPrompt) {
      evidenceItems.push({
        type: EVIDENCE_PROVENANCE.OBSERVED,
        category: 'information',
        title: 'Sensitive Information Collection Configured',
        detail: `Page DOM contains form fields soliciting credentials/sensitive data (Count: ${sensitiveFieldsFound.length || 1}).`,
        data: { sensitiveFieldsFound, hasCrossDomainSensitiveForm }
      });
    }

    if (hasCrossDomainSensitiveForm) {
      evidenceItems.push({
        type: EVIDENCE_PROVENANCE.INFERRED,
        category: 'breakpoint',
        title: 'Cross-Origin Credential Form Destination',
        detail: 'Form soliciting sensitive information targets a destination origin different from the current page origin.',
        data: { pageOrigin }
      });
    }

    return {
      status: 'COMPLETED',
      hasCredentialPrompt,
      hasCrossDomainSensitiveForm,
      sensitiveFieldsFound,
      evidenceItems,
      limitations: [
        'Form observation detects configured HTML inputs; user submission values are never inspected or retained.',
        'Zero-credential retention policy strictly observed.'
      ]
    };
  }

  getUnavailableState(reason) {
    return {
      status: 'UNAVAILABLE',
      reason: reason || 'Information intelligence unavailable',
      hasCredentialPrompt: false,
      hasCrossDomainSensitiveForm: false,
      sensitiveFieldsFound: [],
      evidenceItems: [],
      limitations: ['Form structures were not available for information analysis.']
    };
  }
}
