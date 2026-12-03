/**
 * Trust Layer — Intent-versus-Action Intelligence Analyzer
 * Reconciles stated website assertions against observed DOM forms and destination routing,
 * both intra-case and across historical baseline visits.
 */

import {
  INTENT_ACTION_STATUS,
  DRIFT_CATEGORY,
  DRIFT_SEVERITY,
  createDriftFinding
} from './memory_contracts.js';
import { BrandRegistry } from '../identity/brand_registry.js';

export class IntentActionAnalyzer {
  /**
   * Evaluates current intent-vs-action consistency and historical intent shift.
   *
   * @param {object} params
   * @param {object} params.currentObservation Current normalized observation.
   * @param {object} [params.historicalBaseline] Optional historical baseline.
   * @returns {object} { status: INTENT_ACTION_STATUS, findings: Array<object>, summary: string, limitations: Array<string> }
   */
  static analyze({ currentObservation, historicalBaseline = null } = {}) {
    const findings = [];
    const limitations = [
      'Visible page claims, titles, and headings are website assertions, not authenticated corporate identity.',
      'Form destinations reflect client-side configuration; successful data transmission requires network verification.',
      'Consequence predictions remain PREDICTED.'
    ];

    if (!currentObservation) {
      return {
        status: INTENT_ACTION_STATUS.UNKNOWN,
        findings: [],
        summary: 'No observation provided for intent-versus-action analysis.',
        limitations
      };
    }

    const currIdentity = currentObservation.identity || currentObservation;
    const currPage = currentObservation.page || currentObservation;
    const currForms = Array.isArray(currPage.forms) ? currPage.forms : [];
    const currIntent = currPage.primaryIntent || currPage.intent || 'INFORMATIONAL';
    const claimedBrand = currIdentity.claimedBrand;
    const claimedPurpose = currIdentity.claimedPurpose;

    let status = INTENT_ACTION_STATUS.INTENT_ACTION_CONSISTENT;

    // Helper to extract destination origin
    const getDestOrigin = (form) => {
      const raw = form.destinationOrigin || form.actionOrigin || form.action || '';
      try {
        if (raw.startsWith('http')) return new URL(raw).origin.toLowerCase();
      } catch {}
      return String(raw).toLowerCase();
    };

    // ──────────────────────────────────────────────────────────────────────────
    // 1. Intra-Case Claimed Intent vs Form Destinations & Structures
    // ──────────────────────────────────────────────────────────────────────────
    for (const form of currForms) {
      const destOrigin = getDestOrigin(form);
      let destHost = '';
      try {
        destHost = new URL(destOrigin).hostname;
      } catch {
        destHost = destOrigin;
      }

      const isExternal = form.isCrossOrigin !== undefined
        ? form.isCrossOrigin
        : (destOrigin && !destOrigin.includes('localhost'));

      const isPwd = Boolean(form.hasPassword || form.hasPasswordField || (Array.isArray(form.fieldCategories) && form.fieldCategories.includes('password')));
      const isPay = Boolean(form.hasPayment || form.hasPaymentField || (Array.isArray(form.fieldCategories) && (form.fieldCategories.includes('payment') || form.fieldCategories.includes('payment_field'))));
      const isSensitive = isPwd || isPay || form.hasIdentitySensitive;

      // Suspicious mismatch: Page asserts brand affiliation, but routes sensitive inputs off-origin
      if (claimedBrand && isSensitive && isExternal) {
        const provider = BrandRegistry.classifyProvider(destHost);
        if (!provider) {
          status = INTENT_ACTION_STATUS.INTENT_ACTION_DISCREPANCY;
          findings.push(createDriftFinding({
            category: DRIFT_CATEGORY.INTENT_ACTION_DRIFT,
            subtype: 'INTENT_ACTION_EXFILTRATION_DISCREPANCY',
            severity: DRIFT_SEVERITY.CRITICAL,
            previousValue: `Stated affiliation: ${claimedBrand}`,
            currentValue: `Destination: ${destOrigin}`,
            whatChanged: `Website asserts affiliation with '${claimedBrand}' but directs sensitive inputs to unverified external origin '${destOrigin}'.`,
            whyItMatters: 'Discrepancy between stated brand identity and credential submission destination indicates exfiltration trap.',
            supportingEvidence: [`Claimed brand: ${claimedBrand}`, `Form destination: ${destOrigin}`],
            confidence: 'STRONGLY_SUPPORTED',
            epistemicTier: 'INFERRED',
            assessmentImpact: 'ELEVATE_RISK_CRITICAL'
          }));
        }
      }

      // Purpose mismatch: Informational intent assertion with payment demands
      if ((currIntent === 'INFORMATIONAL' || claimedPurpose === 'INFORMATIONAL') && isPay) {
        status = INTENT_ACTION_STATUS.INTENT_ACTION_DISCREPANCY;
        findings.push(createDriftFinding({
          category: DRIFT_CATEGORY.INTENT_ACTION_DRIFT,
          subtype: 'UNEXPECTED_PAYMENT_COLLECTION',
          severity: DRIFT_SEVERITY.HIGH,
          previousValue: 'INFORMATIONAL_PURPOSE',
          currentValue: 'PAYMENT_FORM_CONFIGURED',
          whatChanged: 'Page indicates informational purpose but structurally embeds payment card solicitation inputs.',
          whyItMatters: 'Soliciting financial details on an ostensibly non-transactional page constitutes a purpose discrepancy.',
          supportingEvidence: [`Form destination: ${destOrigin}`],
          confidence: 'STRONGLY_SUPPORTED',
          epistemicTier: 'DIRECTLY_OBSERVED',
          assessmentImpact: 'ELEVATE_RISK_HIGH'
        }));
      }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 2. Historical Intent & Action Drift
    // ──────────────────────────────────────────────────────────────────────────
    if (historicalBaseline) {
      const prevPage = historicalBaseline.page || historicalBaseline;
      const prevForms = Array.isArray(prevPage.forms) ? prevPage.forms : [];
      const prevIntent = prevPage.primaryIntent || prevPage.intent || 'INFORMATIONAL';

      const hadPwd = Boolean(prevPage.hasPasswordInput || prevForms.some(f => f.hasPassword || f.hasPasswordField || (Array.isArray(f.fieldCategories) && f.fieldCategories.includes('password'))));
      const hasPwd = Boolean(currPage.hasPasswordInput || currForms.some(f => f.hasPassword || f.hasPasswordField || (Array.isArray(f.fieldCategories) && f.fieldCategories.includes('password'))));

      // Historical behaviour shift: Informational -> Credential collection
      if (!hadPwd && hasPwd) {
        status = INTENT_ACTION_STATUS.HISTORICAL_BEHAVIOUR_CHANGE;
        findings.push(createDriftFinding({
          category: DRIFT_CATEGORY.INTENT_ACTION_DRIFT,
          subtype: 'HISTORICAL_BEHAVIOUR_CHANGE',
          severity: DRIFT_SEVERITY.HIGH,
          previousValue: `Intent: ${prevIntent} (0 password forms)`,
          currentValue: `Intent: ${currIntent} (active password forms)`,
          whatChanged: 'Website shifted from historical informational content to active credential solicitation.',
          whyItMatters: 'Repurposing established domains for login prompts is a common tactic following domain expiration or compromise.',
          supportingEvidence: [`Previous intent: ${prevIntent}`, `Current intent: ${currIntent}`],
          confidence: 'SUPPORTED',
          epistemicTier: 'INFERRED',
          assessmentImpact: 'FLAG_FOR_REVIEW'
        }));
      }

      // Historical auth destination shift: Known provider -> Unverified endpoint
      for (const currForm of currForms) {
        const isPwd = currForm.hasPassword || currForm.hasPasswordField || (Array.isArray(currForm.fieldCategories) && currForm.fieldCategories.includes('password'));
        if (isPwd) {
          const prevAuthForm = prevForms.find(pf => pf.hasPassword || pf.hasPasswordField || (Array.isArray(pf.fieldCategories) && pf.fieldCategories.includes('password')));
          if (prevAuthForm) {
            const prevDest = getDestOrigin(prevAuthForm);
            const currDest = getDestOrigin(currForm);

            if (prevDest && currDest && prevDest !== currDest) {
              const getHost = (raw) => {
                try { return new URL(raw).hostname.toLowerCase(); } catch { return String(raw).toLowerCase().replace(/^https?:\/\//, '').split('/')[0]; }
              };
              const wasProvider = BrandRegistry.classifyProvider(getHost(prevDest));
              const isProviderNow = BrandRegistry.classifyProvider(getHost(currDest));

              if (wasProvider && !isProviderNow) {
                status = INTENT_ACTION_STATUS.INTENT_ACTION_DISCREPANCY;
                findings.push(createDriftFinding({
                  category: DRIFT_CATEGORY.INTENT_ACTION_DRIFT,
                  subtype: 'AUTH_FLOW_DIVERTED',
                  severity: DRIFT_SEVERITY.CRITICAL,
                  previousValue: `Legitimate Provider: ${prevDest}`,
                  currentValue: `Unverified Target: ${currDest}`,
                  whatChanged: `Authentication flow diverted from recognized provider (${prevDest}) to external origin (${currDest}).`,
                  whyItMatters: 'Diverting login forms away from legitimate SSO/OAuth endpoints to arbitrary servers indicates phishing substitution.',
                  supportingEvidence: [`Previous auth: ${prevDest}`, `Current auth: ${currDest}`],
                  confidence: 'STRONGLY_SUPPORTED',
                  epistemicTier: 'DIRECTLY_OBSERVED',
                  assessmentImpact: 'ELEVATE_RISK_CRITICAL'
                }));
              }
            }
          }
        }
      }
    }

    let summary = 'Claimed website assertions are consistent with observed actions and routing configurations.';
    if (status === INTENT_ACTION_STATUS.INTENT_ACTION_DISCREPANCY) {
      summary = 'Observed form routing and input solicitation contradict stated website identity or page purpose.';
    } else if (status === INTENT_ACTION_STATUS.HISTORICAL_BEHAVIOUR_CHANGE) {
      summary = 'Historical comparison indicates functional purpose shift; site now requests sensitive inputs.';
    }

    return {
      status,
      findings,
      summary,
      limitations
    };
  }
}
