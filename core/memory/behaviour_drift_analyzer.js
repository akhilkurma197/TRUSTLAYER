/**
 * Trust Layer — Behavioural Drift Analyzer
 * Detects form destination modifications, newly introduced password/payment fields,
 * redirect chain variations, external communication shifts, and DOM overlays.
 */

import { DRIFT_CATEGORY, DRIFT_SEVERITY, createDriftFinding } from './memory_contracts.js';
import { BrandRegistry } from '../identity/brand_registry.js';

export class BehaviourDriftAnalyzer {
  /**
   * Compares historical behavioural and page structure snapshots against current observations.
   *
   * @param {object} historicalSnapshot Normalized snapshot from historical baseline.
   * @param {object} currentSnapshot Normalized snapshot from current observation.
   * @returns {Array<object>} Array of structured DriftFinding objects.
   */
  static analyzeDrift(historicalSnapshot, currentSnapshot) {
    const findings = [];
    if (!historicalSnapshot || !currentSnapshot) {
      return findings;
    }

    const prevPage = historicalSnapshot.page || historicalSnapshot;
    const currPage = currentSnapshot.page || currentSnapshot;
    const prevBehaviour = historicalSnapshot.behaviour || historicalSnapshot;
    const currBehaviour = currentSnapshot.behaviour || currentSnapshot;

    const prevForms = Array.isArray(prevPage.forms) ? prevPage.forms : [];
    const currForms = Array.isArray(currPage.forms) ? currPage.forms : [];

    // Helper to extract destination origin
    const getDestOrigin = (form) => {
      const raw = form.destinationOrigin || form.actionOrigin || form.action || '';
      try {
        if (raw.startsWith('http')) return new URL(raw).origin.toLowerCase();
      } catch {}
      return String(raw).toLowerCase();
    };

    const isSensitiveForm = (form) => {
      return Boolean(
        form.isSensitive ||
        form.hasPassword ||
        form.hasPasswordField ||
        form.hasPayment ||
        form.hasPaymentField ||
        (Array.isArray(form.fieldCategories) && (
          form.fieldCategories.includes('password') ||
          form.fieldCategories.includes('payment') ||
          form.fieldCategories.includes('payment_field')
        ))
      );
    };

    // ──────────────────────────────────────────────────────────────────────────
    // 1. Form Destination & Routing Drift
    // ──────────────────────────────────────────────────────────────────────────
    for (const currForm of currForms) {
      const matchingPrev = prevForms.find(pf =>
        (pf.destinationPath && currForm.destinationPath && pf.destinationPath === currForm.destinationPath) ||
        (Array.isArray(pf.fieldCategories) && Array.isArray(currForm.fieldCategories) && pf.fieldCategories.join(',') === currForm.fieldCategories.join(','))
      ) || (prevForms.length === 1 && currForms.length === 1 ? prevForms[0] : null);

      if (matchingPrev) {
        const prevOrigin = getDestOrigin(matchingPrev);
        const currOrigin = getDestOrigin(currForm);

        // A. Form Destination Origin Changed
        if (prevOrigin && currOrigin && prevOrigin !== currOrigin) {
          const isCrossNow = currForm.isCrossOrigin !== undefined
            ? currForm.isCrossOrigin
            : (currOrigin && !currOrigin.includes('localhost'));
          const collectsSensitive = isSensitiveForm(currForm) || isSensitiveForm(matchingPrev);

          let providerHost = '';
          try {
            providerHost = new URL(currOrigin).hostname;
          } catch {
            providerHost = currOrigin;
          }

          const provider = BrandRegistry.classifyProvider(providerHost);
          const isKnownProvider = Boolean(provider);

          let severity = DRIFT_SEVERITY.MEDIUM;
          let impact = 'FLAG_FOR_REVIEW';

          if (collectsSensitive && isCrossNow && !isKnownProvider) {
            severity = DRIFT_SEVERITY.CRITICAL;
            impact = 'ELEVATE_RISK_CRITICAL';
          } else if (collectsSensitive && isKnownProvider) {
            severity = DRIFT_SEVERITY.LOW;
            impact = 'INFORMATIONAL';
          } else if (isCrossNow) {
            severity = DRIFT_SEVERITY.HIGH;
            impact = 'ELEVATE_RISK_HIGH';
          }

          findings.push(createDriftFinding({
            category: DRIFT_CATEGORY.FORM_DESTINATION_DRIFT,
            subtype: 'FORM_DESTINATION_CHANGED',
            severity,
            previousValue: prevOrigin,
            currentValue: currOrigin,
            whatChanged: `Form submission destination origin changed from '${prevOrigin}' to '${currOrigin}'.`,
            whyItMatters: collectsSensitive
              ? 'Form solicits sensitive credentials/payment details and its submission endpoint was redirected.'
              : 'Form submission endpoint altered to external origin.',
            supportingEvidence: [
              `Previous endpoint: ${prevOrigin}`,
              `Current endpoint: ${currOrigin}`
            ],
            confidence: 'STRONGLY_SUPPORTED',
            epistemicTier: 'DIRECTLY_OBSERVED',
            assessmentImpact: impact
          }));
        }

        // B. Form Method Changed (e.g. POST -> GET on sensitive form)
        const isPwd = currForm.hasPassword || currForm.hasPasswordField || (Array.isArray(currForm.fieldCategories) && currForm.fieldCategories.includes('password'));
        if (matchingPrev.method !== currForm.method && isPwd && currForm.method === 'GET') {
          findings.push(createDriftFinding({
            category: DRIFT_CATEGORY.FORM_DESTINATION_DRIFT,
            subtype: 'FORM_METHOD_INSECURE',
            severity: DRIFT_SEVERITY.HIGH,
            previousValue: matchingPrev.method,
            currentValue: currForm.method,
            whatChanged: `Sensitive form submission method changed from ${matchingPrev.method} to GET.`,
            whyItMatters: 'Submitting passwords via GET transmits credentials in URL query strings and browser history.',
            supportingEvidence: [`Form method: ${currForm.method}`],
            confidence: 'STRONGLY_SUPPORTED',
            epistemicTier: 'DIRECTLY_OBSERVED',
            assessmentImpact: 'ELEVATE_RISK_HIGH'
          }));
        }
      }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 2. Sensitive Credential / Payment Fields Introduced
    // ──────────────────────────────────────────────────────────────────────────
    const hadPwd = Boolean(prevPage.hasPasswordInput || prevForms.some(f => f.hasPassword || f.hasPasswordField || (Array.isArray(f.fieldCategories) && f.fieldCategories.includes('password'))));
    const hasPwd = Boolean(currPage.hasPasswordInput || currForms.some(f => f.hasPassword || f.hasPasswordField || (Array.isArray(f.fieldCategories) && f.fieldCategories.includes('password'))));

    if (!hadPwd && hasPwd) {
      findings.push(createDriftFinding({
        category: DRIFT_CATEGORY.PAGE_STRUCTURE_DRIFT,
        subtype: 'NEW_PASSWORD_FIELD',
        severity: DRIFT_SEVERITY.HIGH,
        previousValue: 'NO_PASSWORD_FIELDS',
        currentValue: 'PASSWORD_FIELD_PRESENT',
        whatChanged: 'A password input field has been introduced on a page that previously had none.',
        whyItMatters: 'Introduction of credential fields on an informational page may indicate credential harvesting injection or site repurposing.',
        supportingEvidence: ['Password field newly observed in page forms'],
        confidence: 'STRONGLY_SUPPORTED',
        epistemicTier: 'DIRECTLY_OBSERVED',
        assessmentImpact: 'ELEVATE_RISK_HIGH'
      }));
    }

    const hadPay = Boolean(prevPage.hasPaymentInput || prevForms.some(f => f.hasPayment || f.hasPaymentField || (Array.isArray(f.fieldCategories) && (f.fieldCategories.includes('payment') || f.fieldCategories.includes('payment_field')))));
    const hasPay = Boolean(currPage.hasPaymentInput || currForms.some(f => f.hasPayment || f.hasPaymentField || (Array.isArray(f.fieldCategories) && (f.fieldCategories.includes('payment') || f.fieldCategories.includes('payment_field')))));

    if (!hadPay && hasPay) {
      findings.push(createDriftFinding({
        category: DRIFT_CATEGORY.PAGE_STRUCTURE_DRIFT,
        subtype: 'NEW_PAYMENT_FIELD',
        severity: DRIFT_SEVERITY.HIGH,
        previousValue: 'NO_PAYMENT_FIELDS',
        currentValue: 'PAYMENT_FIELD_PRESENT',
        whatChanged: 'Payment or financial account fields introduced on a page that previously had none.',
        whyItMatters: 'Introduction of credit card or payment fields warrants verification of merchant relationship.',
        supportingEvidence: ['Payment collection field newly observed in page forms'],
        confidence: 'STRONGLY_SUPPORTED',
        epistemicTier: 'DIRECTLY_OBSERVED',
        assessmentImpact: 'FLAG_FOR_REVIEW'
      }));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 3. Page Intent & Functional Purpose Shift
    // ──────────────────────────────────────────────────────────────────────────
    const prevInt = prevPage.primaryIntent || prevPage.intent;
    const currInt = currPage.primaryIntent || currPage.intent;

    if (prevInt && currInt && prevInt !== currInt) {
      const isSensitiveNow = currInt === 'LOGIN' || currInt === 'PAYMENT';
      findings.push(createDriftFinding({
        category: DRIFT_CATEGORY.PAGE_STRUCTURE_DRIFT,
        subtype: 'PAGE_INTENT_CHANGED',
        severity: isSensitiveNow ? DRIFT_SEVERITY.MEDIUM : DRIFT_SEVERITY.LOW,
        previousValue: prevInt,
        currentValue: currInt,
        whatChanged: `Page functional intent shifted from ${prevInt} to ${currInt}.`,
        whyItMatters: 'Functional role of page changed across visits.',
        supportingEvidence: [`Previous intent: ${prevInt}`, `Current intent: ${currInt}`],
        confidence: 'SUPPORTED',
        epistemicTier: 'INFERRED',
        assessmentImpact: isSensitiveNow ? 'FLAG_FOR_REVIEW' : 'INFORMATIONAL'
      }));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 4. Modal Overlay / Dialog Appearance
    // ──────────────────────────────────────────────────────────────────────────
    const hadOverlay = Boolean(prevPage.hasOverlay || (Array.isArray(prevPage.overlays) && prevPage.overlays.length > 0));
    const hasOverlay = Boolean(currPage.hasOverlay || (Array.isArray(currPage.overlays) && currPage.overlays.length > 0));

    if (!hadOverlay && hasOverlay) {
      const overlayHasPassword = Boolean(hasPwd || (Array.isArray(currPage.overlays) && currPage.overlays.some(o => o.hasPasswordInput)));
      findings.push(createDriftFinding({
        category: DRIFT_CATEGORY.PAGE_STRUCTURE_DRIFT,
        subtype: 'NEW_OVERLAY_CONTAINER',
        severity: overlayHasPassword ? DRIFT_SEVERITY.HIGH : DRIFT_SEVERITY.MEDIUM,
        previousValue: 'NO_OVERLAYS',
        currentValue: 'MODAL_OVERLAY_ACTIVE',
        whatChanged: 'A modal dialog or overlay element has appeared over the page content.',
        whyItMatters: 'Modal overlays can be used to obstruct underlying content or solicit deceptive credential entry.',
        supportingEvidence: ['Overlay active in rendered DOM'],
        confidence: 'STRONGLY_SUPPORTED',
        epistemicTier: 'DIRECTLY_OBSERVED',
        assessmentImpact: overlayHasPassword ? 'ELEVATE_RISK_HIGH' : 'FLAG_FOR_REVIEW'
      }));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 5. Redirect Chain Behaviour Drift
    // ──────────────────────────────────────────────────────────────────────────
    const prevRedirects = Array.isArray(prevBehaviour.redirectChain) ? prevBehaviour.redirectChain : [];
    const currRedirects = Array.isArray(currBehaviour.redirectChain) ? currBehaviour.redirectChain : [];

    const getHostFromUrl = (u) => {
      try { return new URL(u).hostname; } catch { return String(u); }
    };

    const prevCross = Boolean(
      prevBehaviour.crossOriginRedirect ||
      (prevRedirects.length > 1 && getHostFromUrl(prevRedirects[0]) !== getHostFromUrl(prevRedirects[prevRedirects.length - 1]))
    );
    const currCross = Boolean(
      currBehaviour.crossOriginRedirect ||
      (currRedirects.length > 1 && getHostFromUrl(currRedirects[0]) !== getHostFromUrl(currRedirects[currRedirects.length - 1]))
    );

    if (!prevCross && currCross) {
      findings.push(createDriftFinding({
        category: DRIFT_CATEGORY.REDIRECT_DRIFT,
        subtype: 'CROSS_ORIGIN_REDIRECT_INTRODUCED',
        severity: DRIFT_SEVERITY.MEDIUM,
        previousValue: 'SAME_ORIGIN_ONLY',
        currentValue: 'CROSS_ORIGIN_HOPS_OBSERVED',
        whatChanged: 'HTTP navigation now traverses cross-origin redirect hops.',
        whyItMatters: 'Cross-origin transitions during navigation can indicate affiliate routing or deceptive landing pages.',
        supportingEvidence: [`Current redirect chain: ${currRedirects.join(' -> ')}`],
        confidence: 'STRONGLY_SUPPORTED',
        epistemicTier: 'DIRECTLY_OBSERVED',
        assessmentImpact: 'FLAG_FOR_REVIEW'
      }));
    }

    const prevHops = prevBehaviour.redirectHops !== undefined ? prevBehaviour.redirectHops : prevRedirects.length;
    const currHops = currBehaviour.redirectHops !== undefined ? currBehaviour.redirectHops : currRedirects.length;

    if (currHops >= prevHops + 2 && currHops >= 2) {
      findings.push(createDriftFinding({
        category: DRIFT_CATEGORY.REDIRECT_DRIFT,
        subtype: 'REDIRECT_HOPS_INCREASED',
        severity: DRIFT_SEVERITY.MEDIUM,
        previousValue: `${prevHops} hops`,
        currentValue: `${currHops} hops`,
        whatChanged: `Redirect chain length expanded from ${prevHops} to ${currHops} hops.`,
        whyItMatters: 'Multi-hop redirects can introduce latency or evasive cloaking techniques.',
        supportingEvidence: [`Current hops: ${currHops}`],
        confidence: 'SUPPORTED',
        epistemicTier: 'DIRECTLY_OBSERVED',
        assessmentImpact: 'INFORMATIONAL'
      }));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 6. External Communication Domains Drift
    // ──────────────────────────────────────────────────────────────────────────
    const prevDomains = new Set(Array.isArray(prevBehaviour.externalDomains) ? prevBehaviour.externalDomains : []);
    const currDomains = Array.isArray(currBehaviour.externalDomains) ? currBehaviour.externalDomains : [];

    const newExternalDomains = currDomains.filter(d => !prevDomains.has(d));
    if (newExternalDomains.length > 0) {
      const suspiciousNew = newExternalDomains.filter(d => !BrandRegistry.classifyProvider(d));

      if (suspiciousNew.length > 0) {
        findings.push(createDriftFinding({
          category: DRIFT_CATEGORY.COMMUNICATION_DRIFT,
          subtype: 'NEW_COMMUNICATION_DOMAINS',
          severity: suspiciousNew.length >= 3 ? DRIFT_SEVERITY.MEDIUM : DRIFT_SEVERITY.LOW,
          previousValue: `${prevDomains.size} domains`,
          currentValue: `${currDomains.length} domains`,
          whatChanged: `Website now contacts ${suspiciousNew.length} new external unclassified domain(s): [${suspiciousNew.slice(0, 5).join(', ')}].`,
          whyItMatters: 'New external network relationships indicate third-party code inclusion or telemetry exfiltration.',
          supportingEvidence: [`New domains: ${suspiciousNew.join(', ')}`],
          confidence: 'STRONGLY_SUPPORTED',
          epistemicTier: 'DIRECTLY_OBSERVED',
          assessmentImpact: 'INFORMATIONAL'
        }));
      }
    }

    return findings;
  }
}
