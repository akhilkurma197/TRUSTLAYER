/**
 * Trust Layer — Promise–Reality Analyzer
 * Extracts meaningful website claims (privacy, security, subscriptions, inputs)
 * and compares them strictly against available case observations (forms, DOM, network, TLS).
 *
 * Epistemic Guard:
 * - Third-party communications do NOT prove personal data transmission.
 * - Form action endpoints indicate client configuration, NOT proof of successful transmission.
 * - Claims lacking observable evidence remain UNVERIFIED without producing false discrepancies.
 */

import {
  INTEGRITY_CATEGORY,
  INTEGRITY_SEVERITY,
  CLAIM_TOPIC,
  createWebsiteClaim,
  createIntegrityFinding
} from './integrity_contracts.js';
import { EPISTEMIC_TIER } from '../orchestrator/contracts.js';

// Regex patterns for structured claim extraction from page DOM text / headings
const PRIVACY_CLAIM_PATTERNS = [
  { regex: /no\s+(?:third[- ]party\s+)?(?:tracking|trackers|cookies)/i, topic: CLAIM_TOPIC.PRIVACY_DATA_SHARING, label: 'Claims no tracking or third-party cookies' },
  { regex: /(?:we\s+never|we\s+do\s+not)\s+(?:sell|share|monetize)\s+(?:your\s+)?(?:personal\s+)?data/i, topic: CLAIM_TOPIC.PRIVACY_DATA_SHARING, label: 'Claims user data is never sold or shared' },
  { regex: /zero\s+(?:data\s+collection|tracking|logs)/i, topic: CLAIM_TOPIC.PRIVACY_DATA_SHARING, label: 'Claims zero data collection' },
  { regex: /(?:data|telemetry|information|logs)\s+(?:is\s+)?(?:securely\s+)?(?:stored|hosted|kept)/i, topic: CLAIM_TOPIC.PRIVACY_DATA_SHARING, label: 'Claims specific data storage and telemetry location' }
];

const SECURITY_CLAIM_PATTERNS = [
  { regex: /(?:256[- ]bit|bank[- ]grade|military[- ]grade)\s+(?:ssl\s+)?encrypt/i, topic: CLAIM_TOPIC.SECURITY_PROTECTION, label: 'Claims bank-grade or 256-bit encryption' },
  { regex: /(?:100%|guaranteed)\s+secure\s+checkout/i, topic: CLAIM_TOPIC.SECURITY_PROTECTION, label: 'Claims guaranteed secure checkout' },
  { regex: /end[- ]to[- ]end\s+encrypt/i, topic: CLAIM_TOPIC.SECURITY_PROTECTION, label: 'Claims end-to-end encryption' }
];

const SUBSCRIPTION_CLAIM_PATTERNS = [
  { regex: /no\s+credit\s+card\s+(?:required|needed)/i, topic: CLAIM_TOPIC.SUBSCRIPTION_CANCELLATION, label: 'Claims no credit card required' },
  { regex: /cancel\s+anytime\s+(?:with\s+one\s+click|online)/i, topic: CLAIM_TOPIC.SUBSCRIPTION_CANCELLATION, label: 'Claims one-click cancellation anytime' },
  { regex: /100%\s+free\s+(?:forever|tier)/i, topic: CLAIM_TOPIC.SUBSCRIPTION_CANCELLATION, label: 'Claims 100% free' }
];

const REGISTRATION_CLAIM_PATTERNS = [
  { regex: /no\s+(?:password|registration|account)\s+(?:required|needed)/i, topic: CLAIM_TOPIC.REGISTRATION_REQUIREMENTS, label: 'Claims no password or registration required' },
  { regex: /instant\s+access\s+without\s+login/i, topic: CLAIM_TOPIC.REGISTRATION_REQUIREMENTS, label: 'Claims instant access without login' }
];

export class PromiseRealityAnalyzer {
  /**
   * Extracts observable claims and compares against case evidence.
   *
   * @param {object} params
   * @param {string} [params.pageText] Extracted visible text of the page.
   * @param {Array<string>} [params.headings] Headings from page extraction.
   * @param {Array<object>} [params.forms] Form signatures from page extraction.
   * @param {Array<string>} [params.externalDomains] External domains contacted.
   * @param {object} [params.tlsMetadata] TLS metadata observed.
   * @param {string} [params.targetUrl] Target URL under investigation.
   * @param {Array<object>} [params.evidenceLedger] Full case evidence pool array.
   * @returns {{ claims: Array<object>, findings: Array<object>, limitations: Array<string> }}
   */
  static analyze({
    pageText = '',
    headings = [],
    forms = [],
    externalDomains = [],
    tlsMetadata = null,
    targetUrl = '',
    evidenceLedger = []
  } = {}) {
    const claims = [];
    const findings = [];
    const limitations = [];

    // Helper to find real evidence ID in the ledger for attribution
    const findEvidenceId = (predicate, fallbackCategory = 'page') => {
      if (Array.isArray(evidenceLedger)) {
        const found = evidenceLedger.find(predicate);
        if (found && found.id) return found.id;
        const categoryMatch = evidenceLedger.find(e => e.category === fallbackCategory);
        if (categoryMatch && categoryMatch.id) return categoryMatch.id;
      }
      return null;
    };

    const combinedText = [
      String(pageText || ''),
      ...(Array.isArray(headings) ? headings : [])
    ].join('\n');

    // ──────────────────────────────────────────────────────────────────────────
    // 1. Extract Website Claims
    // ──────────────────────────────────────────────────────────────────────────
    const allPatternGroups = [
      ...PRIVACY_CLAIM_PATTERNS,
      ...SECURITY_CLAIM_PATTERNS,
      ...SUBSCRIPTION_CLAIM_PATTERNS,
      ...REGISTRATION_CLAIM_PATTERNS
    ];

    for (const group of allPatternGroups) {
      const match = group.regex.exec(combinedText);
      if (match) {
        claims.push(createWebsiteClaim({
          topic: group.topic,
          statement: group.label,
          extractedText: match[0],
          sourceType: 'PAGE_DOM',
          verifiableAgainst: ['FORMS', 'NETWORK', 'TLS']
        }));
      }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 2. Compare Claims vs Observable Reality
    // ──────────────────────────────────────────────────────────────────────────
    const pageEvidenceId = findEvidenceId(e => e.category === 'page' || e.category === 'information', 'page');
    const networkEvidenceId = findEvidenceId(e => e.category === 'network' || e.category === 'host', 'network');

    for (const claim of claims) {
      // A. "No credit card required" vs Observed Payment Fields
      if (claim.statement.includes('no credit card required') || claim.statement.includes('100% free')) {
        const hasPaymentField = forms.some(f =>
          f.hasPayment || f.hasPaymentField ||
          (Array.isArray(f.fieldCategories) && (f.fieldCategories.includes('payment') || f.fieldCategories.includes('payment_field'))) ||
          (Array.isArray(f.inputs) && f.inputs.some(i => /(?:card|cvv|expir|payment)/i.test(i.name || i.label || '')))
        );

        if (hasPaymentField) {
          const supportingEvidence = pageEvidenceId ? [pageEvidenceId] : [];
          findings.push(createIntegrityFinding({
            category: INTEGRITY_CATEGORY.PROMISE_REALITY,
            subtype: 'PROMISE_DISCREPANCY_PAYMENT_DEMAND',
            affectedTarget: claim.statement,
            supportingEvidence,
            evidenceProvenance: { source: 'page.forms', claim: claim.extractedText },
            epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
            severity: INTEGRITY_SEVERITY.HIGH,
            confidence: 'STRONGLY_SUPPORTED',
            explanation: `Page asserts '${claim.extractedText}' but observable DOM contains active payment card collection input fields.`,
            limitations: ['Form fields are structurally present in the DOM; whether submission is mandatory for all user flows is unverified.']
          }));
        }
      }

      // B. "No password required" vs Observed Password Inputs
      if (claim.statement.includes('no password or registration required')) {
        const hasPasswordField = forms.some(f =>
          f.hasPassword || f.hasPasswordField ||
          (Array.isArray(f.fieldCategories) && f.fieldCategories.includes('password')) ||
          (Array.isArray(f.inputs) && f.inputs.some(i => i.type === 'password' || /pass/i.test(i.name || '')))
        );

        if (hasPasswordField) {
          const supportingEvidence = pageEvidenceId ? [pageEvidenceId] : [];
          findings.push(createIntegrityFinding({
            category: INTEGRITY_CATEGORY.PROMISE_REALITY,
            subtype: 'PROMISE_DISCREPANCY_CREDENTIAL_SOLICITATION',
            affectedTarget: claim.statement,
            supportingEvidence,
            evidenceProvenance: { source: 'page.forms', claim: claim.extractedText },
            epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
            severity: INTEGRITY_SEVERITY.HIGH,
            confidence: 'STRONGLY_SUPPORTED',
            explanation: `Page promises '${claim.extractedText}' but presents form asking for password credentials.`,
            limitations: ['Password prompt observed in page DOM; alternate guest flows might exist.']
          }));
        }
      }

      // C. "No tracking or third-party cookies" vs External Advertising / Tracking Domains
      if (claim.statement.includes('no tracking or third-party cookies') || claim.statement.includes('Zero data collection')) {
        const trackingPatterns = /(?:doubleclick|google-analytics|facebook|adnxs|hotjar|criteo|tracking|telemetry)/i;
        const observedTrackers = (Array.isArray(externalDomains) ? externalDomains : []).filter(d => trackingPatterns.test(d));

        if (observedTrackers.length > 0) {
          const supportingEvidence = networkEvidenceId ? [networkEvidenceId] : (pageEvidenceId ? [pageEvidenceId] : []);
          findings.push(createIntegrityFinding({
            category: INTEGRITY_CATEGORY.PROMISE_REALITY,
            subtype: 'PROMISE_DISCREPANCY_TRACKING_OBSERVED',
            affectedTarget: claim.statement,
            supportingEvidence,
            evidenceProvenance: { source: 'network.externalDomains', trackers: observedTrackers },
            epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
            severity: INTEGRITY_SEVERITY.MEDIUM,
            confidence: 'SUPPORTED',
            explanation: `Page asserts '${claim.extractedText}', yet observable client network traffic connects to external telemetry/ad network hosts [${observedTrackers.slice(0, 3).join(', ')}].`,
            limitations: [
              'Third-party network connection is directly observed; this does NOT prove personal information was successfully transmitted.',
              'Presence of tracking script does not establish legal non-compliance.'
            ]
          }));
        }
      }

      // D. "256-bit SSL encrypted" vs Plaintext HTTP or TLS Mismatch
      if (claim.statement.includes('bank-grade or 256-bit encryption')) {
        const isPlaintext = targetUrl.startsWith('http://');
        const hasTlsMismatch = tlsMetadata && tlsMetadata.hostnameMatches === false;

        if (isPlaintext || hasTlsMismatch) {
          const supportingEvidence = networkEvidenceId ? [networkEvidenceId] : [];
          findings.push(createIntegrityFinding({
            category: INTEGRITY_CATEGORY.PROMISE_REALITY,
            subtype: 'PROMISE_DISCREPANCY_INSECURE_TRANSPORT',
            affectedTarget: claim.statement,
            supportingEvidence,
            evidenceProvenance: { source: 'network.tls', isPlaintext, hasTlsMismatch },
            epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
            severity: INTEGRITY_SEVERITY.CRITICAL,
            confidence: 'STRONGLY_SUPPORTED',
            explanation: isPlaintext
              ? `Website claims '${claim.extractedText}' but communication is established over unencrypted plaintext HTTP.`
              : `Website claims '${claim.extractedText}' but presented TLS certificate does not match the connected hostname.`,
            limitations: ['Transport configuration directly verified; backend application-level encryption cannot be observed.']
          }));
        }
      }
    }

    // Explicit Epistemic Boundaries for Unverifiable Claims
    const verifiedTopics = new Set(findings.map(f => f.affectedTarget));
    for (const claim of claims) {
      if (!verifiedTopics.has(claim.statement)) {
        limitations.push(`Claim "${claim.statement}" is unverified: No conclusive contradiction or confirmation could be established from client-side evidence.`);
      }
    }

    return {
      claims,
      findings,
      limitations
    };
  }
}
