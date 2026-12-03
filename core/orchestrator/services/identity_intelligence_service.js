/**
 * Trust Layer — Identity Intelligence Service
 * Shared intelligence service coordinating domain anatomy, brand impersonation analysis,
 * infrastructure verification, and claimed-vs-observed trust reconciliation.
 */

import { DNSReconInvestigator } from '../../investigators/dns_recon.js';
import { QREngine } from '../../investigators/qr_engine.js';
import { EXECUTION_PROFILE, SERVICE_COST, EPISTEMIC_TIER } from '../contracts.js';
import { EVIDENCE_PROVENANCE } from '../../case_schema.js';
import { IdentityAnalyzer } from '../../identity/identity_analyzer.js';

export class IdentityIntelligenceService {
  constructor() {
    this.id = 'identity_intelligence';
    this.name = 'Identity Intelligence';
    this.description = 'Authoritative domain identity, brand impersonation detection, DNS/TLS infrastructure consistency, and relationship verification.';
    this.requiredInputs = ['targetUrl'];
    this.consumedEvidence = ['url', 'page', 'host'];
    this.producedEvidence = ['host', 'entity', 'breakpoint'];
    this.executionCost = SERVICE_COST.MODERATE;
    this.applicableProfiles = [EXECUTION_PROFILE.QUICK_PROTECTION, EXECUTION_PROFILE.DEEP_INVESTIGATION];
    this.supportedConfidenceSemantics = ['STRONGLY_SUPPORTED', 'SUPPORTED', 'MIXED_EVIDENCE', 'WEAKLY_SUPPORTED', 'INSUFFICIENT_INFORMATION'];
    this.epistemicTier = EPISTEMIC_TIER.DIRECTLY_OBSERVED;
  }

  async execute({
    targetUrl,
    targetType = 'URL',
    expectedContext = null,
    quickOnly = false,
    passiveObservation = null,
    pageIntent = null,
    dnsResult = null,
    tlsMetadata = null,
    redirectChain = [],
    networkEvents = [],
    forms = [],
    signal = null
  } = {}) {
    if (!targetUrl || typeof targetUrl !== 'string') {
      return this.getUnavailableState('Missing target URL');
    }

    const cleanTarget = targetUrl.trim();
    const evidenceItems = [];

    // ────────────────────────────────────────────────────────────────────────
    // Handle Native Protocol Schemes (QR / UPI / Protocol URIs)
    // ────────────────────────────────────────────────────────────────────────
    if (targetType === 'QR' || cleanTarget.startsWith('upi://')) {
      const qrAnalysis = QREngine.analyzePayload(cleanTarget);
      if (qrAnalysis && qrAnalysis.type === 'UPI') {
        const payIntegrity = QREngine.validatePaymentIntegrity(qrAnalysis.parsedData);
        evidenceItems.push({
          type: EVIDENCE_PROVENANCE.OBSERVED,
          category: 'entity',
          title: 'UPI Payment Recipient Verified',
          detail: `Payee: ${qrAnalysis.parsedData.payeeName} (${qrAnalysis.parsedData.payeeVpa})`,
          epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
          data: { qrAnalysis, payIntegrity }
        });

        return {
          status: 'COMPLETED',
          serviceId: this.id,
          claimedEntity: qrAnalysis.claimedIdentity,
          paymentRecipient: qrAnalysis.parsedData.payeeVpa,
          identityContinuity: qrAnalysis.isSuspicious ? 'MISMATCH' : 'MATCH',
          supportLevel: 'SUPPORTED',
          riskLevel: qrAnalysis.isSuspicious ? 'HIGH' : 'LOW',
          headline: qrAnalysis.isSuspicious ? 'Suspicious UPI Recipient' : 'UPI Payment Payload Verified',
          summary: `Payee ${qrAnalysis.parsedData.payeeName} (${qrAnalysis.parsedData.payeeVpa}) parsed from payment payload.`,
          mismatchFindings: qrAnalysis.isSuspicious ? [{
            findingId: 'upi_suspicious_vpa',
            claimed: qrAnalysis.claimedIdentity,
            observed: qrAnalysis.parsedData.payeeVpa,
            whyItMatters: 'VPA handles indicate non-standard recipient syntax.'
          }] : [],
          relationships: [],
          evidenceItems,
          limitations: ['UPI recipient parsed from static QR payload; banking rail settlement not verified.']
        };
      }
    }

    // ────────────────────────────────────────────────────────────────────────
    // Web URL Identity Analysis
    // ────────────────────────────────────────────────────────────────────────
    let hostname;
    try {
      const parsed = new URL(cleanTarget);
      hostname = parsed.hostname;
    } catch {
      return this.getUnavailableState('Invalid target URL structure');
    }

    let activeDnsResult = dnsResult;

    // In Deep Investigation, if DNS records not yet provided, resolve them
    if (!quickOnly && !activeDnsResult) {
      if (signal?.aborted) {
        return this.getUnavailableState('Execution aborted by signal');
      }
      try {
        activeDnsResult = await DNSReconInvestigator.resolve(hostname, { signal });
      } catch (err) {
        activeDnsResult = { error: err.message, ipAddresses: [], dnsRecords: [] };
      }
    }

    // Run canonical IdentityAnalyzer
    const analysis = IdentityAnalyzer.analyze({
      targetUrl: cleanTarget,
      targetType,
      passiveObservation,
      pageIntent,
      dnsResult: activeDnsResult,
      tlsMetadata,
      redirectChain,
      networkEvents,
      forms,
      quickOnly
    });

    return {
      status: 'COMPLETED',
      serviceId: this.id,
      hostname: analysis.observedDomainIdentity.hostname,
      registrableDomain: analysis.observedDomainIdentity.registrableDomain,
      publicSuffix: analysis.observedDomainIdentity.publicSuffix,
      claimedEntity: analysis.claimedIdentity.organizationName || analysis.claimedIdentity.brandName,
      observedEntity: analysis.observedDomainIdentity.registrableDomain,
      identityContinuity: analysis.continuityStatus,
      supportLevel: analysis.supportLevel,
      riskLevel: analysis.riskLevel,
      headline: analysis.headline,
      summary: analysis.summary,
      mismatchFindings: analysis.mismatchFindings,
      relationships: analysis.relationships,
      observedDomainIdentity: analysis.observedDomainIdentity,
      claimedIdentity: analysis.claimedIdentity,
      infrastructureIdentity: analysis.infrastructureIdentity,
      contradictions: analysis.contradictions,
      limitations: analysis.limitations,
      evidenceItems: analysis.evidenceItems
    };
  }

  getUnavailableState(reason) {
    return {
      status: 'UNAVAILABLE',
      serviceId: this.id,
      reason: reason || 'Identity intelligence unavailable',
      identityContinuity: 'UNKNOWN',
      supportLevel: 'INSUFFICIENT_INFORMATION',
      riskLevel: 'UNKNOWN',
      headline: 'Identity Analysis Unavailable',
      summary: reason || 'Identity intelligence could not be executed.',
      mismatchFindings: [],
      relationships: [],
      evidenceItems: [],
      limitations: ['Identity verification could not be completed.']
    };
  }
}
