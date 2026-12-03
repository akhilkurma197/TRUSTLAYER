/**
 * Trust Layer — Communication Intelligence Service
 * Analyzes network transport, redirect chains, egress blocks, and protocol safety.
 */

import { RedirectTracer } from '../../investigators/redirect_tracer.js';
import { EXECUTION_PROFILE, SERVICE_COST, EPISTEMIC_TIER } from '../contracts.js';
import { EVIDENCE_PROVENANCE } from '../../case_schema.js';

export class CommunicationIntelligenceService {
  constructor() {
    this.id = 'communication_intelligence';
    this.name = 'Communication Intelligence';
    this.description = 'Inspection of redirect chains, network events, and client egress policy blockades.';
    this.requiredInputs = ['targetUrl'];
    this.consumedEvidence = ['network', 'redirect'];
    this.producedEvidence = ['network', 'policy'];
    this.executionCost = SERVICE_COST.LOW;
    this.applicableProfiles = [EXECUTION_PROFILE.QUICK_PROTECTION, EXECUTION_PROFILE.DEEP_INVESTIGATION];
    this.supportedConfidenceSemantics = ['LOW', 'MEDIUM', 'HIGH'];
    this.epistemicTier = EPISTEMIC_TIER.DIRECTLY_OBSERVED;
  }

  async execute({ targetUrl, redirectChain = null, networkEvents = [], blockedRequests = [], runRedirectProbe = false, signal = null } = {}) {
    const evidenceItems = [];

    // Optional redirect probe (Mode B / Deep Investigation only)
    let effectiveRedirects = Array.isArray(redirectChain) ? redirectChain : [];
    // Mode B probe result as returned by RedirectTracer (null when the probe did not run).
    let redirectAssessment = null;
    if (runRedirectProbe && effectiveRedirects.length === 0 && targetUrl) {
      try {
        // RedirectTracer.trace is static; its result carries `redirectChain` (not `chain`).
        redirectAssessment = await RedirectTracer.trace(targetUrl, { maxHops: 5, timeoutMs: 3000, signal });
        effectiveRedirects = Array.isArray(redirectAssessment?.redirectChain) ? redirectAssessment.redirectChain : [];
      } catch {
        // Recorded as a failed probe rather than silently treated as "no redirects".
        redirectAssessment = { status: 'FAILED', redirectChain: [], error: 'The redirect probe could not be completed.' };
        effectiveRedirects = [];
      }
    }

    const siteKey = value => { try { return new URL(value).hostname.split('.').slice(-2).join('.'); } catch { return null; } };
    const hasCrossDomainRedirect = effectiveRedirects.some(r => r.relationship === 'CROSS_ORIGIN' ||
      (r?.fromUrl && r?.toUrl && siteKey(r.fromUrl) && siteKey(r.toUrl) && siteKey(r.fromUrl) !== siteKey(r.toUrl)));
    const blockedCount = Array.isArray(blockedRequests) ? blockedRequests.length : 0;

    if (effectiveRedirects.length > 1) {
      evidenceItems.push({
        type: EVIDENCE_PROVENANCE.OBSERVED,
        category: 'network',
        title: 'HTTP Redirect Chain Observed',
        detail: `Encountered ${effectiveRedirects.length} hop(s). Cross-domain: ${hasCrossDomainRedirect}`,
        data: { redirectChain: effectiveRedirects }
      });
    }

    if (blockedCount > 0) {
      evidenceItems.push({
        type: EVIDENCE_PROVENANCE.OBSERVED,
        category: 'network',
        title: 'Egress Policy Blocked Requests',
        detail: `Client egress proxy successfully aborted ${blockedCount} unauthorized outbound request(s).`,
        data: { blockedRequests }
      });
    }

    return {
      status: 'COMPLETED',
      redirectCount: effectiveRedirects.length,
      redirectAssessment,
      hasCrossDomainRedirect,
      blockedRequestsCount: blockedCount,
      networkEventsObserved: Array.isArray(networkEvents) ? networkEvents.length : 0,
      evidenceItems,
      limitations: [
        'Network telemetry observes client-side transport; remote backend data handling is unobservable.',
        'Zero request/response body retention enforced.'
      ]
    };
  }

  getUnavailableState(reason) {
    return {
      status: 'UNAVAILABLE',
      reason: reason || 'Communication intelligence unavailable',
      redirectCount: 0,
      blockedRequestsCount: 0,
      evidenceItems: [],
      limitations: ['Network traffic could not be inspected.']
    };
  }
}
