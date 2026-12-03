/**
 * Trust Layer — Unified Drift Intelligence Engine
 * Integrates Identity Drift, Behavioural Drift, and Intent-vs-Action Analysis
 * into a canonical, evidence-backed drift assessment.
 */

import {
  DRIFT_STATUS,
  INTENT_ACTION_STATUS,
  createCanonicalDriftAssessment
} from './memory_contracts.js';
import { IdentityDriftAnalyzer } from './identity_drift_analyzer.js';
import { BehaviourDriftAnalyzer } from './behaviour_drift_analyzer.js';
import { IntentActionAnalyzer } from './intent_action_analyzer.js';

export class DriftEngine {
  /**
   * Compares current observation against historical baseline to produce a canonical drift assessment.
   *
   * @param {object} params
   * @param {string} params.registrableDomain
   * @param {string} params.hostname
   * @param {string} [params.ownerScope]
   * @param {object} [params.historicalBaseline] MemoryRecord or normalized snapshot of baseline
   * @param {object} params.currentObservation Normalized current snapshot
   * @param {string} [params.profile] 'QUICK_PROTECTION' | 'DEEP_INVESTIGATION'
   * @returns {object} Canonical DriftAssessment
   */
  static evaluateDrift({
    registrableDomain,
    hostname,
    ownerScope = 'local:default',
    historicalBaseline = null,
    currentObservation,
    profile = 'DEEP_INVESTIGATION'
  } = {}) {
    const limitations = [
      'Historical observations reflect discrete checkpoints, not continuous monitoring.',
      'A detected change indicates behavioural or structural difference; it does NOT automatically prove compromise.',
      'Absence of observed drift reduces suspicion but does NOT prove website safety.'
    ];

    // If no historical baseline exists, this is the first observation of the domain
    if (!historicalBaseline) {
      // Evaluate intra-case intent vs action
      const intentResult = IntentActionAnalyzer.analyze({
        currentObservation,
        historicalBaseline: null
      });

      return createCanonicalDriftAssessment({
        registrableDomain,
        hostname,
        ownerScope,
        comparisonStatus: DRIFT_STATUS.FIRST_OBSERVATION,
        baselineVersion: null,
        currentVersion: 1,
        baselineObservedAt: null,
        currentObservedAt: Date.now(),
        findings: intentResult.findings || [],
        intentActionStatus: intentResult.status || INTENT_ACTION_STATUS.INTENT_ACTION_CONSISTENT,
        hasCriticalDrift: intentResult.findings.some(f => f.severity === 'CRITICAL'),
        hasSuspiciousDrift: intentResult.findings.some(f => f.severity === 'HIGH'),
        summary: 'No earlier observation of this website exists in Trust Memory for this profile, so no historical comparison is possible yet.',
        limitations: [...limitations, ...intentResult.limitations]
      });
    }

    // Extract normalized snapshot from baseline if baseline is a full MemoryRecord
    const baselineSnapshot = historicalBaseline.normalizedSnapshot || historicalBaseline;
    const currentSnapshot = currentObservation.normalizedSnapshot || currentObservation;

    // Run Specialist Drift Analyzers
    const identityFindings = IdentityDriftAnalyzer.analyzeDrift(
      baselineSnapshot.identity,
      currentSnapshot.identity
    );

    const behaviourFindings = BehaviourDriftAnalyzer.analyzeDrift(
      baselineSnapshot,
      currentSnapshot
    );

    const intentActionReport = IntentActionAnalyzer.analyze({
      currentObservation: currentSnapshot,
      historicalBaseline: baselineSnapshot
    });

    // Combine all findings
    const allFindings = [
      ...identityFindings,
      ...behaviourFindings,
      ...intentActionReport.findings
    ];

    // Determine comparison status
    const hasAnyDrift = allFindings.length > 0;
    const comparisonStatus = hasAnyDrift ? DRIFT_STATUS.DRIFT_OBSERVED : DRIFT_STATUS.NO_DRIFT_DETECTED;

    const hasCritical = allFindings.some(f => f.severity === 'CRITICAL');
    const hasSuspicious = allFindings.some(f => f.severity === 'HIGH');

    // Synthesize headline summary
    let summary = 'Website characteristics, identity, and form destinations remain consistent with historical baseline.';
    if (hasCritical) {
      const critFinding = allFindings.find(f => f.severity === 'CRITICAL');
      summary = `Critical security drift detected: ${critFinding.whatChanged}`;
    } else if (hasSuspicious) {
      const suspFinding = allFindings.find(f => f.severity === 'HIGH');
      summary = `Suspicious behavioural drift observed: ${suspFinding.whatChanged}`;
    } else if (hasAnyDrift) {
      summary = `Observed ${allFindings.length} non-critical structural or operational change(s) compared to historical baseline.`;
    }

    return createCanonicalDriftAssessment({
      registrableDomain,
      hostname,
      ownerScope,
      comparisonStatus,
      baselineVersion: historicalBaseline.version || 1,
      currentVersion: (historicalBaseline.version || 1) + 1,
      baselineObservedAt: historicalBaseline.observedAt || null,
      currentObservedAt: Date.now(),
      findings: allFindings,
      intentActionStatus: intentActionReport.status,
      hasCriticalDrift: hasCritical,
      hasSuspiciousDrift: hasSuspicious,
      summary,
      limitations: [...limitations, ...(intentActionReport.limitations || [])]
    });
  }
}
