/**
 * Trust Layer — Explainable Assessment Aggregator
 * Synthesizes multi-service intelligence into calibrated, evidence-bound verdicts.
 * Enforces strict epistemic honesty: missing evidence is NEVER proof of safety.
 */

import {
  ASSESSMENT_STATE,
  EPISTEMIC_TIER,
  EXECUTION_PROFILE,
  createInvestigationAssessment
} from './contracts.js';

export class AssessmentAggregator {
  /**
   * Aggregate intelligence task outputs and evidence into a unified assessment.
   */
  static aggregate({
    profile = EXECUTION_PROFILE.QUICK_PROTECTION,
    taskResults = new Map(),
    evidencePool = null,
    targetUrl = '',
    budgetSnapshot = null,
    driftAssessment = null,
    integrityAssessment = null
  } = {}) {
    const reasons = [];
    const supportingEvidenceIds = [];
    const missingEvidence = [];
    const limitations = [];
    const contradictions = evidencePool ? evidencePool.getContradictions() : [];

    // Extract key intelligence service results
    const urlRes = taskResults.get('task_url')?.output || taskResults.get('url_intelligence')?.output;
    const identityRes = taskResults.get('task_identity')?.output || taskResults.get('identity_intelligence')?.output;
    const pageRes = taskResults.get('task_page')?.output || taskResults.get('page_understanding')?.output;
    const infoRes = taskResults.get('task_info')?.output || taskResults.get('information_intelligence')?.output;
    const commRes = taskResults.get('task_comm')?.output || taskResults.get('communication_intelligence')?.output;
    const intelRes = taskResults.get('task_intel')?.output || taskResults.get('investigation_intelligence')?.output;

    // Check for technical failures
    const allResults = Array.from(taskResults.values());
    const failedTasks = allResults.filter(r => r.status === 'FAILED');
    if (allResults.length > 0 && failedTasks.length === allResults.length) {
      return createInvestigationAssessment({
        state: ASSESSMENT_STATE.ANALYSIS_FAILED,
        riskLevel: 'UNKNOWN',
        confidence: 0.0,
        confidenceLevel: 'LOW',
        headline: 'Technical Analysis Failure',
        summary: 'All scheduled intelligence tasks failed to execute.',
        reasons: failedTasks.map(f => `${f.serviceId}: ${f.error}`),
        limitations: ['Technical execution failure prevented evidence collection.']
      });
    }

    // 1. Identify direct observations of critical fraud/phishing indicators
    const hasPhishingRule = urlRes?.ruleClassification === 'PHISHING' || urlRes?.urlAssessment?.decision === 'HIGH_RISK';
    const isModelPhish = urlRes?.modelPrediction === 'PHISHING' && !urlRes?.modelAbstained;
    const modelProb = Number.isFinite(urlRes?.probabilityPhishing) ? urlRes.probabilityPhishing : 0;
    const hasCrossDomainTrap = infoRes?.hasCrossDomainSensitiveForm === true;
    const hasCredentialPrompt = infoRes?.hasCredentialPrompt === true;
    const hasIdentityMismatch = identityRes?.identityContinuity === 'MISMATCH';
    const hasCriticalDrift = driftAssessment?.hasCriticalDrift === true;
    const hasSuspiciousDrift = driftAssessment?.hasSuspiciousDrift === true;
    const hasCriticalIntegrity = integrityAssessment?.hasCriticalDiscrepancy === true;
    const hasChoiceManipulation = integrityAssessment?.hasChoiceManipulation === true;

    // Collect evidence IDs from evidence pool
    if (evidencePool) {
      for (const item of evidencePool.toArray()) {
        supportingEvidenceIds.push(item.id);
      }
    }

    // 2. Identify missing evidence based on profile
    if (profile === EXECUTION_PROFILE.QUICK_PROTECTION) {
      missingEvidence.push('LIVE_RENDERED_DOM');
      missingEvidence.push('NETWORK_INTERACTION_TELEMETRY');
      missingEvidence.push('INDEPENDENT_ORGANIZATIONAL_REGISTRATION');
      limitations.push('Quick Protection evaluated lightweight signals; webpage was not fetched or rendered in an isolated sandbox.');
      limitations.push('Absence of URL risk indicators is not proof of safety.');
    } else {
      if (!pageRes || pageRes.status === 'UNAVAILABLE') {
        missingEvidence.push('RENDERED_PAGE_DOM');
        limitations.push('Rendered page DOM could not be collected.');
      }
      if (!commRes || commRes.status === 'UNAVAILABLE') {
        missingEvidence.push('NETWORK_TELEMETRY');
      }
    }

    // 3. Classify Assessment State & Risk Level
    let state = ASSESSMENT_STATE.INSUFFICIENT_INFORMATION;
    let riskLevel = 'UNKNOWN';
    let confidence = 0.5;
    let confidenceLevel = 'MEDIUM';
    let headline = 'Analysis Inconclusive';
    let summary = 'Sufficient evidence was not collected to establish a definitive assessment.';

    // High Risk: Corroborated phishing signals, verified cross-domain trap, critical drift on sensitive inputs, or critical integrity violation with credential prompt
    // The URL decision engine is the authority on what the address itself shows.
    if (hasCrossDomainTrap || urlRes?.decision === 'HIGH_RISK' || (hasPhishingRule && isModelPhish && modelProb >= 0.7) || (hasCriticalDrift && hasCredentialPrompt) || (hasCriticalIntegrity && hasCredentialPrompt)) {
      state = ASSESSMENT_STATE.HIGH_RISK;
      riskLevel = hasCrossDomainTrap || hasCriticalDrift || hasCriticalIntegrity ? 'CRITICAL' : 'HIGH';
      confidence = 0.88;
      confidenceLevel = 'HIGH';
      headline = hasCrossDomainTrap
        ? 'High Risk: Cross-Domain Credential Exfiltration Configured'
        : (hasCriticalIntegrity
          ? 'High Risk: Critical Integrity Discrepancy on Sensitive Inputs'
          : (hasCriticalDrift
            ? 'High Risk: Critical Behavioural Drift on Sensitive Inputs'
            : 'High Risk: Phishing Infrastructure Detected'));
      summary = hasCrossDomainTrap
        ? 'The destination page solicits sensitive credentials and directs submission to an external unauthenticated domain.'
        : (hasCriticalIntegrity
          ? `Website integrity violation: ${integrityAssessment.summary}`
          : (hasCriticalDrift
            ? `Critical drift detected: ${driftAssessment.summary}`
            : (hasPhishingRule && isModelPhish ? 'Corroborated phishing signals in the URL: rule findings and the URL model agree.' : 'The URL itself shows strong deception indicators.')));

      if (hasCrossDomainTrap) reasons.push('Observed sensitive form inputs configured to target cross-origin endpoint.');
      if (hasPhishingRule) reasons.push(`Triggered anti-phishing rules: ${(urlRes?.rulesTriggered || []).map(r => r.name).join(', ')}`);
      if (isModelPhish) reasons.push('The URL model predicts phishing from the domain name.');
      if (hasCriticalDrift) reasons.push(`Critical behavioural drift: ${driftAssessment.summary}`);
      if (hasCriticalIntegrity) reasons.push(`Website integrity discrepancy: ${integrityAssessment.summary}`);
    }
    // Caution: Suspicious uncorroborated indicators, identity discrepancy, historical drift, or choice manipulation
    else if (isModelPhish || hasPhishingRule || urlRes?.ruleClassification === 'UNDER_REVIEW' || hasIdentityMismatch || hasCriticalDrift || hasSuspiciousDrift || hasCriticalIntegrity || hasChoiceManipulation || (hasCredentialPrompt && urlRes?.classification !== 'SAFE-looking')) {
      state = ASSESSMENT_STATE.CAUTION;
      riskLevel = hasCriticalDrift || hasCriticalIntegrity || isModelPhish || hasPhishingRule ? 'HIGH' : 'MODERATE';
      confidence = 0.65;
      confidenceLevel = 'MEDIUM';
      headline = hasCriticalIntegrity
        ? 'Caution: Website Integrity Discrepancy Detected'
        : (hasChoiceManipulation
          ? 'Caution: Deceptive Choice Architecture Observed'
          : (hasCriticalDrift
            ? 'Caution: Critical Behavioural Drift Detected'
            : (hasSuspiciousDrift ? 'Caution: Behavioural or Identity Drift Observed' : 'Caution: Suspicious Signals Detected')));
      summary = (hasCriticalIntegrity || hasChoiceManipulation)
        ? `Website integrity finding: ${integrityAssessment.summary}`
        : ((hasCriticalDrift || hasSuspiciousDrift)
          ? `Behavioural drift observed: ${driftAssessment.summary}`
          : 'Anomalous or suspicious indicators were observed; full malicious intent is not confirmed.');

      if (isModelPhish) reasons.push('The URL model predicts phishing from the host name.');
      if (hasPhishingRule || urlRes?.ruleClassification === 'UNDER_REVIEW') reasons.push(`URL rules flagged: ${(urlRes?.rulesTriggered || []).map(r => r.name).join(', ') || 'warning signs'}.`);
      if (hasIdentityMismatch) reasons.push('Claimed entity does not match observed recipient or domain ownership.');
      if (hasCredentialPrompt) reasons.push('Page solicits credentials on an unverified domain.');
      if (hasCriticalDrift || hasSuspiciousDrift) reasons.push(`Historical drift: ${driftAssessment.summary}`);
      if (hasCriticalIntegrity || hasChoiceManipulation) reasons.push(`Website integrity finding: ${integrityAssessment.summary}`);
    }
    // Low Concern: Clean indicators in completed checks (explicitly NOT proven safety, and no adverse drift or integrity violations)
    else if (urlRes?.classification === 'SAFE-looking' && !hasCredentialPrompt && !hasIdentityMismatch && !hasCriticalDrift && !hasSuspiciousDrift && !hasCriticalIntegrity && !hasChoiceManipulation) {
      state = ASSESSMENT_STATE.LOW_CONCERN;
      riskLevel = 'LOW';
      confidence = profile === EXECUTION_PROFILE.DEEP_INVESTIGATION ? 0.78 : 0.60;
      confidenceLevel = profile === EXECUTION_PROFILE.DEEP_INVESTIGATION ? 'MEDIUM' : 'LOW';
      headline = 'Low Concern: No Strong Threat Signals Detected';
      summary = 'Available checks found no known phishing indicators or structural traps. This is not a guarantee that the destination is harmless.';
      reasons.push('The URL model and rules found no major indicators in the address.');
      reasons.push('No credential harvesting traps detected in inspected metadata.');
    }
    // Default: Insufficient Information
    else {
      state = ASSESSMENT_STATE.INSUFFICIENT_INFORMATION;
      riskLevel = 'UNKNOWN';
      confidence = 0.3;
      confidenceLevel = 'LOW';
      headline = 'Insufficient Evidence for Assessment';
      summary = 'Inconclusive signals; additional telemetry is required before a verdict can be formed.';
      reasons.push('Available signals are inconclusive.');
    }

    // 4. Adjust confidence based on contradictions and coverage
    if (contradictions.length > 0) {
      confidence = Math.max(0.2, confidence - 0.25);
      confidenceLevel = 'LOW';
      reasons.push(`Contradictions detected between evidence sources (${contradictions.length} conflict(s)).`);
    }

    if (budgetSnapshot?.isExhausted) {
      limitations.push(`Investigation budget exhausted: ${budgetSnapshot.exhaustionReason}`);
    }

    return createInvestigationAssessment({
      state,
      riskLevel,
      confidence,
      confidenceLevel,
      headline,
      summary,
      reasons,
      supportingEvidenceIds,
      missingEvidence,
      contradictions,
      limitations,
      coverage: {
        profile,
        servicesEvaluated: Array.from(taskResults.keys()),
        contradictionsCount: contradictions.length,
        budgetExhausted: budgetSnapshot?.isExhausted === true
      },
      driftAssessment: driftAssessment || null,
      integrityAssessment: integrityAssessment || null,
      urlAssessment: urlRes?.urlAssessment || null
    });
  }
}
