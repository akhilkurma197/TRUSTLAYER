/**
 * Trust Layer — Identity Drift Analyzer
 * Compares historical identity baselines against current observations to detect
 * impersonation appearance, homoglyphs, continuity downgrades, and certificate changes
 * while distinguishing routine renewals from security-relevant anomalies.
 */

import { DRIFT_CATEGORY, DRIFT_SEVERITY, createDriftFinding } from './memory_contracts.js';

export class IdentityDriftAnalyzer {
  /**
   * Compares historical identity snapshot against current identity observation.
   *
   * @param {object} historicalIdentity Normalized snapshot of historical identity.
   * @param {object} currentIdentity Normalized current identity observation.
   * @returns {Array<object>} Array of structured DriftFinding objects.
   */
  static analyzeDrift(historicalIdentity, currentIdentity) {
    const findings = [];
    if (!historicalIdentity || !currentIdentity) {
      return findings;
    }

    const prev = historicalIdentity;
    const curr = currentIdentity;

    // ──────────────────────────────────────────────────────────────────────────
    // 1. Brand Impersonation Appearance
    // ──────────────────────────────────────────────────────────────────────────
    const hasImpersonationNow = Boolean(
      curr.impersonationType ||
      curr.targetedBrand ||
      (curr.supportLevel === 'CONTRADICTED' && (curr.claimedBrand || curr.targetedBrand))
    );
    const hadImpersonationBefore = Boolean(
      prev.impersonationType ||
      prev.targetedBrand ||
      (prev.supportLevel === 'CONTRADICTED' && (prev.claimedBrand || prev.targetedBrand))
    );

    if (!hadImpersonationBefore && hasImpersonationNow) {
      const impType = curr.impersonationType || 'LOOKALIKE_BRAND';
      findings.push(createDriftFinding({
        category: DRIFT_CATEGORY.IDENTITY_DRIFT,
        subtype: 'BRAND_IMPERSONATION_APPEARED',
        severity: DRIFT_SEVERITY.CRITICAL,
        previousValue: 'CLEAN_DOMAIN',
        currentValue: impType,
        whatChanged: `Website domain now exhibits ${impType} targeting ${curr.claimedBrand || curr.targetedBrand || 'authoritative brand'}.`,
        whyItMatters: 'A previously clean domain has introduced deceptive brand markers or misleading subdomain structures.',
        supportingEvidence: [`Current hostname: ${curr.hostname || curr.officialDomain || 'observed'}`, `Impersonation: ${impType}`],
        confidence: 'STRONGLY_SUPPORTED',
        epistemicTier: 'DIRECTLY_OBSERVED',
        assessmentImpact: 'ELEVATE_RISK_CRITICAL'
      }));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 2. Homoglyph or Punycode Deception Appearance
    // ──────────────────────────────────────────────────────────────────────────
    const hasPunyNow = Boolean(curr.isPunycode);
    const hadPunyBefore = Boolean(prev.isPunycode);
    if (!hadPunyBefore && hasPunyNow) {
      findings.push(createDriftFinding({
        category: DRIFT_CATEGORY.IDENTITY_DRIFT,
        subtype: 'PUNYCODE_INTRODUCED',
        severity: DRIFT_SEVERITY.CRITICAL,
        previousValue: 'STANDARD_ASCII',
        currentValue: 'PUNYCODE_LABEL',
        whatChanged: 'Hostname now incorporates Punycode IDN labels.',
        whyItMatters: 'Attackers introduce Punycode labels to visually spoof established organizations.',
        supportingEvidence: [`Hostname: ${curr.hostname || curr.decodedPunycode || 'punycode'}`],
        confidence: 'STRONGLY_SUPPORTED',
        epistemicTier: 'DIRECTLY_OBSERVED',
        assessmentImpact: 'ELEVATE_RISK_CRITICAL'
      }));
    }

    const hasHomoNow = Boolean(curr.hasHomoglyphs || curr.homoglyphsDetected || (Array.isArray(curr.homoglyphDetails) && curr.homoglyphDetails.length > 0));
    const hadHomoBefore = Boolean(prev.hasHomoglyphs || prev.homoglyphsDetected || (Array.isArray(prev.homoglyphDetails) && prev.homoglyphDetails.length > 0));
    if (!hadHomoBefore && hasHomoNow) {
      findings.push(createDriftFinding({
        category: DRIFT_CATEGORY.IDENTITY_DRIFT,
        subtype: 'HOMOGLYPH_INTRODUCED',
        severity: DRIFT_SEVERITY.CRITICAL,
        previousValue: 'STANDARD_ASCII',
        currentValue: 'CONFUSABLE_HOMOGLYPHS',
        whatChanged: 'Hostname now incorporates Unicode confusable homoglyph characters.',
        whyItMatters: 'Attackers introduce confusable characters to visually spoof established brand domains.',
        supportingEvidence: [`Hostname: ${curr.hostname || 'homoglyph'}`],
        confidence: 'STRONGLY_SUPPORTED',
        epistemicTier: 'DIRECTLY_OBSERVED',
        assessmentImpact: 'ELEVATE_RISK_CRITICAL'
      }));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 3. Identity Continuity State Downgrade (e.g. MATCH -> MISMATCH)
    // ──────────────────────────────────────────────────────────────────────────
    const prevContinuity = prev.identityContinuity || prev.identityStatus || (prev.supportLevel === 'AFFIRMED' ? 'MATCH' : null);
    const currContinuity = curr.identityContinuity || curr.identityStatus || (curr.supportLevel === 'CONTRADICTED' ? 'MISMATCH' : null);

    if (prevContinuity === 'MATCH' && currContinuity === 'MISMATCH') {
      findings.push(createDriftFinding({
        category: DRIFT_CATEGORY.IDENTITY_DRIFT,
        subtype: 'IDENTITY_CONTINUITY_DOWNGRADED',
        severity: DRIFT_SEVERITY.CRITICAL,
        previousValue: 'MATCH',
        currentValue: 'MISMATCH',
        whatChanged: 'Identity continuity state downgraded from MATCH to MISMATCH.',
        whyItMatters: 'The domain previously matched its claimed organizational entity; current observation reveals domain or ownership discontinuity.',
        supportingEvidence: [`Previous continuity: MATCH`, `Current continuity: MISMATCH`],
        confidence: 'STRONGLY_SUPPORTED',
        epistemicTier: 'INFERRED',
        assessmentImpact: 'ELEVATE_RISK_CRITICAL'
      }));
    } else if (prevContinuity && currContinuity && prevContinuity !== currContinuity && currContinuity !== 'UNKNOWN') {
      findings.push(createDriftFinding({
        category: DRIFT_CATEGORY.IDENTITY_DRIFT,
        subtype: 'IDENTITY_CONTINUITY_CHANGED',
        severity: currContinuity === 'MISMATCH' ? DRIFT_SEVERITY.HIGH : DRIFT_SEVERITY.MEDIUM,
        previousValue: prevContinuity || 'UNVERIFIED',
        currentValue: currContinuity,
        whatChanged: `Identity continuity shifted from ${prevContinuity || 'UNVERIFIED'} to ${currContinuity}.`,
        whyItMatters: 'Shifts in identity continuity reflect changes in domain ownership alignment or brand assertions.',
        supportingEvidence: [`Previous: ${prevContinuity}`, `Current: ${currContinuity}`],
        confidence: 'SUPPORTED',
        epistemicTier: 'INFERRED',
        assessmentImpact: currContinuity === 'MISMATCH' ? 'ELEVATE_RISK_HIGH' : 'INFORMATIONAL'
      }));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 4. Claimed Brand Identity Change
    // ──────────────────────────────────────────────────────────────────────────
    if (prev.claimedBrand !== curr.claimedBrand) {
      if (curr.claimedBrand && !prev.claimedBrand) {
        findings.push(createDriftFinding({
          category: DRIFT_CATEGORY.IDENTITY_DRIFT,
          subtype: 'NEW_BRAND_CLAIM_INTRODUCED',
          severity: DRIFT_SEVERITY.MEDIUM,
          previousValue: 'NONE',
          currentValue: curr.claimedBrand,
          whatChanged: `Page newly asserts affiliation with brand: '${curr.claimedBrand}'.`,
          whyItMatters: 'Newly added brand assertions should be examined for ownership authenticity.',
          supportingEvidence: [`Claimed brand: ${curr.claimedBrand}`],
          confidence: 'SUPPORTED',
          epistemicTier: 'INFERRED',
          assessmentImpact: 'FLAG_FOR_REVIEW'
        }));
      } else if (prev.claimedBrand && curr.claimedBrand) {
        findings.push(createDriftFinding({
          category: DRIFT_CATEGORY.IDENTITY_DRIFT,
          subtype: 'CLAIMED_BRAND_CHANGED',
          severity: DRIFT_SEVERITY.HIGH,
          previousValue: prev.claimedBrand,
          currentValue: curr.claimedBrand,
          whatChanged: `Claimed brand changed from '${prev.claimedBrand}' to '${curr.claimedBrand}'.`,
          whyItMatters: 'Sudden change in claimed brand indicates potential website rebranding or site repurposing.',
          supportingEvidence: [`Previous: ${prev.claimedBrand}`, `Current: ${curr.claimedBrand}`],
          confidence: 'SUPPORTED',
          epistemicTier: 'INFERRED',
          assessmentImpact: 'ELEVATE_RISK_HIGH'
        }));
      }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 5. TLS Certificate Drift (Distinguishing Renewal vs Hostname Mismatch)
    // ──────────────────────────────────────────────────────────────────────────
    const prevTls = prev.tls || prev.tlsMetadata;
    const currTls = curr.tls || curr.tlsMetadata;

    if (prevTls && currTls) {
      const prevMatches = prevTls.hostnameMatches !== false;
      const currMatches = currTls.hostnameMatches !== false;

      // Hostname match changed to false
      if (prevMatches && !currMatches) {
        findings.push(createDriftFinding({
          category: DRIFT_CATEGORY.INFRASTRUCTURE_DRIFT,
          subtype: 'TLS_HOSTNAME_MISMATCH_INTRODUCED',
          severity: DRIFT_SEVERITY.HIGH,
          previousValue: 'MATCHES_HOSTNAME',
          currentValue: 'MISMATCH_HOSTNAME',
          whatChanged: `Presented TLS certificate no longer matches hostname '${curr.hostname || currTls.commonName}'.`,
          whyItMatters: 'Certificate hostname mismatch can indicate domain misconfiguration, proxy interception, or domain spoofing.',
          supportingEvidence: [`Subject CN: ${currTls.subjectCN || currTls.commonName}`, `Hostname: ${curr.hostname}`],
          confidence: 'STRONGLY_SUPPORTED',
          epistemicTier: 'DIRECTLY_OBSERVED',
          assessmentImpact: 'ELEVATE_RISK_HIGH'
        }));
      }
      // Routine certificate renewal
      else {
        const prevCN = prevTls.subjectCN || prevTls.commonName;
        const currCN = currTls.subjectCN || currTls.commonName;
        const prevIssuer = prevTls.issuer;
        const currIssuer = currTls.issuer;
        const prevEnd = prevTls.validityEndTimestamp || prevTls.validYearEnd;
        const currEnd = currTls.validityEndTimestamp || currTls.validYearEnd;

        if (prevCN === currCN && prevIssuer === currIssuer && currEnd > prevEnd) {
          findings.push(createDriftFinding({
            category: DRIFT_CATEGORY.INFRASTRUCTURE_DRIFT,
            subtype: 'TLS_CERT_RENEWED',
            severity: DRIFT_SEVERITY.INFORMATIONAL,
            previousValue: `Expires: ${prevEnd}`,
            currentValue: `Expires: ${currEnd}`,
            whatChanged: 'TLS certificate renewed with same Subject CN and issuer.',
            whyItMatters: 'Routine certificate renewal observed; does NOT indicate compromise or threat.',
            supportingEvidence: [`Subject CN: ${currCN}`, `Issuer: ${currIssuer}`],
            confidence: 'STRONGLY_SUPPORTED',
            epistemicTier: 'DIRECTLY_OBSERVED',
            assessmentImpact: 'INFORMATIONAL'
          }));
        } else if (prevCN !== currCN && currCN) {
          findings.push(createDriftFinding({
            category: DRIFT_CATEGORY.INFRASTRUCTURE_DRIFT,
            subtype: 'CERTIFICATE_SUBJECT_CHANGED',
            severity: DRIFT_SEVERITY.MEDIUM,
            previousValue: prevCN || 'N/A',
            currentValue: currCN,
            whatChanged: `Certificate Subject CN changed from '${prevCN}' to '${currCN}'.`,
            whyItMatters: 'Change in certificate subject indicates TLS reissuance or hosting transition.',
            supportingEvidence: [`Previous CN: ${prevCN}`, `Current CN: ${currCN}`],
            confidence: 'SUPPORTED',
            epistemicTier: 'DIRECTLY_OBSERVED',
            assessmentImpact: 'FLAG_FOR_REVIEW'
          }));
        }
      }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // 6. DNS Nameservers Change (Non-alarming operational difference)
    // ──────────────────────────────────────────────────────────────────────────
    if (Array.isArray(prev.nameservers) && Array.isArray(curr.nameservers) && prev.nameservers.length > 0 && curr.nameservers.length > 0) {
      const prevNsStr = prev.nameservers.join(', ');
      const currNsStr = curr.nameservers.join(', ');
      if (prevNsStr !== currNsStr) {
        findings.push(createDriftFinding({
          category: DRIFT_CATEGORY.INFRASTRUCTURE_DRIFT,
          subtype: 'NAMESERVERS_CHANGED',
          severity: DRIFT_SEVERITY.LOW,
          previousValue: prevNsStr,
          currentValue: currNsStr,
          whatChanged: `Authoritative DNS nameservers changed from [${prevNsStr}] to [${currNsStr}].`,
          whyItMatters: 'DNS nameserver changes reflect hosting migrations or CDN reconfigurations; does NOT prove compromise.',
          supportingEvidence: [`Current nameservers: ${currNsStr}`],
          confidence: 'STRONGLY_SUPPORTED',
          epistemicTier: 'DIRECTLY_OBSERVED',
          assessmentImpact: 'INFORMATIONAL'
        }));
      }
    }

    return findings;
  }
}
