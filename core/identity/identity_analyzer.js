/**
 * Trust Layer — Advanced Identity & Website Trust Analyzer
 * Performs comprehensive claimed-vs-observed identity comparison,
 * domain anatomy dissection, homoglyph/typosquat detection,
 * infrastructure consistency analysis, and relationship classification.
 */

import { parseDomainAnatomy } from './public_suffix.js';
import { analyzeHomoglyphs, lexicalSimilarity } from './homoglyphs.js';
import { BrandRegistry, AUTHORITATIVE_BRANDS } from './brand_registry.js';
import {
  IDENTITY_SUPPORT_LEVEL,
  IDENTITY_RELATIONSHIP_TYPE,
  CLAIMED_VS_OBSERVED_STATUS,
  IDENTITY_FINDING_SEVERITY,
  createClaimedIdentity,
  createObservedDomainIdentity,
  createInfrastructureIdentity,
  createIdentityRelationship,
  createIdentityMismatchFinding,
  createCanonicalIdentityAssessment
} from './identity_contracts.js';
import { EVIDENCE_PROVENANCE } from '../case_schema.js';
import { EPISTEMIC_TIER } from '../orchestrator/contracts.js';

export class IdentityAnalyzer {
  /**
   * Main analysis execution.
   */
  static analyze({
    targetUrl,
    targetType = 'URL',
    passiveObservation = null,
    pageIntent = null,
    dnsResult = null,
    tlsMetadata = null,
    redirectChain = [],
    networkEvents = [],
    forms = [],
    quickOnly = false
  } = {}) {
    if (!targetUrl || typeof targetUrl !== 'string') {
      return createCanonicalIdentityAssessment({
        headline: 'Target URL Missing',
        summary: 'Cannot perform identity analysis without a target URL.',
        supportLevel: IDENTITY_SUPPORT_LEVEL.INSUFFICIENT_INFORMATION,
        riskLevel: 'UNKNOWN'
      });
    }

    const cleanTarget = targetUrl.trim();
    const evidenceItems = [];
    const limitations = [];
    const contradictions = [];

    // ──────────────────────────────────────────────────────────────────────────
    // Step 1: Observed Domain Anatomy & Impersonation Dissection
    // ──────────────────────────────────────────────────────────────────────────
    const anatomy = parseDomainAnatomy(cleanTarget);
    const homoglyphRes = analyzeHomoglyphs(anatomy.hostname);
    const impersonation = BrandRegistry.analyzeDomainImpersonation({
      hostname: anatomy.hostname,
      registrableDomain: anatomy.registrableDomain,
      subdomains: anatomy.subdomains
    });

    const observedDomainIdentity = createObservedDomainIdentity({
      hostname: anatomy.hostname,
      registrableDomain: anatomy.registrableDomain,
      publicSuffix: anatomy.publicSuffix,
      subdomains: anatomy.subdomains,
      subdomainHierarchy: anatomy.subdomains.length ? anatomy.subdomains.join('.') : '',
      isPunycode: homoglyphRes.isPunycode,
      unicodeHostname: homoglyphRes.unicodeHostname,
      hasHomoglyphs: homoglyphRes.hasHomoglyphs,
      confusables: homoglyphRes.confusables,
      misleadingSubdomains: impersonation?.impersonationType === 'MISLEADING_SUBDOMAIN',
      brandPlacementMismatch: impersonation?.impersonationType === 'EMBEDDED_BRAND_DOMAIN' || impersonation?.impersonationType === 'MISLEADING_SUBDOMAIN',
      impersonationDetails: impersonation
    });

    evidenceItems.push({
      type: EVIDENCE_PROVENANCE.DERIVED,
      category: 'url',
      title: `Domain Anatomy: ${anatomy.registrableDomain || anatomy.hostname}`,
      detail: `Registrable domain: '${anatomy.registrableDomain || 'N/A'}' on suffix '${anatomy.publicSuffix || 'N/A'}' with subdomains: [${anatomy.subdomains.join(', ')}]`,
      epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
      data: observedDomainIdentity
    });

    // ──────────────────────────────────────────────────────────────────────────
    // Step 2: Claimed Identity Extraction
    // ──────────────────────────────────────────────────────────────────────────
    let claimedBrandName = null;
    let claimedPurpose = null;
    let claimedOfficialDomain = null;
    let claimedOrg = null;
    const identityClaims = [];

    // Extract from passive observation if present
    if (passiveObservation && typeof passiveObservation === 'object') {
      const title = passiveObservation.pageTitle || passiveObservation.label || '';
      if (typeof title === 'string' && title.trim()) {
        identityClaims.push({ source: 'pageTitle', claimText: title.slice(0, 150) });

        // Search for known brand keywords in page title or label
        for (const brand of AUTHORITATIVE_BRANDS) {
          for (const kw of brand.keywords) {
            const regex = new RegExp(`\\b${kw}\\b`, 'i');
            if (regex.test(title)) {
              claimedBrandName = brand.name;
              claimedOfficialDomain = brand.officialDomains[0];
              claimedOrg = brand.name;
              break;
            }
          }
          if (claimedBrandName) break;
        }
      }

      if (passiveObservation.context && typeof passiveObservation.context === 'string') {
        claimedPurpose = passiveObservation.context.slice(0, 100);
      }
    }

    // Extract from page intent if present
    if (pageIntent && typeof pageIntent === 'object') {
      if (pageIntent.pagePurpose?.primary) {
        claimedPurpose = pageIntent.pagePurpose.primary;
      }
      if (pageIntent.claimedEntity) {
        claimedOrg = pageIntent.claimedEntity;
      }
    }

    // Explicit disclaimer that displayed text / logo claims do NOT constitute proof of ownership
    limitations.push('Displayed logos, page titles, and textual claims reflect website assertions, not authenticated corporate ownership.');

    const claimedIdentity = createClaimedIdentity({
      brandName: claimedBrandName,
      claimedPurpose,
      officialDomain: claimedOfficialDomain,
      organizationName: claimedOrg,
      identityClaims,
      confidence: claimedBrandName ? IDENTITY_SUPPORT_LEVEL.SUPPORTED : IDENTITY_SUPPORT_LEVEL.INSUFFICIENT_INFORMATION
    });

    if (claimedBrandName) {
      evidenceItems.push({
        type: EVIDENCE_PROVENANCE.INFERRED,
        category: 'entity',
        title: `Claimed Brand Identity: ${claimedBrandName}`,
        detail: `The website asserts affiliation with '${claimedBrandName}' in page headers or visible metadata.`,
        epistemicTier: EPISTEMIC_TIER.INFERRED,
        data: claimedIdentity
      });
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Step 3: Infrastructure Identity & TLS Consistency
    // ──────────────────────────────────────────────────────────────────────────
    let dnsStatus = 'NOT_OBSERVED';
    let ipAddresses = [];
    let nameservers = [];
    let dnsRecords = [];
    let asn = null;
    let tlsCertificate = null;
    const missingSignals = [];

    if (quickOnly) {
      dnsStatus = 'SKIPPED_FOR_SPEED';
      missingSignals.push('DNS resource records (skipped in Quick Protection)');
      missingSignals.push('TLS certificate chain and SAN verification (skipped in Quick Protection)');
      missingSignals.push('BGP ASN network ownership (skipped in Quick Protection)');
      limitations.push('Infrastructure inspection skipped to maintain sub-50ms Quick Protection budget.');
    } else {
      // Deep investigation: incorporate DNS results
      if (dnsResult && typeof dnsResult === 'object') {
        dnsStatus = dnsResult.status || (dnsResult.ipAddresses?.length ? 'SUCCESS' : 'NO_RECORDS');
        ipAddresses = dnsResult.ipAddresses || [];
        nameservers = dnsResult.nameservers || [];
        dnsRecords = dnsResult.dnsRecords || [];
        asn = dnsResult.asn || null;

        evidenceItems.push({
          type: EVIDENCE_PROVENANCE.EXTERNAL,
          category: 'host',
          title: `DNS Infrastructure Resolution for ${anatomy.hostname}`,
          detail: `Resolved IPs: [${ipAddresses.join(', ') || 'None'}], Nameservers: [${nameservers.join(', ') || 'Default'}]`,
          epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
          data: { dnsStatus, ipAddresses, nameservers, asn }
        });
      } else {
        missingSignals.push('DNS resolution not executed or unavailable');
      }

      // Incorporate TLS metadata
      if (tlsMetadata && typeof tlsMetadata === 'object') {
        const cn = tlsMetadata.subjectCN || tlsMetadata.commonName || null;
        const sans = Array.isArray(tlsMetadata.subjectAltNames) ? tlsMetadata.subjectAltNames : [];
        const isSelfSigned = Boolean(tlsMetadata.isSelfSigned);
        const isExpired = Boolean(tlsMetadata.isExpired);

        // Hostname matching according to RFC 6125 (SAN matching with wildcard support)
        let hostnameMatch = false;
        if (cn || sans.length > 0) {
          const namesToCheck = [cn, ...sans].filter(Boolean);
          hostnameMatch = namesToCheck.some(pattern => {
            const cleanPattern = pattern.toLowerCase().trim();
            if (cleanPattern === anatomy.hostname) return true;
            if (cleanPattern.startsWith('*.')) {
              const wildcardDomain = cleanPattern.slice(2);
              const hostParts = anatomy.hostname.split('.');
              if (hostParts.length >= 2) {
                const parentDomain = hostParts.slice(1).join('.');
                return parentDomain === wildcardDomain;
              }
            }
            return false;
          });
        }

        tlsCertificate = {
          subjectCN: cn,
          subjectAltNames: sans,
          issuer: tlsMetadata.issuer || 'Standard CA',
          validFrom: tlsMetadata.validFrom || null,
          validTo: tlsMetadata.validTo || null,
          isExpired,
          isSelfSigned,
          hostnameMatch,
          hostnameMatches: hostnameMatch
        };

        evidenceItems.push({
          type: EVIDENCE_PROVENANCE.OBSERVED,
          category: 'host',
          title: `TLS Certificate: ${cn || 'Anonymous'} (${hostnameMatch ? 'Hostname Matched' : 'Hostname MISMATCH'})`,
          detail: `Certificate CN='${cn || 'N/A'}', SANs=[${sans.slice(0, 5).join(', ')}], Match=${hostnameMatch}`,
          epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
          data: tlsCertificate
        });

        limitations.push('TLS certificate proves transport encryption to host, not identity legitimacy or organizational trustworthiness.');
      } else {
        missingSignals.push('TLS certificate chain data unavailable');
      }
    }

    const infrastructureIdentity = createInfrastructureIdentity({
      dnsStatus,
      ipAddresses,
      nameservers,
      dnsRecords,
      asn,
      tlsCertificate,
      missingSignals
    });

    // ──────────────────────────────────────────────────────────────────────────
    // Step 4: External Identity Relationships
    // ──────────────────────────────────────────────────────────────────────────
    const relationships = [];
    const sourceDomain = anatomy.registrableDomain || anatomy.hostname;

    // Check form destinations
    const allForms = [
      ...(Array.isArray(forms) ? forms : []),
      ...(passiveObservation?.form ? [passiveObservation.form] : [])
    ];

    for (const form of allForms) {
      if (!form) continue;
      const actionRaw = form.actionOrigin || form.action || form.actionUrl || (typeof form === 'string' ? form : null);
      if (actionRaw) {
        let destHost;
        try {
          destHost = new URL(actionRaw, cleanTarget).hostname.toLowerCase();
        } catch {
          destHost = null;
        }

        if (destHost) {
          const destAnatomy = parseDomainAnatomy(destHost);
          const destReg = destAnatomy.registrableDomain || destHost;

          if (destReg === sourceDomain) {
            relationships.push(createIdentityRelationship({
              sourceDomain,
              targetDomain: destHost,
              relationshipType: IDENTITY_RELATIONSHIP_TYPE.SAME_ORGANIZATION_SUPPORTED,
              category: 'FIRST_PARTY',
              explanation: `Form submits to first-party origin under '${sourceDomain}'.`,
              confidence: IDENTITY_SUPPORT_LEVEL.STRONGLY_SUPPORTED
            }));
          } else {
            const provider = BrandRegistry.classifyProvider(destHost);
            if (provider) {
              relationships.push(createIdentityRelationship({
                sourceDomain,
                targetDomain: destHost,
                relationshipType: IDENTITY_RELATIONSHIP_TYPE.KNOWN_SERVICE_PROVIDER,
                category: provider.category,
                explanation: `Form routes to recognized external ${provider.name}.`,
                confidence: IDENTITY_SUPPORT_LEVEL.SUPPORTED,
                uncertainty: 'Service provider legitimacy does not guarantee origin authorization.'
              }));
            } else if (claimedBrandName || impersonation?.isImpersonation) {
              // High risk: Page claims brand identity, but submits sensitive inputs off-origin
              relationships.push(createIdentityRelationship({
                sourceDomain,
                targetDomain: destHost,
                relationshipType: IDENTITY_RELATIONSHIP_TYPE.SUSPICIOUS_RELATIONSHIP,
                category: 'EXFILTRATION',
                explanation: `Page asserts '${claimedBrandName || impersonation.targetedBrand}' identity but transmits input to unrelated external domain '${destReg}'.`,
                confidence: IDENTITY_SUPPORT_LEVEL.STRONGLY_SUPPORTED,
                uncertainty: 'Destination may be an undocumented affiliate or exfiltration sink.'
              }));
            } else {
              relationships.push(createIdentityRelationship({
                sourceDomain,
                targetDomain: destHost,
                relationshipType: IDENTITY_RELATIONSHIP_TYPE.THIRD_PARTY_SERVICE,
                category: 'THIRD_PARTY',
                explanation: `Form routes to external third-party domain '${destReg}'.`,
                confidence: IDENTITY_SUPPORT_LEVEL.SUPPORTED
              }));
            }
          }
        }
      }
    }

    // Check redirect destinations
    if (Array.isArray(redirectChain)) {
      for (const hop of redirectChain) {
        const dest = hop?.to || hop?.location || (typeof hop === 'string' ? hop : null);
        if (dest) {
          let destHost;
          try { destHost = new URL(dest, cleanTarget).hostname.toLowerCase(); } catch { destHost = null; }
          if (destHost && destHost !== anatomy.hostname) {
            const destAnatomy = parseDomainAnatomy(destHost);
            const destReg = destAnatomy.registrableDomain || destHost;
            if (destReg !== sourceDomain && !relationships.some(r => r.targetDomain === destHost)) {
              const provider = BrandRegistry.classifyProvider(destHost);
              relationships.push(createIdentityRelationship({
                sourceDomain,
                targetDomain: destHost,
                relationshipType: provider ? IDENTITY_RELATIONSHIP_TYPE.KNOWN_SERVICE_PROVIDER : IDENTITY_RELATIONSHIP_TYPE.THIRD_PARTY_SERVICE,
                category: provider ? provider.category : 'REDIRECT',
                explanation: `HTTP redirect transitioned from '${sourceDomain}' to '${destReg}'.`,
                confidence: IDENTITY_SUPPORT_LEVEL.SUPPORTED
              }));
            }
          }
        }
      }
    }

    // Check network events (XHR / Fetch / Subresources / OAuth calls)
    if (Array.isArray(networkEvents)) {
      for (const net of networkEvents) {
        const netUrl = net?.url || (typeof net === 'string' ? net : null);
        if (netUrl) {
          let netHost;
          try { netHost = new URL(netUrl, cleanTarget).hostname.toLowerCase(); } catch { netHost = null; }
          if (netHost && netHost !== anatomy.hostname) {
            const netAnatomy = parseDomainAnatomy(netHost);
            const netReg = netAnatomy.registrableDomain || netHost;
            if (netReg !== sourceDomain && !relationships.some(r => r.targetDomain === netHost)) {
              const provider = BrandRegistry.classifyProvider(netHost);
              relationships.push(createIdentityRelationship({
                sourceDomain,
                targetDomain: netHost,
                relationshipType: provider ? IDENTITY_RELATIONSHIP_TYPE.KNOWN_SERVICE_PROVIDER : IDENTITY_RELATIONSHIP_TYPE.THIRD_PARTY_SERVICE,
                category: provider ? provider.category : 'NETWORK_RESOURCE',
                explanation: `Network resource loaded from '${netHost}' (${provider ? provider.name : 'Third-party host'}).`,
                confidence: IDENTITY_SUPPORT_LEVEL.SUPPORTED
              }));
            }
          }
        }
      }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Step 5: Claimed-versus-Observed Reconciliation & Mismatches
    // ──────────────────────────────────────────────────────────────────────────
    const mismatchFindings = [];
    let continuityStatus = CLAIMED_VS_OBSERVED_STATUS.UNVERIFIED;

    // A. Domain Impersonation Mismatch
    if (impersonation?.isImpersonation) {
      continuityStatus = CLAIMED_VS_OBSERVED_STATUS.MISMATCH;
      const severity = impersonation.impersonationType === 'HOMOGLYPH_IMPERSONATION' || impersonation.impersonationType === 'MISLEADING_SUBDOMAIN'
        ? IDENTITY_FINDING_SEVERITY.CRITICAL
        : IDENTITY_FINDING_SEVERITY.HIGH;

      const targetedBrandName = typeof impersonation.targetedBrand === 'object' ? impersonation.targetedBrand.name : impersonation.targetedBrand;

      mismatchFindings.push(createIdentityMismatchFinding({
        findingId: 'mismatch_domain_impersonation',
        findingType: impersonation.impersonationType,
        claimed: `Target brand: ${targetedBrandName}`,
        claimedAssertion: targetedBrandName,
        observed: `Deceptive domain construction: ${anatomy.hostname} (${impersonation.impersonationType})`,
        observedReality: anatomy.hostname,
        severity,
        whyItMatters: impersonation.explanation,
        supportingEvidence: [`Domain anatomy: ${anatomy.hostname}`],
        uncertainty: 'Visual similarity is established; intent to deceive is inferred from lexical structure.',
        epistemicTier: 'INFERRED'
      }));

      evidenceItems.push({
        type: EVIDENCE_PROVENANCE.DERIVED,
        category: 'breakpoint',
        title: `Domain Impersonation Detected: ${targetedBrandName}`,
        detail: impersonation.explanation,
        epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
        data: impersonation
      });
    }

    // B. Claimed Brand vs Observed Registrable Domain Mismatch
    if (claimedBrandName) {
      const isOfficial = impersonation?.isLegitimateBrandDomain;
      if (isOfficial) {
        continuityStatus = CLAIMED_VS_OBSERVED_STATUS.MATCH;
      } else {
        continuityStatus = CLAIMED_VS_OBSERVED_STATUS.MISMATCH;
        mismatchFindings.push(createIdentityMismatchFinding({
          findingId: 'mismatch_claimed_brand_unrelated_domain',
          findingType: 'CLAIMED_BRAND_UNRELATED_DOMAIN',
          claimed: `Brand representation: ${claimedBrandName} (Official domain: ${claimedOfficialDomain || 'N/A'})`,
          claimedAssertion: claimedBrandName,
          observed: `Hosted on unrelated registrable domain: ${anatomy.registrableDomain || anatomy.hostname}`,
          observedReality: anatomy.registrableDomain || anatomy.hostname,
          severity: IDENTITY_FINDING_SEVERITY.CRITICAL,
          whyItMatters: `The webpage claims to represent ${claimedBrandName}, but is hosted on an unauthenticated registrable domain ('${anatomy.registrableDomain}'). Official operations occur on ${claimedOfficialDomain}.`,
          supportingEvidence: [`Page claimed brand: ${claimedBrandName}`, `Observed registrable domain: ${anatomy.registrableDomain}`],
          uncertainty: 'Claim is based on page text and title; domain is not in the authoritative corporate registry.',
          epistemicTier: 'INFERRED'
        }));

        evidenceItems.push({
          type: EVIDENCE_PROVENANCE.INFERRED,
          category: 'breakpoint',
          title: `Brand Identity Discrepancy: ${claimedBrandName}`,
          detail: `Page claims to be ${claimedBrandName}, but is hosted under '${anatomy.registrableDomain}'.`,
          epistemicTier: EPISTEMIC_TIER.INFERRED,
          data: { claimedBrandName, officialDomain: claimedOfficialDomain, observedDomain: anatomy.registrableDomain }
        });
      }
    }

    // C. Certificate Hostname Mismatch
    if (tlsCertificate && tlsCertificate.hostnameMatch === false) {
      continuityStatus = CLAIMED_VS_OBSERVED_STATUS.MISMATCH;
      mismatchFindings.push(createIdentityMismatchFinding({
        findingId: 'mismatch_tls_hostname',
        findingType: 'TLS_HOSTNAME_MISMATCH',
        claimed: `Target domain: ${anatomy.hostname}`,
        claimedAssertion: anatomy.hostname,
        observed: `Certificate issued to: CN='${tlsCertificate.subjectCN || 'N/A'}', SANs=[${(tlsCertificate.subjectAltNames || []).join(', ')}]`,
        observedReality: tlsCertificate.subjectCN || 'N/A',
        severity: IDENTITY_FINDING_SEVERITY.HIGH,
        whyItMatters: `The TLS certificate presented by the server does not match '${anatomy.hostname}'. This can indicate a misconfiguration, man-in-the-middle proxy, or domain masquerade.`,
        supportingEvidence: [`TLS certificate Subject CN: ${tlsCertificate.subjectCN}`],
        uncertainty: 'Server returned a certificate; whether it is due to an egress proxy or an attacker is unobservable without root trust validation.',
        epistemicTier: 'DIRECTLY_OBSERVED'
      }));
    }

    // D. Exfiltration Form Target Discrepancy
    const exfilRelationship = relationships.find(r => r.relationshipType === IDENTITY_RELATIONSHIP_TYPE.SUSPICIOUS_RELATIONSHIP);
    if (exfilRelationship) {
      continuityStatus = CLAIMED_VS_OBSERVED_STATUS.MISMATCH;
      mismatchFindings.push(createIdentityMismatchFinding({
        findingId: 'mismatch_exfiltration_form_destination',
        findingType: 'EXFILTRATION_DESTINATION',
        claimed: `First-party service for ${claimedBrandName || anatomy.registrableDomain}`,
        claimedAssertion: claimedBrandName || anatomy.registrableDomain,
        observed: `Form destination routes to external unverified origin: ${exfilRelationship.targetDomain}`,
        observedReality: exfilRelationship.targetDomain,
        severity: IDENTITY_FINDING_SEVERITY.CRITICAL,
        whyItMatters: exfilRelationship.explanation,
        supportingEvidence: [`Form destination: ${exfilRelationship.targetDomain}`],
        uncertainty: 'Exfiltration intent is inferred from identity mismatch and cross-origin destination routing.',
        epistemicTier: 'INFERRED'
      }));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Step 6: Calibrated Support Level, Risk, and Headline Synthesis
    // ──────────────────────────────────────────────────────────────────────────
    let supportLevel = IDENTITY_SUPPORT_LEVEL.INSUFFICIENT_INFORMATION;
    let riskLevel = 'UNKNOWN';
    let headline = 'Identity Unverified';
    let summary = 'Sufficient identity signals have not been collected.';

    if (mismatchFindings.length > 0) {
      const hasCritical = mismatchFindings.some(f => f.severity === IDENTITY_FINDING_SEVERITY.CRITICAL);
      riskLevel = hasCritical ? 'CRITICAL' : 'HIGH';
      supportLevel = IDENTITY_SUPPORT_LEVEL.STRONGLY_SUPPORTED;
      headline = hasCritical ? 'Identity Deception Detected' : 'Identity Inconsistency Detected';
      summary = mismatchFindings.map(f => f.whyItMatters).join(' ');
    } else if (impersonation?.isLegitimateBrandDomain) {
      const brandName = impersonation.targetedBrand?.name || impersonation.targetedBrand;
      supportLevel = IDENTITY_SUPPORT_LEVEL.STRONGLY_SUPPORTED;
      riskLevel = 'LOW';
      headline = `Official Brand Domain: ${brandName}`;
      summary = `The website operates under the authoritative registrable domain for ${brandName}.`;
    } else if (anatomy.isValid && anatomy.registrableDomain) {
      if (!quickOnly && dnsStatus === 'NOT_OBSERVED') {
        supportLevel = IDENTITY_SUPPORT_LEVEL.INSUFFICIENT_INFORMATION;
        riskLevel = 'UNKNOWN';
        headline = `Domain Observed: ${anatomy.registrableDomain}`;
        summary = `Domain anatomy extracted on public suffix '${anatomy.publicSuffix}'. Infrastructure signals not observed; insufficient data for definitive trust determination.`;
      } else {
        supportLevel = quickOnly ? IDENTITY_SUPPORT_LEVEL.SUPPORTED : (dnsStatus === 'SUCCESS' ? IDENTITY_SUPPORT_LEVEL.SUPPORTED : IDENTITY_SUPPORT_LEVEL.MIXED_EVIDENCE);
        riskLevel = 'LOW';
        headline = `Domain Established: ${anatomy.registrableDomain}`;
        summary = `Domain anatomy is structurally valid on public suffix '${anatomy.publicSuffix}'. No brand impersonation or lookalike indicators detected.`;
      }
    } else {
      supportLevel = IDENTITY_SUPPORT_LEVEL.INSUFFICIENT_INFORMATION;
      riskLevel = 'UNKNOWN';
      headline = 'Identity Evidence Insufficient';
      summary = 'Unable to extract valid domain anatomy or verify identity.';
    }

    // Contradiction Preservation
    if (tlsCertificate && !tlsCertificate.isSelfSigned && !tlsCertificate.isExpired && mismatchFindings.length > 0) {
      contradictions.push({
        finding: 'Server presents a valid TLS certificate from a trusted authority, yet domain exhibits severe brand impersonation.',
        epistemicNote: 'Modern attackers routinely obtain valid automated certificates (e.g. Let\'s Encrypt) for deceptive domains. TLS validity proves transport encryption, NEVER identity legitimacy.'
      });
    }

    return createCanonicalIdentityAssessment({
      claimedIdentity,
      observedDomainIdentity,
      infrastructureIdentity,
      relationships,
      mismatchFindings,
      continuityStatus,
      supportLevel,
      riskLevel,
      headline,
      summary,
      contradictions,
      limitations,
      evidenceItems
    });
  }
}
