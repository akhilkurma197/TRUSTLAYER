/**
 * Trust Layer — Canonical Identity Intelligence Contracts
 * Definitions of support levels, relationship types, mismatch finding structures,
 * and canonical identity assessment schemas.
 */

export const IDENTITY_SUPPORT_LEVEL = Object.freeze({
  STRONGLY_SUPPORTED: 'STRONGLY_SUPPORTED',
  SUPPORTED: 'SUPPORTED',
  MIXED_EVIDENCE: 'MIXED_EVIDENCE',
  WEAKLY_SUPPORTED: 'WEAKLY_SUPPORTED',
  INSUFFICIENT_INFORMATION: 'INSUFFICIENT_INFORMATION'
});

export const IDENTITY_RELATIONSHIP_TYPE = Object.freeze({
  SAME_ORGANIZATION_SUPPORTED: 'SAME_ORGANIZATION_SUPPORTED',
  FIRST_PARTY_SUBDOMAIN: 'FIRST_PARTY_SUBDOMAIN',
  KNOWN_SERVICE_PROVIDER: 'KNOWN_SERVICE_PROVIDER',
  THIRD_PARTY_SERVICE: 'THIRD_PARTY_SERVICE',
  POSSIBLE_IMPERSONATION: 'POSSIBLE_IMPERSONATION',
  SUSPICIOUS_RELATIONSHIP: 'SUSPICIOUS_RELATIONSHIP',
  UNKNOWN: 'UNKNOWN'
});

export const CLAIMED_VS_OBSERVED_STATUS = Object.freeze({
  MATCH: 'MATCH',
  MISMATCH: 'MISMATCH',
  UNVERIFIED: 'UNVERIFIED',
  INSUFFICIENT_EVIDENCE: 'INSUFFICIENT_EVIDENCE'
});

export const IDENTITY_FINDING_SEVERITY = Object.freeze({
  CRITICAL: 'CRITICAL',
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW',
  INFORMATIONAL: 'INFORMATIONAL'
});

export function createClaimedIdentity({
  brandName = null,
  claimedPurpose = null,
  officialDomain = null,
  organizationName = null,
  identityClaims = [],
  inconsistencies = [],
  confidence = IDENTITY_SUPPORT_LEVEL.INSUFFICIENT_INFORMATION
} = {}) {
  return {
    brandName: brandName ? String(brandName).slice(0, 100) : null,
    claimedPurpose: claimedPurpose ? String(claimedPurpose).slice(0, 100) : null,
    officialDomain: officialDomain ? String(officialDomain).toLowerCase().trim() : null,
    organizationName: organizationName ? String(organizationName).slice(0, 150) : null,
    identityClaims: Array.isArray(identityClaims) ? identityClaims.slice(0, 20) : [],
    inconsistencies: Array.isArray(inconsistencies) ? inconsistencies.slice(0, 10) : [],
    confidence
  };
}

export function createObservedDomainIdentity({
  hostname = '',
  registrableDomain = '',
  publicSuffix = '',
  subdomains = [],
  subdomainHierarchy = '',
  isPunycode = false,
  unicodeHostname = '',
  hasHomoglyphs = false,
  confusables = [],
  misleadingSubdomains = false,
  brandPlacementMismatch = false,
  impersonationDetails = null
} = {}) {
  return {
    hostname: String(hostname || '').toLowerCase().trim(),
    registrableDomain: String(registrableDomain || '').toLowerCase().trim(),
    publicSuffix: String(publicSuffix || '').toLowerCase().trim(),
    subdomains: Array.isArray(subdomains) ? subdomains : [],
    subdomainHierarchy: String(subdomainHierarchy || ''),
    isPunycode: Boolean(isPunycode),
    unicodeHostname: String(unicodeHostname || ''),
    hasHomoglyphs: Boolean(hasHomoglyphs),
    confusables: Array.isArray(confusables) ? confusables : [],
    misleadingSubdomains: Boolean(misleadingSubdomains),
    brandPlacementMismatch: Boolean(brandPlacementMismatch),
    impersonationDetails: impersonationDetails && typeof impersonationDetails === 'object' ? impersonationDetails : null
  };
}

export function createInfrastructureIdentity({
  dnsStatus = 'NOT_OBSERVED', // 'SUCCESS' | 'NO_RECORDS' | 'SKIPPED_FOR_SPEED' | 'NOT_OBSERVED' | 'FAILED'
  ipAddresses = [],
  nameservers = [],
  dnsRecords = [],
  asn = null,
  tlsCertificate = null, // { subjectCN, subjectAltNames, issuer, validFrom, validTo, isExpired, isSelfSigned, hostnameMatch }
  missingSignals = []
} = {}) {
  return {
    dnsStatus,
    ipAddresses: Array.isArray(ipAddresses) ? ipAddresses.slice(0, 10) : [],
    nameservers: Array.isArray(nameservers) ? nameservers.slice(0, 10) : [],
    dnsRecords: Array.isArray(dnsRecords) ? dnsRecords.slice(0, 25) : [],
    asn: asn ? String(asn).slice(0, 200) : null,
    tlsCertificate: tlsCertificate && typeof tlsCertificate === 'object' ? tlsCertificate : null,
    missingSignals: Array.isArray(missingSignals) ? missingSignals : []
  };
}

export function createIdentityRelationship({
  sourceDomain,
  targetDomain,
  relationshipType = IDENTITY_RELATIONSHIP_TYPE.UNKNOWN,
  category = 'GENERAL', // 'AUTH' | 'PAYMENT' | 'CDN' | 'FIRST_PARTY' | 'THIRD_PARTY' | 'EXFILTRATION'
  serviceCategory = null,
  evidenceReferences = [],
  confidence = IDENTITY_SUPPORT_LEVEL.INSUFFICIENT_INFORMATION,
  explanation = '',
  uncertainty = ''
} = {}) {
  const finalCategory = serviceCategory || category;
  return {
    sourceDomain: String(sourceDomain || '').toLowerCase().trim(),
    targetDomain: String(targetDomain || '').toLowerCase().trim(),
    relationshipType,
    category: finalCategory,
    serviceCategory: finalCategory,
    evidenceReferences: Array.isArray(evidenceReferences) ? evidenceReferences : [],
    confidence,
    explanation: String(explanation || '').slice(0, 300),
    uncertainty: String(uncertainty || '').slice(0, 200)
  };
}

export function createIdentityMismatchFinding({
  findingId,
  findingType = null,
  claimed,
  claimedAssertion = null,
  observed,
  observedReality = null,
  severity = IDENTITY_FINDING_SEVERITY.MEDIUM,
  whyItMatters,
  supportingEvidence = [],
  uncertainty = '',
  epistemicTier = 'INFERRED',
  reconciliationHypothesis = null
} = {}) {
  const finalId = String(findingId || findingType || `id_finding_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`);
  const finalType = String(findingType || findingId || 'UNKNOWN');
  const finalClaimed = String(claimedAssertion !== null ? claimedAssertion : (claimed || ''));
  const finalObserved = String(observedReality !== null ? observedReality : (observed || ''));
  return {
    findingId: finalId,
    findingType: finalType,
    title: finalId.replace(/_/g, ' ').toUpperCase(),
    claimed: finalClaimed,
    claimedAssertion: finalClaimed,
    observed: finalObserved,
    observedReality: finalObserved,
    severity,
    whyItMatters: String(whyItMatters || ''),
    supportingEvidence: Array.isArray(supportingEvidence) ? supportingEvidence : [],
    uncertainty: String(uncertainty || ''),
    epistemicTier,
    reconciliationHypothesis
  };
}

export function createCanonicalIdentityAssessment({
  claimedIdentity = null,
  observedDomainIdentity = null,
  infrastructureIdentity = null,
  relationships = [],
  mismatchFindings = [],
  continuityStatus = CLAIMED_VS_OBSERVED_STATUS.UNVERIFIED,
  identityContinuity = null,
  supportLevel = IDENTITY_SUPPORT_LEVEL.INSUFFICIENT_INFORMATION,
  riskLevel = 'UNKNOWN',
  headline = 'Identity Analysis Pending',
  summary = 'Evaluating domain identity and infrastructure relationships.',
  contradictions = [],
  limitations = [],
  evidenceItems = []
} = {}) {
  const finalContinuity = continuityStatus || identityContinuity || CLAIMED_VS_OBSERVED_STATUS.UNVERIFIED;
  return {
    claimedIdentity: claimedIdentity || createClaimedIdentity(),
    observedDomainIdentity: observedDomainIdentity || createObservedDomainIdentity(),
    infrastructureIdentity: infrastructureIdentity || createInfrastructureIdentity(),
    relationships: Array.isArray(relationships) ? relationships : [],
    mismatchFindings: Array.isArray(mismatchFindings) ? mismatchFindings : [],
    continuityStatus: finalContinuity,
    identityContinuity: finalContinuity,
    supportLevel,
    riskLevel,
    headline,
    summary,
    contradictions: Array.isArray(contradictions) ? contradictions : [],
    limitations: Array.isArray(limitations) ? limitations : [],
    evidenceItems: Array.isArray(evidenceItems) ? evidenceItems : []
  };
}
