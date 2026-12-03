/**
 * Trust Layer — Milestone 3 Identity Intelligence Test Suite
 * Comprehensive verification of PSL anatomy, homoglyph detection, brand registry,
 * canonical identity contracts, IdentityAnalyzer, IdentityIntelligenceService,
 * the 14 adversarial scenarios, orchestrator integration, and epistemic invariants.
 */

import assert from 'node:assert/strict';
import test from 'node:test';
import { parseDomainAnatomy, publicSuffixEngine } from '../core/identity/public_suffix.js';
import {
  analyzeHomoglyphs,
  decodePunycodeHostname,
  damerauLevenshteinDistance,
  lexicalSimilarity,
  normalizeLeetSubstitutions
} from '../core/identity/homoglyphs.js';
import { BrandRegistry, AUTHORITATIVE_BRANDS } from '../core/identity/brand_registry.js';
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
} from '../core/identity/identity_contracts.js';
import { IdentityAnalyzer } from '../core/identity/identity_analyzer.js';
import { IdentityIntelligenceService } from '../core/orchestrator/services/identity_intelligence_service.js';
import { InvestigationOrchestrator } from '../core/orchestrator/orchestrator.js';
import { EXECUTION_PROFILE, TASK_STATUS, ASSESSMENT_STATE } from '../core/orchestrator/contracts.js';
import { EvidencePool } from '../core/orchestrator/evidence_pool.js';
import { AssessmentAggregator } from '../core/orchestrator/assessment_aggregator.js';
import { createEmptyCaseSchema } from '../core/case_schema.js';

// ============================================================================
// SECTION 1: PUBLIC SUFFIX LIST & DOMAIN ANATOMY
// ============================================================================

test('PSL: correctly extracts standard ccTLD and gTLD registrable domains', () => {
  const g = parseDomainAnatomy('https://google.com');
  assert.equal(g.registrableDomain, 'google.com');
  assert.equal(g.publicSuffix, 'com');
  assert.deepEqual(g.subdomains, []);
  assert.equal(g.isIp, false);

  const uk = parseDomainAnatomy('https://mail.google.co.uk/inbox');
  assert.equal(uk.registrableDomain, 'google.co.uk');
  assert.equal(uk.publicSuffix, 'co.uk');
  assert.deepEqual(uk.subdomains, ['mail']);

  const inGov = parseDomainAnatomy('https://portal.bank.gov.in/auth');
  assert.equal(inGov.registrableDomain, 'bank.gov.in');
  assert.equal(inGov.publicSuffix, 'gov.in');
  assert.deepEqual(inGov.subdomains, ['portal']);
});

test('PSL: correctly handles multi-level subdomains and preserves hierarchy', () => {
  const multi = parseDomainAnatomy('https://a.b.c.corp.example.com');
  assert.equal(multi.registrableDomain, 'example.com');
  assert.equal(multi.publicSuffix, 'com');
  assert.deepEqual(multi.subdomains, ['a', 'b', 'c', 'corp']);
});

test('PSL: correctly identifies private domain suffixes (github.io, pages.dev)', () => {
  const gh = parseDomainAnatomy('https://my-app.github.io/index.html');
  assert.equal(gh.registrableDomain, 'my-app.github.io');
  assert.equal(gh.publicSuffix, 'github.io');
  assert.equal(gh.isPrivate, true);

  const pd = parseDomainAnatomy('https://sub.my-site.pages.dev');
  assert.equal(pd.registrableDomain, 'my-site.pages.dev');
  assert.equal(pd.publicSuffix, 'pages.dev');
  assert.deepEqual(pd.subdomains, ['sub']);
  assert.equal(pd.isPrivate, true);
});

test('PSL: handles IP addresses, localhost, bare TLDs, and malformed inputs safely', () => {
  const ip4 = parseDomainAnatomy('http://192.168.1.1:8080/test');
  assert.equal(ip4.isIp, true);
  assert.equal(ip4.registrableDomain, '192.168.1.1');
  assert.equal(ip4.publicSuffix, null);

  const bareTld = parseDomainAnatomy('https://co.uk');
  assert.equal(bareTld.registrableDomain, null);
  assert.equal(bareTld.publicSuffix, 'co.uk');

  const empty = parseDomainAnatomy('');
  assert.equal(empty.registrableDomain, null);

  const nullInput = parseDomainAnatomy(null);
  assert.equal(nullInput.registrableDomain, null);
});

// ============================================================================
// SECTION 2: HOMOGLYPHS, PUNYCODE & STRING METRICS
// ============================================================================

test('Homoglyphs: detects Cyrillic confusable characters in hostname', () => {
  // Cyrillic small 'а' (U+0430) instead of ASCII 'a'
  const cyrillicA = 'p\u0430ypal.com';
  const res = analyzeHomoglyphs(cyrillicA);
  assert.equal(res.hasHomoglyphs, true);
  assert.ok(res.confusables.length > 0);
  assert.equal(res.confusables[0].mapsTo, 'a');
  assert.equal(res.canonicalAscii, 'paypal.com');
});

test('Homoglyphs: clean ASCII hostname reports no confusables', () => {
  const res = analyzeHomoglyphs('paypal.com');
  assert.equal(res.hasHomoglyphs, false);
  assert.deepEqual(res.confusables, []);
});

test('Punycode: decodes Punycode-encoded internationalized domains', () => {
  // xn--p1ai is Russian .рф TLD
  const decoded = decodePunycodeHostname('xn--e1afmkfd.xn--p1ai');
  assert.ok(decoded.includes('.'));
  assert.ok(decoded.length > 0);
});

test('Levenshtein: calculates exact Damerau-Levenshtein distance with transpositions', () => {
  assert.equal(damerauLevenshteinDistance('paypal', 'paypal'), 0);
  assert.equal(damerauLevenshteinDistance('paypal', 'paypall'), 1); // insertion
  assert.equal(damerauLevenshteinDistance('paypal', 'paypa'), 1);  // deletion
  assert.equal(damerauLevenshteinDistance('paypal', 'paypel'), 1);  // substitution
  assert.equal(damerauLevenshteinDistance('paypal', 'payapl'), 1);  // adjacent transposition
  assert.equal(damerauLevenshteinDistance('google', 'gogle'), 1);
});

test('Leet substitutions: normalizes common numeral and character substitutions', () => {
  assert.equal(normalizeLeetSubstitutions('p4yp4l'), 'paypal');
  assert.equal(normalizeLeetSubstitutions('g00gle'), 'google');
  assert.equal(normalizeLeetSubstitutions('paypa1'), 'paypal');
});

// ============================================================================
// SECTION 3: THE 14 ADVERSARIAL SCENARIOS
// ============================================================================

test('Scenario 1: Legitimate brand apex domain is NOT impersonation', () => {
  const anatomy = parseDomainAnatomy('https://paypal.com/signin');
  const imp = BrandRegistry.analyzeDomainImpersonation({
    hostname: anatomy.hostname,
    registrableDomain: anatomy.registrableDomain,
    subdomains: anatomy.subdomains
  });
  assert.equal(imp.isLegitimateBrandDomain, true);
  assert.equal(imp.isImpersonation, false);
  assert.equal(imp.impersonationType, null);
});

test('Scenario 2: Legitimate brand official subdomain is recognized as legitimate', () => {
  const anatomy = parseDomainAnatomy('https://mail.google.com/mail/u/0');
  const imp = BrandRegistry.analyzeDomainImpersonation({
    hostname: anatomy.hostname,
    registrableDomain: anatomy.registrableDomain,
    subdomains: anatomy.subdomains
  });
  assert.equal(imp.isLegitimateBrandDomain, true);
  assert.equal(imp.isImpersonation, false);
  assert.equal(imp.impersonationType, null);
});

test('Scenario 3: Misleading subdomain (brand token placed in subdomain of unrelated apex)', () => {
  const anatomy = parseDomainAnatomy('https://signin.paypal.com.verify-security.example/login');
  const imp = BrandRegistry.analyzeDomainImpersonation({
    hostname: anatomy.hostname,
    registrableDomain: anatomy.registrableDomain,
    subdomains: anatomy.subdomains
  });
  assert.equal(imp.isImpersonation, true);
  assert.equal(imp.impersonationType, 'MISLEADING_SUBDOMAIN');
  assert.equal(imp.targetedBrand, 'PayPal');
});

test('Scenario 4: Embedded brand domain (brand keyword in unrelated apex domain)', () => {
  const anatomy = parseDomainAnatomy('https://secure-paypal-login.com');
  const imp = BrandRegistry.analyzeDomainImpersonation({
    hostname: anatomy.hostname,
    registrableDomain: anatomy.registrableDomain,
    subdomains: anatomy.subdomains
  });
  assert.equal(imp.isImpersonation, true);
  assert.equal(imp.impersonationType, 'EMBEDDED_BRAND_DOMAIN');
  assert.equal(imp.targetedBrand, 'PayPal');
});

test('Scenario 5: Homoglyph attack on authoritative brand domain', () => {
  // Target: 'pаypal.com' with Cyrillic 'а'
  const cyrillicHost = 'p\u0430ypal.com';
  const anatomy = parseDomainAnatomy(`https://${cyrillicHost}/login`);
  const imp = BrandRegistry.analyzeDomainImpersonation({
    hostname: cyrillicHost,
    registrableDomain: anatomy.registrableDomain || cyrillicHost,
    subdomains: []
  });
  assert.equal(imp.isImpersonation, true);
  assert.equal(imp.impersonationType, 'HOMOGLYPH_IMPERSONATION');
  assert.equal(imp.targetedBrand, 'PayPal');
});

test('Scenario 6: Punycode domain is decoded and analyzed for confusables', () => {
  const punycodeHost = 'xn--pypal-4ve.com'; // punycode for pаypal
  const anatomy = parseDomainAnatomy(`https://${punycodeHost}`);
  const homoglyphRes = analyzeHomoglyphs(anatomy.hostname);
  assert.equal(homoglyphRes.isPunycode, true);
  assert.ok(homoglyphRes.unicodeHostname.length > 0);
});

test('Scenario 7: External auth provider (accounts.google.com) classified as KNOWN_SERVICE_PROVIDER', () => {
  const provider = BrandRegistry.classifyProvider('accounts.google.com');
  assert.ok(provider);
  assert.equal(provider.category, 'AUTH_PROVIDER');

  // Verify relationship generation in IdentityAnalyzer
  const report = IdentityAnalyzer.analyze({
    targetUrl: 'https://external-blog.example',
    networkEvents: [
      { url: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=123', method: 'GET' }
    ]
  });
  const authRel = report.relationships.find(r => r.targetDomain.includes('google.com'));
  assert.ok(authRel, 'Should classify Google OAuth as known service relationship');
  assert.equal(authRel.relationshipType, IDENTITY_RELATIONSHIP_TYPE.KNOWN_SERVICE_PROVIDER);
  assert.equal(authRel.serviceCategory, 'AUTH_PROVIDER');
});

test('Scenario 8: CDN host (cloudfront.net) classified as CDN_INFRASTRUCTURE', () => {
  const provider = BrandRegistry.classifyProvider('d123456.cloudfront.net');
  assert.ok(provider);
  assert.equal(provider.category, 'CDN_INFRASTRUCTURE');

  const report = IdentityAnalyzer.analyze({
    targetUrl: 'https://my-store.example',
    networkEvents: [
      { url: 'https://d123456.cloudfront.net/static/bundle.js', method: 'GET' }
    ]
  });
  const cdnRel = report.relationships.find(r => r.targetDomain.includes('cloudfront.net'));
  assert.ok(cdnRel);
  assert.equal(cdnRel.serviceCategory, 'CDN_INFRASTRUCTURE');
});

test('Scenario 9: Payment gateway redirect classified as PAYMENT_GATEWAY', () => {
  const provider = BrandRegistry.classifyProvider('checkout.stripe.com');
  assert.ok(provider);
  assert.equal(provider.category, 'PAYMENT_GATEWAY');

  const report = IdentityAnalyzer.analyze({
    targetUrl: 'https://my-store.example',
    redirectChain: [
      'https://my-store.example/checkout',
      'https://checkout.stripe.com/pay/cs_live_123'
    ]
  });
  const payRel = report.relationships.find(r => r.targetDomain.includes('stripe.com'));
  assert.ok(payRel);
  assert.equal(payRel.relationshipType, IDENTITY_RELATIONSHIP_TYPE.KNOWN_SERVICE_PROVIDER);
  assert.equal(payRel.serviceCategory, 'PAYMENT_GATEWAY');
});

test('Scenario 10: Suspicious exfiltration destination flagged when page claims PayPal but posts off-origin', () => {
  const report = IdentityAnalyzer.analyze({
    targetUrl: 'https://paypal-verify-portal.example/login',
    passiveObservation: {
      pageTitle: 'Log in to your PayPal account',
      label: 'PayPal Secure Login'
    },
    forms: [
      {
        action: 'https://unrelated-credential-sink.example/collect.php',
        method: 'POST',
        fields: ['email', 'password']
      }
    ]
  });

  const exfilRel = report.relationships.find(r => r.targetDomain.includes('unrelated-credential-sink.example'));
  assert.ok(exfilRel, 'Must record relationship to form destination');
  assert.equal(exfilRel.relationshipType, IDENTITY_RELATIONSHIP_TYPE.SUSPICIOUS_RELATIONSHIP);

  const mismatch = report.mismatchFindings.find(f => f.findingType === 'EXFILTRATION_DESTINATION');
  assert.ok(mismatch, 'Must produce EXFILTRATION_DESTINATION mismatch finding');
  assert.equal(mismatch.severity, IDENTITY_FINDING_SEVERITY.CRITICAL);
});

test('Scenario 11: Missing DNS records records dnsStatus NOT_OBSERVED and limitations, does NOT flag as phishing', () => {
  const report = IdentityAnalyzer.analyze({
    targetUrl: 'https://regular-company.example',
    dnsResult: null,
    quickOnly: false
  });
  assert.equal(report.infrastructureIdentity.dnsStatus, 'NOT_OBSERVED');
  assert.ok(report.infrastructureIdentity.missingSignals.some(s => s.toLowerCase().includes('dns')));
  // Missing DNS alone must NOT create a high risk or critical conviction
  assert.notEqual(report.riskLevel, 'CRITICAL');
});

test('Scenario 12: Page claims PayPal brand but hosted on paypal-help.support generates MISMATCH finding', () => {
  const report = IdentityAnalyzer.analyze({
    targetUrl: 'https://paypal-help.support/login',
    passiveObservation: {
      pageTitle: 'PayPal Customer Support & Account Verification',
      context: 'Account Resolution Center'
    }
  });

  assert.equal(report.identityContinuity, CLAIMED_VS_OBSERVED_STATUS.MISMATCH);
  assert.ok(report.mismatchFindings.length > 0);
  const brandMismatch = report.mismatchFindings.find(f => f.findingType === 'CLAIMED_BRAND_UNRELATED_DOMAIN');
  assert.ok(brandMismatch);
  assert.equal(brandMismatch.claimedAssertion, 'PayPal');
  assert.equal(brandMismatch.observedReality, 'paypal-help.support');
});

test('Scenario 13: Recently registered unknown domain without brand markers yields INSUFFICIENT_INFORMATION', () => {
  const report = IdentityAnalyzer.analyze({
    targetUrl: 'https://newly-registered-startup-blog-2026.org/about',
    passiveObservation: {
      pageTitle: 'Welcome to our tech blog',
      context: 'Technology and software tutorials'
    }
  });

  assert.equal(report.identityContinuity, CLAIMED_VS_OBSERVED_STATUS.UNVERIFIED);
  assert.equal(report.supportLevel, IDENTITY_SUPPORT_LEVEL.INSUFFICIENT_INFORMATION);
  // Must NOT falsely convict as phishing or critical
  assert.notEqual(report.riskLevel, 'CRITICAL');
  assert.notEqual(report.riskLevel, 'HIGH');
});

test('Scenario 14: Bare unknown domain without page claims yields UNVERIFIED continuity', () => {
  const report = IdentityAnalyzer.analyze({
    targetUrl: 'https://random-unknown-site-abc.net',
    passiveObservation: null
  });

  assert.equal(report.identityContinuity, CLAIMED_VS_OBSERVED_STATUS.UNVERIFIED);
  assert.equal(report.claimedIdentity.brandName, null);
  assert.equal(report.supportLevel, IDENTITY_SUPPORT_LEVEL.INSUFFICIENT_INFORMATION);
});

// ============================================================================
// SECTION 4: EPISTEMIC INVARIANTS & SECURITY PRINCIPLES
// ============================================================================

test('Epistemic Invariant: Valid TLS certificate is recorded as transport encryption, NOT brand trust', () => {
  const report = IdentityAnalyzer.analyze({
    targetUrl: 'https://paypal.com.attacker-fake.example/login',
    tlsMetadata: {
      subjectCN: 'paypal.com.attacker-fake.example',
      subjectAltNames: ['paypal.com.attacker-fake.example'],
      issuerO: 'Let\'s Encrypt'
    }
  });

  // Hostname matches certificate subject, but domain is a misleading subdomain
  assert.equal(report.infrastructureIdentity.tlsCertificate.hostnameMatches, true);
  // Contradiction must be documented: valid TLS does NOT make an impersonating domain safe
  assert.ok(report.contradictions.length > 0, 'Must record contradiction between valid TLS and brand impersonation');
  assert.ok(report.limitations.some(l => l.includes('TLS certificate proves transport encryption')));
});

test('Epistemic Invariant: Page title/text claims reflect assertions, not proof of ownership', () => {
  const report = IdentityAnalyzer.analyze({
    targetUrl: 'https://phishing-site.example',
    passiveObservation: { pageTitle: 'Microsoft Office 365 Admin Portal' }
  });

  assert.ok(report.limitations.some(l => l.includes('Displayed logos, page titles, and textual claims reflect website assertions')));
});

test('Zero-Body Privacy: Identity Intelligence never inspects or returns form values', () => {
  const service = new IdentityIntelligenceService();
  const inputForms = [
    {
      action: 'https://collector.example/post',
      method: 'POST',
      fields: ['username', 'password'],
      userEnteredSecret: 'SuperSecretPassword123!' // Sensitive field
    }
  ];

  const result = IdentityAnalyzer.analyze({
    targetUrl: 'https://test.example',
    forms: inputForms
  });

  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes('SuperSecretPassword123!'), false, 'Sensitive form input value must NEVER be present');
});

// ============================================================================
// SECTION 5: ORCHESTRATOR & SERVICE INTEGRATION
// ============================================================================

test('IdentityIntelligenceService executes in quickOnly mode without DNS calls', async () => {
  const service = new IdentityIntelligenceService();
  const result = await service.execute({
    targetUrl: 'https://signin.paypal.com.phishing.example/login',
    quickOnly: true
  });

  assert.equal(result.status, TASK_STATUS.COMPLETED);
  assert.equal(result.identityContinuity, CLAIMED_VS_OBSERVED_STATUS.MISMATCH);
  assert.equal(result.infrastructureIdentity.dnsStatus, 'SKIPPED_FOR_SPEED');
  assert.ok(result.evidenceItems.length > 0);
});

test('AssessmentAggregator elevates risk to CAUTION on identityContinuity MISMATCH', () => {
  const pool = new EvidencePool({ caseId: 'CASE-SYNTHETIC-1', targetUrl: 'https://paypal-verify.example' });
  const taskResults = new Map([
    ['task_url', { output: { score: 0.1, status: 'COMPLETED' } }],
    ['task_identity', {
      output: {
        status: 'COMPLETED',
        identityContinuity: CLAIMED_VS_OBSERVED_STATUS.MISMATCH,
        discontinuityReason: 'Domain structure impersonates PayPal.',
        evidenceItems: []
      }
    }]
  ]);

  const assessment = AssessmentAggregator.aggregate({
    profile: EXECUTION_PROFILE.QUICK_PROTECTION,
    taskResults,
    evidencePool: pool,
    targetUrl: 'https://paypal-verify.example'
  });

  assert.equal(assessment.state, ASSESSMENT_STATE.CAUTION);
  assert.ok(assessment.reasons.some(r => r.toLowerCase().includes('claimed entity does not match') || r.toLowerCase().includes('domain')));
});

test('EvidencePool receives identity evidence and tags it with DIRECTLY_OBSERVED / INFERRED', async () => {
  const pool = new EvidencePool({ caseId: 'CASE-SYNTHETIC-2', targetUrl: 'https://secure-paypal-login.example' });
  const service = new IdentityIntelligenceService();
  const result = await service.execute({
    targetUrl: 'https://secure-paypal-login.example',
    quickOnly: true
  });

  for (const item of result.evidenceItems) {
    pool.addEvidence(item);
  }

  const allEvidence = pool.toArray();
  const entityEvidence = allEvidence.filter(e => e.category === 'entity' || e.category === 'url');
  assert.ok(entityEvidence.length > 0, 'EvidencePool must store identity evidence items');
  for (const ev of entityEvidence) {
    assert.ok(ev.epistemicTier, 'Every evidence item must have an epistemicTier');
  }
});
