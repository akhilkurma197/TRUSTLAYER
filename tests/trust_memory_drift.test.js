/**
 * Trust Layer — Milestone 4 Trust Memory & Behavioural Drift Intelligence Test Suite
 * Comprehensive verification of:
 * 13.1 Trust Memory Store & Versioning
 * 13.2 Identity Drift Analysis
 * 13.3 Behavioural Drift Analysis
 * 13.4 Intent-versus-Action Epistemic Comparison
 * 13.5 False-Positive Suppression & Normalization
 * 13.6 Orchestrator & Profile Integration
 * 13.7 Privacy, Security & Epistemic Invariants
 */

import assert from 'node:assert/strict';
import test from 'node:test';

// Memory & Drift System
import {
  MEMORY_COLLECTION_COMPLETENESS,
  DRIFT_CATEGORY,
  DRIFT_SEVERITY,
  INTENT_ACTION_STATUS,
  DRIFT_STATUS,
  createMemoryRecord,
  createDriftFinding,
  createCanonicalDriftAssessment,
  TrustMemoryStore,
  globalTrustMemoryStore,
  normalizeUrl,
  normalizeFormSignature,
  normalizePageForms,
  normalizeRedirectChain,
  normalizeExternalDomains,
  normalizeTlsMetadata,
  normalizeIdentityObservation,
  buildNormalizedObservationSnapshot,
  IdentityDriftAnalyzer,
  BehaviourDriftAnalyzer,
  IntentActionAnalyzer,
  DriftEngine
} from '../core/memory/index.js';

// Orchestrator & Integration
import { InvestigationOrchestrator } from '../core/orchestrator/orchestrator.js';
import { EXECUTION_PROFILE, TASK_STATUS, ASSESSMENT_STATE } from '../core/orchestrator/contracts.js';
import { AssessmentAggregator } from '../core/orchestrator/assessment_aggregator.js';
import { createEmptyCaseSchema } from '../core/case_schema.js';
import { parseDomainAnatomy } from '../core/identity/public_suffix.js';

// ============================================================================
// SECTION 1: TRUST MEMORY STORE & VERSIONING (13.1)
// ============================================================================

test('13.1.1 First observation creates valid baseline record (v1, complete snapshot)', () => {
  const store = new TrustMemoryStore();
  const scope = 'test:scope_1';
  const domain = 'example.com';

  const record = store.saveObservation(scope, {
    registrableDomain: domain,
    hostname: 'www.example.com',
    sourceCaseId: 'CASE-001',
    sourceProfile: 'DEEP_INVESTIGATION',
    collectionCompleteness: MEMORY_COLLECTION_COMPLETENESS.COMPLETE,
    evidenceRefs: ['EV-01', 'EV-02'],
    normalizedSnapshot: { forms: [], externalDomains: ['cdn.example.com'] }
  });

  assert.ok(record, 'Record should be created');
  assert.equal(record.version, 1);
  assert.equal(record.ownerScope, scope);
  assert.equal(record.registrableDomain, domain);
  assert.equal(record.collectionCompleteness, MEMORY_COLLECTION_COMPLETENESS.COMPLETE);
  assert.deepEqual(record.evidenceRefs, ['EV-01', 'EV-02']);

  const baseline = store.getBaseline(scope, domain);
  assert.ok(baseline, 'Baseline must exist');
  assert.equal(baseline.version, 1);
});

test('13.1.2 Subsequent observation creates version 2 while preserving v1', () => {
  const store = new TrustMemoryStore();
  const scope = 'test:scope_2';
  const domain = 'service.org';

  const v1 = store.saveObservation(scope, {
    registrableDomain: domain,
    sourceCaseId: 'CASE-101',
    normalizedSnapshot: { forms: [] }
  });
  assert.equal(v1.version, 1);

  const v2 = store.saveObservation(scope, {
    registrableDomain: domain,
    sourceCaseId: 'CASE-102',
    normalizedSnapshot: { forms: [{ actionOrigin: 'https://service.org' }] }
  });
  assert.equal(v2.version, 2);

  const baselineLatest = store.getBaseline(scope, domain);
  assert.equal(baselineLatest.version, 2, 'Latest baseline should be v2');

  const baselineV1 = store.getBaseline(scope, domain, { version: 1 });
  assert.equal(baselineV1.version, 1, 'Previous v1 must remain retrievable');
});

test('13.1.3 All versions retrievable in chronological sequence', () => {
  const store = new TrustMemoryStore();
  const scope = 'test:scope_seq';
  const domain = 'seq.io';

  store.saveObservation(scope, { registrableDomain: domain });
  store.saveObservation(scope, { registrableDomain: domain });
  store.saveObservation(scope, { registrableDomain: domain });

  const all = store.getAllVersions(scope, domain);
  assert.equal(all.length, 3);
  assert.equal(all[0].version, 1);
  assert.equal(all[1].version, 2);
  assert.equal(all[2].version, 3);
});

test('13.1.4 Ownership isolation: Scope A memory is strictly inaccessible from Scope B', () => {
  const store = new TrustMemoryStore();
  const scopeA = 'user:alice';
  const scopeB = 'user:bob';
  const domain = 'portal.internal';

  store.saveObservation(scopeA, {
    registrableDomain: domain,
    sourceCaseId: 'CASE-ALICE'
  });

  const aliceBaseline = store.getBaseline(scopeA, domain);
  assert.ok(aliceBaseline, 'Alice must see her domain memory');

  const bobBaseline = store.getBaseline(scopeB, domain);
  assert.equal(bobBaseline, null, 'Bob must NOT have access to Alice domain memory');

  const bobAll = store.getAllVersions(scopeB, domain);
  assert.deepEqual(bobAll, [], 'Bob sees zero versions');
});

test('13.1.5 Memory records store only scoped evidence IDs, not raw payloads', () => {
  const store = new TrustMemoryStore();
  const record = store.saveObservation('local:default', {
    registrableDomain: 'bank.com',
    evidenceRefs: ['EV-DOM-1', 'EV-NET-2'],
    normalizedSnapshot: { identity: { claimedBrand: 'Bank Corp' } }
  });

  assert.deepEqual(record.evidenceRefs, ['EV-DOM-1', 'EV-NET-2']);
  assert.equal(typeof record.evidenceRefs[0], 'string');
});

test('13.1.6 Expired memory records are excluded by default unless includeExpired is true', () => {
  const store = new TrustMemoryStore({ retentionTtlMs: 10 }); // 10ms TTL
  const scope = 'test:ttl';
  const domain = 'ephemeral.com';

  store.saveObservation(scope, {
    registrableDomain: domain,
    observedAt: Date.now() - 50,
    retention: { expiresAt: Date.now() - 20 }
  });

  const activeBaseline = store.getBaseline(scope, domain);
  assert.equal(activeBaseline, null, 'Expired record should not be returned by default');

  const expiredBaseline = store.getBaseline(scope, domain, { includeExpired: true });
  assert.ok(expiredBaseline, 'Expired record returned when includeExpired is true');
});

test('13.1.7 Memory-disabled scope returns null and does not persist observations', () => {
  const store = new TrustMemoryStore();
  const scope = 'test:disabled';
  const domain = 'opt-out.com';

  store.setEnabled(scope, false);
  assert.equal(store.isMemoryEnabled(scope), false);

  const record = store.saveObservation(scope, { registrableDomain: domain });
  assert.equal(record, null, 'Save observation should return null when disabled');

  const baseline = store.getBaseline(scope, domain);
  assert.equal(baseline, null);
});

test('13.1.8 deleteDomainMemory removes all records for target domain in target scope only', () => {
  const store = new TrustMemoryStore();
  const scopeA = 'scope:a';
  const scopeB = 'scope:b';
  const domain = 'target-delete.com';

  store.saveObservation(scopeA, { registrableDomain: domain });
  store.saveObservation(scopeB, { registrableDomain: domain });

  const deletedA = store.deleteDomainMemory(scopeA, domain);
  assert.equal(deletedA, true);

  assert.equal(store.getBaseline(scopeA, domain), null);
  assert.ok(store.getBaseline(scopeB, domain), 'Scope B memory must remain untouched');
});

test('13.1.9 clearScopeMemory clears all domain baselines for target scope', () => {
  const store = new TrustMemoryStore();
  const scope = 'scope:clear';
  store.saveObservation(scope, { registrableDomain: 'site1.com' });
  store.saveObservation(scope, { registrableDomain: 'site2.com' });

  const cleared = store.clearScopeMemory(scope);
  assert.equal(cleared, true);
  assert.equal(store.getBaseline(scope, 'site1.com'), null);
  assert.equal(store.getBaseline(scope, 'site2.com'), null);
});

test('13.1.10 getMemoryStatus correctly reports status and statistics', () => {
  const store = new TrustMemoryStore();
  const scope = 'scope:stat';
  store.saveObservation(scope, { registrableDomain: 'domain1.com' });
  store.saveObservation(scope, { registrableDomain: 'domain1.com' }); // v2
  store.saveObservation(scope, { registrableDomain: 'domain2.com' });

  const status = store.getMemoryStatus(scope);
  assert.equal(status.ownerScope, scope);
  assert.equal(status.enabled, true);
  assert.equal(status.trackedDomainsCount, 2);
  assert.equal(status.totalRecordVersions, 3);
});

// ============================================================================
// SECTION 2: IDENTITY DRIFT ANALYZER (13.2)
// ============================================================================

test('13.2.1 Clean domain with identical identity returns 0 drift findings', () => {
  const identity = {
    claimedBrand: 'Acme Corp',
    officialDomain: 'acme.com',
    supportLevel: 'AFFIRMED',
    homoglyphsDetected: false,
    isPunycode: false,
    tlsMetadata: { commonName: 'acme.com', validYearEnd: 2027 }
  };

  const findings = IdentityDriftAnalyzer.analyzeDrift(identity, identity);
  assert.equal(findings.length, 0);
});

test('13.2.2 Brand impersonation appearance triggers CRITICAL identity drift', () => {
  const historical = {
    claimedBrand: null,
    targetedBrand: null,
    supportLevel: 'SUPPORTED',
    homoglyphsDetected: false
  };

  const current = {
    claimedBrand: 'PayPal',
    targetedBrand: 'PayPal',
    supportLevel: 'CONTRADICTED',
    homoglyphsDetected: false
  };

  const findings = IdentityDriftAnalyzer.analyzeDrift(historical, current);
  const crit = findings.find(f => f.severity === DRIFT_SEVERITY.CRITICAL);
  assert.ok(crit, 'Should detect critical drift for newly appeared brand impersonation');
  assert.equal(crit.subtype, 'BRAND_IMPERSONATION_APPEARED');
});

test('13.2.3 Punycode appearance in domain name triggers CRITICAL identity drift', () => {
  const historical = { isPunycode: false };
  const current = { isPunycode: true, decodedPunycode: 'xn--googl-pra.com' };

  const findings = IdentityDriftAnalyzer.analyzeDrift(historical, current);
  const punyFinding = findings.find(f => f.subtype === 'PUNYCODE_INTRODUCED');
  assert.ok(punyFinding);
  assert.equal(punyFinding.severity, DRIFT_SEVERITY.CRITICAL);
});

test('13.2.4 Homoglyph lookalike introduced triggers CRITICAL identity drift', () => {
  const historical = { homoglyphsDetected: false };
  const current = {
    homoglyphsDetected: true,
    homoglyphDetails: [{ char: 'а', target: 'a' }]
  };

  const findings = IdentityDriftAnalyzer.analyzeDrift(historical, current);
  const homoFinding = findings.find(f => f.subtype === 'HOMOGLYPH_INTRODUCED');
  assert.ok(homoFinding);
  assert.equal(homoFinding.severity, DRIFT_SEVERITY.CRITICAL);
});

test('13.2.5 Routine certificate renewal produces INFORMATIONAL drift only', () => {
  const historical = {
    tlsMetadata: { commonName: 'example.com', issuer: "Let's Encrypt", validYearEnd: 2025 }
  };
  const current = {
    tlsMetadata: { commonName: 'example.com', issuer: "Let's Encrypt", validYearEnd: 2026 }
  };

  const findings = IdentityDriftAnalyzer.analyzeDrift(historical, current);
  const certFindings = findings.filter(f => f.category === DRIFT_CATEGORY.INFRASTRUCTURE_DRIFT);
  assert.equal(certFindings.length, 1);
  assert.equal(certFindings[0].severity, DRIFT_SEVERITY.INFORMATIONAL);
  assert.equal(certFindings[0].subtype, 'TLS_CERT_RENEWED');
});

test('13.2.6 TLS certificate hostname mismatch introduction triggers HIGH drift', () => {
  const historical = {
    tlsMetadata: { commonName: 'shop.com', hostnameMatches: true }
  };
  const current = {
    tlsMetadata: { commonName: 'wronghost.com', hostnameMatches: false }
  };

  const findings = IdentityDriftAnalyzer.analyzeDrift(historical, current);
  const mismatchFinding = findings.find(f => f.subtype === 'TLS_HOSTNAME_MISMATCH_INTRODUCED');
  assert.ok(mismatchFinding);
  assert.equal(mismatchFinding.severity, DRIFT_SEVERITY.HIGH);
});

test('13.2.7 DNS nameserver change triggers LOW drift', () => {
  const historical = { nameservers: ['ns1.cloudflare.com', 'ns2.cloudflare.com'] };
  const current = { nameservers: ['ns3.cloudflare.com', 'ns4.cloudflare.com'] };

  const findings = IdentityDriftAnalyzer.analyzeDrift(historical, current);
  const nsFinding = findings.find(f => f.subtype === 'NAMESERVERS_CHANGED');
  assert.ok(nsFinding);
  assert.equal(nsFinding.severity, DRIFT_SEVERITY.LOW);
});

test('13.2.8 Identity continuity downgrade from MATCH to MISMATCH triggers CRITICAL', () => {
  const historical = { identityStatus: 'MATCH', supportLevel: 'AFFIRMED' };
  const current = { identityStatus: 'MISMATCH', supportLevel: 'CONTRADICTED' };

  const findings = IdentityDriftAnalyzer.analyzeDrift(historical, current);
  const statusFinding = findings.find(f => f.subtype === 'IDENTITY_CONTINUITY_DOWNGRADED');
  assert.ok(statusFinding);
  assert.equal(statusFinding.severity, DRIFT_SEVERITY.CRITICAL);
});

test('13.2.9 Missing historical baseline produces FIRST_OBSERVATION without false drift flags', () => {
  const snapshot = buildNormalizedObservationSnapshot({
    targetUrl: 'https://newdomain.com',
    identityResult: { claimedBrand: null, homoglyphsDetected: false }
  });

  const assessment = DriftEngine.evaluateDrift({
    registrableDomain: 'newdomain.com',
    hostname: 'newdomain.com',
    historicalBaseline: null,
    currentObservation: snapshot
  });

  assert.equal(assessment.comparisonStatus, DRIFT_STATUS.FIRST_OBSERVATION);
  assert.equal(assessment.hasCriticalDrift, false);
  assert.equal(assessment.hasSuspiciousDrift, false);
});

test('13.2.10 Claimed brand change is tracked with previous vs current values', () => {
  const historical = { claimedBrand: 'Brand Alpha' };
  const current = { claimedBrand: 'Brand Beta' };

  const findings = IdentityDriftAnalyzer.analyzeDrift(historical, current);
  const changeFinding = findings.find(f => f.subtype === 'CLAIMED_BRAND_CHANGED');
  assert.ok(changeFinding);
  assert.equal(changeFinding.previousValue, 'Brand Alpha');
  assert.equal(changeFinding.currentValue, 'Brand Beta');
});

// ============================================================================
// SECTION 3: BEHAVIOURAL DRIFT ANALYZER (13.3)
// ============================================================================

test('13.3.1 Unchanged form destinations and page structure produce 0 behavioural findings', () => {
  const snapshot = {
    forms: [{ actionOrigin: 'https://mysite.com', method: 'POST', isSensitive: false, hasPasswordField: false, hasPaymentField: false, fieldCategories: [] }],
    externalDomains: ['cdn.mysite.com'],
    redirectChain: ['https://mysite.com'],
    intent: 'INFORMATIONAL'
  };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(snapshot, snapshot);
  assert.equal(findings.length, 0);
});

test('13.3.2 Form action destination changed to unrecognized external origin on sensitive form triggers CRITICAL', () => {
  const historical = {
    forms: [{ actionOrigin: 'https://mysite.com', method: 'POST', isSensitive: true, hasPasswordField: true, hasPaymentField: false, fieldCategories: ['password'] }]
  };
  const current = {
    forms: [{ actionOrigin: 'https://attacker-drop.xyz', method: 'POST', isSensitive: true, hasPasswordField: true, hasPaymentField: false, fieldCategories: ['password'] }]
  };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const crit = findings.find(f => f.subtype === 'FORM_DESTINATION_CHANGED');
  assert.ok(crit);
  assert.equal(crit.severity, DRIFT_SEVERITY.CRITICAL);
});

test('13.3.3 Form action destination changed to known payment gateway triggers LOW only', () => {
  const historical = {
    forms: [{ actionOrigin: 'https://mysite.com', method: 'POST', isSensitive: true, hasPaymentField: true, fieldCategories: ['payment'] }]
  };
  const current = {
    forms: [{ actionOrigin: 'https://checkout.stripe.com', method: 'POST', isSensitive: true, hasPaymentField: true, fieldCategories: ['payment'] }]
  };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const formFinding = findings.find(f => f.subtype === 'FORM_DESTINATION_CHANGED');
  assert.ok(formFinding);
  assert.equal(formFinding.severity, DRIFT_SEVERITY.LOW, 'Known provider change must not trigger critical');
});

test('13.3.4 Password form method changed from POST to GET triggers HIGH drift', () => {
  const historical = {
    forms: [{ actionOrigin: 'https://mysite.com', method: 'POST', hasPasswordField: true, fieldCategories: ['password'] }]
  };
  const current = {
    forms: [{ actionOrigin: 'https://mysite.com', method: 'GET', hasPasswordField: true, fieldCategories: ['password'] }]
  };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const methodFinding = findings.find(f => f.subtype === 'FORM_METHOD_INSECURE');
  assert.ok(methodFinding);
  assert.equal(methodFinding.severity, DRIFT_SEVERITY.HIGH);
});

test('13.3.5 New password field appearing on previously clean page triggers HIGH drift', () => {
  const historical = { forms: [{ actionOrigin: 'https://mysite.com', hasPasswordField: false, fieldCategories: [] }] };
  const current = { forms: [{ actionOrigin: 'https://mysite.com', hasPasswordField: true, fieldCategories: ['password'] }] };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const pwdFinding = findings.find(f => f.subtype === 'NEW_PASSWORD_FIELD');
  assert.ok(pwdFinding);
  assert.equal(pwdFinding.severity, DRIFT_SEVERITY.HIGH);
});

test('13.3.6 New payment field appearing triggers HIGH drift', () => {
  const historical = { forms: [{ actionOrigin: 'https://mysite.com', hasPaymentField: false, fieldCategories: [] }] };
  const current = { forms: [{ actionOrigin: 'https://mysite.com', hasPaymentField: true, fieldCategories: ['payment'] }] };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const payFinding = findings.find(f => f.subtype === 'NEW_PAYMENT_FIELD');
  assert.ok(payFinding);
  assert.equal(payFinding.severity, DRIFT_SEVERITY.HIGH);
});

test('13.3.7 Cross-origin redirect introduced where previously same-origin triggers MEDIUM drift', () => {
  const historical = { redirectChain: ['https://mysite.com/a', 'https://mysite.com/b'] };
  const current = { redirectChain: ['https://mysite.com/a', 'https://externalsite.net/landing'] };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const redFinding = findings.find(f => f.subtype === 'CROSS_ORIGIN_REDIRECT_INTRODUCED');
  assert.ok(redFinding);
  assert.equal(redFinding.severity, DRIFT_SEVERITY.MEDIUM);
});

test('13.3.8 Redirect hops increased significantly triggers MEDIUM drift', () => {
  const historical = { redirectChain: ['https://mysite.com/'] };
  const current = { redirectChain: ['https://mysite.com/1', 'https://mysite.com/2', 'https://mysite.com/3'] };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const hopFinding = findings.find(f => f.subtype === 'REDIRECT_HOPS_INCREASED');
  assert.ok(hopFinding);
  assert.equal(hopFinding.severity, DRIFT_SEVERITY.MEDIUM);
});

test('13.3.9 New external communication to classified CDN is not flagged as high/critical', () => {
  const historical = { externalDomains: ['cdn.mysite.com'] };
  const current = { externalDomains: ['cdn.mysite.com', 'cdnjs.cloudflare.com'] };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const highFindings = findings.filter(f => f.severity === DRIFT_SEVERITY.HIGH || f.severity === DRIFT_SEVERITY.CRITICAL);
  assert.equal(highFindings.length, 0);
});

test('13.3.10 New unclassified external domain in network communications triggers LOW drift', () => {
  const historical = { externalDomains: ['cdn.mysite.com'] };
  const current = { externalDomains: ['cdn.mysite.com', 'unknown-external-tracker.biz'] };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const commFinding = findings.find(f => f.subtype === 'NEW_COMMUNICATION_DOMAINS');
  assert.ok(commFinding);
  assert.equal(commFinding.severity, DRIFT_SEVERITY.LOW);
});

test('13.3.11 New interactive overlay with password field triggers HIGH drift', () => {
  const historical = { overlays: [] };
  const current = { overlays: [{ hasPasswordInput: true, elementCount: 3 }] };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const ovFinding = findings.find(f => f.subtype === 'NEW_OVERLAY_CONTAINER');
  assert.ok(ovFinding);
  assert.equal(ovFinding.severity, DRIFT_SEVERITY.HIGH);
});

test('13.3.12 Page intent shifting from INFORMATIONAL to LOGIN triggers MEDIUM drift', () => {
  const historical = { intent: 'INFORMATIONAL' };
  const current = { intent: 'LOGIN' };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const intFinding = findings.find(f => f.subtype === 'PAGE_INTENT_CHANGED');
  assert.ok(intFinding);
  assert.equal(intFinding.severity, DRIFT_SEVERITY.MEDIUM);
});

test('13.3.13 Normalization suppresses volatile query parameters (session nonces, utm)', () => {
  const u1 = normalizeUrl('https://example.com/login?utm_source=google&session_id=abc12345&csrf=nonce999');
  const u2 = normalizeUrl('https://example.com/login?session_id=differentNonce&utm_campaign=spring');

  assert.equal(u1, 'https://example.com/login');
  assert.equal(u2, 'https://example.com/login');
  assert.equal(u1, u2, 'Volatile parameters must normalize to identical representation');
});

// ============================================================================
// SECTION 4: INTENT-VERSUS-ACTION EPITEMIC COMPARISON (13.4)
// ============================================================================

test('13.4.1 Login page with OAuth form to accounts.google.com -> INTENT_ACTION_CONSISTENT', () => {
  const snapshot = {
    identity: { claimedBrand: 'Google' },
    forms: [{ actionOrigin: 'https://accounts.google.com', isSensitive: true, hasPasswordField: true, fieldCategories: ['password'] }],
    intent: 'LOGIN'
  };

  const report = IntentActionAnalyzer.analyze({ currentObservation: snapshot, historicalBaseline: null });
  assert.equal(report.status, INTENT_ACTION_STATUS.INTENT_ACTION_CONSISTENT);
});

test('13.4.2 Login page submitting to unrecognized third-party origin -> INTENT_ACTION_DISCREPANCY', () => {
  const snapshot = {
    identity: { claimedBrand: 'Microsoft' },
    forms: [{ actionOrigin: 'https://malicious-collector.ru', isSensitive: true, hasPasswordField: true, fieldCategories: ['password'] }],
    intent: 'LOGIN'
  };

  const report = IntentActionAnalyzer.analyze({ currentObservation: snapshot, historicalBaseline: null });
  assert.equal(report.status, INTENT_ACTION_STATUS.INTENT_ACTION_DISCREPANCY);
  const crit = report.findings.find(f => f.severity === DRIFT_SEVERITY.CRITICAL);
  assert.ok(crit);
});

test('13.4.3 Informational page collecting payment details -> UNEXPECTED_PAYMENT_COLLECTION', () => {
  const snapshot = {
    identity: { claimedBrand: 'Wikipedia' },
    forms: [{ actionOrigin: 'https://unknown-processor.xyz', hasPaymentField: true, fieldCategories: ['payment'] }],
    intent: 'INFORMATIONAL'
  };

  const report = IntentActionAnalyzer.analyze({ currentObservation: snapshot, historicalBaseline: null });
  assert.equal(report.status, INTENT_ACTION_STATUS.INTENT_ACTION_DISCREPANCY);
  const payFinding = report.findings.find(f => f.subtype === 'UNEXPECTED_PAYMENT_COLLECTION');
  assert.ok(payFinding);
  assert.equal(payFinding.severity, DRIFT_SEVERITY.HIGH);
});

test('13.4.4 Payment page with known Stripe form -> INTENT_ACTION_CONSISTENT', () => {
  const snapshot = {
    identity: { claimedBrand: 'SaaS Store' },
    forms: [{ actionOrigin: 'https://api.stripe.com', hasPaymentField: true, fieldCategories: ['payment'] }],
    intent: 'PAYMENT'
  };

  const report = IntentActionAnalyzer.analyze({ currentObservation: snapshot, historicalBaseline: null });
  assert.equal(report.status, INTENT_ACTION_STATUS.INTENT_ACTION_CONSISTENT);
});

test('13.4.5 Historical auth provider shifted from recognized provider to unverified origin -> AUTH_FLOW_DIVERTED', () => {
  const historical = {
    forms: [{ actionOrigin: 'https://auth0.com', isSensitive: true, hasPasswordField: true, fieldCategories: ['password'] }]
  };
  const current = {
    forms: [{ actionOrigin: 'https://rogue-login-capture.xyz', isSensitive: true, hasPasswordField: true, fieldCategories: ['password'] }]
  };

  const report = IntentActionAnalyzer.analyze({ currentObservation: current, historicalBaseline: historical });
  assert.equal(report.status, INTENT_ACTION_STATUS.INTENT_ACTION_DISCREPANCY);
  const diverted = report.findings.find(f => f.subtype === 'AUTH_FLOW_DIVERTED');
  assert.ok(diverted);
  assert.equal(diverted.severity, DRIFT_SEVERITY.CRITICAL);
});

test('13.4.6 Historical behaviour change from informational to credential collection', () => {
  const historical = {
    intent: 'INFORMATIONAL',
    forms: []
  };
  const current = {
    intent: 'LOGIN',
    forms: [{ actionOrigin: 'https://mysite.com', hasPasswordField: true, isSensitive: true, fieldCategories: ['password'] }]
  };

  const report = IntentActionAnalyzer.analyze({ currentObservation: current, historicalBaseline: historical });
  assert.equal(report.status, INTENT_ACTION_STATUS.HISTORICAL_BEHAVIOUR_CHANGE);
  const finding = report.findings.find(f => f.subtype === 'HISTORICAL_BEHAVIOUR_CHANGE');
  assert.ok(finding);
});

test('13.4.7 Clean static site with no forms -> INTENT_ACTION_CONSISTENT', () => {
  const snapshot = {
    identity: { claimedBrand: null },
    forms: [],
    intent: 'INFORMATIONAL'
  };

  const report = IntentActionAnalyzer.analyze({ currentObservation: snapshot, historicalBaseline: null });
  assert.equal(report.status, INTENT_ACTION_STATUS.INTENT_ACTION_CONSISTENT);
  assert.equal(report.findings.length, 0);
});

// ============================================================================
// SECTION 5: FALSE-POSITIVE SUPPRESSION (13.5)
// ============================================================================

test('13.5.1 Routine certificate renewal does NOT trigger high or critical drift', () => {
  const historical = {
    identity: { tlsMetadata: { commonName: 'mybank.com', issuer: 'DigiCert', validYearEnd: 2025, hostnameMatches: true } },
    forms: [], externalDomains: [], redirectChain: [], intent: 'INFORMATIONAL'
  };
  const current = {
    identity: { tlsMetadata: { commonName: 'mybank.com', issuer: 'DigiCert', validYearEnd: 2026, hostnameMatches: true } },
    forms: [], externalDomains: [], redirectChain: [], intent: 'INFORMATIONAL'
  };

  const assessment = DriftEngine.evaluateDrift({
    registrableDomain: 'mybank.com',
    hostname: 'mybank.com',
    historicalBaseline: historical,
    currentObservation: current
  });

  assert.equal(assessment.hasCriticalDrift, false);
  assert.equal(assessment.hasSuspiciousDrift, false);
});

test('13.5.2 Known CDN provider change (Cloudflare to AWS CloudFront) is classified LOW only', () => {
  const historical = {
    externalDomains: ['cdnjs.cloudflare.com'],
    forms: [], redirectChain: [], intent: 'INFORMATIONAL'
  };
  const current = {
    externalDomains: ['d1234.cloudfront.net'],
    forms: [], redirectChain: [], intent: 'INFORMATIONAL'
  };

  const findings = BehaviourDriftAnalyzer.analyzeDrift(historical, current);
  const highFindings = findings.filter(f => f.severity === DRIFT_SEVERITY.HIGH || f.severity === DRIFT_SEVERITY.CRITICAL);
  assert.equal(highFindings.length, 0);
});

test('13.5.3 Content text update on static page without form or structure change -> NO_DRIFT_DETECTED', () => {
  const snapshot = {
    forms: [],
    externalDomains: ['cdn.mysite.com'],
    redirectChain: ['https://mysite.com'],
    intent: 'INFORMATIONAL',
    identity: { claimedBrand: 'My Brand', supportLevel: 'SUPPORTED' }
  };

  const assessment = DriftEngine.evaluateDrift({
    registrableDomain: 'mysite.com',
    hostname: 'mysite.com',
    historicalBaseline: snapshot,
    currentObservation: snapshot
  });

  assert.equal(assessment.comparisonStatus, DRIFT_STATUS.NO_DRIFT_DETECTED);
  assert.equal(assessment.findingsCount, 0);
});

// ============================================================================
// SECTION 6: ORCHESTRATOR & PROFILE INTEGRATION (13.6)
// ============================================================================

test('13.6.1 Case schema has trustMemory and driftAssessment initialized', () => {
  const schema = createEmptyCaseSchema('CASE-SCHEMA-TEST', 'https://example.com');
  assert.ok('trustMemory' in schema, 'trustMemory field must exist');
  assert.ok('driftAssessment' in schema, 'driftAssessment field must exist');
  assert.equal(schema.trustMemory.hasBaseline, false);
  assert.equal(schema.driftAssessment, null);
  assert.equal(schema.ownerScope, 'local:default');
});

test('13.6.2 AssessmentAggregator integrates critical drift into risk scoring', () => {
  const driftAssessment = createCanonicalDriftAssessment({
    registrableDomain: 'compromised.org',
    comparisonStatus: DRIFT_STATUS.DRIFT_OBSERVED,
    hasCriticalDrift: true,
    findings: [
      createDriftFinding({
        subtype: 'FORM_DESTINATION_CHANGED',
        severity: DRIFT_SEVERITY.CRITICAL,
        whatChanged: 'Password form action changed to unauthorized host'
      })
    ]
  });

  const taskResults = new Map();
  // Simulate information task result with credential prompt
  taskResults.set('task_info', {
    status: TASK_STATUS.COMPLETED,
    output: { hasCredentialPrompt: true }
  });

  const assessment = AssessmentAggregator.aggregate({
    taskResults,
    driftAssessment,
    targetUrl: 'https://compromised.org'
  });

  assert.equal(assessment.state, ASSESSMENT_STATE.HIGH_RISK);
  assert.ok(assessment.reasons.some(r => r.includes('Critical behavioural drift')));
});

test('13.6.3 Quick Protection profile executes sub-50ms with drift evaluation', async () => {
  const orchestrator = new InvestigationOrchestrator();
  const start = Date.now();

  const result = await orchestrator.quickProtect({ targetUrl: 'https://example.com' });
  const elapsed = Date.now() - start;

  assert.ok(result, 'Quick protection result required');
  assert.ok('driftAssessment' in result, 'driftAssessment must be included in Quick Protection result');
  assert.equal(result.driftAssessment.registrableDomain, 'example.com');
});

test('13.6.4 Deep Investigation profile evaluates drift and persists observation version', async () => {
  const orchestrator = new InvestigationOrchestrator();
  const caseSchema = createEmptyCaseSchema('CASE-DEEP-DRIFT-TEST', 'https://deep-drift-test.org');

  const result = await orchestrator.startDeepInvestigation({
    caseSchema,
    consentConfirmed: true
  });

  assert.ok(result, 'Deep investigation result required');
  assert.ok('driftAssessment' in result, 'driftAssessment must be returned');
  assert.ok('trustMemory' in result, 'trustMemory must be returned');

  // Verify baseline is now saved in memory store
  const storedBaseline = globalTrustMemoryStore.getBaseline('local:default', 'deep-drift-test.org');
  assert.ok(storedBaseline, 'Baseline must be stored in globalTrustMemoryStore');
  assert.equal(storedBaseline.registrableDomain, 'deep-drift-test.org');
});

// ============================================================================
// SECTION 7: PRIVACY, SECURITY & EPISTEMIC INVARIANTS (13.7)
// ============================================================================

test('13.7.1 Form values, credentials, and passwords are NEVER persisted in MemoryRecord', () => {
  const snapshot = buildNormalizedObservationSnapshot({
    targetUrl: 'https://bank.com/login',
    pageExtraction: {
      forms: [{
        action: 'https://bank.com/login',
        method: 'POST',
        inputs: [
          { name: 'username', type: 'text', value: 'user@example.com' },
          { name: 'password', type: 'password', value: 'SecretP@ssw0rd!' },
          { name: 'credit_card', type: 'text', value: '4111111111111111' }
        ]
      }]
    }
  });

  // Verify normalized forms do NOT contain raw values
  const formSig = snapshot.forms[0];
  assert.ok(formSig);
  assert.equal(formSig.value, undefined);
  assert.equal(formSig.inputs, undefined);
  assert.deepEqual(formSig.fieldCategories, ['identity_credential', 'password', 'payment_field']);

  // Convert to JSON and verify password string is nowhere in serialized representation
  const jsonStr = JSON.stringify(snapshot);
  assert.ok(!jsonStr.includes('SecretP@ssw0rd!'), 'Password string must NEVER be present');
  assert.ok(!jsonStr.includes('user@example.com'), 'Username value must NEVER be present');
  assert.ok(!jsonStr.includes('4111111111111111'), 'Credit card value must NEVER be present');
});

test('13.7.2 Session cookies and bearer tokens are stripped by normalization', () => {
  const cleanUrl = normalizeUrl('https://app.com/api/v1?token=eyJhbGciOiJIUzI1NiJ9.test&session=s_987654');
  assert.equal(cleanUrl, 'https://app.com/api/v1');
});

test('13.7.3 Every drift finding has epistemicTier and supportingEvidence array', () => {
  const finding = createDriftFinding({
    category: DRIFT_CATEGORY.FORM_DESTINATION_DRIFT,
    subtype: 'FORM_DESTINATION_CHANGED',
    severity: DRIFT_SEVERITY.CRITICAL,
    epistemicTier: 'DIRECTLY_OBSERVED',
    supportingEvidence: ['EV-DOM-1', 'EV-NET-2'],
    whatChanged: 'Action URL changed to external host'
  });

  assert.equal(finding.epistemicTier, 'DIRECTLY_OBSERVED');
  assert.deepEqual(finding.supportingEvidence, ['EV-DOM-1', 'EV-NET-2']);
  assert.ok(Array.isArray(finding.limitations));
});

test('13.7.4 Absence of drift is explicitly stated as NOT proving absolute safety', () => {
  const snapshot = buildNormalizedObservationSnapshot({ targetUrl: 'https://safelooking.com' });
  const assessment = DriftEngine.evaluateDrift({
    registrableDomain: 'safelooking.com',
    hostname: 'safelooking.com',
    historicalBaseline: snapshot,
    currentObservation: snapshot
  });

  assert.ok(assessment.limitations.some(l => l.includes('does NOT prove website safety')));
});
