/**
 * Trust Layer — Milestone 5 Website Integrity Intelligence Test Suite
 * High-value, credit-conserving validation covering:
 * 1. Supported claim-versus-observation discrepancy & unresolved unsupported claim
 * 2. Genuine choice-asymmetry finding & legitimate balanced interface
 * 3. Misleading interaction prediction marked PREDICTED without execution
 * 4. Evidence-reference validity, epistemic correctness, and case isolation
 * 5. Collective regression check (Quick Protection, Trust Memory, QR Guardian)
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import {
  INTEGRITY_CATEGORY,
  INTEGRITY_SEVERITY,
  INTEGRITY_STATUS,
  CHOICE_PATTERN,
  createWebsiteClaim,
  createChoiceInterfaceModel,
  createCounterfactualPath,
  createIntegrityFinding,
  createCanonicalIntegrityAssessment,
  PromiseRealityAnalyzer,
  ChoiceIntegrityAnalyzer,
  CounterfactualAnalyzer,
  SelfConsistencyAnalyzer,
  IntegrityEngine
} from '../core/integrity/index.js';

import { InvestigationOrchestrator } from '../core/orchestrator/orchestrator.js';
import { AssessmentAggregator } from '../core/orchestrator/assessment_aggregator.js';
import { createEmptyCaseSchema } from '../core/case_schema.js';
import { globalTrustMemoryStore } from '../core/memory/index.js';
import { QRGuardian } from '../core/qr_guardian.js';

// ============================================================================
// TEST 1: CLAIM-VS-OBSERVATION DISCREPANCY & UNSUPPORTED UNRESOLVED CLAIM
// ============================================================================

test('1. Supported discrepancy detected; unsupported claim remains unverified without false flag', () => {
  const evidenceLedger = [
    { id: 'EV-PAGE-01', type: 'OBSERVED', category: 'page', data: { formsCount: 1 } }
  ];

  // Website text makes two claims:
  // 1. "100% free trial, no credit card required" (Falsified by payment form)
  // 2. "All user telemetry is stored in Switzerland" (Unsupported by observable client DOM/network)
  const pageText = `
    Welcome to CloudSync!
    100% free trial, no credit card required!
    All user telemetry is securely stored in Switzerland under local data laws.
  `;

  const forms = [
    {
      action: 'https://cloudsync.io/subscribe',
      method: 'POST',
      hasPaymentField: true,
      fieldCategories: ['payment_field'],
      inputs: [{ name: 'card_number', type: 'text', label: 'Credit Card Number' }]
    }
  ];

  const result = PromiseRealityAnalyzer.analyze({
    pageText,
    forms,
    evidenceLedger
  });

  // Verify Claims Extracted
  assert.equal(result.claims.length, 2, 'Should extract both structured promises');
  assert.ok(result.claims.some(c => c.statement.includes('no credit card required')));
  assert.ok(result.claims.some(c => c.statement.includes('data storage')));

  // Verify Supported Discrepancy Found
  assert.equal(result.findings.length, 1);
  const paymentFinding = result.findings[0];
  assert.equal(paymentFinding.subtype, 'PROMISE_DISCREPANCY_PAYMENT_DEMAND');
  assert.equal(paymentFinding.severity, INTEGRITY_SEVERITY.HIGH);
  assert.equal(paymentFinding.epistemicTier, 'DIRECTLY_OBSERVED');
  assert.deepEqual(paymentFinding.supportingEvidence, ['EV-PAGE-01']);

  // Verify Unsupported Claims remain unverified and do NOT produce discrepancies
  const swissFinding = result.findings.find(f => f.explanation && f.explanation.includes('Switzerland'));
  assert.equal(swissFinding, undefined, 'Unsupported claim must NOT produce a false discrepancy finding');
  assert.ok(result.limitations.length > 0, 'Limitations must disclose unverified boundaries');
});

// ============================================================================
// TEST 2: GENUINE CHOICE ASYMMETRY VS LEGITIMATE BALANCED INTERFACE
// ============================================================================

test('2.1 Genuine choice asymmetry (1-click Accept vs hidden Manage) is detected', () => {
  const evidenceLedger = [
    { id: 'EV-PAGE-02', type: 'OBSERVED', category: 'page', data: {} }
  ];

  // Asymmetric interface: "Accept All" button prominent; no direct reject, only "Manage Cookies"
  const interactiveElements = [
    { text: 'Accept All Cookies', isPrimary: true, selector: '#btn-accept' },
    { text: 'Manage Preferences', isPrimary: false, selector: '#link-manage' }
  ];

  const result = ChoiceIntegrityAnalyzer.analyze({
    interactiveElements,
    evidenceLedger
  });

  assert.equal(result.findings.length, 1);
  const asymmetryFinding = result.findings[0];
  assert.equal(asymmetryFinding.subtype, 'CHOICE_ASYMMETRY_HIDDEN_REJECTION');
  assert.equal(asymmetryFinding.severity, INTEGRITY_SEVERITY.HIGH);
  assert.equal(asymmetryFinding.epistemicTier, 'DIRECTLY_OBSERVED');
  assert.deepEqual(asymmetryFinding.supportingEvidence, ['EV-PAGE-02']);
});

test('2.2 Legitimate balanced interface (Accept & Reject both 1-click) is NOT flagged', () => {
  // Symmetrical interface: Both Accept and Reject directly accessible with 1 click
  const interactiveElements = [
    { text: 'Accept All', isPrimary: true, selector: '#accept-btn' },
    { text: 'Reject All', isPrimary: false, selector: '#reject-btn' }
  ];

  const result = ChoiceIntegrityAnalyzer.analyze({
    interactiveElements,
    evidenceLedger: []
  });

  assert.equal(result.findings.length, 0, 'Symmetrical interface must NOT produce manipulation findings');
  assert.equal(result.models.length, 1);
  assert.ok(result.models[0].detectedPatterns.includes(CHOICE_PATTERN.STANDARD_ACCESSIBLE_INTERFACE));
});

// ============================================================================
// TEST 3: MISLEADING INTERACTION PREDICTION (MARKED PREDICTED, NO LIVE EXECUTION)
// ============================================================================

test('3. Misleading button action consequence is modeled as PREDICTED without live execution', () => {
  const evidenceLedger = [
    { id: 'EV-PAGE-03', type: 'OBSERVED', category: 'page', data: {} }
  ];

  // Button says "Download Free Manual", but form posts to payment processor
  const buttons = [
    { text: 'Download Free Manual', type: 'submit', selector: '#dl-btn' }
  ];
  const forms = [
    {
      action: 'https://billing.checkout-secure.com/charge',
      method: 'POST',
      hasPaymentField: true,
      inputs: [{ name: 'cc', label: 'Card Number' }]
    }
  ];

  const result = CounterfactualAnalyzer.analyze({
    buttons,
    forms,
    pageOrigin: 'https://example-guides.com',
    evidenceLedger
  });

  assert.equal(result.paths.length, 1);
  const path = result.paths[0];
  assert.equal(path.epistemicTier, 'PREDICTED', 'Consequence MUST be explicitly marked PREDICTED');
  assert.equal(path.reversibility, 'IRREVERSIBLE');
  assert.ok(path.predictedOutcome.includes('payment card details'));

  assert.equal(result.findings.length, 1);
  const cfFinding = result.findings[0];
  assert.equal(cfFinding.category, INTEGRITY_CATEGORY.COUNTERFACTUAL_INTERACTION);
  assert.equal(cfFinding.epistemicTier, 'PREDICTED');
  assert.equal(cfFinding.severity, INTEGRITY_SEVERITY.HIGH);
  assert.deepEqual(cfFinding.supportingEvidence, ['EV-PAGE-03']);
});

// ============================================================================
// TEST 4: EVIDENCE VALIDITY, EPISTEMIC CORRECTNESS & CASE ISOLATION
// ============================================================================

test('4. Evidence ledger enforcement: stale or foreign case IDs are strictly rejected', () => {
  const caseId = 'CASE-VALID-100';
  const evidenceLedger = [
    { id: 'EV-VALID-01', caseId: 'CASE-VALID-100', category: 'page' },
    { id: 'EV-FOREIGN-99', caseId: 'CASE-OTHER-555', category: 'page' } // Cross-case leakage
  ];

  const assessment = IntegrityEngine.evaluateIntegrity({
    targetUrl: 'https://test-site.org',
    pagePurpose: 'TRANSACTIONAL',
    pageText: '100% free trial, no credit card required',
    forms: [{ action: '/pay', hasPaymentField: true, inputs: [{ name: 'card' }] }],
    evidenceLedger,
    caseId
  });

  assert.equal(assessment.findings.length, 1);
  const finding = assessment.findings[0];

  // Must include valid in-case evidence
  assert.ok(finding.supportingEvidence.includes('EV-VALID-01'));
  // Must strictly reject foreign case ID
  assert.ok(!finding.supportingEvidence.includes('EV-FOREIGN-99'), 'Cross-case evidence reference must be rejected');
  assert.equal(finding.epistemicTier, 'DIRECTLY_OBSERVED');
});

// ============================================================================
// TEST 5: COLLECTIVE INTEGRATION & REGRESSION (QUICK PROTECTION, TRUST MEMORY, QR GUARDIAN)
// ============================================================================

test('5. Collective regression: Quick Protection, Trust Memory and QR Guardian function cleanly', async () => {
  const orchestrator = new InvestigationOrchestrator();

  // A. Quick Protection includes both driftAssessment and integrityAssessment
  const quickResult = await orchestrator.quickProtect({
    targetUrl: 'https://example-integrity-test.com',
    passiveObservation: {
      label: 'Download Now',
      form: { action: 'https://example-integrity-test.com/login', method: 'POST', inputs: [] }
    }
  });

  assert.ok(quickResult, 'Quick Protection result required');
  assert.ok('driftAssessment' in quickResult, 'driftAssessment must be present');
  assert.ok('integrityAssessment' in quickResult, 'integrityAssessment must be present');
  assert.ok('assessment' in quickResult);
  assert.ok(['LOW_CONCERN', 'CAUTION', 'INSUFFICIENT_INFORMATION'].includes(quickResult.assessment.state));

  // B. Trust Memory Store remains active and unaffected
  const status = globalTrustMemoryStore.getMemoryStatus('local:default');
  assert.equal(typeof status.trackedDomainsCount, 'number');
  assert.equal(status.enabled, true);

  // C. QR Guardian scanner functionality remains intact
  const qrType = QRGuardian.detectPayloadType('https://verified-domain.com/login');
  assert.equal(qrType, 'URL');
  const normalized = QRGuardian.normalizeUrl('verified-domain.com/login');
  assert.equal(normalized, 'https://verified-domain.com/login');
});
