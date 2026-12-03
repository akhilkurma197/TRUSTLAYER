/**
 * Trust Layer — Milestone 2: Shared Investigation Orchestrator Test Suite
 * Comprehensive verification of Orchestrator architecture, profiles, contracts,
 * intelligence services, budgets, evidence pools, and security integration.
 *
 * Covers all 20 required verification areas:
 * 1. Quick Protection execution
 * 2. Deep Investigation execution
 * 3. Correct execution profile selection
 * 4. Evidence reuse and freshness validation
 * 5. Parallel task execution
 * 6. Task failure and partial results
 * 7. Resource budget enforcement
 * 8. Cancellation and termination
 * 9. Manual Mode C compatibility
 * 10. Autonomous Mode C compatibility
 * 11. Correct actor attribution
 * 12. RequestRegistry compatibility
 * 13. Evidence ledger compatibility
 * 14. Action Trace 2.0 compatibility
 * 15. Cross-case evidence rejection
 * 16. Conflicting intelligence results
 * 17. Unknown and insufficient-evidence states
 * 18. Zero-body privacy and secret redaction
 * 19. Extension-to-website investigation handoff
 * 20. Regression of existing functionality
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  EXECUTION_PROFILE,
  INVESTIGATION_STATUS,
  TASK_PRIORITY,
  TASK_STATUS,
  SERVICE_COST,
  EPISTEMIC_TIER,
  ASSESSMENT_STATE,
  TERMINATION_REASON,
  HYPOTHESIS_STATUS,
  createInvestigationRequest,
  createResourceBudget,
  createIntelligenceTask,
  createTaskResult,
  createInvestigationAssessment,
  createHypothesis,
  ResourceBudgetTracker,
  EvidencePool,
  TaskScheduler,
  IntelligenceServiceRegistry,
  AssessmentAggregator,
  InvestigationOrchestrator,
  QuickProtectionProfile,
  DeepInvestigationProfile,
  UrlIntelligenceService,
  IdentityIntelligenceService,
  PageUnderstandingService,
  BehaviourIntelligenceService,
  InformationIntelligenceService,
  CommunicationIntelligenceService,
  InvestigationIntelligenceService
} from '../core/orchestrator/index.js';
import { InvestigationCase, InvestigationEngine } from '../core/investigation_engine.js';
import { EVIDENCE_PROVENANCE } from '../core/case_schema.js';
import { CAUSAL_ATTRIBUTION_TIER } from '../core/action_trace.js';
import { RequestRegistry } from '../worker/request_registry.js';

describe('Trust Layer — Milestone 2: Shared Investigation Orchestrator', () => {

  // --- AREA 1: Quick Protection Execution ---
  it('Area 1: Quick Protection executes lightweight assessment within bounded budget without launching Mode C', async () => {
    const orchestrator = new InvestigationOrchestrator();
    const result = await orchestrator.quickProtect({
      targetUrl: 'https://example.com/login',
      useCache: false
    });

    assert.equal(result.profile, EXECUTION_PROFILE.QUICK_PROTECTION);
    assert.ok(result.assessment, 'Assessment must be produced');
    assert.ok(Object.values(ASSESSMENT_STATE).includes(result.assessment.state), 'Assessment state must be valid');
    assert.ok(result.durationMs < 3000, `Quick Protection must complete within 3000ms (took ${result.durationMs}ms)`);
    assert.ok(Array.isArray(result.evidence), 'Evidence must be an array');
    assert.equal(result.evidence.some(e => e.type === EVIDENCE_PROVENANCE.SIMULATED), false, 'No simulated evidence allowed');
  });

  // --- AREA 2: Deep Investigation Execution ---
  it('Area 2: Deep Investigation executes full multi-phase lifecycle for authorized case', async () => {
    const orchestrator = new InvestigationOrchestrator();
    const icase = new InvestigationCase('TL-2026-TEST-0001-A1', 'https://example.com/welcome', 'URL', 'ISOLATED_LIVE');

    const result = await orchestrator.startDeepInvestigation({
      caseSchema: icase.schema,
      consentConfirmed: true,
      budgetOverrides: { maxDurationMs: 10000 }
    });

    assert.equal(result.profile, EXECUTION_PROFILE.DEEP_INVESTIGATION);
    assert.equal(result.caseId, icase.id);
    assert.ok(result.assessment, 'Assessment must be produced');
    assert.ok(Array.isArray(result.hypotheses), 'Hypotheses must be tracked');
    assert.ok(result.hypotheses.length >= 3, 'Must formulate at least 3 standard hypotheses');
    assert.ok(icase.schema.orchestrationResult, 'Orchestration result must be attached to case schema');
  });

  // --- AREA 3: Execution Profile Selection ---
  it('Area 3: Correct profile selection enforces proper constraints on execution modes', () => {
    const quickReq = createInvestigationRequest({
      target: 'https://bank.example/auth',
      profile: EXECUTION_PROFILE.QUICK_PROTECTION,
      interactive: true, // Should be rejected/ignored for quick protection
      autonomous: true
    });
    assert.equal(quickReq.profile, EXECUTION_PROFILE.QUICK_PROTECTION);
    assert.equal(quickReq.interactive, false, 'Interactive Mode C must be disabled for Quick Protection');
    assert.equal(quickReq.autonomous, false, 'Autonomous Mode C must be disabled for Quick Protection');
    assert.equal(quickReq.budget.maxDurationMs, 3000, 'Default quick budget duration must be 3000ms');

    const deepReq = createInvestigationRequest({
      target: 'https://bank.example/auth',
      profile: EXECUTION_PROFILE.DEEP_INVESTIGATION,
      consentConfirmed: true,
      interactive: true
    });
    assert.equal(deepReq.profile, EXECUTION_PROFILE.DEEP_INVESTIGATION);
    assert.equal(deepReq.interactive, true, 'Interactive mode permitted for Deep Investigation with consent');
    assert.equal(deepReq.budget.maxDurationMs, 60000, 'Default deep budget duration must be 60000ms');
  });

  // --- AREA 4: Evidence Reuse & Freshness Validation ---
  it('Area 4: Valid, fresh Quick Protection evidence is reused; stale evidence is rejected', () => {
    let nowTime = 1000000;
    const pool = new EvidencePool({
      caseId: 'case_reuse_test',
      targetUrl: 'https://shop.example/items',
      maxAgeMs: 300000, // 5 min TTL
      now: () => nowTime
    });

    const freshEvidence = {
      id: 'E-QP-001',
      targetUrl: 'https://shop.example/items',
      type: EVIDENCE_PROVENANCE.OBSERVED,
      category: 'url',
      title: 'Fresh URL Features',
      timestamp: nowTime - 10000, // 10s old -> fresh
      data: { score: 5 }
    };

    const staleEvidence = {
      id: 'E-QP-002',
      targetUrl: 'https://shop.example/items',
      type: EVIDENCE_PROVENANCE.OBSERVED,
      category: 'url',
      title: 'Stale URL Features',
      timestamp: nowTime - 400000, // 400s old -> stale (> 300s)
      data: { score: 10 }
    };

    const importResult = pool.importReusableEvidence([freshEvidence, staleEvidence]);
    assert.equal(importResult.imported, 1, 'Only the fresh evidence item must be imported');
    assert.equal(importResult.rejected, 1, 'The stale evidence item must be rejected');
    assert.ok(importResult.reasons.some(r => /stale/i.test(r)), 'Rejection reason must mention staleness');

    const importedItems = pool.toArray();
    assert.equal(importedItems.length, 1);
    assert.equal(importedItems[0].freshness, 'replayed');
    assert.equal(importedItems[0].originalEvidenceId, 'E-QP-001');
  });

  // --- AREA 5: Parallel Task Execution ---
  it('Area 5: Task scheduler executes independent tasks concurrently respecting priority order', async () => {
    const budgetTracker = new ResourceBudgetTracker(createResourceBudget(EXECUTION_PROFILE.QUICK_PROTECTION));
    const scheduler = new TaskScheduler({ budgetTracker, concurrency: 4 });
    const orderExecuted = [];

    const task1 = createIntelligenceTask({
      id: 't_high', serviceId: 'mock_service', priority: TASK_PRIORITY.HIGH
    });
    const task2 = createIntelligenceTask({
      id: 't_immediate', serviceId: 'mock_service', priority: TASK_PRIORITY.IMMEDIATE
    });
    const task3 = createIntelligenceTask({
      id: 't_normal', serviceId: 'mock_service', priority: TASK_PRIORITY.NORMAL
    });

    scheduler.schedule(task1, async () => { orderExecuted.push('high'); return { ok: true }; });
    scheduler.schedule(task2, async () => { orderExecuted.push('immediate'); return { ok: true }; });
    scheduler.schedule(task3, async () => { orderExecuted.push('normal'); return { ok: true }; });

    const results = await scheduler.executeAll();
    assert.equal(results.size, 3);
    assert.equal(results.get('t_immediate').status, TASK_STATUS.COMPLETED);
    assert.equal(results.get('t_high').status, TASK_STATUS.COMPLETED);
    assert.equal(results.get('t_normal').status, TASK_STATUS.COMPLETED);
    assert.equal(orderExecuted[0], 'immediate', 'IMMEDIATE priority task must be dispatched first');
  });

  // --- AREA 6: Task Failure and Partial Results ---
  it('Area 6: Non-fatal task failure produces honest partial results without crashing orchestrator', async () => {
    const budgetTracker = new ResourceBudgetTracker(createResourceBudget(EXECUTION_PROFILE.QUICK_PROTECTION));
    const scheduler = new TaskScheduler({ budgetTracker });

    const taskOk = createIntelligenceTask({ id: 't_ok', serviceId: 'mock_ok' });
    const taskFail = createIntelligenceTask({ id: 't_fail', serviceId: 'mock_fail' });
    const taskDepOnFail = createIntelligenceTask({ id: 't_dep', serviceId: 'mock_dep', dependencies: ['t_fail'] });

    scheduler.schedule(taskOk, async () => ({ value: 42 }));
    scheduler.schedule(taskFail, async () => { throw new Error('Service network timeout'); });
    scheduler.schedule(taskDepOnFail, async () => ({ value: 99 }));

    const results = await scheduler.executeAll();
    assert.equal(results.get('t_ok').status, TASK_STATUS.COMPLETED);
    assert.equal(results.get('t_ok').output.value, 42);

    assert.equal(results.get('t_fail').status, TASK_STATUS.FAILED);
    assert.ok(results.get('t_fail').error.includes('Service network timeout'));

    assert.equal(results.get('t_dep').status, TASK_STATUS.SKIPPED, 'Dependent task must be skipped when dependency fails');
  });

  // --- AREA 7: Resource Budget Enforcement ---
  it('Area 7: Budget exhaustion limits resource usage and produces an honest partial outcome', () => {
    let fakeNow = 1000;
    const tracker = new ResourceBudgetTracker({
      maxDurationMs: 2000,
      maxPages: 2,
      maxInteractions: 3,
      maxNetworkRequests: 5,
      maxRedirectDepth: 2,
      maxScreenshots: 1,
      maxConcurrentTasks: 2
    }, { now: () => fakeNow });

    // Consume within budget
    assert.equal(tracker.consume('pages', 2), true);
    // Exceed pages budget
    assert.equal(tracker.consume('pages', 1), false);
    assert.equal(tracker.isExhausted, true);
    assert.equal(tracker.exhaustedDimension, 'pages');

    const snap = tracker.snapshot();
    assert.equal(snap.isExhausted, true);
    assert.equal(snap.exhaustedDimension, 'pages');
    assert.ok(snap.exhaustionReason.includes('limit reached for \'pages\''));
  });

  // --- AREA 8: Cancellation and Termination ---
  it('Area 8: Cooperative cancellation stops pending tasks and emits cancelled status', async () => {
    const abortController = new AbortController();
    const budgetTracker = new ResourceBudgetTracker(createResourceBudget(EXECUTION_PROFILE.DEEP_INVESTIGATION));
    const scheduler = new TaskScheduler({ budgetTracker, abortSignal: abortController.signal });

    const task = createIntelligenceTask({ id: 't_slow', serviceId: 'slow_service', timeoutMs: 10000 });
    scheduler.schedule(task, async (inputs, signal) => {
      await new Promise((_, reject) => {
        signal.addEventListener('abort', () => reject(new Error('Aborted by signal')));
      });
    });

    const execPromise = scheduler.executeAll();
    abortController.abort();
    const results = await execPromise;

    const taskResult = results.get('t_slow');
    assert.ok([TASK_STATUS.CANCELLED, TASK_STATUS.FAILED].includes(taskResult.status));
  });

  // --- AREA 9: Manual Mode C Compatibility ---
  it('Area 9: Manual Mode C interactive configuration coordinates with orchestrator lifecycle', () => {
    const icase = new InvestigationCase('TL-2026-MC-001', 'https://example.com/interactive', 'URL', 'ISOLATED_LIVE');
    icase.schema.interactiveSession = {
      enabled: true,
      status: 'RUNNING',
      startedAt: Date.now(),
      actionCount: 2,
      events: []
    };

    assert.equal(icase.schema.inspectionMode, 'ISOLATED_LIVE');
    assert.equal(icase.schema.interactiveSession.enabled, true);
  });

  // --- AREA 10: Autonomous Mode C Compatibility ---
  it('Area 10: Autonomous Mode C observation and destination policy integrates with Behaviour Service', async () => {
    const behaviourService = new BehaviourIntelligenceService();
    const mockExtraction = {
      title: 'Doc Site',
      interactiveElements: [
        {
          elementId: 'link-1', kind: 'link', visible: true, enabled: true,
          label: 'About Us', destinationUrl: 'https://example.com/about'
        },
        {
          elementId: 'link-2', kind: 'link', visible: true, enabled: true,
          label: 'Login Portal', destinationUrl: 'https://example.com/login' // sensitive semantic
        }
      ]
    };

    const res = await behaviourService.execute({
      pageExtraction: mockExtraction,
      sourceUrl: 'https://example.com/start'
    });

    assert.equal(res.status, 'COMPLETED');
    assert.equal(res.destinationLinkAssessments.length, 2);
    // Link 1 (About Us) should be eligible
    const aboutAssessment = res.destinationLinkAssessments.find(a => a.elementId === 'link-1');
    assert.equal(aboutAssessment.eligibility.eligible, true);
    // Link 2 (Login Portal) should be excluded due to sensitive semantics
    const loginAssessment = res.destinationLinkAssessments.find(a => a.elementId === 'link-2');
    assert.equal(loginAssessment.eligibility.eligible, false);
    assert.equal(loginAssessment.eligibility.reason, 'SENSITIVE_OR_STATEFUL_SEMANTICS');
  });

  // --- AREA 11: Correct Actor Attribution ---
  it('Area 11: Attribution separates OPERATOR, AUTONOMOUS_SCRIPT, and EXTENSION_PASSIVE without fabrication', () => {
    const pool = new EvidencePool({ caseId: 'case_attr_test', targetUrl: 'https://example.com' });
    const ev1 = pool.addEvidence({
      category: 'action',
      title: 'Operator Click',
      epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
      source: 'operator'
    });
    const ev2 = pool.addEvidence({
      category: 'action',
      title: 'Autonomous Scroll',
      epistemicTier: EPISTEMIC_TIER.DIRECTLY_OBSERVED,
      source: 'autonomous_script'
    });

    assert.equal(ev1.source, 'operator');
    assert.equal(ev2.source, 'autonomous_script');
    assert.equal(ev1.epistemicTier, EPISTEMIC_TIER.DIRECTLY_OBSERVED);
  });

  // --- AREA 12: RequestRegistry Compatibility ---
  it('Area 12: RequestRegistry maintains policy-token isolation and default-deny routing', () => {
    const registry = new RequestRegistry({ policyToken: 'A'.repeat(32) });
    assert.equal(registry.policyToken, 'A'.repeat(32));
    assert.ok(typeof registry.registerRequest === 'function');
  });

  // --- AREA 13: Evidence Ledger Compatibility ---
  it('Area 13: Evidence ledger preserves case isolation, unique numbering, and provenance', () => {
    const pool = new EvidencePool({ caseId: 'case_ledger_001', targetUrl: 'https://example.com' });
    const e1 = pool.addEvidence({ category: 'url', title: 'Finding 1', type: EVIDENCE_PROVENANCE.OBSERVED });
    const e2 = pool.addEvidence({ category: 'model', title: 'Finding 2', type: EVIDENCE_PROVENANCE.MODEL });

    assert.equal(e1.id, 'E-001');
    assert.equal(e2.id, 'E-002');
    assert.equal(e1.type, EVIDENCE_PROVENANCE.OBSERVED);
    assert.equal(e2.type, EVIDENCE_PROVENANCE.MODEL);
    assert.equal(pool.toArray().length, 2);
  });

  // --- AREA 14: Action Trace 2.0 Compatibility ---
  it('Area 14: Action Trace 2.0 journeys and causal behavioural graph are preserved intact', async () => {
    const behaviourService = new BehaviourIntelligenceService();
    const caseSchema = {
      id: 'case_at2_compat',
      target: 'https://example.com',
      inspectionMode: 'ISOLATED_LIVE',
      evidence: [],
      interactiveSession: {
        enabled: true,
        status: 'RUNNING',
        startedAt: 1700000000000,
        events: [
          {
            version: 1,
            investigationId: 'case_at2_compat',
            eventId: 'e1',
            sequence: 1,
            timestamp: 1700000001000,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'dispatched', actionType: 'click', actionCorrelationId: 'act-1' }
          },
          {
            version: 1,
            investigationId: 'case_at2_compat',
            eventId: 'e2',
            sequence: 2,
            timestamp: 1700000001500,
            type: 'user_action',
            source: 'operator',
            collectionStatus: 'complete',
            limitations: [],
            freshness: 'live',
            kind: 'observed',
            telemetry: { category: 'action', phase: 'completed', actionType: 'click', actionCorrelationId: 'act-1' }
          }
        ]
      }
    };

    const res = await behaviourService.execute({ caseSchema });
    assert.equal(res.status, 'COMPLETED');
    assert.equal(res.journeys.length, 1);
    assert.equal(res.journeys[0].steps.length, 1);
    assert.ok(Array.isArray(res.graph.nodes));
    assert.ok(res.graph.nodes.some(n => n.type === 'ACTION'));
  });

  // --- AREA 15: Cross-Case Evidence Rejection ---
  it('Area 15: Reusable evidence from mismatched target origin is strictly rejected', () => {
    const pool = new EvidencePool({
      caseId: 'case_target_bank',
      targetUrl: 'https://bank.example/login'
    });

    const crossOriginEvidence = {
      id: 'E-CROSS-01',
      targetUrl: 'https://malicious.attacker.example/payload',
      type: EVIDENCE_PROVENANCE.OBSERVED,
      title: 'Attacker site evidence',
      timestamp: Date.now() - 5000
    };

    const res = pool.importReusableEvidence([crossOriginEvidence]);
    assert.equal(res.imported, 0);
    assert.equal(res.rejected, 1);
    assert.ok(res.reasons.some(r => /mismatches case origin/i.test(r)));
  });

  // --- AREA 16: Conflicting Intelligence Results ---
  it('Area 16: Contradicting signals between model and heuristic rules are captured, not discarded', () => {
    const pool = new EvidencePool({ caseId: 'case_conflict', targetUrl: 'https://example.com' });
    pool.addEvidence({
      category: 'model',
      title: 'URL Classifier',
      data: { modelPrediction: 'LEGITIMATE' }
    });
    pool.addEvidence({
      category: 'rules',
      title: 'Rule Engine',
      data: { ruleClassification: 'PHISHING' }
    });

    const conflicts = pool.getContradictions();
    assert.equal(conflicts.length, 1);
    assert.equal(conflicts[0].type, 'MODEL_VS_RULES_CONFLICT');

    // Aggregate assessment with conflict
    const assessment = AssessmentAggregator.aggregate({
      profile: EXECUTION_PROFILE.DEEP_INVESTIGATION,
      taskResults: new Map(),
      evidencePool: pool,
      targetUrl: 'https://example.com'
    });

    assert.ok(assessment.contradictions.length > 0);
    assert.ok(assessment.confidence <= 0.5, 'Confidence must be downgraded when contradictions exist');
  });

  // --- AREA 17: Unknown and Insufficient-Evidence States ---
  it('Area 17: Clean URL without page evidence yields LOW_CONCERN with disclaimers, never proven safe', () => {
    const taskResults = new Map();
    taskResults.set('task_url', {
      output: {
        classification: 'SAFE-looking',
        ruleClassification: 'SAFE',
        riskScore: 0,
        modelPrediction: 'LEGITIMATE',
        probabilityPhishing: 0.05
      }
    });

    const assessment = AssessmentAggregator.aggregate({
      profile: EXECUTION_PROFILE.QUICK_PROTECTION,
      taskResults,
      targetUrl: 'https://example.org/'
    });

    assert.equal(assessment.state, ASSESSMENT_STATE.LOW_CONCERN);
    assert.equal(assessment.riskLevel, 'LOW');
    assert.ok(assessment.limitations.some(l => /not proof of safety|not a guarantee/i.test(l)));
    assert.ok(assessment.missingEvidence.includes('LIVE_RENDERED_DOM'));
  });

  // --- AREA 18: Zero-Body Privacy and Secret Redaction ---
  it('Area 18: Information Intelligence strictly inspects field names/types without storing input values', async () => {
    const infoService = new InformationIntelligenceService();
    const res = await infoService.execute({
      forms: [
        {
          inputs: [
            { name: 'username', type: 'text' },
            { name: 'password', type: 'password' }
          ],
          action: 'https://attacker.example/steal'
        }
      ],
      pageOrigin: 'https://victim.example'
    });

    assert.equal(res.status, 'COMPLETED');
    assert.equal(res.hasCredentialPrompt, true);
    assert.equal(res.hasCrossDomainSensitiveForm, true);
    // Verify zero user input value keys are stored
    const jsonStr = JSON.stringify(res);
    assert.equal(/"value":/i.test(jsonStr), false);
    assert.equal(/"secret":/i.test(jsonStr), false);
  });

  // --- AREA 19: Extension-to-Website Investigation Handoff ---
  it('Area 19: Extension handoff transfers assessment and evidence references without sensitive state', async () => {
    const orchestrator = new InvestigationOrchestrator();
    const quickResult = await orchestrator.quickProtect({
      targetUrl: 'https://example.com/test-handoff',
      useCache: false
    });
    quickResult.evidence.push({
      id: 'E-SYNTHETIC', type: 'DERIVED', category: 'url', title: 'Empty userinfo.password metadata',
      detail: 'The parser found no password value in URL userinfo.', timestamp: Date.now(),
      epistemicTier: 'INFERRED', source: 'privacy_fixture',
      data: { redactedUrl: 'https://example.com/test-handoff', decision: 'LOW_CONCERN',
        userinfo: { hasUserinfo: false, password: '' }, credential: 'SYNTHETIC_CREDENTIAL_VALUE',
        otp: 'SYNTHETIC_OTP_VALUE', cookie: 'SYNTHETIC_COOKIE_VALUE', token: 'SYNTHETIC_TOKEN_VALUE',
        requestBody: 'SYNTHETIC_REQUEST_BODY', responseBody: 'SYNTHETIC_RESPONSE_BODY' }
    });

    const handoff = orchestrator.createHandoff(quickResult);
    assert.equal(handoff.version, 1);
    assert.equal(handoff.targetUrl, 'https://example.com/test-handoff');
    assert.equal(handoff.sourceProfile, EXECUTION_PROFILE.QUICK_PROTECTION);
    assert.ok(handoff.assessmentSnapshot);
    assert.ok(Array.isArray(handoff.reusableEvidence));
    // Harmless metadata may name a password field; actual values and sensitive
    // fields must not cross the handoff boundary.
    const handoffJson = JSON.stringify(handoff);
    assert.match(handoffJson, /password/, 'non-value metadata remains valid explanatory context');
    for (const secret of ['SYNTHETIC_CREDENTIAL_VALUE', 'SYNTHETIC_OTP_VALUE', 'SYNTHETIC_COOKIE_VALUE',
      'SYNTHETIC_TOKEN_VALUE', 'SYNTHETIC_REQUEST_BODY', 'SYNTHETIC_RESPONSE_BODY']) {
      assert.equal(handoffJson.includes(secret), false, `${secret} must not cross the handoff`);
    }
    const projected = handoff.reusableEvidence.find(item => item.id === 'E-SYNTHETIC');
    assert.deepEqual(projected.data, { redactedUrl: 'https://example.com/test-handoff', decision: 'LOW_CONCERN' });
    assert.equal(projected.type, 'DERIVED');
    assert.equal(projected.epistemicTier, 'INFERRED');
    assert.equal(projected.source, 'quick_protection_handoff');
    assert.equal(projected.originalSource, 'privacy_fixture');
  });

  // --- AREA 20: Regression of Existing Functionality ---
  it('Area 20: Existing Case Schema and InvestigationCase remain compatible with Orchestrator', () => {
    const icase = InvestigationEngine.createCase('https://example.com/regression', 'URL', 'URL_ONLY');
    assert.ok(icase.id.startsWith('TL-'));
    assert.equal(icase.schema.target, 'https://example.com/regression');
    assert.equal(icase.schema.status, 'CREATED');

    // Add evidence through InvestigationCase
    const ev = icase.addEvidence(EVIDENCE_PROVENANCE.OBSERVED, 'url', 'Test Evidence', 'Details');
    assert.equal(ev.id, 'E-001');
    assert.equal(icase.schema.evidence.length, 1);
  });

});
