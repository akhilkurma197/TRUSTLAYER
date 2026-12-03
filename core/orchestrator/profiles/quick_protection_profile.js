/**
 * Trust Layer — Quick Protection Profile Executor
 * Powers automatic, lightweight protection delivered through the Chrome extension.
 * Operates within a 1-3 second target without launching heavy browser automation or Mode C.
 */

import {
  EXECUTION_PROFILE,
  TASK_PRIORITY,
  createIntelligenceTask,
  createResourceBudget
} from '../contracts.js';
import { TaskScheduler } from '../task_scheduler.js';
import { ResourceBudgetTracker } from '../resource_budget.js';
import { AssessmentAggregator } from '../assessment_aggregator.js';
import { parseDomainAnatomy } from '../../identity/public_suffix.js';
import {
  globalTrustMemoryStore,
  DriftEngine,
  buildNormalizedObservationSnapshot
} from '../../memory/index.js';
import { IntegrityEngine } from '../../integrity/index.js';

const HANDOFF_DATA_FIELDS = Object.freeze({
  url: ['redactedUrl', 'decision', 'explanation'],
  model: ['modelName', 'prediction', 'probabilityPhishing', 'confidence', 'confidenceLevel', 'isCalibrated', 'abstain'],
  rules: ['classification', 'ruleScore'],
  reputation: ['status', 'isTrustedAnchor', 'category', 'reputationScore', 'source', 'freshness', 'provenance'],
  entity: ['hostname', 'registrableDomain', 'publicSuffix', 'brandName', 'organizationName', 'officialDomain',
    'claimedBrandName', 'observedDomain', 'identityContinuity', 'supportLevel', 'hasHomoglyphs', 'isPunycode'],
  host: ['hostname', 'dnsStatus', 'ipAddresses', 'nameservers', 'asn', 'subjectCN', 'subjectAltNames',
    'isExpired', 'isSelfSigned', 'hostnameMatch'],
  information: ['hasCredentialPrompt', 'hasCrossDomainSensitiveForm'],
  breakpoint: ['claimedBrandName', 'officialDomain', 'observedDomain', 'findingType', 'severity']
});

function projectHandoffData(category, data) {
  const allowed = HANDOFF_DATA_FIELDS[category];
  if (!allowed || !data || typeof data !== 'object' || Array.isArray(data)) return {};
  const projected = {};
  for (const key of allowed) {
    const value = data[key];
    if (typeof value === 'string' || typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))) {
      projected[key] = typeof value === 'string' ? value.slice(0, 500) : value;
    } else if (Array.isArray(value) && ['ipAddresses', 'nameservers', 'subjectAltNames'].includes(key)) {
      projected[key] = value.filter(item => typeof item === 'string').slice(0, 16).map(item => item.slice(0, 253));
    }
  }
  if (category === 'rules' && Array.isArray(data.rulesTriggered)) {
    projected.rulesTriggered = data.rulesTriggered.slice(0, 24).flatMap(rule => {
      if (!rule || typeof rule !== 'object') return [];
      const safe = {};
      for (const key of ['ruleId', 'id', 'name', 'severity']) {
        if (typeof rule[key] === 'string') safe[key] = rule[key].slice(0, 120);
      }
      return [safe];
    });
  }
  return projected;
}

export class QuickProtectionProfile {
  constructor({ serviceRegistry, evidencePool, cache = null, onEvent = null, now = () => Date.now() }) {
    this.serviceRegistry = serviceRegistry;
    this.evidencePool = evidencePool;
    this.cache = cache;
    this.onEvent = onEvent;
    this.now = now;
  }

  /**
   * Execute lightweight Quick Protection assessment.
   */
  async execute({ targetUrl, targetType = 'URL', passiveObservation = null, budgetOverrides = {}, abortSignal = null, ownerScope = 'local:default' } = {}) {
    const startTime = this.now();
    const budget = createResourceBudget(EXECUTION_PROFILE.QUICK_PROTECTION, budgetOverrides);
    const budgetTracker = new ResourceBudgetTracker(budget, { now: this.now });
    const scheduler = new TaskScheduler({
      budgetTracker,
      concurrency: budget.maxConcurrentTasks,
      abortSignal,
      onEvent: this.onEvent
    });

    // Schedule safe, independent checks in parallel
    // 1. URL Intelligence Task (Immediate Priority)
    const urlService = this.serviceRegistry.get('url_intelligence');
    if (urlService) {
      const task = createIntelligenceTask({
        id: 'task_url',
        serviceId: 'url_intelligence',
        priority: TASK_PRIORITY.IMMEDIATE,
        inputs: { targetUrl },
        timeoutMs: 1500
      });
      scheduler.schedule(task, async (inputs, signal) => {
        const res = await urlService.execute({ targetUrl: inputs.targetUrl, signal });
        if (res.evidenceItems) {
          for (const ev of res.evidenceItems) this.evidencePool.addEvidence(ev);
        }
        return res;
      });
    }

    // 2. Identity Intelligence Task (High Priority, quickOnly: true)
    const identityService = this.serviceRegistry.get('identity_intelligence');
    if (identityService) {
      const task = createIntelligenceTask({
        id: 'task_identity',
        serviceId: 'identity_intelligence',
        priority: TASK_PRIORITY.HIGH,
        inputs: { targetUrl, targetType, passiveObservation },
        timeoutMs: 1500
      });
      scheduler.schedule(task, async (inputs, signal) => {
        const res = await identityService.execute({
          targetUrl: inputs.targetUrl,
          targetType: inputs.targetType,
          passiveObservation: inputs.passiveObservation,
          quickOnly: true,
          signal
        });
        if (res.evidenceItems) {
          for (const ev of res.evidenceItems) this.evidencePool.addEvidence(ev);
        }
        return res;
      });
    }

    // 3. Page Understanding (if passive observation provided by extension)
    const pageService = this.serviceRegistry.get('page_understanding');
    if (pageService && passiveObservation) {
      const task = createIntelligenceTask({
        id: 'task_page',
        serviceId: 'page_understanding',
        priority: TASK_PRIORITY.HIGH,
        inputs: { passiveObservation, targetUrl },
        timeoutMs: 1000
      });
      scheduler.schedule(task, async (inputs, signal) => {
        const res = await pageService.execute({
          profile: EXECUTION_PROFILE.QUICK_PROTECTION,
          passiveObservation: inputs.passiveObservation,
          targetUrl: inputs.targetUrl,
          signal
        });
        if (res.evidenceItems) {
          for (const ev of res.evidenceItems) this.evidencePool.addEvidence(ev);
        }
        return res;
      });
    }

    // 4. Information Intelligence (if passive observation has form/fields)
    const infoService = this.serviceRegistry.get('information_intelligence');
    if (infoService && passiveObservation) {
      const task = createIntelligenceTask({
        id: 'task_info',
        serviceId: 'information_intelligence',
        priority: TASK_PRIORITY.NORMAL,
        inputs: { passiveObservation },
        dependencies: pageService && passiveObservation ? ['task_page'] : [],
        timeoutMs: 800
      });
      scheduler.schedule(task, async (inputs, signal) => {
        const pageOut = inputs.task_page;
        const res = await infoService.execute({
          requestedFields: pageOut?.requestedInformation || [],
          forms: passiveObservation.form ? [passiveObservation.form] : [],
          pageOrigin: passiveObservation.pageOrigin,
          signal
        });
        if (res.evidenceItems) {
          for (const ev of res.evidenceItems) this.evidencePool.addEvidence(ev);
        }
        return res;
      });
    }

    // Run parallel execution
    const taskResults = await scheduler.executeAll();
    const durationMs = this.now() - startTime;

    // Milestone 4: Trust Memory Retrieval & Lightweight Drift Evaluation
    let driftAssessment = null;
    let registrableDomain = null;
    let hostname = null;
    const finalOwnerScope = ownerScope || 'local:default';

    try {
      const u = new URL(targetUrl);
      hostname = u.hostname.toLowerCase();
      const anatomy = parseDomainAnatomy(hostname);
      registrableDomain = anatomy.registrableDomain || hostname;

      const baseline = globalTrustMemoryStore.getBaseline(finalOwnerScope, registrableDomain);
      const identityRes = taskResults.get('task_identity')?.output;

      const currentObservation = buildNormalizedObservationSnapshot({
        targetUrl,
        identityResult: identityRes,
        passiveObservation,
        forms: passiveObservation?.form ? [passiveObservation.form] : []
      });

      driftAssessment = DriftEngine.evaluateDrift({
        registrableDomain,
        hostname,
        ownerScope,
        historicalBaseline: baseline,
        currentObservation,
        profile: EXECUTION_PROFILE.QUICK_PROTECTION
      });
    } catch {}

    // Milestone 5: Lightweight Website Integrity Evaluation (sub-50ms)
    let integrityAssessment = null;
    try {
      integrityAssessment = IntegrityEngine.evaluateIntegrity({
        targetUrl,
        forms: passiveObservation?.form ? [passiveObservation.form] : [],
        buttons: passiveObservation?.label ? [{ label: passiveObservation.label, text: passiveObservation.label }] : [],
        evidenceLedger: this.evidencePool.toArray()
      });
    } catch {}

    // Aggregate into calibrated assessment
    const assessment = AssessmentAggregator.aggregate({
      profile: EXECUTION_PROFILE.QUICK_PROTECTION,
      taskResults,
      evidencePool: this.evidencePool,
      targetUrl,
      budgetSnapshot: budgetTracker.snapshot(),
      driftAssessment,
      integrityAssessment
    });

    const urlTaskOut = taskResults.get('task_url')?.output;
    const urlAssessment = urlTaskOut?.urlAssessment || null;

    return {
      profile: EXECUTION_PROFILE.QUICK_PROTECTION,
      targetUrl,
      assessment,
      driftAssessment,
      integrityAssessment,
      urlAssessment,
      taskResults: Object.fromEntries(taskResults),
      evidence: this.evidencePool.toArray(),
      durationMs,
      completedAt: this.now()
    };
  }

  /**
   * Create a secure, documented handoff payload for the extension to request Deep Investigation.
   * Transfers only assessment and validated evidence references — zero secrets or sensitive state.
   */
  createDeepInvestigationHandoff(quickResult) {
    if (!quickResult || !quickResult.assessment) {
      throw new TypeError('Valid Quick Protection result is required to prepare a handoff.');
    }

    return {
      version: 1,
      targetUrl: quickResult.targetUrl,
      sourceProfile: EXECUTION_PROFILE.QUICK_PROTECTION,
      generatedAt: this.now(),
      assessmentSnapshot: {
        state: quickResult.assessment.state,
        riskLevel: quickResult.assessment.riskLevel,
        confidence: quickResult.assessment.confidence,
        headline: quickResult.assessment.headline,
        summary: quickResult.assessment.summary,
        reasons: quickResult.assessment.reasons
      },
      reusableEvidence: (quickResult.evidence || []).map(ev => ({
        id: ev.id,
        type: ev.type,
        category: ev.category,
        title: ev.title,
        detail: ev.detail,
        timestamp: ev.timestamp,
        epistemicTier: ev.epistemicTier,
        source: 'quick_protection_handoff',
        originalSource: typeof ev.source === 'string' ? ev.source.slice(0, 80) : 'unknown',
        handoffSource: 'quick_protection_handoff',
        data: projectHandoffData(ev.category, ev.data)
      }))
    };
  }
}
