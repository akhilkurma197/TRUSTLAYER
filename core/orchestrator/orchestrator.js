/**
 * Trust Layer — Central Investigation Orchestrator
 * Coordinates Quick Protection and Deep Investigation profiles using shared
 * intelligence services, evidence contracts, and security infrastructure.
 */

import {
  EXECUTION_PROFILE,
  INVESTIGATION_STATUS,
  createInvestigationRequest,
  createResourceBudget
} from './contracts.js';
import { IntelligenceServiceRegistry } from './intelligence_registry.js';
import { EvidencePool } from './evidence_pool.js';
import { QuickProtectionProfile } from './profiles/quick_protection_profile.js';
import { DeepInvestigationProfile } from './profiles/deep_investigation_profile.js';
import { BoundedAnalysisCache, extensionUrlIdentity } from '../extension_intelligence.js';

// Default Intelligence Services
import { UrlIntelligenceService } from './services/url_intelligence_service.js';
import { IdentityIntelligenceService } from './services/identity_intelligence_service.js';
import { PageUnderstandingService } from './services/page_understanding_service.js';
import { BehaviourIntelligenceService } from './services/behaviour_intelligence_service.js';
import { InformationIntelligenceService } from './services/information_intelligence_service.js';
import { CommunicationIntelligenceService } from './services/communication_intelligence_service.js';
import { InvestigationIntelligenceService } from './services/investigation_intelligence_service.js';

export class InvestigationOrchestrator {
  constructor({ maxCachedEntries = 256, cacheTtlMs = 5 * 60_000, now = () => Date.now() } = {}) {
    this.now = now;
    this.registry = new IntelligenceServiceRegistry();
    this.activeInvestigations = new Map(); // caseId -> OrchestratedCase
    this.eventListeners = new Map(); // event -> Set of callbacks
    this.cache = new BoundedAnalysisCache({ maxEntries: maxCachedEntries, ttlMs: cacheTtlMs, now: this.now });

    this._registerDefaultServices();
  }

  _registerDefaultServices() {
    this.registry.register(new UrlIntelligenceService());
    this.registry.register(new IdentityIntelligenceService());
    this.registry.register(new PageUnderstandingService());
    this.registry.register(new BehaviourIntelligenceService());
    this.registry.register(new InformationIntelligenceService());
    this.registry.register(new CommunicationIntelligenceService());
    this.registry.register(new InvestigationIntelligenceService());
  }

  /**
   * Register a custom or future intelligence service.
   */
  registerService(service) {
    return this.registry.register(service);
  }

  /**
   * Subscribe to orchestrator lifecycle events.
   */
  on(event, callback) {
    if (typeof callback !== 'function') return this;
    if (!this.eventListeners.has(event)) {
      this.eventListeners.set(event, new Set());
    }
    this.eventListeners.get(event).add(callback);
    return this;
  }

  emit(event, data) {
    const payload = { event, data, timestamp: this.now() };
    const direct = this.eventListeners.get(event);
    if (direct) {
      for (const cb of direct) {
        try { cb(payload); } catch {}
      }
    }
    const wildcard = this.eventListeners.get('*');
    if (wildcard) {
      for (const cb of wildcard) {
        try { cb(payload); } catch {}
      }
    }
  }

  /**
   * Execute Quick Protection profile (lightweight, 1-3s, extension-facing).
   */
  async quickProtect({
    targetUrl,
    targetType = 'URL',
    passiveObservation = null,
    budgetOverrides = {},
    abortSignal = null,
    useCache = true
  } = {}) {
    if (!targetUrl || typeof targetUrl !== 'string') {
      throw new TypeError('Quick Protection requires a valid target URL.');
    }

    const cleanTarget = targetUrl.trim();
    const identityKey = extensionUrlIdentity(cleanTarget);

    const runAnalysis = async () => {
      const ephemeralCaseId = `quick_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      const evidencePool = new EvidencePool({
        caseId: ephemeralCaseId,
        targetUrl: cleanTarget,
        now: this.now
      });

      const profile = new QuickProtectionProfile({
        serviceRegistry: this.registry,
        evidencePool,
        onEvent: (ev, data) => this.emit(ev, data),
        now: this.now
      });

      return await profile.execute({
        targetUrl: cleanTarget,
        targetType,
        passiveObservation,
        budgetOverrides,
        abortSignal
      });
    };

    if (useCache && identityKey && !passiveObservation) {
      const cached = await this.cache.getOrAnalyze(identityKey, runAnalysis);
      return {
        ...cached.result,
        cacheStatus: cached.cached ? 'HIT' : 'MISS'
      };
    }

    const directResult = await runAnalysis();
    return {
      ...directResult,
      cacheStatus: 'BYPASS'
    };
  }

  /**
   * Execute Deep Investigation profile (thorough, user-initiated, website-facing).
   */
  async startDeepInvestigation({
    caseSchema,
    reusableEvidence = [],
    consentConfirmed = false,
    interactive = false,
    autonomous = false,
    budgetOverrides = {},
    abortSignal = null,
    liveInspectorFn = null,
    // true when the case already holds evidence and an assessment from the
    // isolated Mode C pipeline: orchestrator evidence is appended (OE- ids) and
    // the rendered-evidence assessment is preserved rather than replaced.
    mergeIntoExistingCase = false
  } = {}) {
    if (!caseSchema || typeof caseSchema !== 'object' || !caseSchema.id) {
      throw new TypeError('Deep Investigation requires a valid caseSchema with an id.');
    }

    const caseId = caseSchema.id;
    const targetUrl = caseSchema.target;

    const evidencePool = new EvidencePool({
      caseId,
      targetUrl,
      now: this.now,
      idPrefix: mergeIntoExistingCase ? 'OE' : 'E'
    });

    const profile = new DeepInvestigationProfile({
      serviceRegistry: this.registry,
      evidencePool,
      onEvent: (ev, data) => {
        this.emit(ev, { caseId, ...data });
        if (typeof caseSchema.emit === 'function') {
          caseSchema.emit(ev, data);
        }
      },
      now: this.now
    });

    const orchestratedCase = {
      caseId,
      profile: EXECUTION_PROFILE.DEEP_INVESTIGATION,
      status: INVESTIGATION_STATUS.ACTIVE,
      startedAt: this.now(),
      abortController: new AbortController(),
      result: null
    };

    this.activeInvestigations.set(caseId, orchestratedCase);

    const mergedSignal = abortSignal || orchestratedCase.abortController.signal;

    try {
      const result = await profile.execute({
        caseSchema,
        reusableEvidence,
        consentConfirmed,
        interactive,
        autonomous,
        budgetOverrides,
        abortSignal: mergedSignal,
        liveInspectorFn
      });

      orchestratedCase.status = result.budgetSnapshot?.isExhausted
        ? INVESTIGATION_STATUS.BUDGET_EXHAUSTED
        : INVESTIGATION_STATUS.COMPLETED;
      orchestratedCase.result = result;

      // Sync back into canonical caseSchema
      caseSchema.orchestrationResult = result;
      if (mergeIntoExistingCase) {
        const existing = Array.isArray(caseSchema.evidence) ? caseSchema.evidence : [];
        const known = new Set(existing.map(item => item?.id));
        caseSchema.evidence = [...existing, ...evidencePool.toArray().filter(item => !known.has(item.id))];
        caseSchema.orchestrationMerge = { mergedAt: this.now(), source: 'MODE_C_OBSERVATIONS', preservedAssessment: true,
          note: 'Specialist services evaluated the observations captured by the isolated browser; Mode C was not run again.' };
        return result;
      }
      caseSchema.evidence = evidencePool.toArray();
      if (result.assessment) {
        caseSchema.assessment.riskLevel = result.assessment.riskLevel;
        caseSchema.assessment.headline = result.assessment.headline;
        caseSchema.assessment.summary = result.assessment.summary;
        caseSchema.assessment.reasons = result.assessment.reasons;
        caseSchema.assessment.supporting_evidence_ids = result.assessment.supportingEvidenceIds;
        caseSchema.assessment.missing_evidence = result.assessment.missingEvidence;
        caseSchema.assessment.limitations = result.assessment.limitations;
      }

      return result;
    } catch (err) {
      orchestratedCase.status = mergedSignal.aborted ? INVESTIGATION_STATUS.CANCELLED : INVESTIGATION_STATUS.FAILED;
      orchestratedCase.error = err.message;
      throw err;
    } finally {
      // Finished investigations are not retained indefinitely (bounded registry).
      if (this.activeInvestigations.size > 200) {
        for (const [id, item] of this.activeInvestigations) {
          if (this.activeInvestigations.size <= 200) break;
          if (item.status !== INVESTIGATION_STATUS.ACTIVE) this.activeInvestigations.delete(id);
        }
      }
    }
  }

  /**
   * Cancel an ongoing deep investigation.
   */
  cancelInvestigation(caseId, reason = 'Cancelled by user') {
    const item = this.activeInvestigations.get(caseId);
    if (!item) return false;
    item.status = INVESTIGATION_STATUS.CANCELLED;
    item.abortController.abort(reason);
    this.emit('investigation_cancelled', { caseId, reason });
    return true;
  }

  /**
   * Get live status of an investigation.
   */
  getInvestigation(caseId) {
    return this.activeInvestigations.get(caseId) || null;
  }

  /**
   * Create an extension handoff bundle from a Quick Protection result.
   */
  createHandoff(quickResult) {
    const dummyPool = new EvidencePool({ caseId: 'handoff', now: this.now });
    const profile = new QuickProtectionProfile({ serviceRegistry: this.registry, evidencePool: dummyPool, now: this.now });
    return profile.createDeepInvestigationHandoff(quickResult);
  }
}
