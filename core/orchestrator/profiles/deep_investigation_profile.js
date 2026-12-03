/**
 * Trust Layer — Deep Investigation Profile Executor
 * Powers detailed, user-requested, autonomous investigations via the website console.
 * Implements adaptive hypothesis-driven investigation, budget enforcement, and Mode C coordination.
 */

import {
  EXECUTION_PROFILE,
  TASK_PRIORITY,
  HYPOTHESIS_STATUS,
  createIntelligenceTask,
  createResourceBudget,
  createHypothesis
} from '../contracts.js';
import { TaskScheduler } from '../task_scheduler.js';
import { ResourceBudgetTracker } from '../resource_budget.js';
import { AssessmentAggregator } from '../assessment_aggregator.js';
import { parseDomainAnatomy } from '../../identity/public_suffix.js';
import {
  globalTrustMemoryStore,
  DriftEngine,
  buildNormalizedObservationSnapshot,
  MEMORY_COLLECTION_COMPLETENESS
} from '../../memory/index.js';
import { IntegrityEngine } from '../../integrity/index.js';

export class DeepInvestigationProfile {
  constructor({ serviceRegistry, evidencePool, onEvent = null, now = () => Date.now() }) {
    this.serviceRegistry = serviceRegistry;
    this.evidencePool = evidencePool;
    this.onEvent = onEvent;
    this.now = now;
    this.hypotheses = [];
  }

  _emit(event, data) {
    if (typeof this.onEvent === 'function') {
      try { this.onEvent(event, data); } catch {}
    }
  }

  /**
   * Execute full Deep Investigation lifecycle.
   */
  async execute({
    caseSchema,
    reusableEvidence = [],
    consentConfirmed = false,
    interactive = false,
    autonomous = false,
    budgetOverrides = {},
    abortSignal = null,
    liveInspectorFn = null // optional injected Mode C inspector
  } = {}) {
    const startTime = this.now();
    const targetUrl = caseSchema.target;
    const budget = createResourceBudget(EXECUTION_PROFILE.DEEP_INVESTIGATION, budgetOverrides);
    const budgetTracker = new ResourceBudgetTracker(budget, {
      now: this.now,
      onBudgetExhausted: (details) => this._emit('budget_exhausted', details)
    });

    const scheduler = new TaskScheduler({
      budgetTracker,
      concurrency: budget.maxConcurrentTasks,
      abortSignal,
      onEvent: this.onEvent
    });

    this._emit('investigation_started', { caseId: caseSchema.id, targetUrl, profile: EXECUTION_PROFILE.DEEP_INVESTIGATION });

    // Step 1: Replay & Import compatible Quick Protection evidence
    let replayResult = { imported: 0, rejected: 0 };
    if (Array.isArray(reusableEvidence) && reusableEvidence.length > 0) {
      replayResult = this.evidencePool.importReusableEvidence(reusableEvidence);
      this._emit('evidence_replayed', replayResult);
    }

    // Step 2: Adaptive Hypothesis Formulation
    this._formulateInitialHypotheses(targetUrl);

    // Step 3: Phase 1 Tasks — Fast URL and Identity Reconnaissance
    const urlService = this.serviceRegistry.get('url_intelligence');
    if (urlService) {
      const task = createIntelligenceTask({
        id: 'task_url',
        serviceId: 'url_intelligence',
        priority: TASK_PRIORITY.IMMEDIATE,
        inputs: { targetUrl },
        timeoutMs: 3000
      });
      scheduler.schedule(task, async (inputs, signal) => {
        const res = await urlService.execute({ targetUrl: inputs.targetUrl, signal });
        if (res.evidenceItems) {
          for (const ev of res.evidenceItems) this.evidencePool.addEvidence(ev);
        }
        return res;
      });
    }

    const identityService = this.serviceRegistry.get('identity_intelligence');
    if (identityService) {
      const task = createIntelligenceTask({
        id: 'task_identity',
        serviceId: 'identity_intelligence',
        priority: TASK_PRIORITY.HIGH,
        inputs: {
          targetUrl,
          targetType: caseSchema.targetType,
          passiveObservation: caseSchema.extensionSourceObservation || null,
          pageIntent: caseSchema.pageIntent || caseSchema.extensionPageIntent || null,
          dnsResult: caseSchema.domainAnalysis?.dnsRecords?.length ? caseSchema.domainAnalysis : null,
          tlsMetadata: caseSchema.domainAnalysis?.tlsMetadata || null,
          redirectChain: caseSchema.redirectAssessment?.redirectChain || [],
          forms: caseSchema.liveInspection?.pageExtraction?.forms || []
        },
        timeoutMs: 5000
      });
      scheduler.schedule(task, async (inputs, signal) => {
        const res = await identityService.execute({
          targetUrl: inputs.targetUrl,
          targetType: inputs.targetType,
          passiveObservation: inputs.passiveObservation,
          pageIntent: inputs.pageIntent,
          dnsResult: inputs.dnsResult,
          tlsMetadata: inputs.tlsMetadata,
          redirectChain: inputs.redirectChain,
          forms: inputs.forms,
          quickOnly: false,
          signal
        });
        if (res.evidenceItems) {
          for (const ev of res.evidenceItems) this.evidencePool.addEvidence(ev);
        }
        return res;
      });
    }

    // Step 4: Phase 2 Tasks — Mode B/C Network & Live Browser Inspection (if consent given)
    const commService = this.serviceRegistry.get('communication_intelligence');
    if (commService) {
      const task = createIntelligenceTask({
        id: 'task_comm',
        serviceId: 'communication_intelligence',
        priority: TASK_PRIORITY.HIGH,
        inputs: { targetUrl },
        timeoutMs: 6000
      });
      scheduler.schedule(task, async (inputs, signal) => {
        budgetTracker.consume('networkRequests', 1);
        const res = await commService.execute({
          targetUrl: inputs.targetUrl,
          redirectChain: caseSchema.redirectAssessment?.redirectChain,
          networkEvents: caseSchema.liveInspection?.networkEvents || [],
          blockedRequests: caseSchema.liveInspection?.blockedRequests || [],
          runRedirectProbe: consentConfirmed,
          signal
        });
        if (res.evidenceItems) {
          for (const ev of res.evidenceItems) this.evidencePool.addEvidence(ev);
        }
        return res;
      });
    }

    // Step 5: Phase 3 Tasks — Page Understanding and Information Analysis
    const pageService = this.serviceRegistry.get('page_understanding');
    if (pageService) {
      const task = createIntelligenceTask({
        id: 'task_page',
        serviceId: 'page_understanding',
        priority: TASK_PRIORITY.NORMAL,
        inputs: { targetUrl },
        dependencies: ['task_url'],
        timeoutMs: 8000
      });
      scheduler.schedule(task, async (inputs, signal) => {
        const pageExtraction = caseSchema.liveInspection?.pageExtraction || null;
        if (pageExtraction) budgetTracker.consume('pages', 1);
        const res = await pageService.execute({
          profile: EXECUTION_PROFILE.DEEP_INVESTIGATION,
          pageExtraction,
          targetUrl: inputs.targetUrl,
          signal
        });
        if (res.evidenceItems) {
          for (const ev of res.evidenceItems) this.evidencePool.addEvidence(ev);
        }
        return res;
      });
    }

    const infoService = this.serviceRegistry.get('information_intelligence');
    if (infoService) {
      const task = createIntelligenceTask({
        id: 'task_info',
        serviceId: 'information_intelligence',
        priority: TASK_PRIORITY.NORMAL,
        inputs: {},
        dependencies: ['task_page'],
        timeoutMs: 3000
      });
      scheduler.schedule(task, async (inputs, signal) => {
        const pageExtraction = caseSchema.liveInspection?.pageExtraction;
        const res = await infoService.execute({
          forms: pageExtraction?.forms || [],
          requestedFields: pageExtraction?.requestedInformation || [],
          pageOrigin: new URL(targetUrl).origin,
          signal
        });
        if (res.evidenceItems) {
          for (const ev of res.evidenceItems) this.evidencePool.addEvidence(ev);
        }
        return res;
      });
    }

    // Step 6: Phase 4 Tasks — Behaviour & Cross-Layer Discrepancy Synthesis
    const behaviourService = this.serviceRegistry.get('behaviour_intelligence');
    if (behaviourService) {
      const task = createIntelligenceTask({
        id: 'task_behaviour',
        serviceId: 'behaviour_intelligence',
        priority: TASK_PRIORITY.BACKGROUND,
        inputs: {},
        dependencies: ['task_page', 'task_comm'],
        timeoutMs: 5000
      });
      scheduler.schedule(task, async (inputs, signal) => {
        const res = await behaviourService.execute({
          caseSchema,
          pageExtraction: caseSchema.liveInspection?.pageExtraction,
          sourceUrl: targetUrl,
          signal
        });
        if (res.evidenceItems) {
          for (const ev of res.evidenceItems) this.evidencePool.addEvidence(ev);
        }
        return res;
      });
    }

    const intelService = this.serviceRegistry.get('investigation_intelligence');
    if (intelService) {
      const task = createIntelligenceTask({
        id: 'task_intel',
        serviceId: 'investigation_intelligence',
        priority: TASK_PRIORITY.BACKGROUND,
        inputs: {},
        dependencies: ['task_page', 'task_info'],
        timeoutMs: 5000
      });
      scheduler.schedule(task, async (inputs, signal) => {
        const res = await intelService.execute({
          caseSchema,
          evidenceRefs: this.evidencePool.toArray().map(e => e.id),
          signal
        });
        if (res.evidenceItems) {
          for (const ev of res.evidenceItems) this.evidencePool.addEvidence(ev);
        }
        return res;
      });
    }

    // Execute scheduled task DAG
    const taskResults = await scheduler.executeAll();

    // Bind identity task results to case schema if present
    const identityTaskResult = taskResults.get('task_identity')?.output;
    if (identityTaskResult && caseSchema?.identityAnalysis) {
      caseSchema.identityAnalysis = {
        ...caseSchema.identityAnalysis,
        claimedEntity: identityTaskResult.claimedEntity || identityTaskResult.claimedIdentity?.brandName || null,
        observedEntity: identityTaskResult.observedEntity || identityTaskResult.observedDomainIdentity?.hostname || null,
        domainEntity: identityTaskResult.observedDomainIdentity?.registrableDomain || null,
        certificateEntity: identityTaskResult.infrastructureIdentity?.tlsCertificate?.commonName || null,
        paymentRecipient: identityTaskResult.paymentRecipient || null,
        identityContinuity: identityTaskResult.identityContinuity || 'UNKNOWN',
        discontinuityReason: identityTaskResult.discontinuityReason || (identityTaskResult.mismatchFindings?.[0]?.whyItMatters ?? null),
        mismatchFindings: identityTaskResult.mismatchFindings || [],
        relationships: identityTaskResult.relationships || [],
        supportLevel: identityTaskResult.supportLevel || 'INSUFFICIENT_INFORMATION',
        headline: identityTaskResult.headline || null,
        claimedIdentity: identityTaskResult.claimedIdentity || null,
        observedDomainIdentity: identityTaskResult.observedDomainIdentity || null,
        infrastructureIdentity: identityTaskResult.infrastructureIdentity || null
      };
    }

    // Step 7: Update Hypotheses with Observed Evidence
    let driftAssessment = null;
    let registrableDomain = null;
    let hostname = null;
    const ownerScope = caseSchema.ownerScope || 'local:default';

    try {
      const u = new URL(targetUrl);
      hostname = u.hostname.toLowerCase();
      const anatomy = parseDomainAnatomy(hostname);
      registrableDomain = anatomy.registrableDomain || hostname;

      const baseline = globalTrustMemoryStore.getBaseline(ownerScope, registrableDomain);
      const currentObservation = buildNormalizedObservationSnapshot({
        targetUrl,
        identityResult: identityTaskResult,
        pageExtraction: caseSchema.liveInspection?.pageExtraction,
        pageIntent: taskResults.get('task_page')?.output?.pageIntent,
        networkEvents: caseSchema.liveInspection?.networkEvents,
        redirectChain: taskResults.get('task_comm')?.output?.redirectChain,
        forms: caseSchema.liveInspection?.pageExtraction?.forms
      });

      driftAssessment = DriftEngine.evaluateDrift({
        registrableDomain,
        hostname,
        ownerScope,
        historicalBaseline: baseline,
        currentObservation,
        profile: EXECUTION_PROFILE.DEEP_INVESTIGATION
      });

      // Save new version to Trust Memory if collection completed
      const memoryRecord = globalTrustMemoryStore.saveObservation(ownerScope, {
        registrableDomain,
        hostname,
        sourceCaseId: caseSchema.id,
        sourceProfile: EXECUTION_PROFILE.DEEP_INVESTIGATION,
        evidenceRefs: this.evidencePool.toArray().map(e => e.id),
        // COMPLETE only when a rendered page was captured; URL-only observations are partial.
        collectionCompleteness: caseSchema.liveInspection?.pageExtraction ? MEMORY_COLLECTION_COMPLETENESS.COMPLETE : MEMORY_COLLECTION_COMPLETENESS.PARTIAL,
        normalizedSnapshot: currentObservation,
        fingerprints: currentObservation.fingerprints
      });

      caseSchema.driftAssessment = driftAssessment;
      caseSchema.trustMemory = {
        hasBaseline: Boolean(baseline),
        baselineVersion: baseline?.version || null,
        saved: Boolean(memoryRecord),
        registrableDomain,
        currentVersion: memoryRecord?.version || null,
        collectionCompleteness: memoryRecord?.collectionCompleteness || null,
        baselineObservedAt: baseline?.observedAt || null,
        memoryRecordId: memoryRecord?.recordId || null,
        ownerScope,
        retentionDays: 90
      };
    } catch {}

    // Milestone 5: Website Integrity Intelligence Evaluation
    let integrityAssessment = null;
    try {
      const pageExtraction = caseSchema.liveInspection?.pageExtraction;
      integrityAssessment = IntegrityEngine.evaluateIntegrity({
        targetUrl,
        pageText: pageExtraction?.text || pageExtraction?.visibleText || '',
        headings: pageExtraction?.headings || [],
        forms: pageExtraction?.forms || [],
        buttons: pageExtraction?.buttons || [],
        links: pageExtraction?.links || [],
        interactiveElements: pageExtraction?.interactiveElements || [],
        overlays: pageExtraction?.overlays || [],
        tlsMetadata: caseSchema.domainAnalysis?.tlsMetadata || null,
        identityObservation: caseSchema.identityAnalysis || null,
        pagePurpose: taskResults.get('task_page')?.output?.pagePurpose || 'INFORMATIONAL',
        historicalBaseline: caseSchema.trustMemory?.hasBaseline ? baseline : null,
        evidenceLedger: this.evidencePool.toArray(),
        caseId: caseSchema.id
      });
      caseSchema.integrityAssessment = integrityAssessment;
    } catch {}

    this._evaluateHypotheses(taskResults, driftAssessment, integrityAssessment);

    // Step 8: Assessment Aggregation
    const assessment = AssessmentAggregator.aggregate({
      profile: EXECUTION_PROFILE.DEEP_INVESTIGATION,
      taskResults,
      evidencePool: this.evidencePool,
      targetUrl,
      budgetSnapshot: budgetTracker.snapshot(),
      driftAssessment,
      integrityAssessment
    });

    const durationMs = this.now() - startTime;
    this._emit('investigation_completed', { caseId: caseSchema.id, assessment, durationMs });

    const urlRes = taskResults.get('task_url')?.output;
    const urlAssessment = urlRes?.urlAssessment || null;
    caseSchema.urlAssessment = urlAssessment;

    return {
      profile: EXECUTION_PROFILE.DEEP_INVESTIGATION,
      caseId: caseSchema.id,
      targetUrl,
      assessment,
      driftAssessment,
      integrityAssessment,
      urlAssessment,
      trustMemory: caseSchema.trustMemory,
      hypotheses: this.hypotheses,
      taskResults: Object.fromEntries(taskResults),
      evidence: this.evidencePool.toArray(),
      reusedEvidenceCount: replayResult.imported,
      budgetSnapshot: budgetTracker.snapshot(),
      durationMs,
      completedAt: this.now()
    };
  }

  _formulateInitialHypotheses(targetUrl) {
    this.hypotheses = [
      createHypothesis({
        id: 'hyp_brand_impersonation',
        description: 'Target website impersonates a well-known financial or organizational brand using domain typosquatting.',
        status: HYPOTHESIS_STATUS.UNTESTED
      }),
      createHypothesis({
        id: 'hyp_credential_harvesting',
        description: 'Target website serves a deceptive login prompt or password form directing submissions off-origin.',
        status: HYPOTHESIS_STATUS.UNTESTED
      }),
      createHypothesis({
        id: 'hyp_evasive_redirect',
        description: 'Target infrastructure uses multi-hop redirects or cloaking to evade security scanners.',
        status: HYPOTHESIS_STATUS.UNTESTED
      }),
      createHypothesis({
        id: 'hyp_behavioural_drift',
        description: 'Target website exhibits meaningful behavioural or information routing drift compared to historical baseline.',
        status: HYPOTHESIS_STATUS.UNTESTED
      }),
      createHypothesis({
        id: 'hyp_identity_drift',
        description: 'Target website exhibits domain, ownership, or certificate drift relative to historical observations.',
        status: HYPOTHESIS_STATUS.UNTESTED
      }),
      createHypothesis({
        id: 'hyp_website_integrity',
        description: 'Observable website behaviour, interface choices, or form actions contradict stated claims or promise-reality invariants.',
        status: HYPOTHESIS_STATUS.UNTESTED
      })
    ];
  }

  _evaluateHypotheses(taskResults, driftAssessment = null, integrityAssessment = null) {
    const urlRes = taskResults.get('task_url')?.output;
    const infoRes = taskResults.get('task_info')?.output;
    const commRes = taskResults.get('task_comm')?.output;
    const identityRes = taskResults.get('task_identity')?.output;

    // Evaluate Brand Impersonation
    const brandHyp = this.hypotheses.find(h => h.id === 'hyp_brand_impersonation');
    if (brandHyp) {
      if (identityRes?.identityContinuity === 'MISMATCH') {
        brandHyp.status = HYPOTHESIS_STATUS.SUPPORTED;
        brandHyp.findings.push(`Identity intelligence verified impersonation or mismatch (${identityRes.discontinuityReason || identityRes.headline}).`);
      } else if (urlRes?.ruleClassification === 'PHISHING' || urlRes?.modelPrediction === 'PHISHING') {
        brandHyp.status = HYPOTHESIS_STATUS.SUPPORTED;
        brandHyp.findings.push(`URL classification indicates phishing risk (${urlRes.modelPrediction || 'Rules'}).`);
      } else if (identityRes?.identityContinuity === 'MATCH') {
        brandHyp.status = HYPOTHESIS_STATUS.REFUTED;
        brandHyp.findings.push(`Identity intelligence confirmed domain match for claimed entity (${identityRes.claimedEntity || 'Verified'}).`);
      } else if (urlRes?.classification === 'SAFE-looking') {
        brandHyp.status = HYPOTHESIS_STATUS.REFUTED;
        brandHyp.findings.push('URL features and rules found no brand impersonation markers.');
      } else {
        brandHyp.status = HYPOTHESIS_STATUS.INCONCLUSIVE;
      }
    }

    // Evaluate Behavioural Drift
    const driftHyp = this.hypotheses.find(h => h.id === 'hyp_behavioural_drift');
    if (driftHyp) {
      if (driftAssessment?.hasCriticalDrift || driftAssessment?.findings?.some(f => f.category === 'FORM_DESTINATION_DRIFT' || f.category === 'INTENT_ACTION_DRIFT')) {
        driftHyp.status = HYPOTHESIS_STATUS.SUPPORTED;
        driftHyp.findings.push(driftAssessment.summary);
      } else if (driftAssessment?.comparisonStatus === 'NO_DRIFT_DETECTED') {
        driftHyp.status = HYPOTHESIS_STATUS.REFUTED;
        driftHyp.findings.push('No behavioural drift detected; routing and forms match historical baseline.');
      } else {
        driftHyp.status = HYPOTHESIS_STATUS.INCONCLUSIVE;
      }
    }

    // Evaluate Identity Drift
    const idDriftHyp = this.hypotheses.find(h => h.id === 'hyp_identity_drift');
    if (idDriftHyp) {
      if (driftAssessment?.findings?.some(f => f.category === 'IDENTITY_DRIFT' && f.severity !== 'INFORMATIONAL')) {
        idDriftHyp.status = HYPOTHESIS_STATUS.SUPPORTED;
        idDriftHyp.findings.push(driftAssessment.summary);
      } else if (driftAssessment?.comparisonStatus === 'NO_DRIFT_DETECTED') {
        idDriftHyp.status = HYPOTHESIS_STATUS.REFUTED;
        idDriftHyp.findings.push('Identity characteristics match historical baseline.');
      } else {
        idDriftHyp.status = HYPOTHESIS_STATUS.INCONCLUSIVE;
      }
    }

    // Evaluate Credential Harvesting
    const credHyp = this.hypotheses.find(h => h.id === 'hyp_credential_harvesting');
    if (credHyp) {
      if (infoRes?.hasCrossDomainSensitiveForm) {
        credHyp.status = HYPOTHESIS_STATUS.SUPPORTED;
        credHyp.findings.push('Cross-origin credential exfiltration form observed in DOM.');
      } else if (infoRes?.hasCredentialPrompt) {
        credHyp.status = HYPOTHESIS_STATUS.INCONCLUSIVE;
        credHyp.findings.push('Credential prompt detected; destination origin unconfirmed.');
      } else if (infoRes?.status === 'COMPLETED') {
        credHyp.status = HYPOTHESIS_STATUS.REFUTED;
        credHyp.findings.push('No credential input fields detected in inspected forms.');
      }
    }

    // Evaluate Evasive Redirects
    const redirHyp = this.hypotheses.find(h => h.id === 'hyp_evasive_redirect');
    if (redirHyp) {
      if (commRes?.hasCrossDomainRedirect || commRes?.redirectCount > 2) {
        redirHyp.status = HYPOTHESIS_STATUS.SUPPORTED;
        redirHyp.findings.push(`Observed multi-hop or cross-domain redirects (${commRes.redirectCount} hops).`);
      } else if (commRes?.status === 'COMPLETED') {
        redirHyp.status = HYPOTHESIS_STATUS.REFUTED;
        redirHyp.findings.push('Direct destination loading without evasive redirect chains.');
      }
    }

    // Evaluate Website Integrity
    const integrityHyp = this.hypotheses.find(h => h.id === 'hyp_website_integrity');
    if (integrityHyp) {
      if (integrityAssessment?.hasCriticalDiscrepancy || integrityAssessment?.hasChoiceManipulation) {
        integrityHyp.status = HYPOTHESIS_STATUS.SUPPORTED;
        integrityHyp.findings.push(integrityAssessment.summary);
      } else if (integrityAssessment?.status === 'CONSISTENT') {
        integrityHyp.status = HYPOTHESIS_STATUS.REFUTED;
        integrityHyp.findings.push('Observable website behaviour and interface choices align consistently with stated claims.');
      } else {
        integrityHyp.status = HYPOTHESIS_STATUS.INCONCLUSIVE;
      }
    }
  }
}
