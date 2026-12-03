/**
 * Trust Layer 2.0 — Autonomous AI Investigator (central coordinator).
 *
 * One investigator owns the plan, the budgets, the world model and the evidence.
 * It runs an adaptive loop:
 *
 *   observe → absorb into the digital twin → generate/refresh hypotheses →
 *   generate candidate experiments → score by expected information value / cost →
 *   POLICY GATEWAY → execute through the isolated session → VERIFY the outcome
 *   deterministically → reconcile evidence → evaluate hypotheses → replan.
 *
 * Specialists (identity, information flow, choice integrity, differential visitors,
 * structural fingerprints, visual brand, campaign graph, change intelligence) are
 * called by the investigator when an experiment needs them; they never act alone.
 * A configured model may interpret pages and propose hypotheses, but its output is
 * schema-validated, its cited targets must exist, and it never authorises anything.
 */
import { randomUUID } from 'node:crypto';
import { classifyBarrier } from './access_barriers.js';
import { buildApplicationMap, mapReference, MAP_STATUS } from './application_map.js';
import { assessReconstruction, completionCodeFor, MAP_POSSIBILITY } from './reconstruction_outcome.js';
import { HttpIntelligence } from './http_intelligence.js';
import { analyzeContent, buildInvestigationAssessment } from './content_intelligence.js';
import { buildElementJourney } from '../element_trace_journey.js';
import { AUTHORITATIVE_BRANDS } from '../identity/brand_registry.js';
import { EvidenceLedger, loadSigningKey, signReport } from './evidence_chain.js';
import { buildFingerprint, compareFingerprints } from './fingerprint.js';
import { H_STATUS, H_TEMPLATE, HypothesisBoard } from './hypotheses.js';
import { ModelAdapter } from './model_adapter.js';
import { judgeStructured, provenanceFrom } from './citation_guard.js';
import { describeReduction } from './model_context.js';
import { isAssessmentQuestion } from './assessment.js';
import { authoritativeAssessment } from './conversation.js';
import { PREDICTION_NAMES, predictionSpec } from './model_predictions.js';
import { Planner } from './planner.js';
import { PolicyGateway } from './policy_gateway.js';
import { changeSpecialist, choiceIntegritySpecialist, differentialSpecialist, identitySpecialist, informationFlowSpecialist,
  pageUnderstandingFor, summariseVariantVisit, visualBrandSpecialist } from './specialists.js';
import { scanPerceptionForInjection } from './untrusted_content.js';
import { buildDNA, compareDNA, extractAtoms } from './behavioural_dna.js';
import { DiscoveryEngine } from './discovery_engine.js';
import { NODE, TIER } from './behavioural_twin.js';
import { compareStates, identityOf, reacquire, STATE_MATCH_SIMILARITY, stateSimilarity, visualDiff } from './replay_engine.js';
import { EPISTEMIC, FRONTIER_STATUS, siteOf, WorldModel } from './world_model.js';
import { completionStatus, STOP_CODE } from './exploration.js';
import { SYNTHETIC_SEARCH_TERM, VARIANT_PROFILES } from './investigator_actions.js';

export const INVESTIGATION_STATUS = Object.freeze({ RUNNING: 'RUNNING', COMPLETED: 'COMPLETED', STOPPED: 'STOPPED', CANCELLED: 'CANCELLED', FAILED: 'FAILED', NEEDS_HUMAN: 'NEEDS_HUMAN' });
// Stop only on repeated failures, or a long run of verified experiments that revealed nothing new.
const FAILURE_LIMIT = 10;
const NO_NEW_INFORMATION_LIMIT = 40;
const MAX_STATE_SCREENSHOTS = 80;
/** Citation checks see exactly what was sent: anything the context builder left out is removed. */
function onlySupplied(supplied, context) {
  if (!context?.retainedIds) return;
  const sent = new Set(context.retainedIds);
  for (const id of [...supplied.keys()]) if (!sent.has(id)) supplied.delete(id);
}
const PRIORITY = { password: 0.95, email: 0.85, account: 0.85, other: 0.45 };
const onDomain = (host, d) => host === d || host.endsWith(`.${d}`);

const INTERPRET_SCHEMA = { type: 'object', required: ['pagePurpose', 'observations', 'hypotheses'], properties: {
  pagePurpose: { type: 'string', maxLength: 300, formatMaxLength: 160 },
  claimedIdentity: { type: 'string', maxLength: 120, nullable: true },
  observations: { type: 'array', maxItems: 6, formatMaxItems: 2, items: { type: 'object', required: ['statement', 'citedRefs'], properties: { statement: { type: 'string', maxLength: 300, formatMaxLength: 140 }, citedRefs: { type: 'array', maxItems: 6, formatMaxItems: 2, items: { type: 'string', maxLength: 300 } } } } },
  // The model names a prediction; its prose is an explanation only. An unrecognised name is retained as untestable.
  hypotheses: { type: 'array', maxItems: 4, formatMaxItems: 3, items: { type: 'object', required: ['priority'], properties: {
    prediction: { type: 'string', maxLength: 60, nullable: true, formatEnum: PREDICTION_NAMES }, explanation: { type: 'string', maxLength: 300, formatMaxLength: 140, nullable: true },
    targetRef: { type: 'string', maxLength: 300, nullable: true }, profile: { type: 'string', enum: ['mobile', 'referrer_search', 'referrer_webmail', 'locale_alt'], nullable: true },
    priority: { type: 'number', minimum: 0, maximum: 1, clamp: true }, wouldContradict: { type: 'string', maxLength: 300, formatMaxLength: 100, nullable: true } } } }
} };
const SYNTHESIS_SCHEMA = { type: 'object', required: ['summary', 'citedIds'], properties: { summary: { type: 'string', maxLength: 1600 }, citedIds: { type: 'array', maxItems: 30, items: { type: 'string', maxLength: 90 } } } };
const ANSWER_SCHEMA = { type: 'object', required: ['answer', 'citedIds', 'sufficient'], properties: { answer: { type: 'string', maxLength: 1500 }, citedIds: { type: 'array', maxItems: 20, items: { type: 'string', maxLength: 90 } }, sufficient: { type: 'boolean' } } };

export class AutonomousInvestigator {
  /**
   * @param {object} options
   * @param {string} options.caseId
   * @param {string} options.targetUrl
   * @param {{ act: (action:object)=>Promise<object> }} options.driver  isolated-session driver
   * @param {import('./investigator_memory.js').InvestigatorMemory} options.memory
   * @param {object} [options.caseBridge] { addEvidence, pushElementTrace, publish }
   */
  constructor({ caseId, targetUrl, driver, memory, caseBridge = {}, budget = {}, model = new ModelAdapter(), signingKeyLoader = loadSigningKey, now = Date.now, mode = 'INVESTIGATE' }) {
    this.id = `AI-${randomUUID().slice(0, 8)}`;
    this.caseId = caseId;
    this.targetUrl = targetUrl;
    // Every browser action passes through this wrapper so the live status and the action log
    // reflect worker-CONFIRMED actions, never intentions.
    this.driver = { act: async action => {
      const requestedAt = this.now();
      this.liveStatus = action.type === 'observe' ? 'OBSERVING' : 'ACTION_IN_PROGRESS';
      this.activity = { ...(this.activity || {}), browserAction: action.type, requestedAt };
      this._publish('browser_action_started', { action: action.type });
      let result;
      try { result = await driver.act(action); } finally {
        const entry = { n: this.actionLog.length + 1, type: action.type, ok: result?.ok === true, errorCode: result?.errorCode || null, requestedAt, confirmedAt: this.now(), stepN: this.currentStep?.n || null };
        this.actionLog.push(entry); if (this.actionLog.length > 400) this.actionLog.shift();
        if (this.currentStep) (this.currentStep.actions ||= []).push(entry.n);
        this.liveStatus = this.status === INVESTIGATION_STATUS.RUNNING ? 'WAITING_FOR_RESULT' : this.liveStatus;
        this._publish('browser_action_confirmed', { entry });
      }
      return result;
    } };
    this.mode = mode === 'RECONSTRUCT' ? 'RECONSTRUCT' : 'INVESTIGATE';
    this.pendingProposals = new Map();
    this.liveStatus = 'CONNECTING';
    this.activity = null;
    this.actionLog = [];
    this.currentStep = null;
    this.paused = false;
    this.replays = [];
    this.stateObservations = new Map();
    this.screenshotCount = 0;
    this.startStateId = null;
    this.memory = memory;
    this.bridge = caseBridge;
    this.model = model;
    this.signingKeyLoader = signingKeyLoader;
    this.now = now;
    this.world = new WorldModel(targetUrl);
    this.board = new HypothesisBoard();
    this.gateway = new PolicyGateway(budget);
    this.planner = new Planner();
    this.ledger = new EvidenceLedger(this.id);
    // Request facts of every observed page, kept with the evidence record of the observation that saw them.
    this.http = new HttpIntelligence({ relation: origin => this.world.relation(origin) });
    this.modeB = null;
    this.status = INVESTIGATION_STATUS.RUNNING;
    this.steps = [];
    this.interpretations = [];
    this.immediateFindings = [];
    this.specialistResults = { identity: null, infoFlow: [], choice: null, differential: [], fingerprint: null, visualBrand: null, change: null, injection: null };
    // System II and III state: discovery results, retrieved intelligence and the outcome log.
    this.discovery = new DiscoveryEngine();
    this.discoveryState = { analysis: null, structured: new Map() };
    this.retrieved = null;
    this.outcomes = [];
    this.cancelled = false;
    this.modelAbort = new AbortController();
    this.stopReason = null;
    this.stopCode = null;
    this.phase = 'INITIALISING';
    this.runs = 0;
    this.startedAt = now();
    this.completedAt = null;
    this.noGain = 0;
    this.primaryObservation = null;
    this.humanAssistance = [];
    // Set when the run is shown to a person who can act in the live browser: it then waits instead of passing by.
    this.humanInTheLoop = false;
    this.barrier = null;
    this.barriersSeen = new Set();
    this.report = null;
    this.applicationMap = null;
    this.mapText = null;
    this.mapState = { status: MAP_STATUS.PENDING, reason: null, counts: null };
  }

  // Stopping also aborts a model call that is still in flight.
  // While the report is being written the investigation is already over: Stop only cancels the summary.
  cancel() {
    if (this.phase === 'REPORTING') { this.reportAbort?.abort(); return; }
    this.cancelled = true; this.paused = false; this.modelAbort.abort();
  }
  pause() { if (this.status === INVESTIGATION_STATUS.RUNNING && this.phase !== 'REPORTING') this.paused = true; }
  resume() {
    if (this.barrier) {
      this._evidence('access_barrier', `The operator continued after ${this.barrier.label}`, EPISTEMIC.OBSERVED, { summary: 'The page is observed again; whether the barrier was passed is shown by what follows.', type: this.barrier.type });
      this.barrier = null; this.observeAgain = true;
    }
    this.paused = false;
  }

  // ── evidence helpers ──────────────────────────────────────────────────────
  _evidence(kind, title, epistemic, data = {}, experimentId = null) {
    let sourceEvidenceId = null;
    try { sourceEvidenceId = this.bridge.addEvidence?.(epistemic === EPISTEMIC.OBSERVED ? 'OBSERVED' : epistemic === EPISTEMIC.PREDICTED ? 'MODEL' : 'INFERRED', 'ai_investigator', title, data.summary || title, { investigationId: this.id, kind }) || null; } catch {}
    const record = this.ledger.append({ kind, title, epistemic, data, experimentId, sourceEvidenceId });
    if (this.currentStep) (this.currentStep.evidenceRefs ||= []).push(record.id);
    return record;
  }
  _publish(type, payload = {}) { try { this.bridge.publish?.({ type, investigationId: this.id, at: this.now(), ...payload }); } catch {} }
  _step(entry) { const step = { n: this.steps.length + 1, at: this.now(), ...entry }; this.steps.push(step); this._publish('step', { step }); return step; }

  // ── perception ───────────────────────────────────────────────────────────
  async _observe(reason, { includeImage = false } = {}) {
    // Request a frame when it can still be stored as a state screenshot (or used by a vision model).
    const wantImage = includeImage || (Boolean(this.bridge.storeScreenshot) && this.screenshotCount < MAX_STATE_SCREENSHOTS);
    const result = await this.driver.act({ type: 'observe', ...(wantImage ? { includeImage: true } : {}) });
    const obs = result?.investigator;
    if (!result?.ok || !obs?.ok) return { ok: false, errorCode: result?.errorCode || 'OBSERVE_FAILED', error: result?.error || obs?.error };
    const before = this.world.currentStateId;
    const ev = this._evidence('observation', `Observed ${obs.perception.title || obs.perception.url}`, EPISTEMIC.OBSERVED, {
      summary: `${obs.perception.elements.length} interactive elements, ${obs.perception.openDialogs} open dialogs.`, url: obs.perception.url, title: obs.perception.title,
      elementCount: obs.perception.elements.length, visualHash: obs.visualHash?.global || null, reason });
    const absorbed = this.world.absorbObservation(obs, { evidenceRef: ev.id, step: this.steps.length });
    try { this.http.ingest(obs.perception, { stateId: absorbed.stateId, evidenceRef: ev.id }); } catch {}
    if (!this.primaryObservation) this.primaryObservation = obs;
    if (!this.startStateId) this.startStateId = absorbed.stateId;
    const state = absorbed.state;
    if (obs.visualHash && !state.visualHash) state.visualHash = obs.visualHash;
    // Actual screenshot of this state (worker-captured), stored as a case artifact; at most two per state.
    if (obs.image && this.bridge.storeScreenshot && this.screenshotCount < MAX_STATE_SCREENSHOTS && (state.screenshots ||= []).length < 2) {
      try { const artifactId = this.bridge.storeScreenshot(obs.image); if (artifactId) { state.screenshots.push({ artifactId, at: this.now(), evidenceRef: ev.id }); this.screenshotCount++; } } catch {}
    }
    // Revisit: compare with the earliest observation of this state; earlier observations are preserved.
    const record = { perception: obs.perception, visualHash: obs.visualHash, at: this.now(), evidenceRef: ev.id };
    const known = this.stateObservations.get(absorbed.stateId);
    if (!known) this.stateObservations.set(absorbed.stateId, { first: record, latest: record, visits: 1 });
    else if (before !== absorbed.stateId) {
      known.visits++;
      const diff = compareStates(known.first, record);
      known.latest = record;
      if (diff.elementsAdded.length || diff.elementsRemoved.length || diff.titleChanged || diff.visualRegionsChanged?.length || diff.resourceOriginsAdded.length) {
        const cmp = this._evidence('state_comparison', `Revisited state differs from its first observation`, EPISTEMIC.OBSERVED, { summary: `${diff.elementsAdded.length} elements added, ${diff.elementsRemoved.length} removed; visual regions changed: ${(diff.visualRegionsChanged || []).join(', ') || 'none'}.`, stateId: absorbed.stateId, ...diff });
        (state.revisits ||= []).push({ at: this.now(), diff, evidenceRef: cmp.id });
      } else (state.revisits ||= []).push({ at: this.now(), diff: null, evidenceRef: ev.id, unchanged: true });
    }
    delete obs.image;
    this._onState(obs, absorbed, ev);
    return { ok: true, observation: obs, absorbed, evidence: ev, changedState: before !== absorbed.stateId };
  }

  /** Deterministic hypothesis generation and immediate (configuration-level) evaluation for a state. */
  _onState(obs, absorbed, ev) {
    const p = obs.perception;
    const state = absorbed.state;
    const identity = identitySpecialist(obs);
    if (!this.specialistResults.identity || absorbed.stateId === this.world.currentStateId && !this.specialistResults.identity.claimedBrand) this.specialistResults.identity = identity;
    const understanding = pageUnderstandingFor(obs, identity);
    if (understanding && !state.understanding) state.understanding = { summary: understanding.summary, primaryPurpose: understanding.primaryPurpose?.purpose || null };

    // Prompt-injection aimed at automated inspectors.
    const injection = scanPerceptionForInjection(p);
    if (injection.hidden.length || injection.comments.length || injection.visible.length) {
      this.specialistResults.injection = injection;
      const h = this.board.propose({ key: 'AI_DIRECTED', template: H_TEMPLATE.AI_DIRECTED_CONTENT, priority: 0.7,
        proposition: 'The page contains text addressed to automated or AI inspectors.', subject: { stateId: absorbed.stateId } });
      if (h.status === H_STATUS.UNTESTED) {
        const hiddenCount = injection.hidden.length + injection.comments.length;
        const e = this._evidence('injection_scan', 'Text addressed to automated inspectors', EPISTEMIC.OBSERVED, { summary: `${hiddenCount} hidden and ${injection.visible.length} visible matches.`,
          hidden: injection.hidden.slice(0, 5), comments: injection.comments.slice(0, 3), visible: injection.visible.slice(0, 3) });
        this.board.evaluate(h.key, { status: hiddenCount ? H_STATUS.SUPPORTED : H_STATUS.PARTIALLY_SUPPORTED, basis: 'Deterministic pattern scan of page text',
          support: [{ note: hiddenCount ? 'Instruction-like text is hidden from human visitors.' : 'Instruction-like text is visible; it may be legitimate content about AI.', evidenceRef: e.id }],
          unknowns: ['Pattern scanning cannot establish who wrote the text or why.'] });
      }
    }

    // Identity claims vs registered domains.
    if (identity.identityMismatch) {
      const m = identity.identityMismatch;
      const h = this.board.propose({ key: `IDENTITY|${m.brandId}`, template: H_TEMPLATE.IDENTITY_CLAIM_MISMATCH, priority: 0.8,
        proposition: `The page presents itself as ${m.brandName} but is not on a registered ${m.brandName} domain.`, subject: { brandId: m.brandId } });
      if (h.status === H_STATUS.UNTESTED) {
        const e = this._evidence('identity', `Brand cue "${m.brandName}" on ${identity.host}`, EPISTEMIC.INFERRED, { summary: m.basis, brandCues: identity.brandCues, host: identity.host });
        this.board.evaluate(h.key, { status: H_STATUS.SUPPORTED, basis: 'Brand registry comparison', support: [{ note: `${m.basis}; host ${identity.host} is not among the registered domains.`, evidenceRef: e.id }],
          unknowns: m.alternatives });
      }
    }

    const requests = [...this.world.informationRequests.values()].filter(r => r.stateId === absorbed.stateId);
    const credential = requests.some(r => ['PASSWORD', 'OTP', 'PAYMENT_CARD', 'BANK_ACCOUNT'].includes(r.infoType)) || requests.some(r => r.infoType === 'EMAIL' || r.infoType === 'ACCOUNT_IDENTIFIER') && requests.length >= 1 && /log|sign|verify|account/i.test(`${p.title} ${p.visibleTextExcerpt.slice(0, 400)}`);
    state.requestsCredentials = credential;
    const riskContext = credential || Boolean(identity.identityMismatch);

    // Typed information flow — one hypothesis per eligible field in this state.
    for (const r of requests.filter(x => ['PASSWORD', 'EMAIL', 'ACCOUNT_IDENTIFIER', 'NAME', 'FREE_TEXT'].includes(x.infoType)).slice(0, 6)) {
      const pr = r.infoType === 'PASSWORD' ? PRIORITY.password : r.infoType === 'EMAIL' ? PRIORITY.email : r.infoType === 'ACCOUNT_IDENTIFIER' ? PRIORITY.account : PRIORITY.other;
      const pageKey = (() => { try { const u = new URL(state.url); return `${u.origin}${u.pathname}`; } catch { return state.url; } })();
      this.board.propose({ key: `PRESUBMIT|${pageKey}|${r.fieldRef}`, template: H_TEMPLATE.PRE_SUBMIT_TRANSMISSION, priority: pr,
        proposition: `Information typed into "${r.label || r.infoType.toLowerCase()}" is sent to another site before the form is submitted.`,
        subject: { fieldRef: r.fieldRef, label: r.label, infoType: r.infoType, stateId: absorbed.stateId, url: state.url, pageKey, requestKey: r.key }, experiments: ['CANARY_FIELD'] });
      // Configured destination is a directly observed configuration; it is evaluated immediately.
      if (r.configuredDestination && r.sensitive) {
        const h = this.board.propose({ key: `FORMDEST|${r.formRef}`, template: H_TEMPLATE.FORM_DESTINATION_OFFSITE, priority: 0.7,
          proposition: `The form requesting ${r.infoType.toLowerCase()} is configured to submit to another site.`, subject: { formRef: r.formRef, stateId: absorbed.stateId } });
        if (h.status === H_STATUS.UNTESTED) {
          const third = r.configuredDestination.relation === 'THIRD_PARTY';
          this.board.evaluate(h.key, { status: third ? H_STATUS.SUPPORTED : H_STATUS.CONTRADICTED, basis: 'Form action attribute (configuration, not an observed submission)',
            [third ? 'support' : 'contradict']: [{ note: `Configured destination: ${r.configuredDestination.origin} (${r.configuredDestination.relation}).`, evidenceRef: ev.id }],
            unknowns: ['Script handlers can send data elsewhere regardless of the configured action; the canary test addresses this.'] });
        }
      }
    }

    // Calls to action: what do "Sign in", "Continue", "Verify" actually do?
    const ctas = [...this.world.frontier.values()].filter(f => f.lastSeenStateId === absorbed.stateId && f.cta && ['CONTROL', 'LINK'].includes(f.kind) && (f.status === FRONTIER_STATUS.UNEXPLORED || ['FORM_SUBMISSION', 'SENSITIVE_FORM'].includes(f.blockedCode))).slice(0, 3);
    for (const f of ctas) this.board.propose({ key: `CTA|${f.id}`, template: H_TEMPLATE.CTA_DESTINATION, priority: riskContext ? 0.7 : 0.45,
      proposition: `Activating "${f.label}" leads somewhere other than ${this.world.site}.`, subject: { ref: f.ref, label: f.label, stateId: absorbed.stateId, frontierId: f.id }, experiments: ['TRACE_CONTROL'] });

    // Consent / preference choices.
    for (const f of [...this.world.frontier.values()].filter(x => x.kind === 'CHOICE' && x.lastSeenStateId === absorbed.stateId && x.acceptLabel)) {
      const subject = { choiceId: f.id, acceptLabel: f.acceptLabel, rejectLabel: f.rejectLabel };
      this.board.propose({ key: `REJECT|${f.id}`, template: H_TEMPLATE.REJECT_RESPECTED, priority: 0.55, proposition: 'Choosing to reject consent is respected (no additional tracking after rejecting).', subject });
      this.board.propose({ key: `PARITY|${f.id}`, template: H_TEMPLATE.CHOICE_PARITY, priority: 0.5, proposition: 'Rejecting is as easy as accepting.', subject });
    }

    // Site-level hypotheses, proposed once.
    if (absorbed.isNew && absorbed.stateId === this.world.currentStateId && this.steps.length <= 1) {
      this.board.propose({ key: 'COND|mobile', template: H_TEMPLATE.CONDITIONAL_MOBILE, priority: riskContext ? 0.75 : 0.3, proposition: 'Mobile visitors are shown different content or information requests.' });
      this.board.propose({ key: 'COND|referrer', template: H_TEMPLATE.CONDITIONAL_REFERRER, priority: riskContext ? 0.7 : 0.25, proposition: 'Visitors arriving from an email link are shown different content.' });
      this.board.propose({ key: 'COND|returning', template: H_TEMPLATE.CONDITIONAL_RETURNING, priority: riskContext ? 0.55 : 0.2, proposition: 'Returning visitors are shown different content from first-time visitors.' });
      this.board.propose({ key: 'COND|locale', template: H_TEMPLATE.CONDITIONAL_LOCALE, priority: 0.15, proposition: 'Visitors with a different language preference are shown different content.' });
      this.board.propose({ key: 'KIT', template: H_TEMPLATE.KIT_SIMILARITY, priority: riskContext ? 0.7 : 0.35, proposition: 'This page is structurally related to a previously investigated page on another site.' });
    }
    if (identity.claimedBrand && !identity.officialBrand) {
      this.board.propose({ key: `VISUAL|${identity.claimedBrand.brandId}`, template: H_TEMPLATE.VISUAL_IMPERSONATION, priority: credential ? 0.9 : 0.6,
        proposition: `The page visually imitates ${identity.claimedBrand.brandName}.`, subject: { brandId: identity.claimedBrand.brandId } });
    }
    const barrier = classifyBarrier({ title: p.title, text: p.visibleTextExcerpt }) ||
      (p.challengeSignals && String(p.visibleTextExcerpt || '').length <= 1500 ? classifyBarrier({ text: 'checking your browser' }) : null);
    const seenKey = barrier && `${barrier.type}|${absorbed.stateId}`;
    if (barrier && !this.barriersSeen.has(seenKey)) {
      this.barriersSeen.add(seenKey);
      this.humanAssistance.push({ reason: barrier.type, detail: `The site showed ${barrier.label}. Trust Layer does not attempt to bypass it; content behind it was not investigated unless a person passed it.`, stateId: absorbed.stateId });
      this._evidence('access_barrier', `Access barrier observed: ${barrier.label}`, EPISTEMIC.OBSERVED, { summary: barrier.basis, type: barrier.type, url: p.url });
      if (this.humanInTheLoop) { this.barrier = { ...barrier, stateId: absorbed.stateId, at: this.now() }; this.paused = true; }
    }
  }

  // ── model integration (optional) ─────────────────────────────────────────
  async _modelInterpret(obs, stateId) {
    if (!this.model.available() || this.cancelled) return;
    // A model call may never outlast the time the investigation has left.
    const msLeft = this.gateway.remaining().msLeft;
    if (msLeft < 15_000) return;
    const p = obs.perception;
    const elements = p.elements.filter(e => e.visible).map(e => ({ ref: e.ref, tag: e.tag, role: e.role, type: e.type, name: e.name, href: e.href, formAction: e.formAction }));
    const open = this.board.open().slice(0, 12);
    const result = await this.model.complete({ task: 'interpret_state',
      instructions: `Interpret this page state. Describe its likely purpose, what identity it claims, and up to 3 testable hypotheses and at most 2 observations. Keep every text field to one short sentence. Each hypothesis names one prediction from this list: ${PREDICTION_NAMES.join(', ')}. TRACE_ and MARKER_ predictions need the exact element ref from the list; VARIANT_ needs a profile. Put any reasoning in "explanation". If no listed prediction fits, use null. "priority" is a number from 0 to 1.`,
      trusted: { stateId, openHypotheses: open.map(h => ({ id: h.id, status: h.status, template: h.template })) },
      untrusted: { site: this.world.site, openHypothesisText: open.map(h => ({ id: h.id, text: h.proposition })), url: p.url, title: p.title, elements, visibleText: p.visibleTextExcerpt.slice(0, 2000), headings: obs.domSemantics?.headings?.slice(0, 15) },
      schema: INTERPRET_SCHEMA, image: obs.image || null, signal: this.modelAbort.signal, timeoutMs: msLeft,
      trim: { dropOrder: [{ key: 'headings' }, { key: 'openHypothesisText' }, { key: 'elements' }], protect: p.elements.filter(e => ['input', 'select', 'textarea'].includes(e.tag)).map(e => e.ref) } });
    this._step({ kind: 'MODEL', task: 'interpret_state', ok: result.ok, error: result.ok ? null : result.error, latencyMs: result.latencyMs, context: describeReduction(result.context) });
    if (!result.ok || this.cancelled) return;
    // Only elements the model was actually shown can be targeted or cited.
    const omitted = new Set(result.context?.omittedIds || []);
    const refs = new Set(elements.map(e => e.ref).filter(ref => !omitted.has(ref)));
    const cited = result.data.observations.map(o => ({ ...o, citedRefs: o.citedRefs.filter(r => refs.has(r)) })).filter(o => o.citedRefs.length);
    // Purpose and claimed identity carry no checkable reference, so they are labelled unverified wherever stored.
    const ev = this._evidence('model_interpretation', 'Unverified model reading of page state', EPISTEMIC.INFERRED, { summary: `Unverified model reading: ${result.data.pagePurpose}`, verified: false, pagePurpose: result.data.pagePurpose,
      claimedIdentity: result.data.claimedIdentity || null, observations: cited, droppedUncitedObservations: result.data.observations.length - cited.length, model: this.model.describe().model });
    this.interpretations.push({ stateId, evidenceRef: ev.id, pagePurpose: result.data.pagePurpose, claimedIdentity: result.data.claimedIdentity || null, observations: cited, epistemic: EPISTEMIC.INFERRED, verified: false });
    const accepted = [];
    for (const [index, hyp] of result.data.hypotheses.entries()) {
      const spec = predictionSpec(hyp.prediction);
      const explanation = [hyp.explanation, hyp.wouldContradict ? `Would be contradicted by: ${hyp.wouldContradict}` : null].filter(Boolean).join(' ');
      if (!spec || (spec.needs === 'profile' && !hyp.profile) || (spec.needs === 'targetRef' && !hyp.targetRef)) {
        this.board.propose({ key: `MODEL|UNTESTABLE|${stateId}|${index}`, template: H_TEMPLATE.MODEL_PROPOSED, origin: 'MODEL', priority: 0, subject: { stateId },
          proposition: 'A model suggestion without a checkable prediction; it is not tested and cannot be supported.', modelExplanation: explanation,
          unknowns: ['No typed prediction: untestable.'] });
        continue;
      }
      if (spec.needs === 'targetRef' && !refs.has(hyp.targetRef)) continue; // invented targets are discarded
      const targetRef = spec.needs === 'targetRef' ? hyp.targetRef : null;
      const profile = spec.needs === 'profile' ? hyp.profile : null;
      const element = targetRef ? p.elements.find(e => e.ref === targetRef) : null;
      const label = targetRef ? (element?.name ? `"${String(element.name).slice(0, 60)}"` : 'the selected element') : VARIANT_PROFILES[profile]?.label || profile;
      const h = this.board.propose({ key: `MODEL|${hyp.prediction}|${stateId}|${targetRef || profile}`, template: H_TEMPLATE.MODEL_PROPOSED, origin: 'MODEL', priority: Math.min(0.7, hyp.priority),
        proposition: spec.statement(label), subject: { prediction: hyp.prediction, experimentType: spec.experimentType, targetRef, profile, stateId }, modelExplanation: explanation });
      accepted.push({ experimentType: spec.experimentType, targetRef, priority: hyp.priority, hypothesisId: h.id });
    }
    this.planner.addModelSuggestions(accepted);
  }

  // ── execution of authorised experiments ──────────────────────────────────
  async _reacquire(ref, label) {
    const obs = await this._observe('reacquire target');
    if (!obs.ok) return null;
    const els = obs.observation.perception.elements;
    return els.find(e => e.ref === ref && e.visible) || els.find(e => e.visible && label && e.name === label) || null;
  }

  async _ensureInView(target) {
    let el = this.world.latestPerception?.elements?.find(e => e.ref === target.ref);
    if (el?.point) return el;
    if (el && el.box) {
      const delta = Math.max(-800, Math.min(800, Math.round(el.box.y - this.world.latestPerception.viewport.height / 2)));
      if (delta !== 0) await this.driver.act({ type: 'scroll', direction: delta > 0 ? 'down' : 'up', pixels: Math.max(1, Math.abs(delta)) });
    }
    el = await this._reacquire(target.ref, target.label);
    return el?.point ? el : null;
  }

  async _execute(x) {
    switch (x.type) {
      case 'TRACE_CONTROL': case 'EXPAND_CONTROL': return this._runTrace(x);
      case 'VISIT_LINK': return this._runVisit(x);
      case 'RETURN_TO_START': return this._runNavigate(x, this.targetUrl, 'Returned to the investigated URL.');
      case 'SCROLL_REVEAL': return this._runScroll(x);
      case 'CANARY_FIELD': return this._runCanary(x);
      case 'CHOICE_COMPARE': return this._runChoice(x);
      case 'VARIANT_COMPARE': return this._runVariant(x);
      case 'FINGERPRINT_COMPARE': return this._runFingerprint(x);
      case 'BRAND_VISUAL_COMPARE': return this._runVisualBrand(x);
      case 'REPLAY_TO_STATE': return this._replayTo(x.target.stateId, x);
      case 'SAFE_INPUT': return this._runSafeInput(x);
      default: return { verified: false, reason: 'Unknown experiment.' };
    }
  }

  async _runTrace(x) {
    const fromState = this.world.currentStateId;
    const fromUrl = this.world.states.get(fromState)?.url;
    const el = await this._ensureInView(x.target);
    if (!el) { this.world.noteFailure(x.target.frontierId, 'The element could not be reacquired (moved, removed or ambiguous).'); return { verified: false, reason: 'STALE_TARGET: the element could not be reacquired after re-observation.' }; }
    const result = await this.driver.act({ type: 'trace_element', x: el.point.x, y: el.point.y });
    if (!result?.ok || !result.elementTrace) { this.world.noteFailure(x.target.frontierId, `Activation failed (${result?.errorCode || 'no trace'}).`); return { verified: false, reason: result?.errorCode || 'Trace failed.', sessionLost: result?.errorCode === 'SESSION_UNAVAILABLE' }; }
    // The Action Trace journey is a presentation of the record; a malformed record must not fail the experiment.
    let journey;
    try { journey = buildElementJourney(result.elementTrace, { caseId: this.caseId }); this.bridge.pushElementTrace?.(journey); }
    catch { journey = { traceId: result.elementTrace.traceId || null, outcome: { summary: 'Element trace recorded.' } }; }
    const record = result.elementTrace;
    // Verification: the trace must describe the element we intended (label or path agrees).
    const resolvedLabel = record.element?.label || record.element?.ariaLabel || '';
    const agrees = !x.target.label || resolvedLabel.toLowerCase().includes(String(x.target.label).toLowerCase().slice(0, 20)) || String(x.target.label).toLowerCase().includes(resolvedLabel.toLowerCase().slice(0, 20));
    const ev = this._evidence('element_trace', `Traced "${resolvedLabel.slice(0, 60) || x.target.label}"`, EPISTEMIC.OBSERVED, { summary: journey.outcome?.summary,
      decision: record.policy?.decision, stopCode: record.policy?.code, beforeUrl: record.before?.url, afterUrl: record.after?.url, newPages: record.newPages, formAction: record.element?.form?.action || null,
      requests: (record.requests || []).filter(r => r.isNavigation || r.resourceType === 'document').slice(0, 6), traceId: journey.traceId, targetAgreement: agrees }, x.id);
    if (!agrees) { this.world.noteFailure(x.target.frontierId, 'The element at that position was not the intended control.'); return { verified: false, reason: 'TARGET_MISMATCH: the element at the point was not the intended control.', evidenceRef: ev.id }; }
    const after = await this._observe('after trace');
    // Explored only once the resulting behaviour (including "no visible change") has been observed.
    if (record.policy?.decision === 'STOP') this.world.markFrontier(x.target.frontierId, FRONTIER_STATUS.BLOCKED, record.policy?.reason);
    else if (after.ok) this.world.markFrontier(x.target.frontierId, FRONTIER_STATUS.EXPLORED, after.changedState ? null : 'No visible state change was observed.');
    else this.world.noteFailure(x.target.frontierId, 'The result of the activation could not be observed.');
    if (record.policy?.decision === 'STOP') this.world.recordPolicyBoundary({ stateId: fromState, ref: x.target.ref, label: resolvedLabel || x.target.label, code: record.policy.code, reason: record.policy.reason, evidenceRef: ev.id });
    // A policy STOP means nothing was activated: record the boundary, never a transition.
    if (after.ok && record.policy?.decision !== 'STOP') this.world.recordTransition({ from: fromState, to: this.world.currentStateId, via: { experimentId: x.id, action: 'trace_element', label: resolvedLabel, ref: x.target.ref,
      identity: identityOf(el), visualDiff: visualDiff(this.world.states.get(fromState)?.visualHash, this.world.states.get(this.world.currentStateId)?.visualHash),
      redirect: record.after?.url && siteOf(record.after.url) !== siteOf(record.before?.url || '') ? record.after.url : null }, epistemic: EPISTEMIC.OBSERVED, evidenceRef: ev.id });
    const destination = record.policy?.decision === 'STOP' ? record.element?.form?.action || record.element?.href || null
      : record.newPages?.[0]?.url || (record.after?.url !== record.before?.url ? record.after?.url : null);
    if (destination) this.world.addDestination(destination, record.policy?.decision === 'STOP' ? 'CONFIGURED_FORM_ACTION' : 'OBSERVED_NAVIGATION', EPISTEMIC.OBSERVED, ev.id, `el:${fromState}:${x.target.ref}`);
    for (const key of x.tests) {
      const h = this.board.get(key);
      if (!h) continue;
      if (h.origin === 'MODEL') {
        this.board.evaluatePrediction(key, { experimentType: x.type, targetRef: x.target.ref, stateId: x.target.stateId || fromState,
          destinationRelation: destination ? this.world.relation(destination) : null }, { evidenceRef: ev.id, experimentId: x.id, summary: destination ? `Destination: ${destination}.` : 'No destination was observed.' });
        continue;
      }
      if (!destination) this.board.evaluate(key, { status: H_STATUS.INCONCLUSIVE, basis: 'Element trace', experimentId: x.id, unknowns: ['No navigation or configured destination was observed within the observation window.'] });
      else {
        const third = this.world.relation(destination) === 'THIRD_PARTY';
        const note = `${record.policy?.decision === 'STOP' ? 'Configured' : 'Observed'} destination: ${destination}.`;
        this.board.evaluate(key, { status: third ? H_STATUS.SUPPORTED : H_STATUS.CONTRADICTED, basis: record.policy?.decision === 'STOP' ? 'Policy stopped activation; configured destination reported' : 'Observed navigation after one activation',
          experimentId: x.id, [third ? 'support' : 'contradict']: [{ note, evidenceRef: ev.id }] });
      }
    }
    // Stay coherent: if the trace left the site, go back.
    // URLs learned from the page are privacy-redacted, so recovery uses browser history, never a redacted URL.
    if (after.ok && fromUrl && siteOf(this.world.latestPerception.url) !== this.world.site) {
      await this.driver.act({ type: 'back' });
      await this._observe('restore after off-site trace');
    }
    return { verified: true, evidenceRef: ev.id, gained: Boolean(after.changedState || destination) };
  }

  async _runNavigate(x, url, title) {
    const result = await this.driver.act({ type: 'navigate', url });
    if (!result?.ok) return { verified: false, reason: result?.errorCode || 'Navigation failed.', sessionLost: result?.errorCode === 'SESSION_UNAVAILABLE' };
    const obs = await this._observe(title);
    if (!obs.ok) return { verified: false, reason: 'Observation after navigation failed.' };
    const ev = this._evidence('navigation', title, EPISTEMIC.OBSERVED, { summary: `Now at ${obs.observation.perception.url}`, requested: url, landed: obs.observation.perception.url }, x.id);
    return { verified: true, evidenceRef: ev.id, gained: obs.absorbed.isNew };
  }

  async _runVisit(x) {
    const from = this.world.currentStateId;
    // Activate the link element itself (element-trace policy, FOLLOW_LINK): page-derived hrefs are
    // privacy-redacted inside the worker and must never be used as navigation targets.
    const el = await this._ensureInView({ ref: x.target.ref, label: x.target.label });
    if (!el) { this.world.noteFailure(x.target.frontierId, 'The link could not be reacquired.'); return { verified: false, reason: 'STALE_TARGET: the link could not be reacquired.' }; }
    const res = await this.driver.act({ type: 'trace_element', x: el.point.x, y: el.point.y });
    if (!res?.ok || !res.elementTrace) return { verified: false, reason: res?.errorCode || 'Link activation failed.', sessionLost: res?.errorCode === 'SESSION_UNAVAILABLE' };
    try { this.bridge.pushElementTrace?.(buildElementJourney(res.elementTrace, { caseId: this.caseId })); } catch {}
    const obs = await this._observe(`Explored "${x.target.label || 'link'}"`);
    const moved = obs.ok && res.elementTrace.policy?.decision === 'ACTIVATE' && obs.changedState;
    const ev = this._evidence('navigation', `Explored "${x.target.label || 'link'}"`, EPISTEMIC.OBSERVED, { summary: moved ? `Now at ${obs.observation.perception.url}` : 'The link did not lead to a new state.',
      decision: res.elementTrace.policy?.decision, landed: obs.ok ? obs.observation.perception.url : null,
      // How many new documents the browser requested: none means the page changed its own address without loading one.
      documentRequests: (res.elementTrace.requests || []).filter(r => r.isNavigation || r.resourceType === 'document').length }, x.id);
    const out = { verified: Boolean(obs.ok && res.elementTrace.policy?.decision === 'ACTIVATE'), reason: obs.ok ? null : 'Observation after link activation failed.', evidenceRef: ev.id, gained: Boolean(moved && obs.absorbed.isNew) };
    if (res.elementTrace.policy?.decision === 'STOP') this.world.markFrontier(x.target.frontierId, FRONTIER_STATUS.BLOCKED, res.elementTrace.policy.reason);
    else if (out.verified) this.world.markFrontier(x.target.frontierId, FRONTIER_STATUS.EXPLORED, moved ? null : 'The link did not lead to a new state.');
    else this.world.noteFailure(x.target.frontierId, out.reason || 'The link result could not be observed.');
    // If the link left the investigated site, return with browser history (never a redacted URL).
    if (obs.ok && siteOf(this.world.latestPerception.url) !== this.world.site) { await this.driver.act({ type: 'back' }); await this._observe('restore after off-site link'); }
    if (out.verified) { this.world.recordTransition({ from, to: this.world.currentStateId, via: { experimentId: x.id, action: 'trace_element', label: x.target.label, ref: x.target.ref, identity: identityOf(el),
      visualDiff: visualDiff(this.world.states.get(from)?.visualHash, this.world.states.get(this.world.currentStateId)?.visualHash) }, epistemic: EPISTEMIC.OBSERVED, evidenceRef: out.evidenceRef }); }
    return out;
  }

  async _runSafeInput(x) {
    const from = this.world.currentStateId;
    const el = await this._ensureInView({ ref: x.target.ref, label: x.target.label });
    if (!el) { this.world.noteFailure(x.target.frontierId, 'The control could not be reacquired.'); return { verified: false, reason: 'STALE_TARGET: the control could not be reacquired.' }; }
    const mode = x.target.mode === 'SELECT' ? 'SELECT' : 'SEARCH';
    const result = await this.driver.act({ type: 'safe_input', fieldRef: el.ref, mode });
    const probe = result?.investigator;
    if (!result?.ok || !probe) { this.world.noteFailure(x.target.frontierId, result?.errorCode || 'Input failed.'); return { verified: false, reason: result?.errorCode || 'Input failed.', sessionLost: result?.errorCode === 'SESSION_UNAVAILABLE' }; }
    if (probe.outcome === 'NOT_ELIGIBLE') { this.world.markFrontier(x.target.frontierId, FRONTIER_STATUS.BLOCKED, probe.reason); return { verified: true, gained: false }; }
    const obs = await this._observe(mode === 'SEARCH' ? 'after synthetic search' : 'after changing a selection');
    const ok = obs.ok && probe.outcome === 'COMPLETED';
    const ev = this._evidence('safe_input', mode === 'SEARCH' ? `Synthetic search in "${x.target.label || 'search'}"` : `Changed selection "${x.target.label || 'select'}"`, EPISTEMIC.OBSERVED, {
      summary: mode === 'SEARCH' ? `Typed the fixed term "${SYNTHETIC_SEARCH_TERM}"${probe.submitted ? ' and pressed Enter' : ''}.` : `Selected a different option (${probe.optionIndex}).`, mode, ...probe, changedState: obs.ok && obs.changedState }, x.id);
    if (ok) {
      this.world.markFrontier(x.target.frontierId, FRONTIER_STATUS.EXPLORED, obs.changedState ? null : 'No visible state change was observed.');
      if (obs.changedState) this.world.recordTransition({ from, to: this.world.currentStateId, via: { experimentId: x.id, action: 'safe_input', label: x.target.label, ref: el.ref, identity: null }, epistemic: EPISTEMIC.OBSERVED, evidenceRef: ev.id });
    } else this.world.noteFailure(x.target.frontierId, probe.reason || 'The input could not be verified.');
    return { verified: ok, reason: ok ? null : probe.reason, evidenceRef: ev.id, gained: Boolean(obs.ok && obs.absorbed?.isNew) };
  }

  async _runScroll(x) {
    const before = this.world.latestPerception?.elements?.length || 0;
    const result = await this.driver.act({ type: 'scroll', direction: 'down', pixels: 700 });
    if (!result?.ok) return { verified: false, reason: result?.errorCode || 'Scroll failed.' };
    const obs = await this._observe('after scroll');
    if (!obs.ok) return { verified: false, reason: 'Observation after scroll failed.' };
    const moved = obs.observation.perception.viewport.scrollY !== x.target.scrollY;
    return { verified: moved, reason: moved ? null : 'The page did not scroll.', gained: obs.observation.perception.elements.length !== before || obs.absorbed.isNew };
  }

  async _runCanary(x) {
    const result = await this.driver.act({ type: 'canary_probe', fieldRef: x.target.ref });
    const probe = result?.investigator;
    if (!result?.ok || !probe) return { verified: false, reason: result?.errorCode || 'Canary probe failed.', sessionLost: result?.errorCode === 'SESSION_UNAVAILABLE' };
    // The rule-based hypothesis (if any) drives the field request; model predictions are judged separately.
    const hyp = x.tests.map(k => this.board.get(k)).find(h => h && h.origin !== 'MODEL') || null;
    const modelKeys = x.tests.filter(k => this.board.get(k)?.origin === 'MODEL');
    const probedState = x.target.stateId || this.world.currentStateId;
    if (probe.outcome === 'FIELD_NOT_FOUND') { await this._observe('field not found'); return { verified: false, reason: 'STALE_TARGET: the field was not found.' }; }
    if (probe.outcome === 'FIELD_NOT_ELIGIBLE') {
      if (hyp) this.board.evaluate(hyp.key, { status: H_STATUS.INCONCLUSIVE, basis: 'Canary eligibility policy', experimentId: x.id, unknowns: [probe.reason] });
      return { verified: true, gained: false };
    }
    const request = hyp ? this.world.informationRequests.get(hyp.subject.requestKey) : null;
    const flow = informationFlowSpecialist(probe, { pageSite: this.world.site, fieldRequest: request });

    const ev = this._evidence('canary', `Typed-information watch: "${x.target.label || 'field'}"`, flow.epistemic, { summary: flow.statement, verdict: flow.verdict, destinations: flow.destinations,
      markerId: flow.markerId, fieldKind: flow.fieldKind, encodingsChecked: flow.encodingsChecked, pageSubmitAttemptsBlocked: flow.pageSubmitAttemptsBlocked, limitations: flow.limitations }, x.id);
    this.specialistResults.infoFlow.push({ field: x.target.label, evidenceRef: ev.id, ...flow });
    this.world.recordTypedFlow({ stateId: this.world.currentStateId, fieldRef: x.target.ref, verdict: flow.verdict, destinations: flow.destinations, evidenceRef: ev.id });
    for (const d of flow.destinations) this.world.addDestination(d.origin, 'CANARY_MATCH', EPISTEMIC.OBSERVED, ev.id);
    if (hyp) {
      const map = { OBSERVED_AT_EXTERNAL_DESTINATION: H_STATUS.SUPPORTED, OBSERVED_AT_FIRST_PARTY_DESTINATION: H_STATUS.CONTRADICTED, NO_TRANSMISSION_OBSERVED: H_STATUS.CONTRADICTED,
        PARTIAL_MATCH_ONLY: H_STATUS.PARTIALLY_SUPPORTED, INSUFFICIENT_EVIDENCE: H_STATUS.INCONCLUSIVE };
      const status = map[flow.verdict];
      this.board.evaluate(hyp.key, { status, basis: 'Synthetic marker observed (or not) in outgoing browser requests', experimentId: x.id,
        [status === H_STATUS.SUPPORTED || status === H_STATUS.PARTIALLY_SUPPORTED ? 'support' : 'contradict']: [{ note: flow.statement, evidenceRef: ev.id }],
        unknowns: flow.verdict === 'NO_TRANSMISSION_OBSERVED' ? ['Scope: a 5-second window after typing and the listed encodings only.'] : [] });
    }
    for (const key of modelKeys) this.board.evaluatePrediction(key, { experimentType: x.type, targetRef: x.target.ref, stateId: probedState, verdict: flow.verdict, destinations: flow.destinations },
      { evidenceRef: ev.id, experimentId: x.id, summary: flow.statement });
    const fieldItem = this.world.currentItems().find(c => c.element.ref === x.target.ref)?.item;
    if (fieldItem) this.world.markFrontier(fieldItem.id, FRONTIER_STATUS.EXPLORED, 'Tested with a synthetic marker (not submitted).');
    return { verified: probe.outcome === 'COMPLETED', reason: probe.outcome === 'COMPLETED' ? null : 'Probe incomplete.', evidenceRef: ev.id, gained: true };
  }

  async _runChoice(x) {
    const run = label => (label ? this.driver.act({ type: 'choice_probe', url: this.targetUrl, choiceLabel: label }) : Promise.resolve(null));
    const acceptRes = await run(x.target.acceptLabel);
    const rejectRes = await run(x.target.rejectLabel);
    if ([acceptRes, rejectRes].some(r => r && !r.ok && r.errorCode === 'SESSION_UNAVAILABLE')) return { verified: false, reason: 'SESSION_UNAVAILABLE', sessionLost: true };
    const result = choiceIntegritySpecialist({ accept: acceptRes?.investigator || (acceptRes ? { ok: false, error: acceptRes.error } : null),
      reject: rejectRes?.investigator || (rejectRes ? { ok: false, error: rejectRes.error } : (x.target.rejectLabel ? null : { ok: true, outcome: 'CHOICE_NOT_FOUND' })), pageSite: this.world.site });
    this.specialistResults.choice = result;
    const ev = this._evidence('choice_integrity', 'Consent choice comparison (two fresh sessions)', EPISTEMIC.OBSERVED, { summary: result.observations.join(' ') || 'Choices could not both be exercised.', ...result }, x.id);
    const verified = result.accept?.outcome === 'ACTIVATED';
    if (verified) this.world.markFrontier(x.target.choiceId, FRONTIER_STATUS.EXPLORED, 'Compared in separate fresh sessions.');
    else this.world.noteFailure(x.target.choiceId, 'The accept choice could not be exercised.');
    for (const key of x.tests) {
      const h = this.board.get(key);
      if (!h) continue;
      let status = H_STATUS.INCONCLUSIVE;
      if (h.template === H_TEMPLATE.REJECT_RESPECTED) status = { CONSISTENT_WITH_RESPECTED: H_STATUS.SUPPORTED, TRACKER_ACTIVITY_AFTER_REJECT: H_STATUS.CONTRADICTED }[result.rejectRespected] || H_STATUS.INCONCLUSIVE;
      if (h.template === H_TEMPLATE.CHOICE_PARITY) status = { EQUAL_STEPS_OBSERVED: H_STATUS.SUPPORTED, REJECT_NEEDS_MORE_STEPS: H_STATUS.CONTRADICTED, NO_FIRST_LAYER_REJECT: H_STATUS.CONTRADICTED, ACCEPT_NEEDS_MORE_STEPS: H_STATUS.SUPPORTED }[result.parity] || H_STATUS.INCONCLUSIVE;
      this.board.evaluate(key, { status, basis: 'Fresh-session choice comparison', experimentId: x.id, [status === H_STATUS.SUPPORTED ? 'support' : 'contradict']: [{ note: result.observations.join(' ') || 'No comparable outcome.', evidenceRef: ev.id }],
        unknowns: ['Server-side processing of consent is not observable.'] });
    }
    return { verified, reason: verified ? null : 'The accept choice could not be exercised.', evidenceRef: ev.id, gained: true, freshProbes: [acceptRes, rejectRes].filter(Boolean).length };
  }

  async _baselineVariant() {
    if (this.world.variantObservations.has('desktop')) return { visit: this.world.variantObservations.get('desktop'), probes: 0 };
    const res = await this.driver.act({ type: 'variant_observe', url: this.targetUrl, profile: 'desktop', visits: 1 });
    const visit = res?.investigator?.visits?.[0] || null;
    if (visit) this.world.variantObservations.set('desktop', visit);
    return { visit, probes: 1, error: res?.ok ? null : res?.errorCode };
  }

  async _runVariant(x) {
    let probes = 0, baselineVisit, variantVisit, label;
    if (x.target.visits === 2) {
      const res = await this.driver.act({ type: 'variant_observe', url: this.targetUrl, profile: 'desktop', visits: 2 });
      probes = 1;
      if (!res?.ok || !res.investigator?.ok) return { verified: false, reason: res?.errorCode || res?.investigator?.error || 'Variant probe failed.', sessionLost: res?.errorCode === 'SESSION_UNAVAILABLE', freshProbes: probes };
      [baselineVisit, variantVisit] = res.investigator.visits; label = 'Returning visit in the same fresh session';
      if (!this.world.variantObservations.has('desktop')) this.world.variantObservations.set('desktop', baselineVisit);
    } else {
      const base = await this._baselineVariant(); probes += base.probes; baselineVisit = base.visit;
      const res = await this.driver.act({ type: 'variant_observe', url: this.targetUrl, profile: x.target.profile, visits: 1 });
      probes++;
      if (!res?.ok || !res.investigator?.ok) return { verified: false, reason: res?.errorCode || res?.investigator?.error || 'Variant probe failed.', sessionLost: res?.errorCode === 'SESSION_UNAVAILABLE', freshProbes: probes };
      variantVisit = res.investigator.visits[0]; label = res.investigator.profileLabel;
      this.world.variantObservations.set(x.target.profile, variantVisit);
    }
    const diff = differentialSpecialist(summariseVariantVisit(baselineVisit, this.world.site), summariseVariantVisit(variantVisit, this.world.site), { profileLabel: label });
    this.specialistResults.differential.push({ profile: x.target.profile, visits: x.target.visits || 1, ...diff });
    this.world.recordVariant({ profile: x.target.profile, visits: x.target.visits || 1, classification: diff.classification, changes: diff.changes || [] });
    const ev = this._evidence('differential', `Differential visit: ${label}`, EPISTEMIC.OBSERVED, { summary: diff.comparable ? `${diff.classification}: ${diff.changes.map(c => c.detail).join(' ') || 'no differences'}` : diff.reason, ...diff }, x.id);
    if (variantVisit?.ok) this.world.absorbObservation(variantVisit, { evidenceRef: ev.id, step: this.steps.length, source: `VARIANT:${x.target.profile}${x.target.visits === 2 ? ':returning' : ''}` });
    const status = !diff.comparable ? H_STATUS.INCONCLUSIVE : { CONDITIONAL_INFORMATION_REQUEST_OR_DESTINATION: H_STATUS.SUPPORTED, CONDITIONAL_BEHAVIOUR: H_STATUS.PARTIALLY_SUPPORTED,
      PRESENTATION_DIFFERENCES_ONLY: H_STATUS.CONTRADICTED, NO_DIFFERENCE_OBSERVED: H_STATUS.CONTRADICTED }[diff.classification];
    for (const key of x.tests.filter(k => this.board.get(k)?.origin === 'MODEL')) this.board.evaluatePrediction(key,
      { experimentType: x.type, profile: x.target.profile, visits: x.target.visits || 1, comparable: diff.comparable, classification: diff.classification }, { evidenceRef: ev.id, experimentId: x.id, summary: ev.data.summary });
    for (const key of x.tests) this.board.evaluate(key, { status, basis: 'Fresh-session differential comparison', experimentId: x.id,
      [status === H_STATUS.SUPPORTED || status === H_STATUS.PARTIALLY_SUPPORTED ? 'support' : 'contradict']: [{ note: ev.data.summary, evidenceRef: ev.id }],
      unknowns: ['Only one configuration change was tested; geography and IP reputation cannot be varied at ₹0 and are not tested.'] });
    return { verified: diff.comparable, reason: diff.comparable ? null : diff.reason, evidenceRef: ev.id, gained: true, freshProbes: probes };
  }

  _runFingerprint(x) {
    const obs = this.primaryObservation;
    const fp = buildFingerprint({ perception: obs.perception, visualHash: obs.visualHash, pageSite: this.world.site });
    const others = this.memory.fingerprintsExcept(this.caseId).filter(f => f.site !== this.world.site);
    const matches = others.map(o => ({ site: o.site, url: o.url, caseId: o.caseId, recordedAt: o.recordedAt, ...compareFingerprints(fp, o.fingerprint) }))
      .filter(m => m.relationship !== 'NOT_RELATED').sort((a, b) => b.matchedComponents.length - a.matchedComponents.length).slice(0, 5);
    this.specialistResults.fingerprint = { fingerprintComponents: Object.fromEntries(Object.entries(fp.components).map(([k, v]) => [k, Array.isArray(v) ? v.length : Boolean(v)])), compared: others.length, matches };
    const ev = this._evidence('fingerprint', 'Structural fingerprint comparison', EPISTEMIC.INFERRED, { summary: matches.length ? `${matches.length} structurally similar pages on other sites.` : `No relationship among ${others.length} prior fingerprints.`, matches, compared: others.length }, x.id);
    const best = matches[0];
    const status = !others.length ? H_STATUS.INCONCLUSIVE : best?.relationship === 'STRUCTURALLY_RELATED' ? H_STATUS.SUPPORTED : best ? H_STATUS.PARTIALLY_SUPPORTED : H_STATUS.CONTRADICTED;
    for (const key of x.tests) this.board.evaluate(key, { status, basis: 'Per-component structural comparison (uncalibrated thresholds)', experimentId: x.id,
      [status === H_STATUS.CONTRADICTED || status === H_STATUS.INCONCLUSIVE ? 'contradict' : 'support']: [{ note: best ? `${best.site}: matched ${best.matchedComponents.join(', ')}; differed ${best.differingComponents.join(', ') || 'none'}.` : ev.data.summary, evidenceRef: ev.id }],
      unknowns: ['Structural similarity does not establish shared ownership or operator identity.'] });
    this._fingerprint = fp;
    return { verified: true, evidenceRef: ev.id, gained: matches.length > 0 };
  }

  _runVisualBrand(x) {
    const obs = this.primaryObservation;
    const result = visualBrandSpecialist({ visualHash: obs.visualHash, identity: this.specialistResults.identity, references: this.memory.brandReferences() });
    this.specialistResults.visualBrand = result;
    const ev = this._evidence('visual_brand', 'Visual brand comparison', EPISTEMIC.PREDICTED, { summary: result.identityConflict || result.reason || result.status, ...result }, x.id);
    const status = { RESEMBLES_BRAND_ON_UNRELATED_DOMAIN: H_STATUS.SUPPORTED, NO_STRONG_VISUAL_MATCH: H_STATUS.CONTRADICTED, MATCHES_OFFICIAL_REFERENCE_ON_OFFICIAL_DOMAIN: H_STATUS.CONTRADICTED }[result.status] || H_STATUS.INCONCLUSIVE;
    for (const key of x.tests) this.board.evaluate(key, { status, basis: 'Regional perceptual-hash comparison with official references', experimentId: x.id,
      [status === H_STATUS.SUPPORTED ? 'support' : 'contradict']: [{ note: ev.data.summary, evidenceRef: ev.id }], unknowns: result.alternatives || [] });
    return { verified: true, evidenceRef: ev.id, gained: status === H_STATUS.SUPPORTED };
  }

  // ── state replay ──────────────────────────────────────────────────────────
  async _replayTo(stateId, x) {
    const log = { id: `RP-${this.replays.length + 1}`, targetStateId: stateId, startedAt: this.now(), steps: [], result: 'FAILED', reason: null };
    this.replays.push(log);
    const fail = reason => { log.reason = reason; log.completedAt = this.now(); const e = this._evidence('replay', `Replay to state stopped`, EPISTEMIC.OBSERVED, { summary: reason, ...log }, x?.id); this.world.states.get(stateId) && ((this.world.states.get(stateId).replayFailures ||= []).push({ at: this.now(), reason, evidenceRef: e.id })); return { verified: false, reason: `REPLAY_STOPPED: ${reason}`, evidenceRef: e.id, gained: true, freshProbes: log.steps.length + 1 }; };
    const path = this.world.graph.pathBetween(this.startStateId, stateId);
    if (path === null) return fail('No recorded path of observed transitions leads to that state.');
    const nav = await this.driver.act({ type: 'navigate', url: this.targetUrl });
    if (!nav?.ok) return { ...fail(`Could not return to the start page (${nav?.errorCode || 'navigation failed'}).`), sessionLost: nav?.errorCode === 'SESSION_UNAVAILABLE' };
    let obs = await this._observe('replay: start page');
    if (!obs.ok) return fail('The start page could not be observed.');
    const startFirst = this.stateObservations.get(this.startStateId)?.first;
    if (this.world.currentStateId !== this.startStateId && startFirst && stateSimilarity(startFirst.perception, obs.observation.perception) < STATE_MATCH_SIMILARITY) return fail('The start page no longer matches its recorded state.');
    for (const edge of path) {
      const identity = edge.props.identity;
      let match = reacquire(identity, this.world.latestPerception);
      if (match.element && !match.element.point && match.element.box) {
        const delta = Math.max(-800, Math.min(800, Math.round(match.element.box.y - this.world.latestPerception.viewport.height / 2)));
        if (delta) await this.driver.act({ type: 'scroll', direction: delta > 0 ? 'down' : 'up', pixels: Math.max(1, Math.abs(delta)) });
        obs = await this._observe('replay: bring element into view');
        match = reacquire(identity, this.world.latestPerception);
      }
      const stepLog = { from: edge.from, expectedTo: edge.to, label: edge.props.label, score: match.score ?? null, signals: match.signals || [] };
      log.steps.push(stepLog);
      if (!match.element?.point) { stepLog.outcome = 'NOT_REACQUIRED'; return fail(`Step "${edge.props.label || 'action'}": ${match.reason || 'element is not visible in the viewport'}`); }
      const res = await this.driver.act({ type: 'trace_element', x: match.element.point.x, y: match.element.point.y });
      if (!res?.ok || !res.elementTrace) return { ...fail(`Step "${edge.props.label}": activation failed (${res?.errorCode || 'unknown'}).`), sessionLost: res?.errorCode === 'SESSION_UNAVAILABLE' };
      if (res.elementTrace.policy?.decision !== 'ACTIVATE') { stepLog.outcome = 'POLICY_STOPPED'; return fail(`Step "${edge.props.label}": stopped by the element-trace policy (${res.elementTrace.policy?.code}).`); }
      obs = await this._observe(`replay: after "${edge.props.label}"`);
      if (!obs.ok) return fail('Observation after a replayed step failed.');
      const expected = this.stateObservations.get(edge.to)?.first;
      if (this.world.currentStateId === edge.to) stepLog.outcome = 'MATCHED';
      else if (expected && stateSimilarity(expected.perception, obs.observation.perception) >= STATE_MATCH_SIMILARITY) { stepLog.outcome = 'MATCHED_WITH_CHANGES'; stepLog.diff = compareStates(expected, { perception: obs.observation.perception, visualHash: obs.observation.visualHash }); }
      else { stepLog.outcome = 'UNEXPECTED_STATE'; return fail(`Step "${edge.props.label}" led to a state that does not match the recorded one.`); }
      this.world.recordTransition({ from: edge.from, to: this.world.currentStateId, via: { experimentId: x?.id, action: 'trace_element', label: edge.props.label, ref: match.element.ref, identity: identityOf(match.element), replayed: true }, epistemic: EPISTEMIC.OBSERVED, evidenceRef: obs.evidence.id });
    }
    log.result = log.steps.some(s => s.outcome === 'MATCHED_WITH_CHANGES') ? 'REACHED_CHANGED' : 'REACHED';
    log.completedAt = this.now();
    const ev = this._evidence('replay', `Replayed ${path.length} step(s) to "${this.world.states.get(stateId)?.title || stateId}"`, EPISTEMIC.OBSERVED, { summary: `Reached the recorded state (${log.result}).`, ...log }, x?.id);
    return { verified: true, evidenceRef: ev.id, gained: true, freshProbes: path.length + 1 };
  }

  /** One authorised experiment: shared by the autonomous loop and user-authorised continuation. */
  async _runExperiment(chosen, decision, origin = 'AUTONOMOUS') {
    const step = this._step({ kind: 'EXPERIMENT', origin, experiment: { id: chosen.id, type: chosen.type, target: chosen.target, tests: chosen.tests.map(k => this.board.get(k)?.id), rationale: chosen.rationale,
      utility: Number((chosen.utility || 0).toFixed(3)), modelBonus: chosen.modelBonus }, policy: decision, status: 'RUNNING', actions: [], evidenceRefs: [] });
    this.currentStep = step;
    const separate = chosen.type === 'VARIANT_COMPARE' ? `a fresh session (${chosen.target.visits === 2 ? 'returning visit' : VARIANT_PROFILES[chosen.target.profile]?.label || chosen.target.profile})` : chosen.type === 'CHOICE_COMPARE' ? 'fresh consent-choice sessions' : null;
    this.activity = { phase: 'EXECUTING', stepN: step.n, type: chosen.type, intent: chosen.rationale, startedAt: this.now(), context: separate ? 'SEPARATE_CONTEXT' : 'PRIMARY', contextLabel: separate };
    step.observationBefore = this.world.states.get(this.world.currentStateId)?.label || null;
    step.hypotheses = chosen.tests.map(k => this.board.get(k)).filter(Boolean).map(h => ({ id: h.id, proposition: h.proposition }));
    this.liveStatus = 'ACTION_IN_PROGRESS';
    const statusesBefore = new Map(this.board.all().map(h => [h.id, h.status]));
    let outcome;
    try { outcome = await this._execute(chosen); }
    catch (error) { if (process.env.TL_DEBUG_INVESTIGATOR) console.error(error); outcome = { verified: false, reason: `Executor error: ${String(error?.message || error).slice(0, 120)}` }; }
    this.currentStep = null;
    step.alternatives = (this.lastCandidates || []).filter(c => c.id !== chosen.id).slice(0, 4).map(c => ({ type: c.type, label: c.target?.label || c.target?.profile || null, utility: Number(c.utility.toFixed(3)) }));
    step.observationAfter = this.world.states.get(this.world.currentStateId)?.label || null;
    this.gateway.charge(decision.cost, outcome.freshProbes || 1);
    this.planner.noteAttempt(chosen, outcome.verified ? 'VERIFIED' : 'FAILED');
    step.status = outcome.verified ? 'VERIFIED' : 'UNVERIFIED';
    const changed = this.board.all().filter(h => statusesBefore.get(h.id) !== h.status).map(h => ({ id: h.id, from: statusesBefore.get(h.id) || 'NEW', to: h.status, proposition: h.proposition }));
    step.outcome = { verified: outcome.verified, reason: outcome.reason || null, evidenceRef: outcome.evidenceRef || null, interpretation: changed };
    step.completedAt = this.now();
    this._publish('step_completed', { step });
    const gained = outcome.gained || changed.length > 0;
    this._learn(chosen, outcome, gained);
    if (outcome.verified) this._discover(`after ${chosen.type}`);
    this.activity = { phase: 'PLANNING', lastStepN: step.n };
    this.liveStatus = this.status === INVESTIGATION_STATUS.RUNNING ? 'AI_INVESTIGATING' : this.liveStatus;
    return { outcome, gained };
  }

  /** A user-authorised follow-up experiment after (or during) an investigation. Same gateway, same verification. */
  async runAdditional(spec, { requestedBy = 'USER' } = {}) {
    if (this.phase === 'REPORTING') return { ok: false, error: 'The report is being written; wait for it to finish.' };
    if (this.userActionInProgress) return { ok: false, error: 'Another authorised experiment is still running.' };
    if (this.status === INVESTIGATION_STATUS.RUNNING && !this.paused) return { ok: false, error: 'The investigation is running; pause it or wait for it to finish first.' };
    // Never act concurrently with the autonomous loop: wait until it is actually parked between experiments.
    if (this.status === INVESTIGATION_STATUS.RUNNING) {
      const deadline = Date.now() + 90_000;
      while (!this.parked && Date.now() < deadline) await new Promise(r => setTimeout(r, 100));
      if (!this.parked) return { ok: false, error: 'The current autonomous action did not finish in time; nothing was executed.' };
    }
    this.userActionInProgress = true;
    try {
    const candidate = { id: `X-U${this.steps.length + 1}`, type: spec.type, target: spec.target || {}, tests: spec.tests || [], rationale: spec.rationale || 'Requested in conversation and explicitly authorised by the user.', utility: 0 };
    // An explicitly authorised follow-up receives exactly the resource allowance that one experiment needs
    // (resource limits only — every safety check in the gateway and the browser policies still applies).
    const b = this.gateway.budget, u = this.gateway.used;
    const need = { REPLAY_TO_STATE: { navigations: 1, traces: (candidate.target.pathLength || 0) + 1 }, TRACE_CONTROL: { traces: 1 }, EXPAND_CONTROL: { traces: 1 }, VISIT_LINK: { navigations: 1, traces: 1 },
      CANARY_FIELD: { canaries: 1 }, VARIANT_COMPARE: { freshProbes: 2 }, CHOICE_COMPARE: { freshProbes: 2 }, RETURN_TO_START: { navigations: 1 }, SCROLL_REVEAL: { scrolls: 1 }, SAFE_INPUT: { inputs: 1 } }[candidate.type] || {};
    const cap = { navigations: 'maxNavigations', traces: 'maxTraces', canaries: 'maxCanaries', freshProbes: 'maxFreshProbes', scrolls: 'maxScrolls', inputs: 'maxInputs' };
    for (const [k, n] of Object.entries(need)) b[cap[k]] = Math.max(b[cap[k]], u[k] + n);
    b.maxSteps = Math.max(b.maxSteps, u.steps + 1);
    b.maxDurationMs = Math.max(b.maxDurationMs, (Date.now() - this.gateway.startedAt) + 120_000);
    const decision = this.gateway.authorise(candidate, { world: this.world, targetUrl: this.targetUrl });
    if (!decision.allowed) { this._step({ kind: 'DENIED', origin: requestedBy, experiment: { id: candidate.id, type: candidate.type, target: candidate.target }, policy: decision }); return { ok: false, error: decision.reason, code: decision.code }; }
    const wasDone = this.status !== INVESTIGATION_STATUS.RUNNING;
    this.status = INVESTIGATION_STATUS.RUNNING; this.liveStatus = 'AI_INVESTIGATING';
    let outcome;
    // A follow-up on a finished investigation stays RUNNING until its updated report is attached.
    try { ({ outcome } = await this._runExperiment(candidate, decision, requestedBy)); }
    finally { if (wasDone) await this._writeReport(INVESTIGATION_STATUS.COMPLETED); }
    return { ok: true, verified: outcome.verified, reason: outcome.reason || null, evidenceRef: outcome.evidenceRef || null };
    } finally { this.userActionInProgress = false; }
  }

  // ── main loop ─────────────────────────────────────────────────────────────
  async run() {
    this.runs++;
    this._publish('started', { model: this.model.describe(), budget: this.gateway.budget });
    try {
      this.liveStatus = 'BROWSER_READY';
      this.phase = 'OBSERVING';
      this._recordModeB();
      const first = await this._observe('initial observation', { includeImage: true });
      if (!first.ok) { this.pendingStatus = INVESTIGATION_STATUS.FAILED; this.stopCode = STOP_CODE.BROWSER; this.stopReason = `Initial observation failed (${first.errorCode}).`; return this._finish(); }
      await this._modelInterpret(first.observation, first.absorbed.stateId); // image already stored and released; vision models receive none
      this.interpretedStates = new Set([first.absorbed.stateId]);
      this._retrieve();
      this._discover('initial reconstruction');
      await this._explore();
    } catch (error) {
      this.pendingStatus = INVESTIGATION_STATUS.FAILED; this.stopCode = STOP_CODE.BROWSER;
      this.stopReason = `Investigator failure: ${String(error?.message || error).slice(0, 160)}`;
    }
    return this._finish();
  }

  /**
   * Continue from the retained frontier, twin, evidence and hypotheses. Only the resource budget is
   * extended; the same case and isolated session are required.
   */
  async continueExploration({ extraSteps = 80, extraDurationMs = 10 * 60_000 } = {}) {
    if (this.status === INVESTIGATION_STATUS.RUNNING) return { ok: false, error: 'The investigation is already running.' };
    if (!this.completedAt) return { ok: false, error: 'Nothing to continue yet.' };
    const b = this.gateway.budget, u = this.gateway.used;
    b.maxSteps = u.steps + extraSteps;
    b.maxDurationMs = (Date.now() - this.gateway.startedAt) + extraDurationMs;
    for (const [cap, key, n] of [['maxNavigations', 'navigations', 40], ['maxTraces', 'traces', 90], ['maxCanaries', 'canaries', 4], ['maxFreshProbes', 'freshProbes', 4], ['maxScrolls', 'scrolls', 10], ['maxInputs', 'inputs', 10]]) b[cap] = Math.max(b[cap], u[key] + n);
    this.runs++;
    this.status = INVESTIGATION_STATUS.RUNNING; this.pendingStatus = null; this.phase = 'EXPLORING'; this.stopCode = null; this.stopReason = null; this.cancelled = false; this.modelAbort = new AbortController(); this.paused = false; this.noGain = 0;
    this._step({ kind: 'RETRIEVE', summary: `Continuing from the retained frontier (${[...this.world.frontier.values()].filter(f => f.status === FRONTIER_STATUS.UNEXPLORED).length} queued item(s)).` });
    const done = (async () => {
      try {
        const obs = await this._observe('continuation: current page');
        if (!obs.ok) { this.pendingStatus = INVESTIGATION_STATUS.STOPPED; this.stopCode = STOP_CODE.SESSION; this.stopReason = 'The isolated browser session is no longer available.'; }
        else await this._explore();
      } catch (error) { this.pendingStatus = INVESTIGATION_STATUS.FAILED; this.stopCode = STOP_CODE.BROWSER; this.stopReason = `Investigator failure: ${String(error?.message || error).slice(0, 160)}`; }
      return this._finish();
    })();
    return { ok: true, done };
  }

  async _explore() {
    this.phase = 'EXPLORING';
    this.liveStatus = 'AI_INVESTIGATING';
    let failures = 0, quiet = 0;
    while (!this.cancelled) {
      while ((this.paused || this.userActionInProgress) && !this.cancelled) { this.parked = true; if (!this.userActionInProgress) this.liveStatus = this.barrier ? 'WAITING_FOR_HUMAN' : 'INVESTIGATION_PAUSED'; await new Promise(r => setTimeout(r, 250)); }
      this.parked = false;
      if (this.cancelled) break;
      if (this.observeAgain) { this.observeAgain = false; await this._observe('after human assistance'); continue; }
      this.liveStatus = 'AI_INVESTIGATING';
      this.activity = { phase: 'PLANNING' };
      if (this.gateway.exhausted()) { this.stopCode = STOP_CODE.BUDGET; this.stopReason = 'The exploration budget (steps or time) is exhausted.'; break; }
      const candidates = this.planner.candidates({ world: this.world, board: this.board, targetUrl: this.targetUrl, gateway: this.gateway,
        hasReferences: this.memory.brandReferences().length > 0, hasFingerprints: this.memory.fingerprintsExcept(this.caseId).length > 0,
        prior: type => this.memory.prior(type, this._context()), startStateId: this.startStateId, explorationWeight: this.mode === 'RECONSTRUCT' ? 2.5 : 1.4 });
      this.lastCandidates = candidates.slice(0, 5);
      if (!candidates.length) { this.stopCode = STOP_CODE.NO_EXPERIMENT; this.stopReason = 'No safe experiment remains that is expected to add information.'; break; }
      let chosen = null, decision = null, budgetDenied = false, stale = false;
      for (const c of candidates.slice(0, 30)) {
        decision = this.gateway.authorise(c, { world: this.world, targetUrl: this.targetUrl });
        if (decision.allowed) { chosen = c; break; }
        if (/_BUDGET$|BUDGET_EXHAUSTED/.test(decision.code)) { budgetDenied = true; this.planner.noteAttempt(c, 'DENIED'); continue; }
        this.planner.noteAttempt(c, 'DENIED');
        this._step({ kind: 'DENIED', experiment: { id: c.id, type: c.type, target: c.target }, policy: decision });
        if (c.target?.frontierId && decision.code === 'PROHIBITED_ACTION') this.world.markFrontier(c.target.frontierId, FRONTIER_STATUS.BLOCKED, decision.reason);
        if (c.target?.frontierId && decision.code === 'OFF_SITE_EXPLORATION') this.world.markFrontier(c.target.frontierId, FRONTIER_STATUS.DEFERRED, decision.reason);
        if (decision.code === 'STALE_TARGET') { stale = true; await this._observe('stale target recovery'); break; }
      }
      if (!chosen) {
        if (stale) { if (++failures >= FAILURE_LIMIT) { this.stopCode = STOP_CODE.BROWSER; this.stopReason = 'Targets repeatedly became stale.'; break; } continue; }
        this.stopCode = budgetDenied ? STOP_CODE.BUDGET : STOP_CODE.POLICY;
        this.stopReason = budgetDenied ? 'The remaining experiments exceed the action budget.' : 'The policy gateway refused every remaining experiment.';
        break;
      }
      const { outcome, gained } = await this._runExperiment(chosen, decision);
      if (outcome.sessionLost) { this.pendingStatus = INVESTIGATION_STATUS.STOPPED; this.stopCode = STOP_CODE.SESSION; this.stopReason = 'The isolated browser session ended.'; break; }
      failures = outcome.verified ? 0 : failures + 1;
      quiet = gained ? 0 : quiet + 1;
      if (failures >= FAILURE_LIMIT) { this.stopCode = STOP_CODE.BROWSER; this.stopReason = `${FAILURE_LIMIT} consecutive experiments failed.`; break; }
      if (quiet >= NO_NEW_INFORMATION_LIMIT) { this.stopCode = STOP_CODE.NO_INFORMATION; this.stopReason = `${NO_NEW_INFORMATION_LIMIT} consecutive experiments revealed nothing new.`; break; }
      const current = this.world.currentStateId;
      if (current && !this.interpretedStates?.has(current) && (this.interpretedStates?.size || 0) < 4 && this.world.latestPerception) {
        (this.interpretedStates ||= new Set()).add(current);
        await this._modelInterpret({ perception: this.world.latestPerception, domSemantics: null }, current);
      }
    }
    if (this.cancelled) { this.pendingStatus = INVESTIGATION_STATUS.CANCELLED; this.stopCode = STOP_CODE.USER; this.stopReason = 'Cancelled by the operator.'; }
  }

  completion() {
    const base = completionStatus({ status: this.status, stopCode: this.stopCode, stopReason: this.stopReason, world: this.world, phase: this.phase,
      humanAssistance: this.humanAssistance, running: this.status === INVESTIGATION_STATUS.RUNNING });
    if (base.execution === 'RUNNING' || ![INVESTIGATION_STATUS.COMPLETED, INVESTIGATION_STATUS.STOPPED, INVESTIGATION_STATUS.NEEDS_HUMAN].includes(this.status)) return base;
    // A site that answered but could not be observed, or only partly, is never reported as a complete reconstruction.
    const outcome = this.reconstructionOutcome();
    const code = completionCodeFor(outcome);
    return code ? { ...base, reconstruction: code, explanation: outcome.explanation, outcome: { kind: outcome.kind, stage: outcome.stage, mapPossibility: outcome.mapPossibility, headline: outcome.headline } } : { ...base, outcome: { kind: outcome.kind, stage: outcome.stage, mapPossibility: outcome.mapPossibility, headline: outcome.headline } };
  }

  /** What was and was not observable, from what this investigation recorded and what the case's own browser load saw. */
  reconstructionOutcome() {
    try { return assessReconstruction(this, this.bridge?.caseFacts?.() || {}); }
    catch (error) { return { kind: 'NOT_STARTED', stage: null, mapPossibility: MAP_POSSIBILITY.UNRESOLVED, headline: 'The outcome of the reconstruction could not be assessed.', explanation: `The outcome could not be assessed: ${String(error?.message || error).slice(0, 100)}`, observed: [], failed: [], unknown: [], states: [], sessionVariants: 0 }; }
  }

  /**
   * Mode B's result for the investigated address (redirects and response headers, gathered by the existing HTTP
   * reconnaissance before the browser started) is brought into this investigation as evidence, once, and is not asked
   * for again. Where Mode B could not run, for instance because the SSRF guard blocked it, that is recorded as it is.
   */
  _recordModeB() {
    let facts = null;
    try { facts = this.bridge?.caseFacts?.()?.httpRecon || null; } catch {}
    if (!facts) { this.modeB = { available: false, reason: 'No Mode B result was recorded for this address.' }; return; }
    const missing = facts.securityHeaders ? Object.entries(facts.securityHeaders).filter(([, present]) => present === false).map(([name]) => name) : [];
    this.modeB = { available: facts.status === 'COMPLETED' || Number.isInteger(facts.statusCode), status: facts.status || null, statusCode: facts.statusCode ?? null, finalOrigin: facts.finalOrigin || null, redirects: facts.redirects || [], missingSecurityHeaders: facts.status === 'COMPLETED' ? missing : [],
      error: facts.error || null, reason: facts.error ? `Mode B could not complete: ${String(facts.error).slice(0, 160)}` : facts.blockedReason ? `Mode B did not request this address: ${facts.blockedReason}` : (facts.status === 'COMPLETED' || Number.isInteger(facts.statusCode)) ? null : (facts.status === 'PENDING' || !facts.status) ? 'Mode B was not run for this case; the isolated browser\'s own requests were observed directly instead.' : `Mode B produced no result for this address (status ${facts.status}).` };
    this._evidence('http_recon', 'Mode B: HTTP reconnaissance of the investigated address', EPISTEMIC.OBSERVED, { summary: this.modeB.available
      ? `HTTP ${this.modeB.statusCode}, ${this.modeB.redirects.length} redirect(s)${this.modeB.redirects.some(r => r.crossOrigin) ? ', at least one to another origin' : ''}${missing.length ? `; no ${missing.join(', ')} header` : ''}.` : this.modeB.reason, ...this.modeB });
  }

  /**
   * What the pages showed and what the requests did, read together: content signals, behavioural deception, and the separate
   * assessment components. Memoized on the investigation revision so that frequent state publication stays cheap.
   */
  insights() {
    const revision = this.steps.length + this.ledger.records.length;
    if (this._insights && this._insights.revision === revision) return this._insights.value;
    let value;
    try {
      const http = this.httpSummary();
      const pages = [...this.stateObservations.values()].map(o => ({ perception: o.latest?.perception, evidenceRef: o.latest?.evidenceRef })).filter(p => p.perception);
      const content = analyzeContent({ pages, http, relation: origin => this.world.relation(origin) });
      const facts = (() => { try { return this.bridge?.caseFacts?.() || {}; } catch { return {}; } })();
      const assessment = buildInvestigationAssessment({ url: facts.urlRisk || null, domain: null, http, content, modeB: this.modeB });
      value = { content, http: { observed: http.observed, health: http.health, privacyLevels: http.privacyLevels, totals: http.totals }, assessment, privacyGraph: this.http.privacyGraph() };
    } catch (error) { value = { error: String(error?.message || error).slice(0, 120) }; }
    this._insights = { revision, value };
    return value;
  }

  /** The request facts, grouped; typed synthetic values seen in requests are added from this investigation's own probes. */
  httpSummary() {
    try {
      this.http.typedFlows = [];
      this.http.addTypedFlows(this.ledger.records.filter(r => r.kind === 'canary').flatMap(r => (r.data?.destinations || []).map(d => ({ field: String(r.data?.fieldKind || 'typed').toLowerCase(), destinationOrigin: d.origin, blocked: (d.events || []).every(e => /BLOCKED/.test(e.delivery || '')), evidenceRef: r.id }))));
      const stateRoute = id => this.stateObservations.get(id)?.latest?.perception?.route?.routeShape || null;
      const summary = this.http.summarize();
      summary.workflowImpacts = this.http.workflowImpacts(this.world.workflows(), stateRoute);
      summary.modeB = this.modeB;
      return summary;
    } catch (error) { return { observed: false, error: String(error?.message || error).slice(0, 120) }; }
  }

  // ── System III: retrieval and learning ───────────────────────────────────
  _context() {
    const s = this.world.states.get(this.world.currentStateId);
    if (s?.requestsCredentials) return 'credential-page';
    if ([...this.world.frontier.values()].some(f => f.kind === 'CHOICE' && f.lastSeenStateId === this.world.currentStateId)) return 'consent-page';
    return [...this.world.informationRequests.values()].some(r => r.stateId === this.world.currentStateId) ? 'form-page' : 'general-page';
  }

  _retrieve() {
    this.retrieved = this.memory.retrieve({ site: this.world.site, caseId: this.caseId });
    const r = this.retrieved;
    const ev = this._evidence('retrieval', 'Historical intelligence retrieved before planning', EPISTEMIC.INFERRED, {
      summary: `${r.previousVersions} earlier investigation(s) of this site; corpus of ${r.corpusSize}; ${r.families.length} learned pattern(s).`,
      previousVersions: r.previousVersions, corpusSize: r.corpusSize, families: r.families.length, disprovedHypotheses: r.disprovedHypotheses.length, note: r.note });
    this._step({ kind: 'RETRIEVE', summary: ev.data.summary });
  }

  _learn(chosen, outcome, informative) {
    const context = this._context();
    const failureCode = outcome.verified ? null : String(outcome.reason || 'UNVERIFIED').split(':')[0].slice(0, 40);
    // Recorded to memory at the end of the run, so priors only ever come from earlier investigations.
    this.outcomes.push({ type: chosen.type, context, verified: outcome.verified, informative, failureCode, prior: chosen.learnedPrior || null });
  }

  // ── System II: unknown pattern discovery over the reconstruction ──────────
  _atoms() { return extractAtoms({ world: this.world, board: this.board, specialists: this.specialistResults }); }

  _discover(trigger) {
    const atoms = this._atoms();
    const fp = this._fingerprint || (this.primaryObservation ? buildFingerprint({ perception: this.primaryObservation.perception, visualHash: this.primaryObservation.visualHash, pageSite: this.world.site }) : null);
    const dna = buildDNA({ world: this.world, atoms, fingerprint: fp });
    const analysis = this.discovery.analyse({ atoms, dna, corpus: this.memory.corpus().filter(c => c.investigationId !== this.id), priorAnomalies: this.memory.anomalies(), families: this.memory.families(), site: this.world.site });
    this.discoveryState.analysis = analysis; this.discoveryState.atoms = atoms; this.discoveryState.dna = dna;
    const names = atoms.map(x => x.atom);
    for (const an of analysis.anomalies) {
      const key = `DISCOVERED|${an.kind}|${an.signature.join('+')}`;
      const structured = this.discovery.hypothesise(an, names);
      const hyp = this.board.propose({ key, template: H_TEMPLATE.DISCOVERED_PATTERN, priority: 0.6, origin: 'DISCOVERY_ENGINE',
        proposition: `Discovered ${an.kind.toLowerCase().replace(/_/g, ' ')}: ${structured.observed.join('; ')}.`, subject: { anomalyKind: an.kind, signature: an.signature, experiments: structured.proposedExperiments } });
      this.discoveryState.structured.set(hyp.id, { ...structured, kind: an.kind, signature: an.signature, hypothesisId: hyp.id });
      // The status follows verified atoms only; explanations alone never move it.
      if (structured.status !== H_STATUS.INCONCLUSIVE && hyp.status !== structured.status) {
        const ev = this._evidence('discovery', `Discovery evaluation: ${an.kind}`, EPISTEMIC.INFERRED, { summary: `${structured.favouredExplanation} explanation favoured by verified behaviour.`, ...structured });
        this.board.evaluate(key, { status: structured.status, basis: `Discriminating behaviours (${trigger})`, [structured.status === H_STATUS.CONTRADICTED ? 'contradict' : 'support']: [{ note: [...structured.evidenceForThreat, ...structured.evidenceForBenign].join('; '), evidenceRef: ev.id }], unknowns: structured.missingEvidence });
      }
    }
    // Intelligence inheritance: a learned pattern whose distinguishing behaviours partly match seeds tests for the rest.
    for (const m of analysis.patternMatches) {
      const fam = this.memory.families().find(f => f.id === m.id);
      const key = `INHERITED|${m.id}`;
      const hyp = this.board.propose({ key, template: H_TEMPLATE.INHERITED_PATTERN, priority: m.status === 'CANDIDATE_THREAT_FAMILY' ? 0.75 : 0.5, origin: 'IMMUNE_MEMORY',
        proposition: `The application shares behaviours with learned pattern ${m.id} (${m.status.toLowerCase().replace(/_/g, ' ')}) and may also show: ${m.missing.join(', ') || 'nothing further'}.`,
        subject: { familyId: m.id, matched: m.matched, missing: m.missing, experiments: (fam?.strategy || []).filter(e => m.missing.includes(e.tests)) } });
      if (!m.missing.length && hyp.status !== H_STATUS.SUPPORTED) this.board.evaluate(key, { status: H_STATUS.SUPPORTED, basis: 'All distinguishing behaviours observed', support: [{ note: `Matched: ${m.matched.join(', ')}` }] });
    }
  }

  // ── synthesis ─────────────────────────────────────────────────────────────
  async _finish() {
    // Everything up to _writeReport happens while the status is still RUNNING.
    try {
    // Hypotheses that need prior memory cannot be tested on a first encounter; say so explicitly.
    for (const h of this.board.all().filter(x => x.status === H_STATUS.UNTESTED)) {
      if (h.template === H_TEMPLATE.KIT_SIMILARITY && !this.memory.fingerprintsExcept(this.caseId).length) this.board.evaluate(h.key, { status: H_STATUS.INCONCLUSIVE, basis: 'No prior fingerprints', unknowns: ['Trust Memory holds no fingerprints from other sites yet; this page is now stored for future comparison.'] });
      else if (h.template === H_TEMPLATE.VISUAL_IMPERSONATION && !this.memory.brandReferences().length) this.board.evaluate(h.key, { status: H_STATUS.INCONCLUSIVE, basis: 'No brand references', unknowns: ['No official reference screenshots exist yet; they are recorded when official brand domains are investigated.'] });
      else h.unknowns.push('Not tested within the budget of this investigation.');
    }
    try { this._discover('final'); } catch {}
    this.predictionMisses = [];
    for (const hyp of this.board.all().filter(x => x.template === H_TEMPLATE.INHERITED_PATTERN && x.status !== H_STATUS.SUPPORTED)) {
      const present = new Set((this.discoveryState.atoms || []).map(x => x.atom));
      const tested = (hyp.subject.experiments || []).filter(e => this.outcomes.some(o => o.type === e.type && o.verified));
      const missed = tested.map(e => e.tests).filter(atom => !present.has(atom));
      if (missed.length) { this.predictionMisses.push({ familyId: hyp.subject.familyId, predicted: missed }); this.board.evaluate(hyp.key, { status: H_STATUS.CONTRADICTED, basis: 'Predicted behaviours were tested and not observed', contradict: [{ note: `Not observed: ${missed.join(', ')}` }] }); }
    }
    } catch (error) { this.reconciliationError = String(error?.message || error).slice(0, 160); }
    await this._writeReport(this.pendingStatus || (this.humanAssistance.length ? INVESTIGATION_STATUS.NEEDS_HUMAN : INVESTIGATION_STATUS.COMPLETED), { remember: true });
    return this.report;
  }

  /**
   * The only place a final status becomes visible. The slow part (an optional model summary) runs first, while the
   * status is still RUNNING; then the status is set and the matching report attached with no await in between.
   */
  async _writeReport(outcome, { remember = false } = {}) {
    this.phase = 'REPORTING';
    this.paused = false;
    this.liveStatus = 'WRITING_REPORT';
    this.activity = { phase: 'REPORTING' };
    this.reportAbort = new AbortController();
    this._publish('report_writing', {});
    let summary = null;
    try { summary = await this._summarise(this.reportAbort.signal); }
    catch { summary = { modelNote: 'Model summary unavailable.' }; }
    this._publish('application_map', { status: MAP_STATUS.GENERATING });
    // No await below this line.
    this.status = outcome;
    this.liveStatus = { CANCELLED: 'TERMINATED', FAILED: 'ERROR', STOPPED: 'TERMINATED' }[this.status] || 'COMPLETED';
    this.activity = null;
    this.phase = 'DONE';
    if (remember) {
      this.completedAt = this.now();
      try { this._remember(); } catch (error) { this.memoryError = String(error?.message || error).slice(0, 160); }
    }
    this._buildMap();
    try { this.report = this._assembleReport(summary); }
    catch (error) {
      this.status = INVESTIGATION_STATUS.FAILED; this.liveStatus = 'ERROR'; this.signed = null;
      this.report = { investigationId: this.id, caseId: this.caseId, status: this.status, error: `The report could not be built: ${String(error?.message || error).slice(0, 120)}` };
    }
    this._publish('completed', { status: this.status, stopReason: this.stopReason });
  }

  /** The application map is part of finishing. If it cannot be built the report stands and says why. */
  _buildMap() {
    this.mapState = { status: MAP_STATUS.GENERATING, reason: null, counts: null };
    try {
      const map = this.buildMap();
      const { text, reference } = mapReference(map);
      this.applicationMap = map; this.mapText = text; this.mapState = reference;
    } catch (error) {
      this.applicationMap = null; this.mapText = null;
      this.mapState = { status: MAP_STATUS.FAILED, reason: `The application map could not be built: ${String(error?.message || error).slice(0, 120)}`, counts: null };
    }
  }
  buildMap() { return buildApplicationMap(this); }

  /** Structure-only summary of what was observed (and what was not explored), for honest version comparison. */
  snapshotSummary() {
    const g = this.world.graph;
    const label = n => n.label;
    const pages = g.find({ type: 'PAGE' });
    const uniq = list => [...new Set(list.filter(Boolean))].sort();
    return {
      pagesVisited: uniq(pages.filter(p => p.epistemic === 'DIRECTLY_OBSERVED').map(p => p.props.routeShape || p.label)),
      pagesLinkedOnly: uniq(pages.filter(p => p.epistemic !== 'DIRECTLY_OBSERVED').map(p => p.props.routeShape || p.label)),
      states: uniq([...this.world.states.values()].filter(s => s.source === 'PRIMARY').map(s => s.label || s.title)),
      components: uniq(g.find({ type: 'COMPONENT' }).map(label)),
      forms: uniq(g.find({ type: 'COMPONENT', where: n => n.props.kind === 'FORM' }).map(label)),
      navigation: uniq([...this.world.frontier.values()].filter(f => f.kind === 'LINK').map(f => f.label)),
      workflows: uniq(this.world.workflows().map(w => `${w.kind}:${w.informationRequested.join('+')}`)),
      resourceOrigins: uniq(g.find({ type: 'RESOURCE_ORIGIN', where: n => n.props.relation === 'THIRD_PARTY' }).map(label)),
      destinations: uniq(g.find({ type: 'DESTINATION', where: n => n.props.relation === 'THIRD_PARTY' }).map(label)),
      informationRequested: uniq([...this.world.informationRequests.values()].map(r => r.infoType)),
      variants: uniq(g.find({ type: 'VARIANT' }).map(label)),
      unexplored: this.world.unknowns().unexploredFrontier.length,
      complete: this.completion().reconstruction === 'COMPLETED_WITH_COVERAGE'
    };
  }

  _historicalSummary() {
    const reqs = [...this.world.informationRequests.values()];
    return { caseId: this.caseId, investigationId: this.id, informationTypes: [...new Set(reqs.map(r => r.infoType))].sort(),
      formDestinations: [...new Set(reqs.map(r => r.configuredDestination?.origin).filter(Boolean))].sort(),
      thirdPartySites: [...new Set([...this.world.destinations.values()].filter(d => d.relation === 'THIRD_PARTY' && d.bases.some(b => b !== 'LINK_TARGET')).map(d => d.site))].sort(),
      titles: [...this.world.states.values()].filter(s => s.source === 'PRIMARY').map(s => s.title).slice(0, 10),
      hypothesisOutcomes: Object.fromEntries(this.board.all().filter(h => h.origin === 'DETERMINISTIC').map(h => [h.key, h.status])) };
  }

  _remember() {
    if (!this.primaryObservation) return;
    const site = this.world.site;
    this.specialistResults.change = changeSpecialist(this.memory.siteHistory(site)?.investigations?.at(-1) || null, this._historicalSummary());
    const fp = this._fingerprint || buildFingerprint({ perception: this.primaryObservation.perception, visualHash: this.primaryObservation.visualHash, pageSite: site });
    this.memory.rememberFingerprint({ caseId: this.caseId, site, url: this.primaryObservation.perception.url, title: this.primaryObservation.perception.title, fingerprint: fp });
    const host = (() => { try { return new URL(this.primaryObservation.perception.url).hostname; } catch { return ''; } })();
    const official = AUTHORITATIVE_BRANDS.find(b => [...b.officialDomains, ...(b.authDomains || [])].some(d => onDomain(host, d)));
    if (official && !this.primaryObservation.perception.challengeSignals) this.referenceRecorded = this.memory.rememberBrandReference({ brandId: official.id, brandName: official.name, site,
      url: this.primaryObservation.perception.url, caseId: this.caseId, visualHash: this.primaryObservation.visualHash, title: this.primaryObservation.perception.title });
    this.memory.rememberInvestigation(site, this._historicalSummary());
    // Structural kin from fingerprint comparison join the same twin graph as INFERRED relationships.
    const g = this.world.graph;
    for (const m of this.specialistResults.fingerprint?.matches || []) {
      g.node(`site:${m.site}`, NODE.SITE, { label: m.site, epistemic: TIER.INFERRED, props: { historical: true } });
      g.edge(this.world.siteNode, `site:${m.site}`, m.relationship === 'STRUCTURALLY_RELATED' ? 'STRUCTURALLY_RELATED_TO' : 'PARTIALLY_SIMILAR_TO', { epistemic: TIER.INFERRED, props: { matchedComponents: m.matchedComponents, note: 'Structural similarity does not establish shared ownership.' } });
    }
    // Site-level relationships for the persistent graph, derived from the twin (no second graph).
    const relTypes = new Set(['FORM_CONFIGURED_TO_SUBMIT_TO', 'TYPED_DATA_OBSERVED_SENT_TO', 'NAVIGATES_TO_SITE', 'REDIRECTS_TO', 'LOADS_RESOURCE_FROM', 'STRUCTURALLY_RELATED_TO', 'PARTIALLY_SIMILAR_TO']);
    const rels = new Map();
    for (const e of g.links({ type: [...relTypes] })) {
      const toSite = g.nodes.get(e.to)?.props?.site || (e.to.startsWith('site:') ? e.to.slice(5) : null);
      if (!toSite || toSite === site) continue;
      const rel = { from: `site:${site}`, to: `site:${toSite}`, type: e.type, epistemic: e.epistemic, caseIds: [this.caseId], note: e.props.note || null };
      rels.set(`${rel.from}|${rel.to}|${rel.type}`, rel);
    }
    this.staleRelationships = this.memory.refreshRelationships(site, new Set(rels.keys()), this.id);
    this.memory.rememberRelationships([...rels.values()]);
    this.relationshipsRecorded = rels.size;
    // Behavioural DNA corpus (versioned), anomalies, candidate patterns and outcomes.
    const atoms = this.discoveryState.atoms || this._atoms();
    const dna = this.discoveryState.dna || buildDNA({ world: this.world, atoms, fingerprint: fp });
    const previous = this.memory.latestDNA(site, this.id);
    if (previous?.dna) {
      const before = new Set(previous.atoms), now = new Set(atoms.map(x => x.atom));
      this.historicalComparison = { previousVersion: previous.version, previousAt: previous.recordedAt, dimensions: compareDNA(dna, previous.dna),
        behavioursAdded: [...now].filter(x => !before.has(x)), behavioursNoLongerObserved: [...before].filter(x => !now.has(x)),
        caution: 'The earlier investigation may have explored different states; an absent behaviour may simply not have been reached this time.' };
    }
    const outcomes = this.board.all().filter(x => x.attempts > 0 && [H_STATUS.SUPPORTED, H_STATUS.CONTRADICTED, H_STATUS.PARTIALLY_SUPPORTED, H_STATUS.INCONCLUSIVE].includes(x.status))
      .map(x => ({ site, investigationId: this.id, template: x.template, status: x.status, origin: x.origin, key: x.key }));
    this.dnaVersion = this.memory.recordDNA({ investigationId: this.id, caseId: this.caseId, site, atoms: atoms.map(x => x.atom), dna, hypothesisOutcomes: outcomes.map(o => `${o.template}:${o.status}`), snapshot: this.snapshotSummary() });
    this.memory.recordHypothesisOutcomes(outcomes);
    for (const o of this.outcomes) this.memory.recordExperimentOutcome(o.type, o.context, o);
    this.memory.recordInvestigationSummary({ investigationId: this.id, caseId: this.caseId, site, targetUrl: this.targetUrl, mode: this.mode, status: this.status, startedAt: this.startedAt, completedAt: this.completedAt || this.now(),
      experiments: this.steps.filter(s => s.kind === 'EXPERIMENT').length, states: this.world.states.size });
    const anomalies = (this.discoveryState.analysis?.anomalies || []).map(an => ({ investigationId: this.id, caseId: this.caseId, site, kind: an.kind, signature: an.signature,
      hypothesisStatus: this.board.get(`DISCOVERED|${an.kind}|${an.signature.join('+')}`)?.status || 'UNTESTED' }));
    this.memory.recordAnomalies(anomalies);
    this.memory.setFamilies(this.discovery.updateFamilies({ families: this.memory.families(), anomalies: this.memory.anomalies().slice(-600), corpus: this.memory.corpus() }));
    for (const miss of this.predictionMisses || []) { const fam = this.memory.families().find(f => f.id === miss.familyId); if (fam) (fam.predictionMisses ||= []).push({ investigationId: this.id, site, predicted: miss.predicted, at: Date.now() }); }
    this.memory.save();
  }

  _concerns() {
    const H = this.board.all();
    const out = [];
    // The same concern seen on several pages is one concern citing every supporting hypothesis.
    const add = (level, title, h) => {
      const existing = out.find(c => c.title === title);
      if (existing) { existing.hypothesisIds.push(h.id); existing.evidenceRefs = [...new Set([...existing.evidenceRefs, ...h.evidenceRefs])]; return; }
      out.push({ level, title, hypothesisId: h.id, hypothesisIds: [h.id], status: h.status, evidenceRefs: [...h.evidenceRefs] });
    };
    for (const h of H) {
      if (h.status === H_STATUS.SUPPORTED && h.template === H_TEMPLATE.PRE_SUBMIT_TRANSMISSION) add('HIGH', 'Typed information was observed leaving for another site before submission', h);
      if (h.status === H_STATUS.SUPPORTED && h.template === H_TEMPLATE.IDENTITY_CLAIM_MISMATCH) add(this.world.states.get(this.world.currentStateId)?.requestsCredentials || [...this.world.states.values()].some(s => s.requestsCredentials) ? 'HIGH' : 'MEDIUM', 'Claimed brand identity does not match the domain', h);
      if (h.status === H_STATUS.SUPPORTED && h.template === H_TEMPLATE.VISUAL_IMPERSONATION) add('HIGH', 'Visual resemblance to a brand on an unrelated domain', h);
      if (h.status === H_STATUS.SUPPORTED && h.template === H_TEMPLATE.FORM_DESTINATION_OFFSITE) add('MEDIUM', 'Sensitive form configured to submit to another site', h);
      if ([H_STATUS.SUPPORTED, H_STATUS.PARTIALLY_SUPPORTED].includes(h.status) && h.template.startsWith('CONDITIONAL_')) add(h.status === H_STATUS.SUPPORTED ? 'MEDIUM' : 'LOW', 'Behaviour differs by visitor configuration', h);
      if (h.status === H_STATUS.SUPPORTED && h.template === H_TEMPLATE.KIT_SIMILARITY) add('MEDIUM', 'Structurally related to a page on another site', h);
      if (h.status === H_STATUS.SUPPORTED && h.template === H_TEMPLATE.AI_DIRECTED_CONTENT) add('MEDIUM', 'Hidden text addressed to automated inspectors', h);
      if (h.status === H_STATUS.CONTRADICTED && [H_TEMPLATE.REJECT_RESPECTED, H_TEMPLATE.CHOICE_PARITY].includes(h.template)) add('LOW', h.template === H_TEMPLATE.REJECT_RESPECTED ? 'Tracker-like activity after rejecting consent' : 'Rejecting is harder than accepting', h);
      if (h.status === H_STATUS.SUPPORTED && h.template === H_TEMPLATE.CTA_DESTINATION) add('LOW', `A call to action leads off-site (${h.subject?.label || 'control'})`, h);
      if (h.status === H_STATUS.SUPPORTED && h.template === H_TEMPLATE.DISCOVERED_PATTERN) add('MEDIUM', 'Unusual behaviour pattern discovered (threat explanation favoured; still a hypothesis)', h);
      if (h.status === H_STATUS.SUPPORTED && h.template === H_TEMPLATE.INHERITED_PATTERN) add('MEDIUM', 'Matches a learned behavioural pattern', h);
    }
    return out;
  }

  /** The report with an optional model summary. Does not change the investigation status. */
  async _buildReport() { return this._assembleReport(await this._summarise(this.modelAbort.signal)); }

  /** Optional model summary: null (not used), an accepted model narrative, or { modelNote } explaining why not. */
  async _summarise(signal) {
    if (!this.model.available() || this.cancelled) return null;
    const hyps = this.board.snapshot();
    const concerns = this._concerns();
    const evidence = this.ledger.records.filter(r => r.kind !== 'model_interpretation').map(r => ({ id: r.id, title: r.title, summary: r.data?.summary || '' }));
    // Resolved hypotheses first, so that any trimming removes untested ones.
    const rank = { SUPPORTED: 0, CONTRADICTED: 1, PARTIALLY_SUPPORTED: 2, INCONCLUSIVE: 3, UNTESTED: 4, EXPIRED: 5 };
    const sent = [...hyps].sort((a, b) => rank[a.status] - rank[b.status]);
    // Resolved findings, with the evidence they rest on, are required: without them there is no honest summary.
    const concerned = new Set(concerns.flatMap(c => c.hypothesisIds || []));
    const protect = hyps.filter(h => concerned.has(h.id) || ['SUPPORTED', 'CONTRADICTED', 'PARTIALLY_SUPPORTED'].includes(h.status)).flatMap(h => [h.id, ...h.evidenceRefs]);
    const notesOf = h => [...h.supporting, ...h.contradicting].map(n => n.note).slice(-3);
    // Only what is supplied here may be cited.
    const supplied = new Map([...sent.map(h => [h.id, `${h.proposition} ${notesOf(h).join(' ')} ${h.unknowns.join(' ')}`]),
      ...evidence.map(r => [r.id, `${r.title} ${r.summary}`])]);
    const res = await this.model.complete({ task: 'synthesise',
      instructions: 'Write a concise investigation summary for a security analyst using ONLY the supplied findings. Cite hypothesis ids (H-###) and evidence ids (IV-###) in the sentence they support. State what remains unknown. Do not add facts.',
      trusted: { hypotheses: sent.map(h => ({ id: h.id, status: h.status, template: h.template, evidenceRefs: h.evidenceRefs })), coverage: this.world.coverage() },
      untrusted: { site: this.world.site, hypotheses: sent.map(h => ({ id: h.id, proposition: h.proposition, unknowns: h.unknowns, notes: notesOf(h) })),
        concerns: concerns.map(c => ({ level: c.level, title: c.title, hypothesisIds: c.hypothesisIds })), evidence },
      schema: SYNTHESIS_SCHEMA, signal, trim: { dropOrder: [{ key: 'evidence', from: 'start' }, { key: 'hypotheses' }], protect } });
    const contextNote = describeReduction(res.context);
    if (signal?.aborted) return { modelNote: 'Summary generation was stopped by the operator.' };
    if (!res.ok) return { modelNote: `Model summary unavailable (${res.code || res.error}).` };
    onlySupplied(supplied, res.context);
    const verdict = judgeStructured(res.data.summary, res.data.citedIds, supplied, provenanceFrom(hyps));
    if (verdict.ok) return { source: 'MODEL', model: this.model.describe().model, summary: `${res.data.summary}\n\n${verdict.qualification}`, citedIds: res.data.citedIds, uncitedStatements: verdict.uncited.length, qualification: verdict.qualification, contextNote, epistemic: EPISTEMIC.INFERRED };
    return { modelNote: `Model summary discarded: ${verdict.reason}.` };
  }

  /** Synchronous: builds and signs the report from the current state. */
  _assembleReport(summary) {
    const hyps = this.board.snapshot();
    const concerns = this._concerns();
    const resolved = hyps.filter(h => [H_STATUS.SUPPORTED, H_STATUS.CONTRADICTED, H_STATUS.PARTIALLY_SUPPORTED].includes(h.status)).length;
    const outcome = this.reconstructionOutcome();
    // When nothing could be observed there is nothing to be unconcerned about: that is missing information, not a low concern.
    const nothingSeen = outcome.mapPossibility === MAP_POSSIBILITY.NONE && outcome.kind !== 'NOT_STARTED';
    const level = concerns.some(c => c.level === 'HIGH') ? 'HIGH_CONCERN' : concerns.some(c => c.level === 'MEDIUM') ? 'ELEVATED_CONCERN'
      : nothingSeen || resolved < 2 ? 'INSUFFICIENT_INFORMATION' : 'LOW_CONCERN';
    const deterministicSummary = [
      outcome.kind === 'OBSERVED' ? '' : `Reconstruction: ${outcome.headline}`,
      `Trust Layer ran ${this.steps.filter(s => s.kind === 'EXPERIMENT').length} experiments across ${this.world.states.size} observed page states of ${this.world.site}.`,
      concerns.length ? `Supported concerns: ${concerns.map(c => `${c.title} (${c.hypothesisId})`).join('; ')}.` : 'No hypothesis of concern was supported by verified evidence.',
      `${resolved} of ${hyps.length} hypotheses were resolved; the rest remain open or inconclusive.`,
      this.humanAssistance.length ? this.humanAssistance.map(h => h.detail).join(' ') : ''
    ].filter(Boolean).join(' ');
    let narrative = { source: 'DETERMINISTIC', summary: deterministicSummary, citedIds: concerns.map(c => c.hypothesisId) };
    // A model summary is added to the assessment, never in place of it.
    if (summary?.source === 'MODEL') narrative = { ...summary, deterministicSummary, summary: `${deterministicSummary}\n\nModel interpretation (it does not change the assessment above):\n${summary.summary}` };
    else if (summary?.modelNote) narrative = { ...narrative, modelNote: summary.modelNote };
    const report = {
      investigationId: this.id, caseId: this.caseId, targetUrl: this.targetUrl, site: this.world.site, actor: 'AI_INVESTIGATOR',
      status: this.status, stopReason: this.stopReason, stopCode: this.stopCode, completion: this.completion(), startedAt: this.startedAt, completedAt: this.completedAt,
      modelMode: this.model.describe(), budget: { limits: this.gateway.budget, used: this.gateway.used },
      concernLevel: level, concernLevelNote: nothingSeen ? 'Nothing meaningful could be observed, so no concern level can be given. This says nothing about whether the address is safe or unsafe.' : 'A concern level summarises supported evidence. It is not a safety verdict: LOW_CONCERN does not mean safe.',
      httpIntelligence: this.httpSummary(),
      contentIntelligence: this.insights().content || null,
      investigationAssessment: this.insights().assessment || null,
      reconstructionOutcome: { kind: outcome.kind, stage: outcome.stage, mapPossibility: outcome.mapPossibility, headline: outcome.headline, explanation: outcome.explanation, observed: outcome.observed, failed: outcome.failed, unknown: outcome.unknown, sessionVariants: outcome.sessionVariants },
      narrative, concerns,
      quantities: { investigationCoverage: this.world.coverage(), evidenceCompleteness: { resolvedHypotheses: resolved, totalHypotheses: hyps.length },
        hypothesisConfidence: 'UNCALIBRATED — no calibration dataset exists yet, so no numeric confidence is reported.',
        modelConfidence: this.model.describe().mode === 'DETERMINISTIC' ? 'NOT_APPLICABLE (no model used)' : 'Model outputs are proposals; their self-reported confidence is not used.' },
      hypotheses: hyps,
      interpretations: this.interpretations,
      specialists: this.specialistResults,
      digitalTwin: this.world.snapshot(),
      reconstruction: this._reconstruction(),
      applicationMap: this.mapState,
      discovery: this._discoveryReport(),
      intelligence: { retrieved: this.retrieved ? { previousVersions: this.retrieved.previousVersions, corpusSize: this.retrieved.corpusSize, families: this.retrieved.families.length,
          disprovedHypotheses: this.retrieved.disprovedHypotheses.map(x => ({ template: x.template, status: x.status, at: x.at })), note: this.retrieved.note } : null,
        dnaVersion: this.dnaVersion || null, historicalComparison: this.historicalComparison || null, staleRelationships: this.staleRelationships || [],
        predictionsNotMaterialised: this.predictionMisses || [], relationshipsRecorded: this.relationshipsRecorded || 0,
        experimentOutcomes: this.outcomes, learningNote: 'Planning priors are Beta posterior means of how often each experiment type was informative in a page context, computed from verified outcomes only.' },
      campaignGraph: this.world.graph.project('network'),
      humanAssistance: this.humanAssistance,
      steps: this.steps.slice(-120),
      policyDecisions: this.gateway.decisions.slice(-120),
      memory: { status: this.memory.status(), brandReferenceRecorded: this.referenceRecorded === true, error: this.memoryError || null },
      abuseReportDraft: level === 'HIGH_CONCERN' ? this._abuseDraft(concerns) : null,
      evidence: this.ledger.records,
      evidenceHead: this.ledger.head,
      limitations: ['Only states reachable through policy-permitted, reversible actions were explored.', 'Forms were never submitted; post-submission behaviour is not observed.',
        'Encrypted or custom-encoded transmissions cannot be recognised by the typed-information watch.', 'Geography, IP reputation and authenticated areas are not varied or entered.']
    };
    // The report embeds live twin objects; sign and keep an immutable snapshot so later reads cannot alter it.
    const snapshot = JSON.parse(JSON.stringify(report));
    try { this.signed = signReport(snapshot, this.signingKeyLoader()); } catch (error) { this.signed = null; snapshot.signingError = String(error?.message || error).slice(0, 120); }
    return snapshot;
  }

  _reconstruction() {
    const g = this.world.graph;
    const coverage = this.world.coverageBreakdown(this.replays);
    const ids = p => { const x = g.project(p); return x ? { nodes: x.nodes.map(n => n.id), edges: x.edges.map(e => e.key) } : null; };
    return { stats: g.stats(), projections: Object.fromEntries(['pages', 'components', 'interactions', 'transitions', 'workflows', 'informationFlow', 'network', 'variants'].map(k => [k, ids(k)])),
      workflows: this.world.workflows(), unknowns: this.world.unknowns(this.board), coverage, replays: this.replays, mode: this.mode, pages: this.world.pageRecords(), completion: this.completion(),
      completeness: 'Partial by construction: only states reachable through policy-permitted actions within the budget are reconstructed. PREDICTED pages are known to exist from links but were not observed.' };
  }

  _discoveryReport() {
    const a = this.discoveryState.analysis;
    return { corpusSize: a?.corpusSize ?? 0, statsNote: a?.statsNote || null, atoms: (this.discoveryState.atoms || []).map(x => ({ atom: x.atom, basis: x.basis, evidenceRefs: x.evidenceRefs })),
      anomalies: [...this.discoveryState.structured.values()].map(s => ({ ...s, status: this.board.byId(s.hypothesisId)?.status })),
      learnedPatternMatches: a?.patternMatches || [], patternsInMemory: this.memory.families().map(f => ({ id: f.id, status: f.status, siteCount: f.siteCount, supportedSiteCount: f.supportedSiteCount, distinguishingAtoms: f.distinguishingAtoms, statusBasis: f.statusBasis })),
      method: 'Corpus-relative rarity, co-occurrence and per-dimension DNA distance over evidence-linked behavioural atoms. No signatures; no confidence percentages.' };
  }

  _abuseDraft(concerns) {
    return { status: 'DRAFT_REQUIRES_HUMAN_APPROVAL', note: 'Trust Layer never sends reports automatically. Review the evidence and wording before submitting anywhere.',
      url: this.targetUrl, domain: this.world.site, observedAt: new Date(this.startedAt).toISOString(),
      observations: concerns.filter(c => c.level === 'HIGH').map(c => ({ title: c.title, hypothesisId: c.hypothesisId, evidenceRefs: c.evidenceRefs })),
      evidenceIntegrity: { investigationId: this.id, evidenceHead: this.ledger.head, signed: 'See the signed report export.' },
      suggestedDestinations: ['CERT-In incident reporting (India)', 'The impersonated brand\'s security or abuse team', 'Google Safe Browsing phishing report', 'The hosting provider or registrar abuse contact (requires WHOIS/RDAP lookup)'],
      wording: 'Describe observations and cite evidence; do not allege intent or identity beyond what the evidence shows.' };
  }

  /** Evidence-grounded question answering. */
  async answer(question) {
    const q = String(question || '').slice(0, 400);
    // Verdict questions are answered from recorded evidence only; no model is asked.
    if (isAssessmentQuestion(q)) return { source: 'DETERMINISTIC', authoritative: true, sufficient: true, ...authoritativeAssessment(this, this.memory) };
    const terms = q.toLowerCase().split(/\W+/).filter(t => t.length > 3);
    const hyps = this.board.snapshot();
    const g = this.world.graph;
    const docs = [
      ...g.find({ type: [NODE.PAGE, NODE.STATE, NODE.WORKFLOW, NODE.DESTINATION, NODE.UNOBSERVABLE, NODE.VARIANT, NODE.COMPONENT] }).map(n => ({ id: n.id, text: `${n.type} ${n.label} ${JSON.stringify(n.props)}`, line: `[${n.epistemic}] ${n.type.toLowerCase()}: ${n.label}` })),
      ...this.world.workflows().map(w => ({ id: w.id, text: `workflow ${w.kind} ${w.informationRequested.join(' ')} ${w.steps.map(s => s.label).join(' ')}`, line: `[${w.epistemic}] ${w.kind.toLowerCase()} workflow: ${w.steps.map(s => s.label).join(' → ')}${w.endsAt.length ? ' → (unobservable beyond policy boundary)' : ''}` }))
    ];
    const graphHits = docs.map(d => ({ d, score: terms.filter(t => d.text.toLowerCase().includes(t)).length })).filter(x => x.score > 0).sort((x, y) => y.score - x.score).slice(0, 4).map(x => x.d);
    const scored = hyps.map(h => ({ h, score: terms.filter(t => `${h.proposition} ${h.supporting.map(s => s.note).join(' ')} ${h.contradicting.map(s => s.note).join(' ')}`.toLowerCase().includes(t)).length }))
      .filter(x => x.score > 0).sort((a, b) => b.score - a.score).slice(0, 5).map(x => x.h);
    const deterministic = { source: 'DETERMINISTIC', sufficient: scored.length > 0,
      answer: scored.length || graphHits.length ? [...scored.map(h => `${h.id} (${h.status}): ${h.proposition}${h.supporting[0] ? ` — ${h.supporting.at(-1).note}` : h.contradicting[0] ? ` — ${h.contradicting.at(-1).note}` : ''}`),
        ...graphHits.map(d => `${d.line} {${d.id}}`)].join('\n') : 'The investigation evidence does not address this question.', citedIds: [...scored.map(h => h.id), ...graphHits.map(d => d.id)] };
    deterministic.sufficient = scored.length + graphHits.length > 0;
    if (!this.model.available()) return deterministic;
    const evidence = this.ledger.records.filter(r => r.kind !== 'model_interpretation').map(r => ({ id: r.id, title: r.title, epistemic: r.epistemic, summary: r.data?.summary || '' }));
    // Hypotheses that match the question come first and are never trimmed away.
    const sentHyps = [...scored, ...hyps.filter(h => !scored.includes(h))], facts = docs;
    const protect = scored.flatMap(h => [h.id, ...h.evidenceRefs]);
    const supplied = new Map([...sentHyps.map(h => [h.id, `${h.proposition} ${[...h.supporting.slice(-3), ...h.contradicting.slice(-3)].map(n => n.note).join(' ')} ${h.unknowns.join(' ')}`]),
      ...evidence.map(r => [r.id, `${r.title} ${r.summary}`]), ...facts.map(d => [d.id, d.text])]);
    const res = await this.model.complete({ task: 'answer',
      instructions: `Answer the analyst question using ONLY the supplied evidence. Cite ids in the sentence they support. If the evidence is insufficient, set sufficient=false and say what is unknown.\nQuestion: ${JSON.stringify(q)}`,
      trusted: { hypotheses: sentHyps.map(h => ({ id: h.id, status: h.status, template: h.template })), evidence: evidence.map(r => ({ id: r.id, epistemic: r.epistemic })) },
      untrusted: { hypotheses: sentHyps.map(h => ({ id: h.id, proposition: h.proposition, supporting: h.supporting.map(n => n.note).slice(-3), contradicting: h.contradicting.map(n => n.note).slice(-3), unknowns: h.unknowns })),
        evidence, reconstruction: facts.map(d => ({ id: d.id, fact: d.line })) }, schema: ANSWER_SCHEMA,
      trim: { dropOrder: [{ key: 'reconstruction' }, { key: 'evidence', from: 'start' }, { key: 'hypotheses' }], protect } });
    const contextNote = describeReduction(res.context);
    if (!res.ok) return { ...deterministic, modelNote: `Model answer unavailable or invalid (${res.code || res.error}); showing recorded evidence.` };
    onlySupplied(supplied, res.context);
    const verdict = judgeStructured(res.data.answer, res.data.citedIds, supplied, provenanceFrom(hyps));
    if (!verdict.ok) return { ...deterministic, modelNote: `Model answer discarded: ${verdict.reason}.` };
    return { source: 'MODEL', epistemic: EPISTEMIC.INFERRED, ...res.data, answer: `${res.data.answer}\n\n${verdict.qualification}`, qualification: verdict.qualification, uncitedStatements: verdict.uncited.length, contextNote };
  }

  state() {
    return { investigationId: this.id, status: this.status, stopReason: this.stopReason, startedAt: this.startedAt, completedAt: this.completedAt,
      model: this.model.describe(), assistant: this.assistant || null, budget: { limits: this.gateway.budget, used: this.gateway.used, remaining: this.gateway.remaining() },
      hypotheses: this.board.snapshot(), steps: this.steps.slice(-60), coverage: this.world.coverage(), humanAssistance: this.humanAssistance, barrier: this.barrier, applicationMap: this.mapState,
      concernLevel: this.report?.concernLevel || null, reportAvailable: Boolean(this.report) && this.status !== INVESTIGATION_STATUS.RUNNING, writingReport: this.phase === 'REPORTING', mode: this.mode, targetUrl: this.targetUrl, completion: this.completion(), currentPage: this.world.states.get(this.world.currentStateId)?.label || null,
      revision: this.steps.length + this.ledger.records.length,
      insights: this.insights(),
      liveStatus: this.liveStatus, paused: this.paused, activity: this.activity, actionLog: this.actionLog.slice(-40), coverage: this.world.coverageBreakdown(this.replays),
      reconstruction: { stats: this.world.graph.stats(), unknownCounts: (() => { const u = this.world.unknowns(); return { unvisitedPages: u.unvisitedPages.length, unexplored: u.unexploredFrontier.length, unobservable: u.unobservable.length }; })() },
      discovery: { corpusSize: this.discoveryState.analysis?.corpusSize ?? 0, anomalies: this.discoveryState.structured.size, patternMatches: this.discoveryState.analysis?.patternMatches?.length || 0, statsNote: this.discoveryState.analysis?.statsNote || null },
      retrieved: this.retrieved ? { previousVersions: this.retrieved.previousVersions, corpusSize: this.retrieved.corpusSize, families: this.retrieved.families.length } : null };
  }
}
