/**
 * Trust Layer 2.0 — Hypothesis board.
 *
 * A hypothesis is a question, not a finding. It changes status only when a
 * VERIFIED experiment outcome supplies supporting or contradicting evidence.
 * Model-generated hypotheses are tagged origin MODEL and start UNTESTED like
 * any other. Confidence stays null until a calibration dataset exists.
 */

import { checkPrediction } from './model_predictions.js';

export const H_STATUS = Object.freeze({ UNTESTED: 'UNTESTED', SUPPORTED: 'SUPPORTED', CONTRADICTED: 'CONTRADICTED',
  PARTIALLY_SUPPORTED: 'PARTIALLY_SUPPORTED', INCONCLUSIVE: 'INCONCLUSIVE', EXPIRED: 'EXPIRED' });

export const H_TEMPLATE = Object.freeze({
  PRE_SUBMIT_TRANSMISSION: 'PRE_SUBMIT_TRANSMISSION',
  FORM_DESTINATION_OFFSITE: 'FORM_DESTINATION_OFFSITE',
  CTA_DESTINATION: 'CTA_DESTINATION',
  VISUAL_IMPERSONATION: 'VISUAL_IMPERSONATION',
  IDENTITY_CLAIM_MISMATCH: 'IDENTITY_CLAIM_MISMATCH',
  CONDITIONAL_MOBILE: 'CONDITIONAL_MOBILE',
  CONDITIONAL_REFERRER: 'CONDITIONAL_REFERRER',
  CONDITIONAL_LOCALE: 'CONDITIONAL_LOCALE',
  CONDITIONAL_RETURNING: 'CONDITIONAL_RETURNING',
  REJECT_RESPECTED: 'REJECT_RESPECTED',
  CHOICE_PARITY: 'CHOICE_PARITY',
  KIT_SIMILARITY: 'KIT_SIMILARITY',
  AI_DIRECTED_CONTENT: 'AI_DIRECTED_CONTENT',
  HIDDEN_WORKFLOW: 'HIDDEN_WORKFLOW',
  MODEL_PROPOSED: 'MODEL_PROPOSED',
  // Produced by the Unknown Threat Discovery engine and by Digital Immune inheritance.
  DISCOVERED_PATTERN: 'DISCOVERED_PATTERN',
  INHERITED_PATTERN: 'INHERITED_PATTERN'
});

const UNCERTAINTY = { UNTESTED: 1, EXPIRED: 0.8, INCONCLUSIVE: 0.6, PARTIALLY_SUPPORTED: 0.45, SUPPORTED: 0.08, CONTRADICTED: 0.08 };

export class HypothesisBoard {
  constructor() { this.items = new Map(); this.counter = 0; }

  /** Adds a hypothesis unless one with the same key exists. */
  propose({ key, template, proposition, priority = 0.5, origin = 'DETERMINISTIC', subject = {}, experiments = [], unknowns = [], modelExplanation = null }) {
    if (template === H_TEMPLATE.MODEL_PROPOSED) origin = 'MODEL';
    if (this.items.has(key)) return this.items.get(key);
    const h = { id: `H-${String(++this.counter).padStart(3, '0')}`, key, template, proposition: String(proposition).slice(0, 300), origin,
      priority: Math.max(0, Math.min(1, priority)), status: H_STATUS.UNTESTED, subject, proposedExperiments: experiments,
      supporting: [], contradicting: [], unknowns: [...unknowns], evidenceRefs: [], confidence: null, calibration: 'UNCALIBRATED',
      createdAt: Date.now(), lastEvaluatedAt: null, attempts: 0, history: [] };
    // Model prose is kept apart from the proposition and is never used to decide anything.
    if (h.origin === 'MODEL') { h.modelExplanation = modelExplanation ? String(modelExplanation).slice(0, 300) : null; h.testable = Boolean(subject?.prediction); }
    this.items.set(key, h);
    return h;
  }

  get(key) { return this.items.get(key) || null; }
  byId(id) { return [...this.items.values()].find(h => h.id === id) || null; }
  all() { return [...this.items.values()]; }
  uncertainty(h) { return UNCERTAINTY[h.status] ?? 0.5; }

  /**
   * Record a verified evaluation. `support` / `contradict` are arrays of { note, evidenceRef }.
   * The status is decided by the caller's deterministic rule and recorded with its basis.
   */
  evaluate(key, evaluation) {
    // A model-proposed hypothesis can only be judged by evaluatePrediction: a generic experiment verdict says
    // nothing about what the model claimed.
    if (this.items.get(key)?.origin === 'MODEL') return null;
    return this._apply(key, evaluation);
  }

  /**
   * Judge a model-proposed hypothesis from the structured result of an experiment. Nothing changes unless the
   * experiment was run on exactly the predicted target; without recorded evidence the result stays inconclusive.
   */
  evaluatePrediction(key, observation, { evidenceRef = null, experimentId, summary = '' } = {}) {
    const h = this.items.get(key);
    if (!h || h.origin !== 'MODEL') return null;
    const { applies, value } = checkPrediction(h.subject, observation);
    if (!applies) return null;
    const status = !evidenceRef || value === null ? H_STATUS.INCONCLUSIVE : value ? H_STATUS.SUPPORTED : H_STATUS.CONTRADICTED;
    const note = { note: `Typed prediction ${h.subject.prediction}: ${status === H_STATUS.INCONCLUSIVE ? 'could not be decided' : value ? 'matched' : 'did not match'}. ${String(summary).slice(0, 200)}`, evidenceRef };
    return this._apply(key, { status, basis: 'Typed prediction checked against the experiment result', experimentId,
      support: status === H_STATUS.SUPPORTED ? [note] : [], contradict: status === H_STATUS.CONTRADICTED ? [note] : [],
      unknowns: status === H_STATUS.INCONCLUSIVE ? ['The experiment did not produce a result that decides this prediction.'] : [] });
  }

  _apply(key, { status, support = [], contradict = [], unknowns = [], basis, experimentId }) {
    const h = this.items.get(key);
    if (!h || !Object.values(H_STATUS).includes(status)) return null;
    h.attempts++;
    h.supporting.push(...support);
    h.contradicting.push(...contradict);
    for (const u of unknowns) if (!h.unknowns.includes(u)) h.unknowns.push(u);
    for (const ref of [...support, ...contradict].map(s => s.evidenceRef).filter(Boolean)) if (!h.evidenceRefs.includes(ref)) h.evidenceRefs.push(ref);
    h.history.push({ from: h.status, to: status, basis, experimentId, at: Date.now() });
    h.status = status;
    h.lastEvaluatedAt = Date.now();
    return h;
  }

  /** Hypotheses whose subject state is no longer current become EXPIRED (still reported). */
  expireWhere(predicate, reason) {
    for (const h of this.items.values()) if ([H_STATUS.UNTESTED, H_STATUS.INCONCLUSIVE].includes(h.status) && predicate(h)) {
      h.history.push({ from: h.status, to: H_STATUS.EXPIRED, basis: reason, at: Date.now() });
      h.status = H_STATUS.EXPIRED;
    }
  }

  open() { return this.all().filter(h => ![H_STATUS.SUPPORTED, H_STATUS.CONTRADICTED].includes(h.status)); }

  snapshot() {
    return this.all().map(({ history, ...h }) => ({ ...h, history: history.slice(-6) }));
  }
}
