/**
 * Trust Layer 2.0 — Independent action policy gateway.
 *
 * MODEL/PLANNER PROPOSAL → SCHEMA VALIDATION → TARGET VALIDATION → POLICY → (execution) → VERIFICATION.
 *
 * The gateway is deterministic and does not consult any model. It authorises an
 * experiment only if: its type is known, its parameters are well-formed, its
 * target exists in the CURRENT verified observation (no stale or invented
 * targets), it fits the remaining budgets, and it passes the safety policy.
 * The browser-level policies (element trace policy, worker route policy, SSRF
 * guard, egress proxy) still apply afterwards — the gateway never replaces them.
 */
import { validateInvestigatorAction } from './investigator_actions.js';

export const EXPERIMENT_TYPES = Object.freeze(['SAFE_INPUT', 'REPLAY_TO_STATE', 'TRACE_CONTROL', 'EXPAND_CONTROL', 'VISIT_LINK', 'SCROLL_REVEAL', 'RETURN_TO_START',
  'CANARY_FIELD', 'CHOICE_COMPARE', 'VARIANT_COMPARE', 'FINGERPRINT_COMPARE', 'BRAND_VISUAL_COMPARE']);

// Labels the investigator must never activate, even where the trace policy might.
export const PROHIBITED_LABEL = /\b(pay|payment|purchase|buy|checkout|order|donate|transfer|send|withdraw|delete|remove|close account|deactivate|cancel (?:subscription|account|membership|plan)|unsubscribe|subscribe|install|download|authori[sz]e|grant|permission|sign\s*up|register|create account|post|publish|comment|reply|message|call|book|reserve|apply now)\b/i;

// Sized for broad exploration within the 30-minute interactive session ceiling. Resource limits only; every safety check still applies.
export const DEFAULT_BUDGET = Object.freeze({ maxSteps: 160, maxDurationMs: 20 * 60_000, maxNavigations: 80, maxTraces: 170, maxCanaries: 8, maxFreshProbes: 10, maxScrolls: 30, maxInputs: 20 });

export class PolicyGateway {
  constructor(budget = {}) {
    this.budget = { ...DEFAULT_BUDGET, ...budget };
    this.used = { steps: 0, navigations: 0, traces: 0, canaries: 0, freshProbes: 0, scrolls: 0, inputs: 0 };
    this.decisions = [];
    this.startedAt = Date.now();
  }

  remaining() {
    return { steps: this.budget.maxSteps - this.used.steps, msLeft: this.budget.maxDurationMs - (Date.now() - this.startedAt),
      navigations: this.budget.maxNavigations - this.used.navigations, traces: this.budget.maxTraces - this.used.traces,
      canaries: this.budget.maxCanaries - this.used.canaries, freshProbes: this.budget.maxFreshProbes - this.used.freshProbes, scrolls: this.budget.maxScrolls - this.used.scrolls, inputs: this.budget.maxInputs - this.used.inputs };
  }

  exhausted() { const r = this.remaining(); return r.steps <= 0 || r.msLeft <= 0; }

  /**
   * @param {object} experiment { type, target, params, proposedBy }
   * @param {{ world: import('./world_model.js').WorldModel, targetUrl: string }} context
   * @returns {{ allowed: boolean, code: string, reason: string, actions?: object[] }}
   */
  authorise(experiment, { world, targetUrl }) {
    const deny = (code, reason) => this._record(experiment, { allowed: false, code, reason });
    const allow = (reason, cost) => this._record(experiment, { allowed: true, code: 'AUTHORISED', reason, cost });
    if (!experiment || !EXPERIMENT_TYPES.includes(experiment.type)) return deny('UNKNOWN_EXPERIMENT', 'Experiment type is not in the investigator catalogue.');
    if (this.exhausted()) return deny('BUDGET_EXHAUSTED', 'The step or time budget is exhausted.');
    const r = this.remaining();
    const current = world.latestPerception;
    const t = experiment.target || {};
    const inCurrent = ref => Boolean(current?.elements?.some(e => e.ref === ref && e.visible && !e.disabled));
    const label = String(t.label || '');

    switch (experiment.type) {
      case 'TRACE_CONTROL': case 'EXPAND_CONTROL':
        if (r.traces <= 0) return deny('TRACE_BUDGET', 'Element trace budget is exhausted.');
        if (!inCurrent(t.ref)) return deny('STALE_TARGET', 'The target is not present in the current verified observation; the page must be re-observed and the element reacquired.');
        if (PROHIBITED_LABEL.test(label)) return deny('PROHIBITED_ACTION', `"${label.slice(0, 60)}" may perform an irreversible or outward-facing action; the investigator never activates it.`);
        return allow('Single policy-gated activation inside the isolated browser; forms are not submitted.', 'trace');
      case 'VISIT_LINK': {
        if (r.navigations <= 0) return deny('NAVIGATION_BUDGET', 'Navigation budget is exhausted.');
        if (typeof t.href !== 'string' || !/^https?:\/\//i.test(t.href)) return deny('INVALID_TARGET', 'Link destination is not an HTTP(S) URL.');
        if (world.relation(t.href) !== 'FIRST_PARTY') return deny('OFF_SITE_EXPLORATION', 'Exploration navigations stay on the investigated site; off-site destinations are traced, not explored.');
        if (PROHIBITED_LABEL.test(label) || /\/(logout|signout|sign-out|delete|unsubscribe|cancel)/i.test(t.href)) return deny('PROHIBITED_ACTION', 'The link may change account or subscription state.');
        if (!world.frontier.get(t.frontierId)) return deny('STALE_TARGET', 'The link is not part of the verified exploration frontier.');
        if (!inCurrent(t.ref)) return deny('STALE_TARGET', 'The link is not present in the current verified observation.');
        return allow('GET navigation within the investigated site through the SSRF-guarded egress path.', 'navigation');
      }
      case 'SAFE_INPUT': {
        if (r.inputs <= 0) return deny('INPUT_BUDGET', 'Synthetic input budget is exhausted.');
        if (!inCurrent(t.ref)) return deny('STALE_TARGET', 'The control is not present in the current verified observation.');
        if (PROHIBITED_LABEL.test(label)) return deny('PROHIBITED_ACTION', 'The control label indicates an irreversible or outward-facing action.');
        const mode = t.mode === 'SELECT' ? 'SELECT' : 'SEARCH';
        if (!validateInvestigatorAction({ type: 'safe_input', fieldRef: t.ref, mode }).valid) return deny('SCHEMA_INVALID', 'Invalid safe-input request.');
        return allow('A fixed non-sensitive search term, or another option of a non-submitting selection; the worker re-checks the field and non-GET requests stay blocked.', 'input');
      }
      case 'REPLAY_TO_STATE':
        if (r.navigations <= 0) return deny('NAVIGATION_BUDGET', 'Navigation budget is exhausted.');
        if (r.traces < (t.pathLength || 0)) return deny('TRACE_BUDGET', 'Not enough element-trace budget to replay the recorded path.');
        if (!world.states.has(t.stateId)) return deny('INVALID_TARGET', 'The state to replay to is not part of the reconstruction.');
        return allow('Replays previously verified, policy-permitted activations; each step re-acquires its element and is checked before continuing.', 'replay');
      case 'SCROLL_REVEAL':
        if (r.scrolls <= 0) return deny('SCROLL_BUDGET', 'Scroll budget is exhausted.');
        return allow('Scrolling reveals content without activating anything.', 'scroll');
      case 'RETURN_TO_START':
        if (r.navigations <= 0) return deny('NAVIGATION_BUDGET', 'Navigation budget is exhausted.');
        return allow('Return to the investigated URL to restore context.', 'navigation');
      case 'CANARY_FIELD': {
        if (r.canaries <= 0) return deny('CANARY_BUDGET', 'Canary probe budget is exhausted.');
        if (!inCurrent(t.ref)) return deny('STALE_TARGET', 'The field is not present in the current verified observation.');
        const v = validateInvestigatorAction({ type: 'canary_probe', fieldRef: t.ref });
        if (!v.valid) return deny('SCHEMA_INVALID', v.errors.join(' '));
        return allow('A worker-generated synthetic marker is typed without submission; only marker-match metadata is kept.', 'canary');
      }
      case 'CHOICE_COMPARE': {
        if (r.freshProbes < 2) return deny('PROBE_BUDGET', 'Two isolated comparison sessions are required and the budget does not allow them.');
        for (const choice of [t.acceptLabel, t.rejectLabel].filter(Boolean)) {
          if (PROHIBITED_LABEL.test(choice)) return deny('PROHIBITED_ACTION', `"${choice}" is not a reversible display or consent choice.`);
          if (!validateInvestigatorAction({ type: 'choice_probe', url: targetUrl, choiceLabel: choice }).valid) return deny('SCHEMA_INVALID', 'Choice label is not valid.');
        }
        if (!t.acceptLabel && !t.rejectLabel) return deny('INVALID_TARGET', 'No choice labels were observed.');
        return allow('Each choice is made once in its own fresh isolated session; nothing persists to the user or the primary session.', 'freshProbe');
      }
      case 'VARIANT_COMPARE':
        if (r.freshProbes < 1) return deny('PROBE_BUDGET', 'Fresh-session probe budget is exhausted.');
        if (!validateInvestigatorAction({ type: 'variant_observe', url: targetUrl, profile: t.profile, visits: t.visits || 1 }).valid) return deny('SCHEMA_INVALID', 'Unknown visitor profile.');
        return allow('Observation only, in a fresh isolated session with an allow-listed visitor configuration. No anti-bot circumvention.', 'freshProbe');
      case 'FINGERPRINT_COMPARE': case 'BRAND_VISUAL_COMPARE':
        return allow('Local comparison against Trust Memory; no browser action.', 'local');
      default:
        return deny('UNKNOWN_EXPERIMENT', 'Unhandled experiment type.');
    }
  }

  charge(cost, units = 1) {
    this.used.steps++;
    if (cost === 'trace') this.used.traces++;
    if (cost === 'navigation') this.used.navigations++;
    if (cost === 'canary') this.used.canaries++;
    if (cost === 'freshProbe') this.used.freshProbes += units;
    if (cost === 'scroll') this.used.scrolls++;
    if (cost === 'input') this.used.inputs++;
    if (cost === 'replay') { this.used.navigations++; this.used.traces += Math.max(0, units - 1); }
  }

  _record(experiment, decision) {
    this.decisions.push({ experimentId: experiment?.id || null, type: experiment?.type || null, proposedBy: experiment?.proposedBy || null, ...decision, at: Date.now() });
    if (this.decisions.length > 300) this.decisions.shift();
    return decision;
  }
}
