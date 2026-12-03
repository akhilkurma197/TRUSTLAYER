/**
 * Trust Layer 2.0 — Adaptive experiment planner.
 *
 * Candidates are generated from the CURRENT world model and the open hypotheses,
 * never from a fixed script. Each candidate is scored by expected investigative
 * value: Σ(hypothesis priority × current uncertainty) × diagnosticity, plus an
 * exploration value for undiscovered UI states, divided by cost. Model suggestions
 * add a bounded bonus; they cannot add targets that the world model has not observed.
 */
import { H_STATUS, H_TEMPLATE } from './hypotheses.js';
import { FRONTIER_STATUS } from './world_model.js';
import { CATEGORY_VALUE } from './exploration.js';

const DIAGNOSTICITY = { SAFE_INPUT: 0.5, REPLAY_TO_STATE: 0.6, CANARY_FIELD: 1, CHOICE_COMPARE: 0.9, VARIANT_COMPARE: 0.8, TRACE_CONTROL: 0.8, BRAND_VISUAL_COMPARE: 0.7, FINGERPRINT_COMPARE: 0.6,
  EXPAND_CONTROL: 0.5, VISIT_LINK: 0.5, SCROLL_REVEAL: 0.5, RETURN_TO_START: 0.5 };
const COST = { SAFE_INPUT: 1, REPLAY_TO_STATE: 1.6, FINGERPRINT_COMPARE: 0.15, BRAND_VISUAL_COMPARE: 0.15, SCROLL_REVEAL: 0.4, EXPAND_CONTROL: 0.9, TRACE_CONTROL: 1, VISIT_LINK: 1.2, RETURN_TO_START: 1,
  CANARY_FIELD: 1.4, VARIANT_COMPARE: 2, CHOICE_COMPARE: 3.5 };
const INTERESTING_LINK = /(log\s*in|sign\s*in|account|verify|secure|password|payment|billing|privacy|cookie|consent|preferences|unsubscribe|cancel|contact|about|support|help)/i;
const MIN_UTILITY = 0.03;
const MAX_REPLAY_PATH = 8;
const samePage = (url, pageKey) => { try { const u = new URL(url); return `${u.origin}${u.pathname}` === pageKey; } catch { return false; } };

// Element-targeted experiments are keyed by state too: the same DOM path on another page is a different target.
const keyOf = e => `${e.type}|${e.target?.stateId || ''}|${e.type === 'REPLAY_TO_STATE' ? `open${e.target.open}` : ''}|${e.target?.ref || e.target?.href || e.target?.profile || e.target?.acceptLabel || ''}|${e.target?.visits || ''}`;

export class Planner {
  constructor() { this.attempts = new Map(); this.modelSuggestions = new Map(); this.counter = 0; }

  noteAttempt(experiment, outcome) {
    const k = keyOf(experiment);
    const a = this.attempts.get(k) || { tries: 0, succeeded: false, failures: 0 };
    a.tries++;
    if (outcome === 'VERIFIED') a.succeeded = true; else a.failures++;
    this.attempts.set(k, a);
  }

  /** Model suggestions: [{ experimentType, targetRef, hypothesisId, rationale, priority }] already validated by the caller. */
  addModelSuggestions(suggestions) {
    for (const s of suggestions) this.modelSuggestions.set(`${s.experimentType}|${s.targetRef || ''}`, Math.min(0.2, Math.max(0, Number(s.priority) || 0) * 0.2));
  }

  /**
   * @returns {object[]} ranked candidates: { id, type, target, tests: [hypothesisKey], value, cost, utility, rationale }
   */
  candidates({ world, board, targetUrl, gateway, hasReferences, hasFingerprints, prior = () => ({ multiplier: 1 }), startStateId = null, explorationWeight = 1 }) {
    const out = [];
    const current = world.currentStateId;
    const p = world.latestPerception;
    const currentElement = ref => p?.elements?.find(e => e.ref === ref) || null;
    const push = (type, target, tests, extraValue = 0, rationale = '') => {
      if (target && target.ref) target = { ...target, stateId: current };
      const hs = tests.map(k => board.get(k)).filter(Boolean);
      const value = hs.reduce((sum, h) => sum + h.priority * board.uncertainty(h), 0) * DIAGNOSTICITY[type] + extraValue * explorationWeight;
      const candidate = { type, target, tests, value, cost: COST[type], rationale };
      const prior_ = this.attempts.get(keyOf(candidate));
      if (prior_?.succeeded || (prior_ && prior_.failures >= 2)) return;
      const bonus = this.modelSuggestions.get(`${type}|${target?.ref || ''}`) || 0;
      // Learned prior from Digital Immune memory: how informative this experiment type has been in this context.
      const learned = prior(type);
      candidate.utility = ((value + bonus) / COST[type]) * (prior_ ? 0.4 : 1) * learned.multiplier;
      candidate.modelBonus = bonus;
      candidate.learnedPrior = learned;
      out.push(candidate);
    };

    for (const h of board.all().filter(x => ![H_STATUS.SUPPORTED, H_STATUS.CONTRADICTED, H_STATUS.EXPIRED].includes(x.status))) {
      const s = h.subject || {};
      switch (h.template) {
        case H_TEMPLATE.PRE_SUBMIT_TRANSMISSION:
          if ((s.stateId === current || (s.pageKey && samePage(world.states.get(current)?.url, s.pageKey))) && currentElement(s.fieldRef)?.visible) push('CANARY_FIELD', { ref: s.fieldRef, label: s.label }, [h.key], 0, `Tests whether typing into "${s.label || 'the field'}" sends anything before submission.`);
          else if (s.url === targetUrl && current && world.states.get(current)?.url !== targetUrl) push('RETURN_TO_START', { url: targetUrl }, [h.key], 0, 'Returns to the start page to test an untested field there.');
          break;
        case H_TEMPLATE.CTA_DESTINATION:
          if (s.stateId === current && currentElement(s.ref)?.visible) push('TRACE_CONTROL', { ref: s.ref, label: s.label, frontierId: s.frontierId }, [h.key], 0, `Traces what "${s.label}" actually does.`);
          break;
        case H_TEMPLATE.VISUAL_IMPERSONATION:
          if (hasReferences) push('BRAND_VISUAL_COMPARE', {}, [h.key], 0, 'Compares the screenshot with official brand reference screenshots in Trust Memory.');
          break;
        case H_TEMPLATE.KIT_SIMILARITY:
          if (hasFingerprints) push('FINGERPRINT_COMPARE', {}, [h.key], 0, 'Compares the page structure with previously investigated pages.');
          break;
        case H_TEMPLATE.CONDITIONAL_MOBILE: push('VARIANT_COMPARE', { profile: 'mobile' }, [h.key], 0, 'Compares a fresh mobile visit with a fresh desktop visit.'); break;
        case H_TEMPLATE.CONDITIONAL_REFERRER: push('VARIANT_COMPARE', { profile: 'referrer_webmail' }, [h.key], 0, 'Compares a visit arriving from a webmail link with a direct visit.'); break;
        case H_TEMPLATE.CONDITIONAL_LOCALE: push('VARIANT_COMPARE', { profile: 'locale_alt' }, [h.key], 0, 'Compares an alternate-language visit with the baseline.'); break;
        case H_TEMPLATE.CONDITIONAL_RETURNING: push('VARIANT_COMPARE', { profile: 'desktop', visits: 2 }, [h.key], 0, 'Compares a first visit with a returning visit in the same fresh session.'); break;
        case H_TEMPLATE.REJECT_RESPECTED: case H_TEMPLATE.CHOICE_PARITY: {
          const tests = [H_TEMPLATE.REJECT_RESPECTED, H_TEMPLATE.CHOICE_PARITY].map(t => board.all().find(x => x.template === t && x.subject?.choiceId === s.choiceId)?.key).filter(Boolean);
          push('CHOICE_COMPARE', { acceptLabel: s.acceptLabel, rejectLabel: s.rejectLabel, choiceId: s.choiceId }, [...new Set(tests)], 0, 'Makes each consent choice once in its own fresh session and compares the outcomes.');
          break;
        }
        case H_TEMPLATE.MODEL_PROPOSED:
          if (!s.prediction) break;
          // The prediction is about an element of one state; the same DOM path elsewhere is another element.
          if (s.targetRef && s.stateId !== current) break;
          if (s.experimentType === 'TRACE_CONTROL' && currentElement(s.targetRef)?.visible) push('TRACE_CONTROL', { ref: s.targetRef, label: currentElement(s.targetRef).name }, [h.key], 0, h.proposition);
          if (s.experimentType === 'CANARY_FIELD' && currentElement(s.targetRef)?.visible) push('CANARY_FIELD', { ref: s.targetRef, label: currentElement(s.targetRef).name }, [h.key], 0, h.proposition);
          if (s.experimentType === 'VARIANT_COMPARE' && s.profile) push('VARIANT_COMPARE', { profile: s.profile }, [h.key], 0, h.proposition);
          break;
        case H_TEMPLATE.DISCOVERED_PATTERN: case H_TEMPLATE.INHERITED_PATTERN:
          for (const e of s.experiments || []) {
            if (e.type === 'VARIANT_COMPARE' && e.profile) push('VARIANT_COMPARE', { profile: e.profile, ...(e.visits ? { visits: e.visits } : {}) }, [h.key], 0, `Tests a behaviour that distinguishes ${h.template === H_TEMPLATE.INHERITED_PATTERN ? 'a previously learned pattern' : 'a discovered anomaly'}.`);
            if (e.type === 'CANARY_FIELD') {
              const field = [...world.frontier.values()].find(f => f.kind === 'FIELD' && f.lastSeenStateId === current && f.status === FRONTIER_STATUS.UNEXPLORED && currentElement(f.ref)?.visible);
              if (field) push('CANARY_FIELD', { ref: field.ref, label: field.label }, [h.key], 0, 'Distinguishes benign from threat explanations of an information-flow pattern.');
            }
            if (e.type === 'TRACE_CONTROL') {
              const cta = [...world.frontier.values()].find(f => f.cta && f.lastSeenStateId === current && f.status === FRONTIER_STATUS.UNEXPLORED && currentElement(f.ref)?.visible);
              if (cta) push('TRACE_CONTROL', { ref: cta.ref, label: cta.label, frontierId: cta.id }, [h.key], 0, 'Distinguishes benign from threat explanations of a navigation pattern.');
            }
            if (e.type === 'CHOICE_COMPARE') {
              const choice = [...world.frontier.values()].find(f => f.kind === 'CHOICE' && f.acceptLabel);
              if (choice) push('CHOICE_COMPARE', { acceptLabel: choice.acceptLabel, rejectLabel: choice.rejectLabel, choiceId: choice.id }, [h.key], 0, 'Tests a consent behaviour named by a discovered pattern.');
            }
            if (e.type === 'BRAND_VISUAL_COMPARE' && hasReferences) push('BRAND_VISUAL_COMPARE', {}, [h.key], 0, 'Tests an identity behaviour named by a discovered pattern.');
          }
          break;
        default: break;
      }
    }

    // Exploration of the current state's inventory. Value = expected information gain (by category)
    // x relevance x confidence in execution, divided by cost. A heuristic ranking, not a probability.
    const visitedPages = new Set([...world.states.values()].map(x => x.pageId));
    for (const { item: f, element } of world.currentItems()) {
      if (f.status !== FRONTIER_STATUS.UNEXPLORED || !['VISIT', 'TRACE', 'SEARCH', 'SELECT'].includes(f.method)) continue;
      let gain = CATEGORY_VALUE[f.category] ?? 0.25;
      if (f.method === 'VISIT') {
        const target = element.hrefRoute?.routeKey ? `page:${element.hrefRoute.routeKey}` : null;
        gain = target && visitedPages.has(target) ? 0.07 : f.category === 'PAGINATION' ? 0.24 : 0.58;
      }
      const relevance = INTERESTING_LINK.test(f.label || '') || f.cta ? 1.35 : 1;
      const confidence = f.attempts ? 0.45 : 1;
      const value = gain * relevance * confidence;
      const type = f.method === 'VISIT' ? 'VISIT_LINK' : f.method === 'TRACE' ? 'EXPAND_CONTROL' : 'SAFE_INPUT';
      const rationale = f.method === 'VISIT' ? `Opens "${f.label || 'a linked page'}" to discover a page and its controls.`
        : f.method === 'SEARCH' ? `Searches "${f.label || 'the search box'}" with a synthetic query to observe results.`
          : f.method === 'SELECT' ? `Changes "${f.label || 'a selection'}" to observe how the page responds.`
            : `Activates "${f.label || f.category.toLowerCase()}" (${f.category.toLowerCase().replace(/_/g, ' ')}) once to observe what it reveals.`;
      push(type, { ref: f.ref, href: f.href, label: f.label, frontierId: f.id, mode: f.method, category: f.category }, [], value, rationale);
    }
    // Branch exploration: return to an earlier state that still has queued actions, by replaying its recorded path.
    if (startStateId) for (const st of world.states.values()) {
      if (st.stateId === current || st.source !== 'PRIMARY') continue;
      const open = [...world.frontier.values()].filter(f => f.status === FRONTIER_STATUS.UNEXPLORED && f.seenIn?.includes(st.stateId) && ['VISIT', 'TRACE', 'SEARCH', 'SELECT', 'CANARY'].includes(f.method));
      if (!open.length) continue;
      const path = world.graph.pathBetween(startStateId, st.stateId);
      if (path === null || path.some(e => !e.props.identity) || path.length > MAX_REPLAY_PATH) continue;
      const gain = 0.16 + 0.04 * Math.min(open.length, 10);
      push('REPLAY_TO_STATE', { stateId: st.stateId, pathLength: path.length, label: st.label || st.title, open: open.length }, [], gain / (1 + path.length * 0.15), `Replays ${path.length} recorded step(s) to "${st.label || st.title}" to explore ${open.length} queued action(s) there.`);
    }
    if (p && p.viewport.scrollHeight > p.viewport.height * 1.3 && p.viewport.scrollY + p.viewport.height < p.viewport.scrollHeight - 50) {
      push('SCROLL_REVEAL', { direction: 'down', scrollY: p.viewport.scrollY }, [], 0.22, 'Reveals content below the visible area.');
    }

    // A model suggestion for an experiment the rules already propose is attached to that candidate. It must not
    // become a second candidate whose success would mark the rule-based hypothesis as already tested.
    const modelOnly = c => c.tests.length > 0 && c.tests.every(k => board.get(k)?.origin === 'MODEL');
    const ruleBased = new Map(out.filter(c => !modelOnly(c)).map(c => [keyOf(c), c]));
    const merged = out.filter(c => {
      const base = modelOnly(c) && ruleBased.get(keyOf(c));
      if (!base) return true;
      base.tests = [...new Set([...base.tests, ...c.tests])];
      return false;
    });

    return merged.map(c => ({ ...c, id: `X-${String(++this.counter).padStart(3, '0')}`, authorisation: null }))
      .filter(c => c.utility >= MIN_UTILITY)
      .sort((a, b) => b.utility - a.utility)
      .map(c => { c.authorisationPreview = gateway ? null : undefined; return c; });
  }
}
