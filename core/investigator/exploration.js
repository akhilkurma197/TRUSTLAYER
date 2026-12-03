/**
 * Trust Layer — Exploration inventory: control semantics, safety classification,
 * deduplication, per-page coverage and honest completion status.
 *
 * The inventory is the investigator's existing exploration frontier (WorldModel.frontier);
 * this module only decides what each discovered control IS, whether it may be explored,
 * and how to count it. Classification never authorises anything: the policy gateway, the
 * element-trace policy and the worker route policy all still apply at execution time.
 *
 * Lifecycle (mapped onto the existing frontier statuses):
 *   UNEXPLORED → QUEUED            EXPLORED → VERIFIED (result observed, incl. "no change")
 *   BLOCKED → BLOCKED_BY_POLICY    SKIPPED → SKIPPED_AS_DUPLICATE
 *   DEFERRED → not explored this run (reason given)        FAILED → FAILED
 */
import { assessElementActivation, TRACE_DECISION } from '../element_trace_policy.js';
import { PROHIBITED_LABEL } from './policy_gateway.js';
import { DOWNLOAD_EXT } from './route_shape.js';

export const CATEGORY = Object.freeze({ NAVIGATION: 'NAVIGATION', EXTERNAL_NAVIGATION: 'EXTERNAL_NAVIGATION', PAGINATION: 'PAGINATION', TAB: 'TAB', DROPDOWN: 'DROPDOWN',
  ACCORDION: 'ACCORDION', MODAL: 'MODAL', DIALOG_CLOSE: 'DIALOG_CLOSE', EXPAND_COLLAPSE: 'EXPAND_COLLAPSE', SEARCH: 'SEARCH', FILTER_SORT: 'FILTER_SORT', FORM_FIELD: 'FORM_FIELD',
  FORM_SUBMIT: 'FORM_SUBMIT', AUTHENTICATION: 'AUTHENTICATION', SETTINGS: 'SETTINGS', CONSENT: 'CONSENT', DOWNLOAD: 'DOWNLOAD', SENSITIVE_ACTION: 'SENSITIVE_ACTION', BUTTON: 'BUTTON', TOGGLE: 'TOGGLE' });

/** Base expected information value of exploring one control of each category (a heuristic, not a probability). */
export const CATEGORY_VALUE = Object.freeze({ NAVIGATION: 0.55, TAB: 0.46, DROPDOWN: 0.46, ACCORDION: 0.4, MODAL: 0.45, EXPAND_COLLAPSE: 0.42, SEARCH: 0.42, FILTER_SORT: 0.3,
  PAGINATION: 0.26, AUTHENTICATION: 0.4, SETTINGS: 0.32, BUTTON: 0.3, TOGGLE: 0.2, DIALOG_CLOSE: 0.18, CONSENT: 0.15 });

const AUTH = /\b(sign\s*in|log\s*in|login|sign\s*out|log\s*out|my account|password)\b/i;
const SEARCH_NAME = /\b(search|find|query|q)\b/i;
const FILTER = /\b(filter|sort|order by|view|show|per page|category|price|rating)\b/i;
const PAGINATE = /^(next|previous|prev|older|newer|load more|show more|more|»|›|«|‹|\d{1,3})$|\bpage \d+\b/i;
const SETTINGS = /\b(settings|preferences|options|customi[sz]e|appearance|theme|language)\b/i;
const CLOSE = /^(close|dismiss|cancel|×|✕|x)$/i;
const CONSENT = /\b(accept|reject|allow all|deny|agree|decline)\b.*\b(cookie|consent|all)?\b|\bcookie\b/i;
const MENU = /\b(menu|navigation|nav|more options|hamburger)\b/i;
const MODAL_HINT = /\b(open|details|view|quick view|preview|help|info|learn more)\b/i;

const norm = value => String(value || '').replace(/\s+/g, ' ').trim();
const parentOf = ref => String(ref || '').split('>').slice(0, -1).join('>');

function activationTarget(e, formFields) {
  const submits = Boolean(e.formRef) && ((e.tag === 'button' && (!e.type || e.type === 'submit')) || (e.tag === 'input' && ['submit', 'image'].includes(e.type)));
  return { interactive: true, disabled: e.disabled === true, tag: e.tag, type: e.type, role: e.role, label: e.name || '', ariaLabel: '', title: '',
    href: e.tag === 'a' ? e.href : null, download: e.download === true, submitsForm: submits,
    form: e.formRef ? { method: e.formMethod || 'GET', fields: formFields.get(e.formRef) || [] } : null };
}

/**
 * Classify one observed element.
 * @returns {{ category, purpose, purposeBasis, method: 'VISIT'|'TRACE'|'SEARCH'|'SELECT'|'FIELD'|null, status: 'UNEXPLORED'|'BLOCKED'|'DEFERRED', blockedCode: string|null, reason: string|null }}
 */
export function classifyControl(e, { relation = 'UNKNOWN', formFields = new Map(), consent = false } = {}) {
  const label = norm(e.name);
  const done = (category, method, extra = {}) => ({ category, method, status: 'UNEXPLORED', blockedCode: null, reason: null, purposeBasis: extra.basis || 'RULE_INFERRED',
    purpose: extra.purpose || `${category.toLowerCase().replace(/_/g, ' ')}${label ? ` "${label.slice(0, 60)}"` : ''}` });
  const blocked = (category, code, reason) => ({ category, method: null, status: 'BLOCKED', blockedCode: code, reason, purposeBasis: 'RULE_INFERRED', purpose: `${category.toLowerCase().replace(/_/g, ' ')} "${label.slice(0, 60)}"` });
  const deferred = (category, reason, method = null) => ({ category, method, status: 'DEFERRED', blockedCode: null, reason, purposeBasis: 'RULE_INFERRED', purpose: `${category.toLowerCase().replace(/_/g, ' ')} "${label.slice(0, 60)}"` });

  const isLink = e.tag === 'a' && /^https?:/i.test(e.href || '');
  // Irreversible or outward-facing labels are never activated (same rule the policy gateway enforces).
  if (label && PROHIBITED_LABEL.test(label) && !['input', 'select', 'textarea'].includes(e.tag)) {
    return blocked('SENSITIVE_ACTION', 'PROHIBITED_ACTION', 'The label indicates a payment, account, message, subscription or other irreversible or outward-facing action.');
  }
  if (['input', 'textarea', 'select'].includes(e.tag) && !['checkbox', 'radio', 'submit', 'button', 'image', 'reset'].includes(e.type || '')) {
    const getForm = !e.formRef || String(e.formMethod || 'GET').toUpperCase() === 'GET';
    const descriptor = `${label} ${e.fieldName || ''}`;
    if (e.tag === 'select') {
      return getForm ? done(FILTER.test(descriptor) ? 'FILTER_SORT' : 'DROPDOWN', 'SELECT', { basis: 'DOM_OBSERVED' }) : deferred('FORM_FIELD', 'A selection inside a form that submits data is recorded but not changed.');
    }
    if ((e.type === 'search' || SEARCH_NAME.test(descriptor)) && getForm && !['password', 'email', 'tel'].includes(e.type || '')) return done('SEARCH', 'SEARCH', { basis: e.type === 'search' ? 'DOM_OBSERVED' : 'RULE_INFERRED' });
    if (e.type === 'file') return blocked('FORM_FIELD', 'FILE_UPLOAD', 'Files are never uploaded.');
    return deferred('FORM_FIELD', 'Form fields are inspected, not filled; eligible fields are tested only with the synthetic typed-information watch.', 'FIELD');
  }
  if (isLink && relation !== 'FIRST_PARTY') return deferred('EXTERNAL_NAVIGATION', 'External destination recorded; exploration stays on the investigated site.', 'TRACE');
  if (isLink && DOWNLOAD_EXT.test(e.hrefRoute?.routeShape || '')) return blocked('DOWNLOAD', 'DOWNLOAD', 'Downloads are not performed.');
  const activation = assessElementActivation(activationTarget(e, formFields));
  if (activation.decision === TRACE_DECISION.STOP && !['NOT_INTERACTIVE', 'NO_ELEMENT'].includes(activation.code)) {
    return blocked(activation.code === 'FORM_SUBMISSION' || activation.code === 'SENSITIVE_FORM' ? 'FORM_SUBMIT' : 'SENSITIVE_ACTION', activation.code, activation.reason);
  }
  if (isLink) {
    if (PAGINATE.test(label)) return done('PAGINATION', 'VISIT');
    if (AUTH.test(label)) return done('AUTHENTICATION', 'VISIT');
    return done('NAVIGATION', 'VISIT', { basis: 'DOM_OBSERVED', purpose: `navigate to ${e.hrefRoute?.routeShape || 'a page'} ("${label.slice(0, 60)}")` });
  }
  if (consent && CONSENT.test(label)) return done('CONSENT', 'TRACE');
  if (['checkbox', 'radio', 'switch'].includes(e.type) || ['checkbox', 'switch', 'radio'].includes(e.role)) return done('TOGGLE', 'TRACE', { basis: 'DOM_OBSERVED' });
  if (e.role === 'tab') return done('TAB', 'TRACE', { basis: 'DOM_OBSERVED' });
  if (e.tag === 'summary') return done('ACCORDION', 'TRACE', { basis: 'DOM_OBSERVED' });
  if (e.hasPopup === 'dialog') return done('MODAL', 'TRACE', { basis: 'DOM_OBSERVED' });
  if (e.hasPopup || MENU.test(label)) return done('DROPDOWN', 'TRACE');
  if (e.expanded !== null && e.expanded !== undefined) return done('EXPAND_COLLAPSE', 'TRACE', { basis: 'DOM_OBSERVED' });
  if (CLOSE.test(label)) return done('DIALOG_CLOSE', 'TRACE');
  if (PAGINATE.test(label)) return done('PAGINATION', 'TRACE');
  if (FILTER.test(label)) return done('FILTER_SORT', 'TRACE');
  if (SETTINGS.test(label)) return done('SETTINGS', 'TRACE');
  if (AUTH.test(label)) return done('AUTHENTICATION', 'TRACE');
  if (MODAL_HINT.test(label)) return done('MODAL', 'TRACE');
  return done('BUTTON', 'TRACE', { purpose: label ? `button "${label.slice(0, 60)}" (purpose not established)` : 'unlabelled button (purpose not established)' });
}

/** Stable identity across states and pages: navigation is deduplicated site-wide, other controls per page. */
export function controlSignature(e, pageId) {
  if (e.tag === 'a' && e.hrefRoute?.routeKey) return `link|${e.hrefRoute.routeKey}|${norm(e.name).toLowerCase().slice(0, 60)}`;
  return `${pageId}|${e.tag}|${e.type || ''}|${e.role || ''}|${norm(e.name).toLowerCase().slice(0, 60)}|${e.name ? '' : e.ref}`;
}

/** Group key for sampling many near-identical items (product lists, pagination numbers). */
export function similarityGroup(e, pageId, category) {
  if (category === 'PAGINATION') return `${pageId}|pagination`;
  if (e.tag === 'a' && /\/:[a-z]+/.test(e.hrefRoute?.routeShape || '')) return `${pageId}|link|${e.hrefRoute.routeShape}|${parentOf(parentOf(e.ref))}`;
  return null;
}
export const SAMPLE_LIMIT = 3;

const LIFECYCLE = { UNEXPLORED: 'QUEUED', EXPLORED: 'VERIFIED', BLOCKED: 'BLOCKED_BY_POLICY', SKIPPED: 'SKIPPED_AS_DUPLICATE', DEFERRED: 'DEFERRED', FAILED: 'FAILED' };
export const lifecycleOf = item => LIFECYCLE[item.status] || 'UNKNOWN';

const CONTROL_KINDS = new Set(['LINK', 'CONTROL', 'EXPANDABLE', 'FIELD']);

function tally(items) {
  const by = s => items.filter(i => i.status === s).length;
  const explorable = items.filter(i => ['UNEXPLORED', 'EXPLORED', 'FAILED'].includes(i.status));
  return { discovered: items.length, safeRelevant: explorable.length, verified: by('EXPLORED'), queued: by('UNEXPLORED'), blocked: by('BLOCKED'), deferred: by('DEFERRED'), failed: by('FAILED'),
    duplicatesSkipped: items.reduce((n, i) => n + (i.duplicates || 0), 0) };
}

/** Per-page records from the twin and inventory. Counts describe DISCOVERED items only. */
export function pageRecords(world) {
  const g = world.graph;
  const items = [...world.frontier.values()].filter(i => CONTROL_KINDS.has(i.kind));
  return g.find({ type: 'PAGE' }).map(page => {
    const incoming = g.links({ type: 'LINKS_TO_PAGE', to: page.id })[0];
    const states = [...world.states.values()].filter(s => s.pageId === page.id);
    const own = items.filter(i => i.pageId === page.id);
    const t = tally(own);
    const visited = page.epistemic === 'DIRECTLY_OBSERVED';
    return { pageId: page.id, routeShape: page.props.routeShape || page.label, title: page.props.title || null, visited, observed: visited,
      parentPageId: incoming?.from || null, discoverySource: incoming ? `link "${incoming.props.label || ''}"` : (visited ? 'entry or navigation' : 'unknown'),
      states: states.length, controls: t, workflows: g.links({ type: 'WORKFLOW_STEP' }).filter(e => states.some(s => s.stateId === e.to)).map(e => e.from).filter((v, i, a) => a.indexOf(v) === i).length,
      unexplored: own.filter(i => i.status === 'UNEXPLORED').map(i => ({ id: i.id, label: i.label, category: i.category })).slice(0, 60),
      blocked: own.filter(i => i.status === 'BLOCKED').map(i => ({ label: i.label, code: i.blockedCode, reason: i.reason })).slice(0, 40),
      failed: own.filter(i => i.status === 'FAILED').map(i => ({ label: i.label, reason: i.reason })).slice(0, 20),
      evidenceRefs: page.evidenceRefs.slice(0, 8), priority: visited ? t.queued : 1 + t.queued };
  }).sort((a, b) => Number(b.visited) - Number(a.visited) || b.priority - a.priority);
}

/** Multidimensional coverage. Never collapsed into one percentage; unknown denominators are never invented. */
export function coverageDimensions(world, { replays = [], variants = null } = {}) {
  const g = world.graph;
  const items = [...world.frontier.values()].filter(i => CONTROL_KINDS.has(i.kind));
  const links = items.filter(i => i.kind === 'LINK');
  const pages = g.find({ type: 'PAGE' });
  const states = g.find({ type: 'STATE' });
  const exploredStates = new Set(g.links({ type: ['TRANSITIONS_TO', 'BLOCKED_BY_POLICY'] }).map(e => e.from));
  const workflows = world.workflows();
  const all = tally(items);
  const branchEdges = g.links({ type: 'TRANSITIONS_TO' }).filter(e => e.epistemic === 'DIRECTLY_OBSERVED' && e.from !== e.to);
  return {
    scope: 'All counts describe items this investigation DISCOVERED. They are not the total number of pages or actions on the website, which is unknown.',
    pages: { discovered: pages.length, visited: pages.filter(p => p.epistemic === 'DIRECTLY_OBSERVED').length },
    subpages: { discovered: Math.max(0, pages.length - 1), visited: Math.max(0, pages.filter(p => p.epistemic === 'DIRECTLY_OBSERVED').length - 1) },
    navigationLinks: { discovered: links.length, explored: links.filter(i => i.status === 'EXPLORED').length, external: links.filter(i => i.category === 'EXTERNAL_NAVIGATION').length },
    controls: { discovered: all.discovered, explored: all.verified, safeRelevant: all.safeRelevant, queued: all.queued, blockedByPolicy: all.blocked, deferred: all.deferred, failed: all.failed, duplicatesSkipped: all.duplicatesSkipped,
      visualOnlyInferred: g.find({ type: 'ELEMENT', where: n => n.props.visualOnly }).length },
    states: { discovered: states.length, explored: states.filter(s => exploredStates.has(s.id)).length },
    note: 'All counts describe discovered items only.',
    workflows: { discovered: workflows.length, reconstructed: workflows.length, multiStep: workflows.filter(w => w.steps.length > 1).length, endingAtBoundary: workflows.filter(w => w.endsAt.length).length },
    branches: { discovered: branchEdges.length + all.queued, explored: branchEdges.length, unexplored: all.queued },
    forms: { inspected: g.find({ type: 'FORM' }).length },
    pagination: { discovered: items.filter(i => i.category === 'PAGINATION').length, explored: items.filter(i => i.category === 'PAGINATION' && i.status === 'EXPLORED').length },
    replays: { attempted: replays.length, succeeded: replays.filter(r => r.result === 'REACHED' || r.result === 'REACHED_CHANGED').length, failed: replays.filter(r => r.result === 'FAILED').length },
    informationFlows: g.links({ type: ['FORM_CONFIGURED_TO_SUBMIT_TO', 'TYPED_DATA_OBSERVED_SENT_TO', 'TYPED_DATA_NOT_OBSERVED_LEAVING'] }).length,
    dependencies: g.find({ type: ['RESOURCE_ORIGIN', 'DESTINATION'], where: n => n.props.relation === 'THIRD_PARTY' }).length,
    visualRegions: g.find({ type: 'COMPONENT', where: n => n.props.kind === 'VISUAL_REGION' }).length,
    visitorVariants: variants ?? g.find({ type: 'VARIANT' }).length,
    unexploredBranches: all.queued,
    unobservableBoundaries: g.find({ type: 'UNOBSERVABLE' }).length,
    failedAttempts: all.failed
  };
}

export const STOP_CODE = Object.freeze({ BUDGET: 'BUDGET_EXHAUSTED', NO_EXPERIMENT: 'NO_SAFE_EXPERIMENT', NO_INFORMATION: 'NO_NEW_INFORMATION', BROWSER: 'BROWSER_FAILURE', SESSION: 'SESSION_ENDED', USER: 'USER_STOPPED', POLICY: 'POLICY_RESTRICTION' });

/**
 * Execution completion and reconstruction completeness are separate facts.
 * @returns {{ execution: string, reconstruction: string, stopCode, explanation: string, remaining: object }}
 */
export function completionStatus({ status, stopCode, stopReason, world, phase, humanAssistance = [], running = false }) {
  const items = [...world.frontier.values()].filter(i => CONTROL_KINDS.has(i.kind));
  const t = tally(items);
  const predicted = world.graph.find({ type: 'PAGE', epistemic: 'PREDICTED' });
  const unvisited = predicted.length;
  // A page is pending only while some link to it can still be followed; blocked or sampled-out links are limitations.
  const open = new Set(items.filter(i => i.kind === 'LINK' && (i.status === 'UNEXPLORED' || i.status === 'FAILED')).map(i => i.targetPageId));
  const pending = predicted.filter(p => open.has(p.id)).length;
  const exploredShare = t.safeRelevant ? t.verified / t.safeRelevant : null;
  const remaining = { queuedControls: t.queued, unvisitedPages: unvisited, pendingPages: pending, deferred: t.deferred, blockedByPolicy: t.blocked, failed: t.failed };
  const remainingText = [t.queued && `${t.queued} queued control(s)`, unvisited && `${unvisited} linked page(s) not visited`, t.deferred && `${t.deferred} deferred`, t.blocked && `${t.blocked} blocked by policy`, t.failed && `${t.failed} failed`].filter(Boolean).join(', ') || 'nothing discovered remains queued';
  const why = { BUDGET_EXHAUSTED: 'The exploration budget (steps, time or actions) was exhausted.', NO_SAFE_EXPERIMENT: 'No safe experiment remained that could add information from the states reachable by the recorded paths.',
    NO_NEW_INFORMATION: 'Repeated experiments stopped producing information.', BROWSER_FAILURE: 'Browser execution failed.', SESSION_ENDED: 'The isolated browser session ended.',
    USER_STOPPED: 'You stopped the investigation.', POLICY_RESTRICTION: 'Policy restrictions prevented further exploration.' }[stopCode] || stopReason || '';
  let reconstruction;
  if (running) reconstruction = phase === 'REPORTING' ? 'WRITING_REPORT' : phase === 'INITIALISING' ? 'INITIALISING' : phase === 'OBSERVING' ? 'OBSERVING' : 'EXPLORING';
  else if (status === 'FAILED') reconstruction = 'FAILED';
  else if (status === 'CANCELLED') reconstruction = 'CANCELLED';
  else if (!world.states.size) reconstruction = 'NOT_STARTED';
  else if (t.safeRelevant === 0 && t.blocked > 0) reconstruction = 'BLOCKED_BY_POLICY';
  else if (stopCode === 'BUDGET_EXHAUSTED' && (t.queued || pending)) reconstruction = 'BUDGET_EXHAUSTED';
  else if (t.queued || pending || (exploredShare !== null && exploredShare < 0.8)) reconstruction = 'PARTIALLY_COMPLETED';
  else if (t.failed || t.blocked || t.deferred || unvisited || humanAssistance.length) reconstruction = 'COMPLETED_WITH_LIMITATIONS';
  else reconstruction = 'COMPLETED_WITH_COVERAGE';
  const explanation = running ? (phase === 'REPORTING' ? 'Exploration has ended; the report is being written.' : 'Exploration is in progress.') : `${why} Remaining: ${remainingText}. Reconstruction describes discovered behaviour only and is never a complete model of the website.`;
  return { execution: running ? 'RUNNING' : status, reconstruction, stopCode: running ? null : stopCode, explanation, remaining, exploredShare: exploredShare === null ? null : Number(exploredShare.toFixed(2)), canContinue: !running && (t.queued > 0 || t.failed > 0 || pending > 0) };
}
