/**
 * Trust Layer — What a reconstruction could and could not observe, said plainly.
 *
 * A URL that is accepted, and even a page that answers HTTP 200, says nothing about whether the website can be
 * observed or mapped. This module reads only what the investigation recorded (what each observed state looked like and
 * what the page and its resources did) and states, deterministically: how far reconstruction got, at which stage it
 * stopped, what was observed, what failed and what is unknown. It never invents a page, route or relationship, and it
 * never says anything about whether an address is malicious: a broken website is not a suspicious one.
 */

export const OUTCOME = Object.freeze({
  OBSERVED: 'OBSERVED',               // pages were observed; any limits are listed
  PARTIAL: 'PARTIAL',                 // some pages observed, others failed or could not be reached
  NOT_OBSERVABLE: 'NOT_OBSERVABLE',   // the address answered, but nothing meaningful could be observed in it
  UNREACHABLE: 'UNREACHABLE',         // the browser could not load the address, or the server answered with an error
  NOT_STARTED: 'NOT_STARTED'
});
export const STAGE = Object.freeze({ HTTP_ACCESS: 'HTTP_ACCESS', BROWSER_RENDERING: 'BROWSER_RENDERING', EXPLORATION: 'EXPLORATION', RECONSTRUCTION: 'RECONSTRUCTION' });
/** A: no meaningful map. B: a partial map from what was observed. C: a map, with some sections unresolved. D: a map, with the usual limits. */
export const MAP_POSSIBILITY = Object.freeze({ NONE: 'NONE', PARTIAL: 'PARTIAL', UNRESOLVED: 'UNRESOLVED', COMPLETE: 'COMPLETE' });

const ERROR_TEXT = {
  ERR_TOO_MANY_REDIRECTS: 'The address redirects in a loop; the browser stopped after too many redirects.',
  ERR_CONNECTION_REFUSED: 'The server refused the connection.',
  ERR_CONNECTION_RESET: 'The connection was reset by the server.',
  ERR_CONNECTION_TIMED_OUT: 'The connection timed out.',
  ERR_NAME_NOT_RESOLVED: 'The host name could not be resolved.',
  ERR_EMPTY_RESPONSE: 'The server closed the connection without sending a response.',
  ERR_SSL_PROTOCOL_ERROR: 'The secure connection could not be established.'
};

/** How one observed page looks, from its perception alone. */
export function pageQuality(perception) {
  if (!perception) return { kind: 'UNKNOWN' };
  const health = perception.health || {};
  const text = String(perception.visibleTextExcerpt || '').trim();
  const controls = (perception.elements || []).length;
  const regions = (perception.regions || []).length;
  const base = { httpStatus: Number.isInteger(health.documentStatus) ? health.documentStatus : null, failedResources: health.failedCount || 0, scriptErrors: health.errorCount || 0, consoleErrors: health.consoleErrors || 0,
    textLength: text.length, controls, error: health.documentError || null, errors: (health.errors || []).slice(0, 2), failed: (health.failed || []).slice(0, 6) };
  if (perception.errorPage || /^\[chrome-error/i.test(String(perception.url || ''))) return { ...base, kind: 'ERROR_PAGE' };
  if (base.httpStatus !== null && base.httpStatus >= 400) return { ...base, kind: 'HTTP_ERROR' };
  const loading = perception.loadingSignals?.ariaBusy > 0 || perception.loadingSignals?.loadingText === true;
  if (controls === 0 && loading) return { ...base, kind: 'LOADING' };
  if (controls === 0 && text.length < 20 && regions === 0) return { ...base, kind: base.scriptErrors > 0 ? 'SCRIPT_ERROR' : 'BLANK' };
  return { ...base, kind: 'RENDERED', placeholderLoading: /\b(loading|please wait)\b/i.test(text) };
}

// The route shape is worked out from the real address before it is redacted for storage; the redacted address cannot tell pages apart.
const pathOf = perception => perception?.route?.routeShape || (() => { try { return new URL(perception.url).pathname.replace(/\/+$/, '') || '/'; } catch { return null; } })();
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const countBy = (list, key) => Object.entries(list.reduce((m, x) => ({ ...m, [key(x)]: (m[key(x)] || 0) + 1 }), {})).map(([k, n]) => `${k}${n > 1 ? ` ×${n}` : ''}`).join(', ');
/** Pages: the HTTP status only when the server gave an error; otherwise what the page looked like. */
const statusList = list => countBy(list, q => (q.httpStatus >= 400 ? `HTTP ${q.httpStatus}` : String(q.kind).toLowerCase().replace(/_/g, ' ')));
/** Resources that did not load: what kind, and the status or the network error. */
const resourceList = list => countBy(list, f => `${f.type || 'resource'} ${f.status ? `HTTP ${f.status}` : f.error || 'did not finish'}`);

/**
 * @param {object} inv an AutonomousInvestigator (live or restored)
 * @param {{ httpStatus?: number|null, renderStatus?: string|null, failureCategory?: string|null }} [caseFacts] what the case's own browser load recorded
 */
export function assessReconstruction(inv, caseFacts = {}) {
  const everyState = [...inv.world.states.values()].map(state => {
    const seen = inv.stateObservations.get(state.stateId);
    const perception = seen?.latest?.perception || null;
    return { stateId: state.stateId, label: state.label || state.title || 'state', route: pathOf(perception || {}), quality: pageQuality(perception), isStart: state.stateId === inv.startStateId, perception };
  });
  // A state seen only in a separate fresh session has no observation in the main browser: it is a variant, not a failure.
  const states = everyState.filter(s => s.quality.kind !== 'UNKNOWN');
  const variantStates = everyState.length - states.length;
  const frontier = [...inv.world.frontier.values()];
  const failedAttempts = frontier.filter(item => item.status === 'FAILED').length;
  const variants = Math.max(variantStates, inv.ledger.records.filter(r => r.kind === 'differential' && r.data?.classification && r.data.classification !== 'NO_DIFFERENCE_OBSERVED').length);
  const barrier = (inv.humanAssistance || []).length > 0;
  // Links that led to a sign-in page. The investigator never signs in, so what is behind them is unknown.
  const signIn = state => (state.perception?.elements || []).some(e => e.type === 'password');
  const byId = new Map(states.map(s => [s.stateId, s]));
  const gated = [...new Set((inv.world.graph?.links?.({ type: 'TRANSITIONS_TO' }) || []).filter(e => signIn(byId.get(e.to) || {}) && !signIn(byId.get(e.from) || {}) && !/sign.?in|log.?in|account|register/i.test(e.props?.label || '')).map(e => String(e.props?.label || 'a link').slice(0, 40)))];
  // Route changes made inside the page, without a new document, are not known to work when opened directly.
  const routeOf = id => byId.get(id)?.route;
  const clientRoutes = (inv.world.graph?.links?.({ type: 'TRANSITIONS_TO' }) || []).filter(e => {
    const record = (e.evidenceRefs || []).map(ref => inv.ledger.get?.(ref) || inv.ledger.records.find(r => r.id === ref)).find(Boolean);
    const documents = record?.data?.documentRequests ?? (Array.isArray(record?.data?.requests) ? record.data.requests.length : null);
    return routeOf(e.from) && routeOf(e.to) && routeOf(e.from) !== routeOf(e.to) && documents === 0;
  }).length;
  const out = { kind: OUTCOME.NOT_STARTED, stage: null, mapPossibility: MAP_POSSIBILITY.NONE, headline: 'No page has been observed yet.', explanation: '', observed: [], failed: [], unknown: [], states, sessionVariants: variants };
  if (!states.length) return out;

  const rendered = states.filter(s => s.quality.kind === 'RENDERED');
  const start = states.find(s => s.isStart) || states[0];
  const http = caseFacts.httpStatus ?? start.quality.httpStatus;
  const reasonOf = q => (q.kind === 'ERROR_PAGE' ? (ERROR_TEXT[q.error] || (q.error ? `The browser reported ${q.error}.` : 'The browser showed its own error page.'))
    : q.kind === 'HTTP_ERROR' ? `The server answered HTTP ${q.httpStatus}.`
      : q.kind === 'LOADING' ? 'The page stayed on a loading message and no content appeared in the time observed.'
        : q.kind === 'SCRIPT_ERROR' ? `The page's script failed${q.errors[0] ? ` ("${q.errors[0].slice(0, 100)}")` : ''} and nothing was rendered.`
          : q.kind === 'BLANK' ? 'The page has no visible text and no controls.' : '');

  if (!rendered.length) {
    const q = start.quality;
    out.stage = q.kind === 'ERROR_PAGE' || q.kind === 'HTTP_ERROR' ? STAGE.HTTP_ACCESS : STAGE.BROWSER_RENDERING;
    out.kind = q.kind === 'ERROR_PAGE' || q.kind === 'HTTP_ERROR' ? OUTCOME.UNREACHABLE : OUTCOME.NOT_OBSERVABLE;
    out.mapPossibility = MAP_POSSIBILITY.NONE;
    out.headline = out.kind === OUTCOME.UNREACHABLE ? (q.kind === 'HTTP_ERROR' ? `The server answered HTTP ${q.httpStatus}, so there was no page to observe.` : 'The browser could not load this address, so there was no page to observe.')
      : `The address answered${http ? ` (HTTP ${http})` : ''}, but nothing meaningful could be observed in it.`;
    out.explanation = `${reasonOf(q)} No application map can be built from this, and that is not a finding about whether the address is safe or unsafe.`;
    out.failed.push(reasonOf(q));
    if (q.failed.length) out.failed.push(`${plural(q.failedResources, 'resource')} failed to load (${resourceList(q.failed)}).`);
    if (q.scriptErrors) out.failed.push(`${plural(q.scriptErrors, 'script error')} reported by the page.`);
    out.unknown.push('Every page, route, form and control of the site.', 'Whether the site works for other visitors, browsers or at another time.');
    return out;
  }

  const bad = states.filter(s => s.quality.kind !== 'RENDERED');
  // An empty or "loading" first look that later filled in is delayed content, not a failure.
  const delayed = bad.filter(s => ['BLANK', 'LOADING'].includes(s.quality.kind) && rendered.some(r => r.route === s.route));
  const failedPages = bad.filter(s => !delayed.includes(s));
  const degraded = rendered.filter(s => s.quality.failedResources || s.quality.scriptErrors);
  const stillLoading = rendered.filter(s => s.quality.placeholderLoading);
  out.observed.push(`${plural(rendered.length, 'page state')} rendered and observed: ${rendered.slice(0, 6).map(s => s.route || s.label).join(', ')}.`);
  if (delayed.length) out.observed.push('Content appeared after a delay: the first look at the page was empty or still loading.');
  if (variants) out.observed.push(`${plural(variants, 'fresh session')} saw a different structure from the first visit, so one session is not the whole website.`);
  for (const s of failedPages) out.failed.push(`${s.route || s.label}: ${reasonOf(s.quality)}`);
  if (failedAttempts) out.failed.push(`${plural(failedAttempts, 'navigation or activation attempt')} could not be completed.`);
  for (const s of degraded.slice(0, 3)) out.failed.push(`${s.route || s.label} loaded with ${s.quality.failedResources ? `${plural(s.quality.failedResources, 'failed resource')} (${resourceList(s.quality.failed)})` : ''}${s.quality.failedResources && s.quality.scriptErrors ? ' and ' : ''}${s.quality.scriptErrors ? plural(s.quality.scriptErrors, 'script error') : ''}; only what was actually displayed is mapped.`);
  if (stillLoading.length) out.failed.push('A part of the page still said it was loading when last observed; that content was never seen.');
  if (barrier) out.failed.push('Part of the site was behind an access barrier and was not entered.');
  if (gated.length) out.failed.push(`${plural(gated.length, 'link')} (${gated.map(g => `"${g}"`).join(', ')}) led to a sign-in page. No credentials were entered, so what is behind it is not observed.`);
  if (clientRoutes) out.unknown.push(`${plural(clientRoutes, 'route change')} happened inside the page without a new document request; whether those addresses also work when opened directly was not tested.`);
  out.unknown.push('Pages and controls that were never discovered or reached.');
  if (failedPages.length || failedAttempts) out.unknown.push('What the pages behind the failed navigation attempts would have contained.');
  if (barrier || gated.length) out.unknown.push('Anything behind the access barrier or the sign-in page.');

  const problems = failedPages.length || failedAttempts || barrier || gated.length || degraded.length || stillLoading.length;
  if (failedPages.length || failedAttempts) {
    out.kind = OUTCOME.PARTIAL; out.stage = STAGE.EXPLORATION; out.mapPossibility = MAP_POSSIBILITY.PARTIAL;
    out.headline = `Partial reconstruction: ${plural(rendered.length, 'page state')} observed; ${plural(failedPages.length + failedAttempts, 'navigation attempt')} failed${failedPages.length ? ` (${statusList(failedPages.map(s => s.quality))})` : ''}.`;
  } else if (problems) {
    out.kind = OUTCOME.OBSERVED; out.stage = STAGE.RECONSTRUCTION; out.mapPossibility = MAP_POSSIBILITY.UNRESOLVED;
    out.headline = `Reconstruction with limits: ${plural(rendered.length, 'page state')} observed, with problems listed below.`;
  } else {
    out.kind = OUTCOME.OBSERVED; out.stage = null; out.mapPossibility = MAP_POSSIBILITY.COMPLETE;
    out.headline = `${plural(rendered.length, 'page state')} observed.`;
  }
  out.explanation = [out.headline, out.failed.length ? `What failed: ${out.failed.join(' ')}` : '', 'Failures here describe the website, not whether it is malicious.'].filter(Boolean).join(' ');
  return out;
}

/** The status word the existing completion field and the Console use for this outcome, or null to keep the existing one. */
export function completionCodeFor(outcome) {
  if (outcome.kind === OUTCOME.NOT_OBSERVABLE) return 'NOT_OBSERVABLE';
  if (outcome.kind === OUTCOME.UNREACHABLE) return 'UNREACHABLE';
  if (outcome.kind === OUTCOME.PARTIAL) return 'PARTIALLY_COMPLETED';
  if (outcome.mapPossibility === MAP_POSSIBILITY.UNRESOLVED) return 'COMPLETED_WITH_LIMITATIONS';
  return null;
}
