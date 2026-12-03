/**
 * Trust Layer — Element journey builder.
 *
 * Converts a raw element trace record into an explained, step-by-step journey.
 * Attribution rules (never inferred from timing alone):
 *   DIRECTLY_OBSERVED  the activation itself; state read before/after; the main-frame
 *                      navigation chain that followed a link/submit activation; a
 *                      new tab opened during the window; a submit event fired.
 *   CORRELATED         sub-resource or XHR/fetch requests that started inside the
 *                      observation window. Timing only: not proven to be caused by
 *                      the element (PASSIVE_OBSERVATION activity).
 *   UNKNOWN            anything the trace could not establish.
 */

export const ELEMENT_JOURNEY_VERSION = 'element-journey-v1';
export const ACTIVITY_KIND = Object.freeze({
  ELEMENT_INVESTIGATION: 'ELEMENT_INVESTIGATION', OPERATOR_ACTIVITY: 'OPERATOR_ACTIVITY', PASSIVE_OBSERVATION: 'PASSIVE_OBSERVATION'
});

const hostOf = url => { try { return new URL(url).hostname; } catch { return null; } };
const siteOf = host => (host ? host.split('.').slice(-2).join('.') : null);

export function buildElementJourney(record, { caseId = null, evidenceIdPrefix = 'ET' } = {}) {
  const steps = [];
  let n = 0;
  const step = (fields) => {
    n++;
    steps.push({ step: n, evidenceRef: `${evidenceIdPrefix}:${record.traceId}:${n}`, activity: ACTIVITY_KIND.ELEMENT_INVESTIGATION, uncertainty: null, ...fields });
  };
  const el = record.element;
  const name = el ? (el.label || el.ariaLabel || el.title || el.tag) : null;

  if (!el) {
    step({ action: 'Resolve element', observation: 'No element was found at the selected point.', result: 'NOT_FOUND', classification: 'DIRECTLY_OBSERVED' });
    return finish();
  }
  const kind = el.tag === 'a' ? 'link' : (el.submitsForm ? 'form submit control' : (el.tag === 'button' || el.role === 'button' ? 'button' : el.tag));
  step({ action: 'Identify element', observation: `"${name}" identified as a ${kind}${el.interactive ? '' : ' (not interactive)'}.`, destination: el.href || null,
    result: 'IDENTIFIED', classification: 'DIRECTLY_OBSERVED', detail: { path: el.path, role: el.role, type: el.type, visible: el.visible } });
  if (el.form) {
    const formHost = hostOf(el.form.action);
    step({ action: 'Read form configuration', observation: `Belongs to a ${el.form.method} form configured to submit to ${formHost || 'an unknown destination'}${el.form.hasActionAttribute ? '' : ' (no action attribute: the page itself)'}.`,
      destination: el.form.action, result: 'CONFIGURED', classification: 'DIRECTLY_OBSERVED',
      uncertainty: el.form.hasOnSubmitAttribute ? 'The form has a script submit handler that could send data elsewhere; the configured action is not proof of where data would go.' : 'Configured destination only; nothing was submitted.' });
  }
  if (record.before) step({ action: 'Capture initial state', observation: `Page "${record.before.title}" at ${record.before.url}; ${record.before.domNodes} DOM nodes, ${record.before.openDialogs} open dialog(s).`,
    result: 'CAPTURED', classification: 'DIRECTLY_OBSERVED' });

  const policy = record.policy || {};
  if (policy.decision !== 'ACTIVATE') {
    step({ action: 'Activation decision', observation: policy.reason || 'Activation was not permitted.', result: `STOPPED_${policy.code || 'POLICY'}`, classification: 'DIRECTLY_OBSERVED',
      uncertainty: 'What the element would do when activated was not observed.' });
    return finish();
  }
  step({ action: `Activate (${policy.activation.toLowerCase().replace(/_/g, ' ')})`, observation: `Single click dispatched in the isolated browser. ${policy.reason}`, result: record.activation?.performed ? 'DISPATCHED' : 'NOT_DISPATCHED',
    classification: 'DIRECTLY_OBSERVED', uncertainty: record.errors?.length ? `Errors during activation: ${record.errors.join('; ')}` : null });

  const navRequests = (record.requests || []).filter(r => r.isNavigation && r.mainFrame !== false);
  const background = (record.requests || []).filter(r => !(r.isNavigation && r.mainFrame !== false));
  const urlChanged = record.after && record.before && record.after.url !== record.before.url;

  for (const r of navRequests) {
    const isRedirectHop = Boolean(r.redirectedFrom);
    step({ action: isRedirectHop ? 'Redirect' : 'Navigation request', observation: `${r.method} ${r.url}${r.status ? ` → HTTP ${r.status}` : ''}${r.failure ? ` → ${r.failure}` : ''}.`,
      destination: r.redirectLocation || r.url, result: r.outcome, classification: 'DIRECTLY_OBSERVED',
      uncertainty: r.outcome === 'POLICY_BLOCKED' ? 'Blocked by Trust Layer egress policy: the destination was never contacted.'
        : r.outcome === 'NETWORK_ERROR' || r.outcome === 'CLIENT_BLOCKED' ? 'The request failed; the destination’s response is unknown.'
          : r.status >= 300 && r.status < 400 ? null : 'An HTTP response does not prove any remote business operation succeeded.' });
  }
  for (const p of record.newPages || []) step({ action: 'New tab or window', observation: `Opened ${p.url} ${p.openedAtMs} ms after activation.`, destination: p.url, result: 'OPENED', classification: 'DIRECTLY_OBSERVED' });
  for (const s of record.observation?.submits || []) step({ action: 'Form submit event', observation: `A ${s.method} submit event fired toward ${s.action || 'unknown'}${s.defaultPrevented ? ' and was cancelled by page script' : ''}.`,
    destination: s.action, result: s.defaultPrevented ? 'PREVENTED_BY_PAGE' : 'SUBMIT_EVENT', classification: 'DIRECTLY_OBSERVED', uncertainty: 'A submit event is not proof that information was transmitted.' });
  for (const d of record.dialogs || []) step({ action: 'Browser dialog', observation: `A ${d.type} dialog appeared and was dismissed.`, result: 'DIALOG', classification: 'DIRECTLY_OBSERVED' });

  if (record.after) {
    const dialogDelta = record.after.openDialogs - (record.before?.openDialogs || 0);
    const dom = record.observation;
    const parts = [];
    if (urlChanged) parts.push(`URL changed to ${record.after.url}`);
    if (!urlChanged && dom) parts.push(`${dom.mutations} DOM mutation batch(es), ${dom.addedNodes} node(s) added, ${dom.removedNodes} removed`);
    if (dialogDelta > 0) parts.push(`${dialogDelta} dialog/modal opened`);
    if (record.after.title !== record.before?.title) parts.push(`title is now "${record.after.title}"`);
    step({ action: 'Resulting state', observation: parts.length ? `${parts.join('; ')}.` : 'No navigation, DOM change or dialog was observed.',
      destination: urlChanged ? record.after.url : null, result: parts.length ? 'STATE_CHANGED' : 'NO_OBSERVABLE_EFFECT', classification: 'DIRECTLY_OBSERVED',
      uncertainty: parts.length ? null : 'No observable effect within the bounded window; a delayed or server-side effect cannot be excluded.' });
    if (urlChanged) {
      const fromSite = siteOf(hostOf(record.before?.url)), toSite = siteOf(hostOf(record.after.url));
      step({ action: 'Examine resulting page identity', observation: `Final page "${record.after.title}" on ${hostOf(record.after.url)}${fromSite && toSite && fromSite !== toSite ? ` — a different site from the starting page (${fromSite})` : ''}.`,
        destination: record.after.url, result: fromSite !== toSite ? 'CROSS_SITE' : 'SAME_SITE', classification: 'DIRECTLY_OBSERVED' });
    }
  } else {
    step({ action: 'Resulting state', observation: 'The resulting page state could not be read.', result: 'UNKNOWN', classification: 'UNKNOWN' });
  }
  return finish();

  function finish() {
    const correlated = (record.requests || []).filter(r => !(r.isNavigation && r.mainFrame !== false)).map(r => ({
      method: r.method, host: hostOf(r.url), resourceType: r.resourceType, status: r.status, outcome: r.outcome, startedAtMs: r.startedAtMs,
      activity: ACTIVITY_KIND.PASSIVE_OBSERVATION, classification: 'CORRELATED',
      note: 'Started during the observation window; timing alone does not show the element caused it.'
    }));
    const finalStep = [...steps].reverse().find(s => s.destination);
    return {
      version: ELEMENT_JOURNEY_VERSION, traceId: record.traceId, caseId, startedAt: record.startedAt, completedAt: record.completedAt,
      element: el ? { label: name, tag: el.tag, role: el.role, path: el.path, href: el.href, form: el.form ? { method: el.form.method, action: el.form.action } : null } : null,
      decision: record.policy?.decision || 'STOP', stopCode: record.policy?.decision === 'ACTIVATE' ? null : record.policy?.code || null,
      steps, correlatedActivity: correlated,
      attributionCaveat: record.backgroundBaseline?.requestsInQuietWindow > 0
        ? `${record.backgroundBaseline.requestsInQuietWindow} request(s) occurred in the quiet window before activation, so the page has independent background activity; correlated requests are especially weak evidence.`
        : null,
      outcome: {
        finalDestination: finalStep?.destination || null,
        destinationEstablished: Boolean(finalStep?.destination) && record.policy?.decision === 'ACTIVATE',
        summary: summarize()
      }
    };
  }

  function summarize() {
    if (!el) return 'No element was found at the selected point.';
    if (record.policy?.decision !== 'ACTIVATE') return `"${name}" was not activated: ${record.policy?.reason}`;
    const nav = steps.filter(s => ['Navigation request', 'Redirect'].includes(s.action));
    const blocked = nav.find(s => s.result === 'POLICY_BLOCKED');
    if (blocked) return `"${name}" tried to navigate to ${hostOf(blocked.destination)}, which Trust Layer's egress policy blocked.`;
    const after = record.after;
    if (after && record.before && after.url !== record.before.url) {
      const hops = nav.filter(s => s.action === 'Redirect').length;
      return `"${name}" navigated to ${after.url}${hops ? ` via ${hops} redirect(s)` : ''}.`;
    }
    if ((record.newPages || []).length) return `"${name}" opened a new tab at ${record.newPages[0].url}.`;
    const delta = (after?.openDialogs || 0) - (record.before?.openDialogs || 0);
    if (delta > 0) return `"${name}" opened a dialog without navigating.`;
    if (record.observation?.mutations) return `"${name}" changed the page content without navigating.`;
    return `No observable effect of "${name}" was found within the observation window.`;
  }
}
