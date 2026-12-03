/**
 * Trust Layer — Element-centred trace executor (runs against a Playwright page
 * inside the isolated Mode C worker; also exercised by local fixture tests).
 *
 * Sequence: resolve the element at a viewport point → bounded pre-activation
 * snapshot → policy decision → (optional) single activation → bounded
 * observation window → post-activation snapshot. Records only metadata:
 * no field values, no cookies, no request or response bodies.
 */
import { assessElementActivation, TRACE_DECISION, TRACE_ACTIVATION } from '../core/element_trace_policy.js';

export const ELEMENT_TRACE_SETTLE_MS = 2500;
const MAX_REQUESTS = 60;

/** In-page: describe the nearest interactive element at (x, y). Self-contained. */
function describeElementAtPoint({ x, y }) {
  const clean = (v, n = 160) => (typeof v === 'string' ? v.replace(/\s+/g, ' ').trim().slice(0, n) : '');
  const hit = document.elementFromPoint(x, y);
  if (!hit) return null;
  const el = hit.closest('a[href],button,input[type="submit"],input[type="button"],input[type="image"],[role="button"],[role="link"],[onclick],summary,select') || hit;
  const tag = el.tagName.toLowerCase();
  const interactive = el !== hit || /^(a|button|summary|select)$/.test(tag) || el.matches('input[type="submit"],input[type="button"],input[type="image"],[role="button"],[role="link"],[onclick]');
  const path = [];
  for (let n = el; n && n.nodeType === 1 && path.length < 6; n = n.parentElement) {
    let part = n.tagName.toLowerCase();
    if (n.id && /^[A-Za-z][\w-]{0,40}$/.test(n.id)) { path.unshift(`${part}#${n.id}`); break; }
    const sib = n.parentElement ? [...n.parentElement.children].filter(c => c.tagName === n.tagName) : [];
    if (sib.length > 1) part += `:nth-of-type(${sib.indexOf(n) + 1})`;
    path.unshift(part);
  }
  const form = el.form || el.closest('form');
  const type = (el.getAttribute('type') || (tag === 'button' ? 'submit' : '')).toLowerCase();
  const submitsForm = Boolean(form) && ((tag === 'button' && type === 'submit') || (tag === 'input' && ['submit', 'image'].includes(type)));
  const rect = el.getBoundingClientRect();
  const style = getComputedStyle(el);
  const href = tag === 'a' ? (() => { try { return new URL(el.getAttribute('href'), document.baseURI).href; } catch { return null; } })() : null;
  return {
    tag, role: el.getAttribute('role') || null, type: type || null, interactive,
    label: clean(el.innerText || el.value || el.getAttribute('alt') || ''), ariaLabel: clean(el.getAttribute('aria-label') || ''), title: clean(el.getAttribute('title') || ''),
    href, target: el.getAttribute('target') || null, download: el.hasAttribute('download'), rel: el.getAttribute('rel') || null,
    hasOnClickAttribute: el.hasAttribute('onclick'), disabled: el.disabled === true || el.getAttribute('aria-disabled') === 'true',
    visible: rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none',
    boundingBox: { x: Math.round(rect.x), y: Math.round(rect.y), width: Math.round(rect.width), height: Math.round(rect.height) },
    center: { x: Math.round(rect.x + rect.width / 2), y: Math.round(rect.y + rect.height / 2) },
    path: path.join('>'), ancestry: path.slice(0, -1),
    submitsForm,
    form: form ? {
      method: (form.getAttribute('method') || 'GET').toUpperCase(),
      action: (() => { try { return new URL(form.getAttribute('action') ?? '', document.baseURI).href; } catch { return null; } })(),
      hasActionAttribute: form.hasAttribute('action'), hasOnSubmitAttribute: form.hasAttribute('onsubmit'), target: form.getAttribute('target') || null,
      fields: [...form.elements].filter(f => /^(INPUT|SELECT|TEXTAREA)$/.test(f.tagName) && !['submit', 'button', 'reset', 'image'].includes((f.type || '').toLowerCase()))
        .slice(0, 30).map(f => ({ type: (f.getAttribute('type') || f.tagName).toLowerCase(), name: clean(f.getAttribute('name') || '', 60),
          autocomplete: clean(f.getAttribute('autocomplete') || '', 40), label: clean(f.labels?.[0]?.textContent || f.getAttribute('aria-label') || '', 60) }))
    } : null
  };
}

/** In-page: bounded state snapshot. */
function pageStateSnapshot() {
  return {
    url: location.href, title: document.title.slice(0, 160), domNodes: document.getElementsByTagName('*').length,
    openDialogs: document.querySelectorAll('dialog[open],[role="dialog"]:not([hidden]),[role="alertdialog"]:not([hidden]),[aria-modal="true"]:not([hidden])').length,
    forms: document.forms.length, headings: [...document.querySelectorAll('h1,h2')].slice(0, 5).map(h => (h.textContent || '').trim().slice(0, 100))
  };
}

/** In-page: start counting DOM mutations and form submit events (capture phase, no values). */
function installObservers() {
  const state = { mutations: 0, addedNodes: 0, removedNodes: 0, attributeChanges: 0, submits: [], startedAt: performance.now() };
  const observer = new MutationObserver(records => {
    for (const r of records) { state.mutations++; state.addedNodes += r.addedNodes.length; state.removedNodes += r.removedNodes.length; if (r.type === 'attributes') state.attributeChanges++; }
  });
  observer.observe(document.documentElement, { subtree: true, childList: true, attributes: true });
  document.addEventListener('submit', event => {
    const f = event.target;
    state.submits.push({ method: (f.getAttribute('method') || 'GET').toUpperCase(), action: (() => { try { return new URL(f.getAttribute('action') ?? '', document.baseURI).href; } catch { return null; } })(), defaultPrevented: event.defaultPrevented });
  }, true);
  window.__tlElementTrace = { state, observer };
  return true;
}
function readObservers() {
  const t = window.__tlElementTrace;
  if (!t) return null;
  t.observer.disconnect();
  return { mutations: t.state.mutations, addedNodes: t.state.addedNodes, removedNodes: t.state.removedNodes, attributeChanges: t.state.attributeChanges, submits: t.state.submits.slice(0, 5) };
}

const outcomeOf = (failure, response, policyBlocked) => {
  if (policyBlocked) return 'POLICY_BLOCKED';
  if (failure) return /BLOCKED_BY_CLIENT|ERR_BLOCKED/i.test(failure) ? 'CLIENT_BLOCKED' : 'NETWORK_ERROR';
  return response ? 'ORIGIN_RESPONSE' : 'PENDING';
};

/**
 * @param {import('playwright').Page} page
 * @param {{ x: number, y: number }} point viewport CSS pixels
 * @param {{ settleMs?: number, redact?: (url:string)=>string, isPolicyBlockedResponse?: (response)=>boolean, now?: ()=>number }} options
 */
export async function traceElementAtPoint(page, point, options = {}) {
  const redact = options.redact || (value => value);
  const now = options.now || Date.now;
  const settleMs = Math.min(Math.max(Number(options.settleMs) || ELEMENT_TRACE_SETTLE_MS, 300), 3500);
  const traceId = `ET-${now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  const record = { traceId, startedAt: now(), point: { x: Math.round(point.x), y: Math.round(point.y) }, element: null, before: null, policy: null,
    activation: { performed: false }, observation: null, after: null, newPages: [], requests: [], backgroundBaseline: { requestsInQuietWindow: 0 }, errors: [] };

  record.element = await page.evaluate(describeElementAtPoint, record.point).catch(() => null);
  if (record.element) {
    record.element.href = record.element.href ? redact(record.element.href) : null;
    if (record.element.form) record.element.form.action = record.element.form.action ? redact(record.element.form.action) : null;
  }
  record.before = await page.evaluate(pageStateSnapshot).catch(() => null);
  if (record.before) record.before.url = redact(record.before.url);
  record.policy = assessElementActivation(record.element);
  if (record.policy.decision !== TRACE_DECISION.ACTIVATE) { record.completedAt = now(); return record; }

  // Quiet window: background requests BEFORE activation weaken any timing-based attribution.
  const requestLog = new Map();
  let phase = 'baseline';
  const onRequest = request => {
    if (phase === 'baseline') { record.backgroundBaseline.requestsInQuietWindow++; return; }
    if (requestLog.size >= MAX_REQUESTS) return;
    const frame = (() => { try { return request.frame(); } catch { return null; } })();
    requestLog.set(request, { method: request.method(), url: redact(request.url()), resourceType: request.resourceType(),
      isNavigation: request.isNavigationRequest(), mainFrame: frame ? frame === page.mainFrame() : null,
      redirectedFrom: request.redirectedFrom() ? redact(request.redirectedFrom().url()) : null,
      startedAtMs: now() - record.activation.at, status: null, outcome: 'PENDING', failure: null });
  };
  const onResponse = response => {
    const entry = requestLog.get(response.request());
    if (!entry) return;
    entry.status = response.status();
    entry.outcome = outcomeOf(null, response, options.isPolicyBlockedResponse?.(response) === true);
    entry.redirectLocation = entry.status >= 300 && entry.status < 400 ? (() => { const l = response.headers().location; try { return l ? redact(new URL(l, response.url()).href) : null; } catch { return null; } })() : null;
  };
  const onFailed = request => {
    const entry = requestLog.get(request);
    if (!entry) return;
    entry.failure = (request.failure()?.errorText || 'failed').slice(0, 80);
    entry.outcome = outcomeOf(entry.failure, null, false);
  };
  const onPopup = popup => record.newPages.push({ popup, openedAtMs: now() - record.activation.at });
  const dialogs = [];
  const onDialog = dialog => { dialogs.push({ type: dialog.type(), message: dialog.message().slice(0, 120) }); dialog.dismiss().catch(() => {}); };
  page.on('request', onRequest); page.on('response', onResponse); page.on('requestfailed', onFailed); page.on('popup', onPopup); page.on('dialog', onDialog);
  try {
    await page.evaluate(installObservers).catch(() => {});
    await page.waitForTimeout(300);
    phase = 'observing';
    record.activation = { performed: true, method: record.policy.activation, at: now() };
    const { x, y } = record.element.center;
    if (record.policy.activation === TRACE_ACTIVATION.SUBMIT_GET_FORM || record.policy.activation === TRACE_ACTIVATION.CLICK_CONTROL ||
        record.policy.activation === TRACE_ACTIVATION.FOLLOW_LINK) {
      await page.mouse.click(x, y, { delay: 20 });
    }
    const navigated = page.waitForNavigation({ timeout: settleMs, waitUntil: 'domcontentloaded' }).then(() => true, () => false);
    await Promise.race([navigated, page.waitForTimeout(settleMs)]);
    await page.waitForTimeout(Math.min(600, settleMs / 3));
  } catch (error) {
    record.errors.push(String(error?.message || error).slice(0, 160));
  } finally {
    page.off('request', onRequest); page.off('response', onResponse); page.off('requestfailed', onFailed); page.off('popup', onPopup); page.off('dialog', onDialog);
  }
  record.observation = await page.evaluate(readObservers).catch(() => null); // null when the document was replaced by navigation
  record.after = await page.evaluate(pageStateSnapshot).catch(() => null);
  if (record.after) record.after.url = redact(record.after.url);
  record.requests = [...requestLog.values()];
  record.dialogs = dialogs;
  const popups = record.newPages; record.newPages = [];
  for (const { popup, openedAtMs } of popups.slice(0, 3)) {
    await popup.waitForLoadState('domcontentloaded', { timeout: 1500 }).catch(() => {});
    record.newPages.push({ url: redact(popup.url()), openedAtMs });
    await popup.close().catch(() => {});
  }
  record.completedAt = now();
  return record;
}
