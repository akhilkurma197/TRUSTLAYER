/**
 * Trust Layer — Element-centred Action Trace activation policy.
 *
 * Decides whether an explicitly selected element may be activated inside the
 * isolated Mode C browser, and how. It is deliberately separate from the
 * general pointer policy: tracing exists to learn what "Sign in", "Verify" or
 * "Continue" actually do, so navigation and script-driven controls may be
 * activated, but anything that would submit information or perform an
 * irreversible operation is stopped BEFORE activation and explained.
 *
 * Nothing is ever typed: activation happens with whatever the page holds,
 * and the tracer never fills fields.
 */

export const TRACE_DECISION = Object.freeze({ ACTIVATE: 'ACTIVATE', STOP: 'STOP' });
export const TRACE_ACTIVATION = Object.freeze({
  FOLLOW_LINK: 'FOLLOW_LINK', CLICK_CONTROL: 'CLICK_CONTROL', SUBMIT_GET_FORM: 'SUBMIT_GET_FORM', NONE: 'NONE'
});

// Controls whose activation could move money, change an account, grant access or install software.
const IRREVERSIBLE = /\b(?:pay(?:\s*now)?|payment|purchase|buy(?:\s*now)?|place\s*order|order\s*now|donate|transfer|send\s*money|withdraw|delete|remove\s*account|close\s*account|deactivate|unsubscribe|subscribe|install|authori[sz]e|grant|allow\s*access|permission|confirm\s*(?:payment|purchase|transfer|order))\b/i;
const SENSITIVE_FIELD_TYPES = new Set(['password', 'file']);
const SENSITIVE_FIELD_HINT = /(pass|pwd|otp|one.?time|cvv|cvc|card|iban|account.?num|ssn|aadha|pan\b|pin\b|secret|token)/i;

/**
 * @param {object} target safe element description from the tracer (no values)
 * @returns {{ decision: string, activation: string, reason: string, code: string }}
 */
export function assessElementActivation(target) {
  const stop = (code, reason) => ({ decision: TRACE_DECISION.STOP, activation: TRACE_ACTIVATION.NONE, code, reason });
  if (!target || typeof target !== 'object') return stop('NO_ELEMENT', 'No element was found at the selected point.');
  if (!target.interactive) return stop('NOT_INTERACTIVE', 'The selected element is not a link, button or other interactive control.');
  if (target.disabled) return stop('DISABLED', 'The control is disabled; activating it would have no effect.');
  const label = `${target.label || ''} ${target.ariaLabel || ''} ${target.title || ''}`;
  if (IRREVERSIBLE.test(label)) {
    return stop('IRREVERSIBLE_ACTION', `The control is labelled "${(target.label || target.ariaLabel || '').slice(0, 60)}", which may perform a payment, purchase, account change or permission grant. Trust Layer stops before irreversible actions.`);
  }
  if (target.tag === 'a' && target.href) {
    let url;
    try { url = new URL(target.href); } catch { return stop('INVALID_DESTINATION', 'The link destination is not a valid URL.'); }
    if (!['http:', 'https:'].includes(url.protocol)) return stop('NON_WEB_DESTINATION', `The link uses the ${url.protocol} scheme; only web navigation is traced.`);
    if (url.username || url.password) return stop('CREDENTIALS_IN_URL', 'The link embeds credentials in its URL.');
    if (target.download) return stop('DOWNLOAD', 'The link downloads a file. Its configured destination is reported, but the download is not performed.');
    if (!target.form) return { decision: TRACE_DECISION.ACTIVATE, activation: TRACE_ACTIVATION.FOLLOW_LINK, code: 'LINK', reason: 'Following a web link is a navigation (GET request) inside the isolated browser.' };
  }
  if (target.form && target.submitsForm) {
    const method = String(target.form.method || 'GET').toUpperCase();
    const fields = Array.isArray(target.form.fields) ? target.form.fields : [];
    const sensitive = fields.some(f => SENSITIVE_FIELD_TYPES.has(String(f.type || '').toLowerCase()) || SENSITIVE_FIELD_HINT.test(`${f.name || ''} ${f.autocomplete || ''} ${f.label || ''}`));
    if (method !== 'GET') {
      return stop('FORM_SUBMISSION', `Activating this control would submit a ${method} form${sensitive ? ' that requests sensitive information' : ''}. Trust Layer does not submit forms; the configured destination is reported instead.`);
    }
    if (sensitive) return stop('SENSITIVE_FORM', 'The form requests sensitive information. Trust Layer does not submit it, even with GET.');
    return { decision: TRACE_DECISION.ACTIVATE, activation: TRACE_ACTIVATION.SUBMIT_GET_FORM, code: 'GET_FORM', reason: 'The control submits a GET form without sensitive fields (for example, a search). No values are typed.' };
  }
  return { decision: TRACE_DECISION.ACTIVATE, activation: TRACE_ACTIVATION.CLICK_CONTROL, code: 'CONTROL', reason: 'The control is not a form submission or an irreversible action; it is clicked once in the isolated browser.' };
}
