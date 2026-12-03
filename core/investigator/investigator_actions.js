/**
 * Trust Layer 2.0 — AI Investigator browser action contract.
 *
 * These actions are available ONLY to the AI_INVESTIGATOR actor through the
 * supervisor (LiveJobController.interact with actor AI_INVESTIGATOR). The public
 * manual interaction route keeps using validateInteractiveAction, so manual and
 * investigator capabilities stay separate.
 *
 * Every action here is observation-oriented:
 *  - observe          bounded multimodal perception of the primary page (no activation)
 *  - canary_probe     type a worker-generated synthetic marker into one eligible field,
 *                     never submit, report only marker-match metadata
 *  - choice_probe     in a FRESH isolated context, activate one consent/preference choice
 *                     and observe the resulting state (policy-gated, never irreversible)
 *  - safe_input       type a fixed synthetic search term into a GET search field, or pick another option of a
 *                     non-submitting select; non-GET requests remain blocked by the worker route policy
 *  - variant_observe  in a FRESH isolated context, observe the page under one allow-listed
 *                     visitor configuration (differential / cloaking analysis)
 */

export const INVESTIGATOR_ACTOR = 'AI_INVESTIGATOR';
export const INVESTIGATOR_ACTIONS = Object.freeze(['observe', 'canary_probe', 'choice_probe', 'variant_observe', 'safe_input']);
// The only text the investigator ever types into a search box: fixed, synthetic, non-sensitive.
export const SYNTHETIC_SEARCH_TERM = 'trust layer test';
export const INVESTIGATOR_ACTION_TIMEOUT_MS = 30_000;
export const MAX_FRESH_CONTEXT_PROBES = 16;

export const VARIANT_PROFILES = Object.freeze({
  desktop: { label: 'Desktop browser, direct visit' },
  mobile: { label: 'Mobile browser (phone viewport and mobile user agent), direct visit' },
  referrer_search: { label: 'Desktop browser arriving from a search-engine referrer' },
  referrer_webmail: { label: 'Desktop browser arriving from a webmail referrer' },
  locale_alt: { label: 'Desktop browser with an alternate language preference (hi-IN)' }
});

export const CANARY_FIELD_KINDS = Object.freeze(['email', 'username', 'password', 'text', 'search']);

// A DOM path produced by Trust Layer's own collectors: tag names, #ids, :nth-of-type(n), '>'.
const DOM_PATH = /^[A-Za-z][A-Za-z0-9]*(?:#[A-Za-z][\w-]{0,40})?(?::nth-of-type\(\d{1,3}\))?(?:>[A-Za-z][A-Za-z0-9]*(?:#[A-Za-z][\w-]{0,40})?(?::nth-of-type\(\d{1,3}\))?){0,11}$/;
const ALLOWED_KEYS = {
  observe: new Set(['type', 'includeImage']),
  canary_probe: new Set(['type', 'fieldRef']),
  choice_probe: new Set(['type', 'url', 'choiceLabel']),
  variant_observe: new Set(['type', 'url', 'profile', 'visits']),
  safe_input: new Set(['type', 'fieldRef', 'mode'])
};

export function isValidDomPath(value) {
  return typeof value === 'string' && value.length <= 300 && DOM_PATH.test(value);
}

function validUrl(value) {
  if (typeof value !== 'string' || value.length > 2048) return false;
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password;
  } catch { return false; }
}

export function validateInvestigatorAction(action) {
  const errors = [];
  if (!action || typeof action !== 'object' || Array.isArray(action)) return { valid: false, errors: ['Action must be an object.'] };
  if (!INVESTIGATOR_ACTIONS.includes(action.type)) return { valid: false, errors: ['Unsupported investigator action.'] };
  for (const key of Object.keys(action)) if (!ALLOWED_KEYS[action.type].has(key)) errors.push(`Unexpected parameter ${key}.`);
  if (action.type === 'observe' && action.includeImage !== undefined && typeof action.includeImage !== 'boolean') errors.push('includeImage must be boolean.');
  if (action.type === 'canary_probe' && !isValidDomPath(action.fieldRef)) errors.push('fieldRef must be a Trust Layer DOM path.');
  if (action.type === 'safe_input' && (!isValidDomPath(action.fieldRef) || !['SEARCH', 'SELECT'].includes(action.mode))) errors.push('safe_input needs a Trust Layer DOM path and mode SEARCH or SELECT.');
  if (['choice_probe', 'variant_observe'].includes(action.type) && !validUrl(action.url)) errors.push('A credential-free HTTP(S) URL is required.');
  if (action.type === 'choice_probe' && (typeof action.choiceLabel !== 'string' || action.choiceLabel.trim().length < 1 || action.choiceLabel.length > 80 ||
      /[\u0000-\u001F<>]/.test(action.choiceLabel))) errors.push('choiceLabel must be 1–80 printable characters.');
  if (action.type === 'variant_observe') {
    if (!Object.hasOwn(VARIANT_PROFILES, action.profile)) errors.push('Unknown visitor profile.');
    if (action.visits !== undefined && ![1, 2].includes(action.visits)) errors.push('visits must be 1 or 2.');
  }
  return { valid: errors.length === 0, errors };
}
