/**
 * Trust Layer 2.0 — AI Investigator probes (run inside the isolated Mode C worker).
 *
 * Privacy rules enforced here, not left to callers:
 *  - Field values, cookies values/names, storage values and request/response bodies are never returned.
 *  - Canary markers are generated HERE from crypto randomness; only a one-way marker id leaves the worker.
 *  - Forms are never submitted: non-GET requests are already aborted by the worker route policy, and
 *    any request carrying the canary marker is aborted before it leaves the browser.
 *  - Fresh contexts used for differential and choice probes inherit the egress proxy (browser-level),
 *    block service workers, grant no permissions and refuse downloads, exactly like the primary context.
 */
import { createHash, randomBytes } from 'node:crypto';
import { collectDomSemantics } from '../core/intelligence/dom_semantics_snapshot.js';
import { assessElementActivation, TRACE_DECISION } from '../core/element_trace_policy.js';
import { visualHashFromPng } from '../core/investigator/visual_hash.js';
import { isValidDomPath, MAX_FRESH_CONTEXT_PROBES, SYNTHETIC_SEARCH_TERM, VARIANT_PROFILES } from '../core/investigator/investigator_actions.js';
import { routeInfo } from '../core/investigator/route_shape.js';

const MAX_IMAGE_BYTES = 512 * 1024;
const NAV_TIMEOUT_MS = 12_000;
const MOBILE_UA = 'Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36';
const REFERRERS = { referrer_search: 'https://www.google.com/', referrer_webmail: 'https://mail.google.com/' };

/** In-page: interactive map, hidden-text candidates, structural skeleton, resource references. Self-contained. */
export function collectInvestigatorPerception() {
  const clean = (v, n = 160) => (typeof v === 'string' ? v.replace(/\s+/g, ' ').trim().slice(0, n) : '');
  const abs = raw => { if (!raw) return null; try { return new URL(raw, document.baseURI).href; } catch { return null; } };
  const vw = Math.max(1, innerWidth), vh = Math.max(1, innerHeight);
  const pathOf = el => {
    const parts = [];
    for (let n = el; n && n.nodeType === 1 && parts.length < 12; n = n.parentElement) {
      let part = n.tagName.toLowerCase();
      if (n.id && /^[A-Za-z][\w-]{0,40}$/.test(n.id)) { parts.unshift(`${part}#${n.id}`); break; }
      const sib = n.parentElement ? [...n.parentElement.children].filter(c => c.tagName === n.tagName) : [];
      if (sib.length > 1) part += `:nth-of-type(${sib.indexOf(n) + 1})`;
      parts.unshift(part);
    }
    return parts.join('>');
  };
  const visible = el => {
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && Number(s.opacity) > 0.05;
  };
  const nameOf = el => {
    const by = (el.getAttribute('aria-labelledby') || '').split(/\s+/).filter(Boolean).map(id => document.getElementById(id)?.textContent || '').join(' ');
    const label = el.labels?.length ? [...el.labels].map(l => l.textContent || '').join(' ') : '';
    const tag = el.tagName.toLowerCase();
    const ownText = ['input', 'select', 'textarea'].includes(tag) ? '' : (el.innerText || el.textContent || '');
    const buttonValue = tag === 'input' && ['submit', 'button', 'reset'].includes((el.type || '').toLowerCase()) ? el.getAttribute('value') : '';
    return clean(el.getAttribute('aria-label') || by || label || ownText || buttonValue || el.getAttribute('title') || el.getAttribute('alt') || el.getAttribute('placeholder') || '', 120);
  };
  const selector = 'a[href],button,input:not([type="hidden"]),select,textarea,summary,[role="button"],[role="link"],[role="tab"],[role="menuitem"],[role="checkbox"],[role="switch"],[aria-expanded],[aria-haspopup],[onclick]';
  const elements = [];
  for (const el of document.querySelectorAll(selector)) {
    if (elements.length >= 180) break;
    const r = el.getBoundingClientRect();
    const tag = el.tagName.toLowerCase();
    const form = el.form || el.closest('form');
    const isVisible = visible(el);
    const inViewport = isVisible && r.bottom > 0 && r.right > 0 && r.top < vh && r.left < vw;
    const cx = Math.min(vw - 1, Math.max(0, r.left + r.width / 2)), cy = Math.min(vh - 1, Math.max(0, r.top + r.height / 2));
    elements.push({ ref: pathOf(el), tag, role: el.getAttribute('role') || null, type: (el.getAttribute('type') || '').toLowerCase() || null,
      name: nameOf(el), visible: isVisible, inViewport, disabled: el.disabled === true || el.getAttribute('aria-disabled') === 'true',
      expanded: el.hasAttribute('aria-expanded') ? el.getAttribute('aria-expanded') === 'true' : null, hasPopup: el.getAttribute('aria-haspopup') || null,
      href: tag === 'a' ? abs(el.getAttribute('href')) : null, targetBlank: tag === 'a' && el.getAttribute('target') === '_blank',
      fieldName: ['input', 'select', 'textarea'].includes(tag) ? clean(el.getAttribute('name') || '', 60) : null,
      autocomplete: clean(el.getAttribute('autocomplete') || '', 40) || null, required: el.required === true,
      formRef: form ? pathOf(form) : null, formMethod: form ? (form.getAttribute('method') || 'GET').toUpperCase() : null,
      formAction: form ? abs(form.getAttribute('action') ?? '') : null,
      point: inViewport ? { x: Math.round((cx / (vw - 1 || 1)) * 10000), y: Math.round((cy / (vh - 1 || 1)) * 10000) } : null,
      box: { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) } });
  }
  // Text not visible to a person but readable by automated inspectors (possible prompt-injection carrier).
  const hiddenText = [];
  for (const el of document.body ? document.body.querySelectorAll('*') : []) {
    if (hiddenText.length >= 40) break;
    if (['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'svg'].includes(el.tagName)) continue;
    const own = [...el.childNodes].filter(n => n.nodeType === 3).map(n => n.textContent).join(' ').replace(/\s+/g, ' ').trim();
    if (own.length < 25) continue;
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    const reason = s.display === 'none' ? 'display:none' : s.visibility === 'hidden' ? 'visibility:hidden' : Number(s.opacity) <= 0.05 ? 'transparent'
      : parseFloat(s.fontSize) < 3 ? 'tiny-font' : (r.right < -500 || r.bottom < -500 || r.left > vw + 500) ? 'off-screen'
        : (s.color === s.backgroundColor && s.color !== 'rgba(0, 0, 0, 0)') ? 'same-colour' : (el.getAttribute('aria-hidden') === 'true' ? 'aria-hidden' : null);
    if (reason) hiddenText.push({ reason, text: own.slice(0, 400), ref: pathOf(el) });
  }
  const comments = [];
  const walker = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_COMMENT);
  while (walker.nextNode() && comments.length < 20) { const t = walker.currentNode.textContent.trim(); if (t.length >= 20) comments.push(t.slice(0, 400)); }
  const skeleton = [];
  const walk = (node, depth) => {
    if (skeleton.length >= 2500 || depth > 14) return;
    for (const child of node.children) {
      if (['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE'].includes(child.tagName)) continue;
      skeleton.push(`${depth}:${child.tagName.toLowerCase()}`);
      walk(child, depth + 1);
    }
  };
  if (document.body) walk(document.body, 0);
  const consentContainers = [...document.querySelectorAll('[id*="consent" i],[class*="consent" i],[id*="cookie" i],[class*="cookie" i],[aria-label*="cookie" i],[aria-label*="consent" i]')]
    .filter(visible).slice(0, 5).map(el => ({ ref: pathOf(el), text: clean(el.innerText || '', 300) }));
  return {
    url: location.href, title: clean(document.title, 200), lang: document.documentElement.lang || null,
    viewport: { width: vw, height: vh, scrollY: Math.round(scrollY), scrollHeight: document.documentElement.scrollHeight },
    elements, hiddenText, comments, skeleton,
    scripts: [...document.scripts].map(s => abs(s.getAttribute('src'))).filter(Boolean).slice(0, 80),
    stylesheets: [...document.querySelectorAll('link[rel~="stylesheet"]')].map(l => abs(l.getAttribute('href'))).filter(Boolean).slice(0, 40),
    images: [...document.images].map(i => abs(i.getAttribute('src'))).filter(Boolean).slice(0, 60),
    icons: [...document.querySelectorAll('link[rel~="icon"]')].map(l => abs(l.getAttribute('href'))).filter(Boolean).slice(0, 5),
    metaGenerator: clean(document.querySelector('meta[name="generator"]')?.getAttribute('content') || '', 80) || null,
    openDialogs: document.querySelectorAll('dialog[open],[role="dialog"]:not([hidden]),[role="alertdialog"]:not([hidden]),[aria-modal="true"]:not([hidden])').length,
    consentContainers,
    // Visual regions grounded in DOM landmarks (with boxes), for visual reconstruction and state comparison.
    regions: [...document.querySelectorAll('header,nav,main,footer,aside,form,dialog[open],[role="dialog"],[role="alertdialog"],[role="banner"],[role="navigation"],[role="main"],[role="contentinfo"],[aria-modal="true"]')]
      .filter(visible).slice(0, 24).map(el => { const r = el.getBoundingClientRect(); return { kind: (el.getAttribute('role') || el.tagName).toLowerCase(), ref: pathOf(el), label: clean(el.getAttribute('aria-label') || el.querySelector('h1,h2,h3,legend')?.textContent || '', 80),
        box: { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) } }; }),
    // Elements that LOOK clickable (cursor:pointer) but are not marked up as controls: script-bound widgets the selectors miss.
    pointerTargets: (() => { const out = []; const interactiveSel = selector;
      for (const el of document.body ? document.body.querySelectorAll('div,span,li,img,svg,p,section,article') : []) {
        if (out.length >= 25) break;
        if (el.closest(interactiveSel) || !visible(el) || getComputedStyle(el).cursor !== 'pointer' || (el.parentElement && getComputedStyle(el.parentElement).cursor === 'pointer')) continue;
        const r = el.getBoundingClientRect(); if (r.width < 12 || r.height < 12) continue;
        const name = clean(el.getAttribute('aria-label') || el.innerText || el.getAttribute('title') || el.getAttribute('alt') || '', 80); if (!name) continue;
        const inViewport = r.bottom > 0 && r.right > 0 && r.top < vh && r.left < vw;
        const cx = Math.min(vw - 1, Math.max(0, r.left + r.width / 2)), cy = Math.min(vh - 1, Math.max(0, r.top + r.height / 2));
        out.push({ ref: pathOf(el), tag: el.tagName.toLowerCase(), name, box: { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) },
          point: inViewport ? { x: Math.round((cx / (vw - 1 || 1)) * 10000), y: Math.round((cy / (vh - 1 || 1)) * 10000) } : null });
      } return out; })(),
    visibleTextExcerpt: clean(document.body?.innerText || '', 3000),
    // Layers that sit over the page (fixed or sticky, or stacked high) and frames that show another site's content: what they
    // cover, whether they can be closed, and a short piece of their text. Nothing is clicked.
    overlays: (() => { const out = []; const area = vw * vh;
      for (const el of document.body ? document.body.querySelectorAll('div,section,aside,dialog,iframe,form,[role="dialog"]') : []) {
        if (out.length >= 12) break;
        const s = getComputedStyle(el); if (!visible(el)) continue;
        const z = parseInt(s.zIndex, 10) || 0; const layered = s.position === 'fixed' || s.position === 'sticky' || z >= 1000; const isFrame = el.tagName === 'IFRAME';
        if (!layered && !isFrame) continue;
        const r = el.getBoundingClientRect(); const w = Math.max(0, Math.min(r.right, vw) - Math.max(r.left, 0)), h = Math.max(0, Math.min(r.bottom, vh) - Math.max(r.top, 0));
        const coverage = Number(((w * h) / area).toFixed(2)); if (coverage < 0.05) continue;
        const closers = [...el.querySelectorAll('button,a,[role="button"],[aria-label]')].filter(c => /^(close|x|×|dismiss|no thanks|not now|cancel|skip)$/i.test(clean(c.getAttribute('aria-label') || c.innerText || c.getAttribute('title') || '', 20)));
        out.push({ ref: pathOf(el), tag: el.tagName.toLowerCase(), position: s.position, zIndex: z, coverage, isFrame, src: isFrame ? (abs(el.getAttribute('src')) || null) : null, hasCloseControl: isFrame ? null : closers.length > 0, text: isFrame ? '' : clean(el.innerText || '', 160) });
      } return out; })(),
    // Signs that the page says it is still loading: marked busy, or only a short "loading" message.
    loadingSignals: { ariaBusy: document.querySelectorAll('[aria-busy="true"]').length, loadingText: (() => { const t = (document.body?.innerText || '').trim(); return t.length < 120 && /\b(loading|please wait|one moment)\b/i.test(t) && t.replace(/[^.!?…\n]*\b(loading|please wait|one moment)\b[^.!?…\n]*[.!?…]?/gi, '').trim().length < 10; })() },
    resourceOrigins: (() => { const m = new Map(); for (const e of performance.getEntriesByType('resource').slice(0, 400)) { let o = null; try { o = new URL(e.name).origin; } catch {} if (!o || !/^https?:/.test(o)) continue;
      const k = `${o}|${e.initiatorType}`; m.set(k, (m.get(k) || 0) + 1); } return [...m].slice(0, 80).map(([k, count]) => { const [origin, initiatorType] = k.split('|'); return { origin, initiatorType, count }; }); })(),
    challengeSignals: /(verify you are human|checking your browser|attention required|captcha|are you a robot|cf-chl|just a moment)/i.test(`${document.title} ${(document.body?.innerText || '').slice(0, 2000)}`)
  };
}

const redactPerception = (raw, redact) => ({ ...raw, url: redact(raw.url), route: routeInfo(raw.url),
  elements: raw.elements.map(e => ({ ...e, href: e.href ? redact(e.href) : null, hrefRoute: e.href ? routeInfo(e.href) : null,
    formAction: e.formAction ? redact(e.formAction) : null, formActionRoute: e.formAction ? routeInfo(e.formAction) : null })),
  overlays: (raw.overlays || []).map(o => ({ ...o, src: o.src ? redact(o.src) : null })),
  scripts: raw.scripts.map(redact), stylesheets: raw.stylesheets.map(redact), images: raw.images.map(redact), icons: raw.icons.map(redact) });

async function capturePerception(page, { redact, includeImage = false, health = null, network = null }) {
  const perception = await page.evaluate(collectInvestigatorPerception).catch(error => ({ error: String(error?.message || error).slice(0, 160) }));
  const domSemantics = await page.evaluate(collectDomSemantics, { maxTextChars: 200 }).catch(() => null);
  let visualHash = null, image = null;
  try {
    const png = await page.screenshot({ type: 'png', fullPage: false, timeout: 5000 });
    visualHash = visualHashFromPng(png);
    if (includeImage) {
      const jpeg = await page.screenshot({ type: 'jpeg', quality: 55, fullPage: false, timeout: 5000 });
      if (jpeg.length <= MAX_IMAGE_BYTES) image = { mediaType: 'image/jpeg', base64: jpeg.toString('base64') };
    }
  } catch {}
  if (perception.error) return { ok: false, error: perception.error, visualHash };
  const safeSemantics = domSemantics ? { ...domSemantics, pageUrl: redact(domSemantics.pageUrl),
    forms: (domSemantics.forms || []).map(f => ({ ...f, action: f.action ? redact(f.action) : f.action })),
    links: (domSemantics.links || []).slice(0, 150).map(l => ({ ...l, href: l.href ? redact(l.href) : l.href })),
    frames: (domSemantics.frames || []).map(f => ({ ...f, src: f.src ? redact(f.src) : f.src })) } : null;
  // Whether the browser is showing its own error page, and what the page and its resources did, as observed.
  const shown = { ...redactPerception(perception, redact), errorPage: /^chrome-error:/i.test(String(perception.url || '')), health: health ? health() : null, network: network ? network() : null };
  return { ok: true, perception: shown, domSemantics: safeSemantics, visualHash, image, observedAt: Date.now() };
}

/**
 * Synthetic, non-sensitive input only: a fixed search term in a GET search field (Enter submits the GET form), or a
 * different option of a select that does not belong to a data-submitting form. Fields are never read back.
 */
export async function safeInput(page, action) {
  if (!isValidDomPath(action.fieldRef)) return { ok: false, error: 'Invalid field reference.' };
  const locator = page.locator(`css=${action.fieldRef}`).first();
  const field = await locator.evaluate(el => ({ tag: el.tagName.toLowerCase(), type: (el.getAttribute('type') || '').toLowerCase(), name: el.getAttribute('name') || '', id: el.id || '',
    label: (el.labels?.[0]?.textContent || el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').slice(0, 80), autocomplete: el.getAttribute('autocomplete') || '',
    formMethod: el.form ? (el.form.getAttribute('method') || 'GET').toUpperCase() : null, visible: el.getClientRects().length > 0, disabled: el.disabled === true, readOnly: el.readOnly === true,
    hasValue: typeof el.value === 'string' && el.tagName !== 'SELECT' && el.value.length > 0, options: el.tagName === 'SELECT' ? [...el.options].map(o => ({ disabled: o.disabled, selected: o.selected })) : null,
    passwordInForm: Boolean(el.form?.querySelector('input[type="password"]')) })).catch(() => null);
  if (!field) return { ok: true, outcome: 'NOT_ELIGIBLE', reason: 'The control was not found.' };
  const descriptor = `${field.name} ${field.id} ${field.label} ${field.autocomplete}`;
  if (!field.visible || field.disabled || field.readOnly || (field.formMethod && field.formMethod !== 'GET') || field.passwordInForm || /(pass|user|email|phone|card|account|otp|code|address|dob|name$)/i.test(descriptor)) {
    return { ok: true, outcome: 'NOT_ELIGIBLE', reason: 'Only search boxes and selections outside data-submitting or credential forms are used.' };
  }
  if (action.mode === 'SELECT') {
    if (field.tag !== 'select') return { ok: true, outcome: 'NOT_ELIGIBLE', reason: 'Not a selection control.' };
    const index = field.options.findIndex(o => !o.selected && !o.disabled);
    if (index < 0) return { ok: true, outcome: 'NOT_ELIGIBLE', reason: 'There is no other option to choose.' };
    try { await locator.selectOption({ index }, { timeout: 4000 }); } catch (error) { return { ok: true, outcome: 'FAILED', reason: String(error?.message || error).slice(0, 120) }; }
    await page.waitForTimeout(1200);
    return { ok: true, outcome: 'COMPLETED', optionIndex: index, submitted: false };
  }
  const searchLike = field.type === 'search' || /(search|find|query|\bq\b)/i.test(descriptor);
  if (!['input', 'textarea'].includes(field.tag) || !searchLike || field.hasValue || !['', 'text', 'search'].includes(field.type)) return { ok: true, outcome: 'NOT_ELIGIBLE', reason: 'Only empty search fields receive the synthetic term.' };
  try {
    await locator.fill(SYNTHETIC_SEARCH_TERM, { timeout: 4000 });
    await locator.press('Enter', { timeout: 4000 });
    await page.waitForTimeout(1500);
  } catch (error) { return { ok: true, outcome: 'FAILED', reason: String(error?.message || error).slice(0, 120) }; }
  return { ok: true, outcome: 'COMPLETED', submitted: field.formMethod === 'GET' };
}

export async function observePrimaryPage(page, action, { redact, health = null, network = null }) {
  return capturePerception(page, { redact, includeImage: action.includeImage === true, health, network });
}

// ── Canary ──────────────────────────────────────────────────────────────────

const ELIGIBLE_INPUT_TYPES = new Set(['text', 'email', 'password', 'search', '']);
const EXCLUDED_FIELD = /(card|cc-|cvv|cvc|iban|routing|account.?num|ssn|aadha|\bpan\b|pin\b|otp|one.?time|2fa|totp|verification.?code|tel|phone|mobile|dob|birth|address|postal|zip)/i;

function markerFor(kind) {
  const token = randomBytes(9).toString('hex'); // 18 hex chars, never logged or returned
  const marker = kind === 'email' ? `tl${token}@canary.invalid` : `TLc${token}`;
  return { marker, markerId: createHash('sha256').update(marker).digest('hex').slice(0, 12) };
}

function encodingsOf(marker) {
  const variants = [['plain', marker], ['url-encoded', encodeURIComponent(marker)], ['lowercase', marker.toLowerCase()]];
  for (const pad of ['', 'x', 'xx']) {
    const b64 = Buffer.from(pad + marker).toString('base64');
    const core = b64.slice(pad ? 4 : 0, b64.length - 4);
    if (core.length >= 12) { variants.push([`base64(alignment ${pad.length})`, core]); variants.push([`base64url(alignment ${pad.length})`, core.replace(/\+/g, '-').replace(/\//g, '_')]); }
  }
  return variants;
}

/**
 * @param {import('playwright').Page} page
 * @param {{fieldRef:string}} action
 * @param {{ redact:(u:string)=>string, setRouteHook:(fn|null)=>void }} env
 */
export async function canaryProbe(page, action, { redact, setRouteHook }) {
  if (!isValidDomPath(action.fieldRef)) return { ok: false, error: 'Invalid field reference.' };
  const locator = page.locator(`css=${action.fieldRef}`).first();
  const field = await locator.evaluate(el => ({ tag: el.tagName.toLowerCase(), type: (el.getAttribute('type') || '').toLowerCase(), name: el.getAttribute('name') || '',
    id: el.id || '', autocomplete: el.getAttribute('autocomplete') || '', label: (el.labels?.[0]?.textContent || el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').slice(0, 80),
    disabled: el.disabled === true, readOnly: el.readOnly === true, visible: el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden',
    hasValue: typeof el.value === 'string' && el.value.length > 0, formMethod: el.form ? (el.form.getAttribute('method') || 'GET').toUpperCase() : null })).catch(() => null);
  if (!field) return { ok: true, outcome: 'FIELD_NOT_FOUND', fieldRef: action.fieldRef };
  const descriptor = `${field.name} ${field.id} ${field.autocomplete} ${field.label}`;
  if (!['input', 'textarea'].includes(field.tag) || (field.tag === 'input' && !ELIGIBLE_INPUT_TYPES.has(field.type)) || EXCLUDED_FIELD.test(descriptor) ||
      field.disabled || field.readOnly || !field.visible || field.hasValue) {
    return { ok: true, outcome: 'FIELD_NOT_ELIGIBLE', fieldRef: action.fieldRef,
      reason: field.hasValue ? 'The field already holds a value; it is not overwritten.' : 'Only visible, empty email, username, password, search or free-text fields are eligible. Payment, identity, one-time-code and contact fields are never probed.' };
  }
  const kind = field.type === 'password' ? 'password' : (field.type === 'email' || /mail/i.test(descriptor)) ? 'email'
    : /user|login|account/i.test(descriptor) ? 'username' : field.type === 'search' ? 'search' : 'text';
  const { marker, markerId } = markerFor(kind);
  const variants = encodingsOf(marker);
  const prefix = marker.slice(0, 9);
  // Keystroke-level leaks send growing partial values, often encoded: also match base64 of a 12-char prefix.
  const prefixVariants = [];
  for (const pad of ['', 'x', 'xx']) {
    const b64 = Buffer.from(pad + marker.slice(0, 12)).toString('base64');
    const core = pad ? b64.slice(4, b64.length - 4) : b64;
    if (core.length >= 12) prefixVariants.push([`base64-prefix(alignment ${pad.length})`, core], [`base64url-prefix(alignment ${pad.length})`, core.replace(/[+]/g, '-').replace(/[/]/g, '_')]);
  }
  const matches = [];
  let phase = 'TYPING';
  let startedAt = Date.now();
  let otherRequests = 0;
  const examine = (where, text) => {
    if (typeof text !== 'string' || !text) return null;
    // Base64 forms omit the final <=3 characters (alignment), so they are reported as ENCODED, not FULL.
    for (const [encoding, value] of variants) if (text.includes(value)) return { where, encoding, matchType: encoding.startsWith('base64') ? 'ENCODED' : 'FULL' };
    if (text.includes(prefix)) return { where, encoding: 'plain', matchType: 'PARTIAL_PREFIX' };
    for (const [encoding, value] of prefixVariants) if (text.includes(value)) return { where, encoding, matchType: 'PARTIAL_PREFIX' };
    return null;
  };
  const record = (request, hit, transport) => {
    if (matches.length >= 30) return;
    let origin = null;
    try { origin = new URL(request.url()).origin; } catch {}
    matches.push({ destinationOrigin: origin, destination: redact(request.url()).replace(/[?#].*$/, ''), method: request.method(), resourceType: request.resourceType(),
      transport, matchLocation: hit.where, encoding: hit.encoding, matchType: hit.matchType, phase, msAfterTypingStarted: Date.now() - startedAt, delivery: 'BLOCKED_BY_TRUSTLAYER' });
  };
  setRouteHook(request => {
    let hit = examine('url', request.url());
    if (!hit) { let body = null; try { body = request.postData(); } catch {} hit = examine('body', body); }
    if (!hit) { try { const h = request.headers(); hit = examine('header', Object.entries(h).filter(([k]) => !['cookie', 'authorization'].includes(k)).map(([, v]) => v).join('\n')); } catch {} }
    if (hit) { record(request, hit, 'http'); return 'ABORT'; }
    otherRequests++;
    return null;
  });
  const sockets = [];
  const onSocket = ws => {
    const onFrame = frame => { const hit = examine('websocket-frame', typeof frame.payload === 'string' ? frame.payload : ''); if (hit && matches.length < 30) {
      let origin = null; try { origin = new URL(ws.url()).origin; } catch {}
      matches.push({ destinationOrigin: origin, destination: redact(ws.url()).replace(/[?#].*$/, ''), method: 'WS', resourceType: 'websocket', transport: 'websocket',
        matchLocation: 'websocket-frame', encoding: hit.encoding, matchType: hit.matchType, phase, msAfterTypingStarted: Date.now() - startedAt, delivery: 'NOT_BLOCKABLE_OBSERVED_ONLY' }); } };
    ws.on('framesent', onFrame); sockets.push([ws, onFrame]);
  };
  page.on('websocket', onSocket);
  const guard = await page.evaluate(() => {
    const state = { submits: 0 };
    const handler = event => { state.submits++; event.preventDefault(); event.stopImmediatePropagation(); };
    document.addEventListener('submit', handler, true);
    window.__tlCanaryGuard = { state, handler };
    return true;
  }).catch(() => false);
  const errors = [];
  try {
    await locator.focus({ timeout: 3000 });
    startedAt = Date.now();
    await page.keyboard.type(marker, { delay: 35 });
    await page.waitForTimeout(3000);
    phase = 'AFTER_BLUR';
    await page.evaluate(() => document.activeElement?.blur?.()).catch(() => {});
    await page.waitForTimeout(2000);
  } catch (error) { errors.push(String(error?.message || error).slice(0, 120)); }
  finally {
    await locator.fill('', { timeout: 2000 }).catch(() => {});
    await page.waitForTimeout(300);
    setRouteHook(null);
    page.off('websocket', onSocket);
    for (const [ws, fn] of sockets) ws.off('framesent', fn);
  }
  const submitAttempts = await page.evaluate(() => {
    const g = window.__tlCanaryGuard; if (!g) return null;
    document.removeEventListener('submit', g.handler, true); delete window.__tlCanaryGuard; return g.state.submits;
  }).catch(() => null);
  return { ok: true, outcome: errors.length && !matches.length ? 'PROBE_INCOMPLETE' : 'COMPLETED', fieldRef: action.fieldRef, fieldKind: kind, markerId,
    markerFormat: kind === 'email' ? 'synthetic address on the reserved .invalid domain' : 'synthetic random token',
    encodingsChecked: variants.map(([name]) => name).concat(['partial-prefix'], prefixVariants.map(([name]) => name)), observationWindowMs: 5000, submitGuardInstalled: guard,
    pageSubmitAttemptsBlocked: submitAttempts, matches, unrelatedRequestsDuringWindow: otherRequests, errors,
    limitations: ['Encrypted, hashed or custom-encoded transmissions cannot be recognised.', 'Requests carrying the marker were stopped inside the browser, so delivery to the destination was not completed.',
      'Only the 5-second window after typing was observed.'] };
}

// ── Fresh-context probes (differential visitors, choice integrity) ─────────────

let freshContextsUsed = 0;
let freshContextsActive = 0;
// The page of a running comparison probe, so live frames can show the context actually being examined (labelled).
let mirrored = null;
export function liveProbeView() { return mirrored && !mirrored.page.isClosed() ? mirrored : null; }

async function withFreshContext(browser, profile, fn, viewLabel = null) {
  if (freshContextsUsed >= MAX_FRESH_CONTEXT_PROBES) return { ok: false, error: 'Fresh-context probe budget reached.', errorCode: 'PROBE_BUDGET_REACHED' };
  if (freshContextsActive >= 2) return { ok: false, error: 'Two isolated comparison sessions are already running.', errorCode: 'PROBE_CONCURRENCY' };
  freshContextsUsed++; freshContextsActive++;
  const mobile = profile === 'mobile';
  const context = await browser.newContext({ viewport: mobile ? { width: 412, height: 915 } : { width: 1280, height: 800 }, isMobile: mobile, hasTouch: mobile,
    userAgent: mobile ? MOBILE_UA : undefined, locale: profile === 'locale_alt' ? 'hi-IN' : 'en-US',
    ignoreHTTPSErrors: false, permissions: [], acceptDownloads: false, serviceWorkers: 'block' });
  const blocked = [];
  await context.route('**/*', route => {
    const method = route.request().method();
    if (method !== 'GET' && method !== 'HEAD') { if (blocked.length < 50) blocked.push(method); return route.abort('blockedbyclient'); }
    return route.continue();
  });
  context.on('page', page => { mirrored = { page, label: viewLabel || VARIANT_PROFILES[profile]?.label || profile }; });
  try { return await fn(context, blocked); }
  catch (error) { return { ok: false, error: String(error?.message || error).slice(0, 160) }; }
  finally { freshContextsActive--; mirrored = null; await context.close().catch(() => {}); }
}

const originOf = value => { try { return new URL(value).origin; } catch { return null; } };

async function openAndObserve(page, url, { redact, referer, isPolicyBlocked }) {
  const requests = new Set();
  page.on('request', r => { const o = originOf(r.url()); if (o && requests.size < 120) requests.add(o); });
  page.on('popup', p => p.close().catch(() => {}));
  page.on('dialog', d => d.dismiss().catch(() => {}));
  let response = null, navigationError = null;
  try { response = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: NAV_TIMEOUT_MS, ...(referer ? { referer } : {}) }); }
  catch (error) { navigationError = String(error?.message || error).slice(0, 160); }
  await page.waitForTimeout(1800);
  const capture = await capturePerception(page, { redact });
  return { navigation: { finalUrl: redact(page.url()), status: response?.status() ?? null, error: navigationError,
    policyBlocked: response ? isPolicyBlocked(response) : false }, ...capture, requestOrigins: [...requests].map(redact) };
}

export async function variantObserve(browser, action, { redact, isPolicyBlocked }) {
  return withFreshContext(browser, action.profile, async (context, blocked) => {
    const page = await context.newPage();
    page.setDefaultTimeout(NAV_TIMEOUT_MS);
    const first = await openAndObserve(page, action.url, { redact, referer: REFERRERS[action.profile], isPolicyBlocked });
    let second = null;
    if (action.visits === 2) second = await openAndObserve(page, action.url, { redact, isPolicyBlocked });
    return { ok: true, profile: action.profile, profileLabel: VARIANT_PROFILES[action.profile].label, visits: [first, second].filter(Boolean), blockedNonGetRequests: blocked.length };
  });
}

async function storageCounts(context, page) {
  const cookies = await context.cookies().catch(() => []);
  let host = null; try { host = new URL(page.url()).hostname; } catch {}
  const firstParty = cookies.filter(c => host && (host === c.domain.replace(/^\./, '') || host.endsWith(c.domain.startsWith('.') ? c.domain : `.${c.domain}`))).length;
  const storageKeys = await page.evaluate(() => { try { return localStorage.length; } catch { return null; } }).catch(() => null);
  return { cookieCount: cookies.length, firstPartyCookieCount: firstParty, thirdPartyCookieCount: cookies.length - firstParty, localStorageKeyCount: storageKeys };
}

export async function choiceProbe(browser, action, { redact, isPolicyBlocked }) {
  return withFreshContext(browser, 'desktop', async (context, blocked) => {
    const page = await context.newPage();
    page.setDefaultTimeout(NAV_TIMEOUT_MS);
    const before = await openAndObserve(page, action.url, { redact, isPolicyBlocked });
    const storageBefore = await storageCounts(context, page);
    const wanted = action.choiceLabel.replace(/\s+/g, ' ').trim().toLowerCase();
    const target = await page.evaluate(label => {
      const norm = v => (v || '').replace(/\s+/g, ' ').trim().toLowerCase();
      const candidates = [...document.querySelectorAll('button,a[href],[role="button"],input[type="button"],input[type="submit"]')]
        .filter(el => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden'; });
      const el = candidates.find(c => norm(c.getAttribute('aria-label') || c.innerText || c.value) === label);
      if (!el) return null;
      el.setAttribute('data-tl-choice-target', '1');
      const r = el.getBoundingClientRect();
      const form = el.form || el.closest('form');
      const tag = el.tagName.toLowerCase();
      const type = (el.getAttribute('type') || (tag === 'button' ? 'submit' : '')).toLowerCase();
      return { tag, type, role: el.getAttribute('role'), interactive: true, label: (el.innerText || el.value || '').trim().slice(0, 80), ariaLabel: el.getAttribute('aria-label') || '',
        title: el.getAttribute('title') || '', href: tag === 'a' ? el.href : null, download: el.hasAttribute('download'), disabled: el.disabled === true,
        submitsForm: Boolean(form) && ((tag === 'button' && type === 'submit') || (tag === 'input' && type === 'submit')),
        form: form ? { method: (form.getAttribute('method') || 'GET').toUpperCase(), fields: [...form.elements].slice(0, 20).map(f => ({ type: (f.type || '').toLowerCase(), name: f.name || '' })) } : null,
        center: { x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2) } };
    }, wanted).catch(() => null);
    if (!target) return { ok: true, outcome: 'CHOICE_NOT_FOUND', choiceLabel: action.choiceLabel, before: summariseState(before, storageBefore) };
    const policy = assessElementActivation(target);
    if (policy.decision !== TRACE_DECISION.ACTIVATE) return { ok: true, outcome: 'POLICY_STOPPED', policy, choiceLabel: action.choiceLabel, before: summariseState(before, storageBefore) };
    const after = new Set();
    page.on('request', r => { const o = originOf(r.url()); if (o && after.size < 120) after.add(o); });
    await page.mouse.click(target.center.x, target.center.y, { delay: 20 });
    await page.waitForTimeout(3000);
    const post = await capturePerception(page, { redact });
    const storageAfter = await storageCounts(context, page);
    const targetStillVisible = await page.evaluate(() => { const el = document.querySelector('[data-tl-choice-target]'); if (!el) return false;
      const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden'; }).catch(() => null);
    return { ok: true, outcome: 'ACTIVATED', policy, choiceLabel: action.choiceLabel, before: summariseState(before, storageBefore),
      after: { url: redact(page.url()), openDialogs: post.perception?.openDialogs ?? null, consentContainersVisible: post.perception?.consentContainers?.length ?? null,
        choiceControlStillVisible: targetStillVisible, newButtons: (post.perception?.elements || []).filter(e => e.visible && ['button'].includes(e.tag)).map(e => e.name).filter(Boolean).slice(0, 15),
        storage: storageAfter, requestOriginsAfterChoice: [...after].map(redact) }, blockedNonGetRequests: blocked.length };
  }, `Consent choice "${action.choiceLabel.slice(0, 40)}" in a fresh desktop session`);
}

function summariseState(observed, storage) {
  return { url: observed.navigation?.finalUrl, status: observed.navigation?.status, openDialogs: observed.perception?.openDialogs ?? null,
    consentContainersVisible: observed.perception?.consentContainers?.length ?? null, storage, requestOrigins: observed.requestOrigins };
}
