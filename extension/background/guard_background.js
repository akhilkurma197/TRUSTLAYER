/**
 * Trust Layer guard, background side: local assessments for Link Lens and Credential Guard, the quiet-by-default policy,
 * counters, per-site mutes, My Sites pins, and the hand-off for Peek Safely.
 *
 * Loaded by the service worker after its own definitions. It makes NO network request of its own: every assessment is the
 * extension's built-in URL Intelligence V2, run locally. Peek Safely creates its case through the service worker's existing,
 * scoped hand-off (startInvestigation), which the Console then continues with its own consent.
 *
 * Privacy: messages from pages carry addresses, wording and form structure only. Anything else in a message is dropped before use,
 * so a field value could not be stored even if a page sent one. State is in memory per tab; storage holds only the settings,
 * the pins the user approved, per-site mutes the user chose, and today's four counters.
 */
(() => {
  if (typeof chrome === 'undefined' || !chrome.runtime?.onMessage || !globalThis.TrustLayerGuard || !globalThis.TrustLayerUrlIntelligenceV2) return;
  const G = globalThis.TrustLayerGuard, engine = globalThis.TrustLayerUrlIntelligenceV2, S = G.SEVERITY;
  const DEFAULT_FEATURES = { lens: true, credential: true, sites: true, oracle: true, moments: true };
  const MAX_PINS = 50, MAX_MUTES = 200, CACHE_TTL = 5 * 60_000, CACHE_MAX = 400, PENDING_TTL = 3 * 60_000;

  const tabState = new Map();        // tabId -> { flagged:Set, creds:Set, severity, lookalike, url }  (memory only, never shared between tabs)
  const lensCache = new Map();       // sanitized url -> { at, value }
  const pendingPins = new Map();     // token -> { at, preview, tabId }
  let daily = null, dailyTimer = null;

  const str = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');
  const safeUrl = raw => { try { return TrustLayerAnalysis.sanitizeTarget(raw); } catch { return null; } };
  const store = {
    get: keys => chrome.storage.local.get(keys),
    set: obj => chrome.storage.local.set(obj)
  };
  const rawFeatures = async () => ({ ...DEFAULT_FEATURES, ...((await store.get({ tlGuardFeatures: {} })).tlGuardFeatures || {}) });
  // The optional hover cards (off by default) also show a card on hover; while they are on, Link Lens steps aside so the two never overlap.
  async function features() { const f = await rawFeatures(); return (await store.get({ hoverCards: false })).hoverCards === true ? { ...f, lens: false, lensSuppressed: true } : f; }
  async function mutes() { return new Set((await store.get({ tlGuardMutes: [] })).tlGuardMutes || []); }
  async function pins() { return (await store.get({ tlPins: {} })).tlPins || {}; }
  const stateOf = tabId => { let s = tabState.get(tabId); if (!s) { s = { flagged: new Set(), creds: new Set(), severity: 0, lookalike: null, url: null, findings: [] }; tabState.set(tabId, s); } return s; };
  // Findings kept for the false-alarm report: sanitised summaries, in memory, for this tab's current page only, never persisted.
  function recordFinding(tabId, key, summary, subjectUrl) {
    const state = stateOf(tabId); state.findings ||= [];
    if (state.findings.some(f => f.key === key)) return;
    const a = subjectUrl ? G.anatomyOf(engine, subjectUrl) : { ok: false };
    state.findings.push({ id: crypto.randomUUID().slice(0, 8), key, at: Date.now(), summary, subject: { registrableDomain: a.ok ? a.registrableDomain : '', hostname: a.ok ? a.hostname : '', address: a.ok ? a.href : null } });
    while (state.findings.length > 12) state.findings.shift();
  }

  // ── Counters: four numbers for today, nothing about which sites ──────────────────────────────────────────────────────
  async function bump(kind) {
    if (!daily) daily = (await store.get({ tlGuardDaily: null })).tlGuardDaily;
    daily = G.bumpCounters(daily, kind);
    clearTimeout(dailyTimer);
    dailyTimer = setTimeout(() => { store.set({ tlGuardDaily: daily }).catch(() => {}); }, 600);
  }
  async function readDaily() {
    if (!daily) daily = (await store.get({ tlGuardDaily: null })).tlGuardDaily;
    return daily && daily.date === G.todayKey() ? daily : G.bumpCounters(null, 'none');
  }

  // ── Toolbar indicator ───────────────────────────────────────────────────────────────────────────────────────────────
  // The page's URL result and the guard's finding are merged by the service worker, so the stronger mark stays.
  function guardBadge(tabId) { if (Number.isInteger(tabId) && tabId >= 0) globalThis.trustLayerRefreshBadge?.(tabId); }

  // ── Local assessments (no network) ───────────────────────────────────────────────────────────────────────────────────
  function localAssessment(url) {
    const safe = safeUrl(url); if (!safe) return null;
    const hit = lensCache.get(safe);
    if (hit && Date.now() - hit.at < CACHE_TTL) return hit.result;
    const value = G.assessUrl(engine, safe);
    lensCache.set(safe, { at: Date.now(), result: value });
    while (lensCache.size > CACHE_MAX) lensCache.delete([...lensCache.keys()][0]);
    return value;
  }
  const registrableOf = url => { const a = G.anatomyOf(engine, url); return a.ok ? a.registrableDomain : null; };

  // ── Messages from pages ─────────────────────────────────────────────────────────────────────────────────────────────
  const fromPage = sender => Boolean(sender.tab && sender.id === chrome.runtime.id && /^https?:\/\//i.test(sender.url || ''));
  // An extension page (the side panel). A web page, or a content script running in one, always has an http(s) sender URL.
  const fromPanel = sender => sender.id === chrome.runtime.id && String(sender.url || '').startsWith(chrome.runtime.getURL(''));

  async function onPage(msg, sender) {
    const tabId = sender.tab.id, pageUrl = str(msg.pageUrl, 4096);
    const state = { flagged: new Set(), creds: new Set(), severity: 0, lookalike: null, url: pageUrl, findings: [], claims: (Array.isArray(msg.claims) ? msg.claims : []).slice(0, 6).map(c => str(c, 160)).filter(Boolean) }; tabState.set(tabId, state);
    const prefs = await features(); const registrable = registrableOf(pageUrl);
    await bump('urlsChecked');
    const assessment = localAssessment(pageUrl);
    const pinned = await pins(); const muted = await mutes();
    const pin = registrable ? pinned[registrable] || null : null;
    const look = prefs.sites && registrable && !pin ? G.lookalikeOf(Object.keys(pinned), registrable) : null;
    state.lookalike = look;
    let severity = assessment ? (assessment.riskCategory === 'HIGH_RISK' ? S.WARNING : assessment.riskCategory === 'SUSPICIOUS' ? S.WARNING : assessment.riskCategory === 'CAUTION' ? S.CAUTION : S.NONE) : S.NONE;
    if (look) severity = Math.max(severity, S.WARNING);
    state.severity = severity;
    const isMuted = Boolean(registrable && muted.has(registrable));
    guardBadge(tabId);   // always re-merge: a new page or single-page view must not keep the previous view's mark
    if (severity >= S.CAUTION) recordFinding(tabId, 'page', G.findingSummary(look ? 'LOOKALIKE_PAGE' : 'PAGE', { severity, headline: look ? 'The address resembles a site you pinned.' : 'The URL assessment flags this address.', reasons: look ? ['LOOKALIKE_OF_PINNED_SITE'] : [`URL_${assessment?.riskCategory}`], assessment }), pageUrl);
    const policy = G.surfaceFor(severity, { muted: isMuted });
    return { ok: true, features: prefs, muted: isMuted, pinned: pin ? { domain: registrable, hostnames: pin.hostnames, approvedActionOrigins: pin.approvedActionOrigins, forms: pin.forms.length } : null,
      page: { severity, surface: policy.surface, riskCategory: assessment?.riskCategory || null, topRule: assessment?.topRule || null, ruleScore: assessment?.ruleScore ?? null, riskIndex: assessment?.riskIndex ?? null,
        lookalike: look ? { pinned: look.pinned, kind: look.kind } : null } };
  }

  async function onLink(msg, sender) {
    const prefs = await features(); if (!prefs.lens) return { ok: false, disabled: true };
    const href = str(msg.href, 4096), pageUrl = str(msg.pageUrl, 4096), text = str(msg.text, 300);
    const abs = (() => { try { return new URL(href, pageUrl).href; } catch { return null; } })(); if (!abs) return { ok: false };
    const result = G.assessLink(engine, { href: abs, text, pageUrl, assessment: localAssessment(abs) });
    if (!result.ok) return { ok: false };
    const state = stateOf(sender.tab.id); const key = `${result.anatomy.href.split('#')[0]}`;
    const registrable = registrableOf(pageUrl); const isMuted = registrable ? (await mutes()).has(registrable) : false;
    const policy = G.surfaceFor(result.severity, { muted: isMuted });
    if (result.severity >= S.CAUTION && !state.flagged.has(key)) { state.flagged.add(key); if (state.flagged.size <= 500) await bump('linksFlagged'); recordFinding(sender.tab.id, 'link|' + key, G.findingSummary('LINK', { severity: result.severity, headline: result.mismatch ? `The link text names ${result.mismatch.claimed}, but the link goes to ${result.mismatch.actual}.` : result.prefix ? `The address starts with ${result.prefix.text}, which is not the real site.` : 'The link was flagged.', reasons: [result.mismatch?.kind, result.prefix?.kind, result.insecure ? 'INSECURE_LINK' : null].filter(Boolean), assessment: result.assessment }), result.anatomy.href); }
    if (result.mismatch && result.severity >= S.CAUTION) globalThis.__trustLayerOracle?.onLinkMismatch?.(sender.tab);
    const a = result.assessment;
    return { ok: true, severity: result.severity, surface: policy.surface, noteworthy: result.noteworthy, text: result.text, external: result.external, insecure: result.insecure,
      anatomy: { hostname: result.anatomy.hostname, registrableDomain: result.anatomy.registrableDomain, prefix: result.anatomy.prefix, path: result.anatomy.path, https: result.anatomy.https },
      mismatch: result.mismatch, prefix: result.prefix, assessment: a ? { riskCategory: a.riskCategory, riskIndex: a.riskIndex, ruleScore: a.ruleScore, topRule: a.topRule, model: a.model, modelVersion: a.modelVersion } : null };
  }

  async function onCredential(msg, sender) {
    const prefs = await features(); if (!prefs.credential) return { ok: false, disabled: true };
    const f = msg.form && typeof msg.form === 'object' ? msg.form : null;
    // Only these fields are read from the page's message; everything else is discarded.
    const form = f ? { method: str(f.method, 8) || 'GET', actionConfigured: f.actionConfigured === true, actionUrl: f.actionConfigured === true ? str(f.actionUrl, 4096) : null } : null;
    const fieldKind = G.FIELD_KINDS[str(msg.fieldKind, 12)] || null; if (!fieldKind) return { ok: false };
    const claims = (Array.isArray(msg.claims) ? msg.claims : []).slice(0, 6).map(c => str(c, 160)).filter(Boolean);
    const pageUrl = str(msg.pageUrl, 4096); const state = stateOf(sender.tab.id);
    let result = G.assessCredentialContext(engine, { pageUrl, fieldKind, form, claims, pageAssessment: localAssessment(pageUrl), destinationAssessment: form && form.actionUrl ? localAssessment(form.actionUrl) : null });
    // A near-copy of a site the user pinned makes any credential field on it a strong warning.
    if (state.lookalike && result.severity < S.CRITICAL) {
      result = { ...result, severity: S.CRITICAL, severityName: 'CRITICAL', reasons: [...result.reasons, 'LOOKALIKE_OF_PINNED_SITE'],
        headline: `This address looks like ${state.lookalike.pinned}, one of the sites you pinned, but it is a different site. Verify the destination before entering ${fieldKind === 'PASSWORD' ? 'credentials' : fieldKind === 'OTP' ? 'a verification code' : 'payment details'}.`,
        evidence: [...result.evidence, { label: 'My Sites', detail: `a near copy of ${state.lookalike.pinned} (${state.lookalike.kind.toLowerCase().replace(/_/g, ' ')})`, status: 'OBSERVED' }] };
    }
    const registrable = registrableOf(pageUrl); const isMuted = registrable ? (await mutes()).has(registrable) : false;
    const policy = G.surfaceFor(result.severity, { muted: isMuted });
    const key = `${pageUrl.split('#')[0]}|${fieldKind}`;
    globalThis.__trustLayerOracle?.onFieldFocus?.(sender.tab, fieldKind, pageUrl);
    if (result.severity >= S.WARNING && !state.creds.has(key)) { state.creds.add(key); await bump('credentialWarnings'); if (result.severity >= S.CRITICAL) await bump('criticalWarnings'); }
    state.severity = Math.max(state.severity, result.severity); guardBadge(sender.tab.id);
    if (result.severity >= S.CAUTION) recordFinding(sender.tab.id, key, G.findingSummary('CREDENTIAL', { severity: result.severity, headline: result.headline || 'A field on this page was flagged.', reasons: result.reasons, evidence: result.evidence, fieldKind, assessment: localAssessment(pageUrl) }), pageUrl);
    return { ok: true, severity: result.severity, severityName: result.severityName, surface: policy.surface, suppressible: policy.suppressible, headline: result.headline, evidence: result.evidence, brand: result.brand, limits: result.limits, reasons: result.reasons };
  }

  // A sensitive field inside an embedded frame. The frame's script reported only metadata; the page it sits in is the tab's own address
  // (the browser reports it, a frame cannot choose it). The frame's origin is where such a field sends what is typed, so it is judged
  // as the form's destination by the same rules as a form on the page itself: a known payment or identity provider is ordinary,
  // an unrecognised site is a note, and a page that claims to be a brand while embedding an unrecognised credential frame is critical.
  async function onFrameCredential(msg, sender) {
    const prefs = await features(); if (!prefs.credential) return { ok: false, disabled: true };
    if (!(Number.isInteger(sender.frameId) && sender.frameId > 0)) return { ok: false };
    const fieldKind = G.FIELD_KINDS[str(msg.fieldKind, 12)] || null; if (!fieldKind) return { ok: false };
    const state = stateOf(sender.tab.id); const topUrl = str(sender.tab.url || state.url, 4096); const frameUrl = str(sender.url, 4096); if (!topUrl || !frameUrl) return { ok: false };
    const f = msg.form && typeof msg.form === 'object' ? msg.form : null;
    const own = f && f.actionConfigured === true && str(f.actionUrl, 4096) ? str(f.actionUrl, 4096) : null;
    const page = localAssessment(topUrl); const method = (f && str(f.method, 8)) || 'GET';
    const judged = [frameUrl, ...(own && own !== frameUrl ? [own] : [])].map(destination => G.assessCredentialContext(engine, { pageUrl: topUrl, fieldKind, form: { method, actionConfigured: true, actionUrl: destination }, claims: state.claims || [], pageAssessment: page, destinationAssessment: localAssessment(destination) }));
    let result = judged.reduce((best, r) => (r.severity > best.severity ? r : best));
    const fa = G.anatomyOf(engine, frameUrl); const top = G.anatomyOf(engine, topUrl);
    const chain = (Array.isArray(msg.ancestors) ? msg.ancestors : []).slice(0, 6).map(o => str(o, 200).replace(/^https?:\/\//, '')).filter(Boolean);
    const sameSite = fa.ok && top.ok && fa.registrableDomain === top.registrableDomain;
    const where = sameSite ? 'inside a frame from this same site' : 'inside a frame from ' + (fa.ok ? fa.hostname : 'another site') + (chain.length > 1 ? ', nested under ' + chain.slice().reverse().join(' > ') : '');
    result = { ...result, evidence: [...result.evidence, { label: 'Where the field is', detail: where, status: 'OBSERVED' }] };
    const registrable = registrableOf(topUrl); const isMuted = registrable ? (await mutes()).has(registrable) : false;
    const policy = G.surfaceFor(result.severity, { muted: isMuted });
    const key = topUrl.split('#')[0] + '|frame|' + frameUrl.split('#')[0] + '|' + fieldKind;
    globalThis.__trustLayerOracle?.onFieldFocus?.(sender.tab, fieldKind, topUrl);
    if (result.severity >= S.WARNING && !state.creds.has(key)) { state.creds.add(key); await bump('credentialWarnings'); if (result.severity >= S.CRITICAL) await bump('criticalWarnings'); }
    state.severity = Math.max(state.severity, result.severity); guardBadge(sender.tab.id);
    if (result.severity >= S.CAUTION) recordFinding(sender.tab.id, key, G.findingSummary('CREDENTIAL_IN_FRAME', { severity: result.severity, headline: result.headline || 'A field in an embedded frame was flagged.', reasons: result.reasons, evidence: result.evidence, fieldKind, inFrame: true, assessment: page }), topUrl);
    // The warning belongs in the page the person is looking at, not inside a small payment frame.
    if (policy.surface === 'BANNER' || policy.surface === 'STRONG') {
      chrome.tabs.sendMessage(sender.tab.id, { type: 'TL_GUARD_SHOW_BAR', bar: { kind: fieldKind, strong: policy.surface === 'STRONG', headline: result.headline, evidence: result.evidence, limits: result.limits, reasons: result.reasons } }, { frameId: 0 }).catch(() => {});
    }
    return { ok: true, severity: result.severity, surface: policy.surface };
  }

  async function onForms(msg, sender) {
    const prefs = await features(); if (!prefs.sites) return { ok: false, disabled: true };
    const pageUrl = str(msg.pageUrl, 4096); const registrable = registrableOf(pageUrl); const pin = registrable ? (await pins())[registrable] : null;
    if (!pin) return { ok: true, pinned: false, drift: [] };
    const forms = (Array.isArray(msg.forms) ? msg.forms : []).slice(0, 12).map(x => ({ method: str(x.method, 8), actionOrigin: str(x.actionOrigin, 300) || null, hasCredentialField: x.hasCredentialField === true, fingerprint: str(x.fingerprint, 64),
      fields: (Array.isArray(x.fields) ? x.fields : []).slice(0, 24).map(y => ({ kind: str(y.kind, 16), name: str(y.name, 40) })) }));
    const drift = G.compareToBaseline(pin, forms);
    const worst = G.maxSeverity(...drift.map(d => d.severity)); const state = stateOf(sender.tab.id);
    const isMuted = (await mutes()).has(registrable);
    const policy = G.surfaceFor(worst, { muted: isMuted });
    if (worst >= S.CAUTION) recordFinding(sender.tab.id, `pin|${pageUrl.split('#')[0]}|${drift.map(d => d.kind).join(',')}`, G.findingSummary('PINNED_SITE_CHANGE', { severity: worst, headline: drift.some(d => d.kind === 'ACTION_ORIGIN_CHANGED') ? 'A login form on a pinned site sends to a destination that was not approved.' : 'The structure of a login form on a pinned site changed.', reasons: drift.map(d => d.kind) }), pageUrl);
    if (worst >= S.CRITICAL) { const key = `drift|${pageUrl.split('#')[0]}`; if (!state.creds.has(key)) { state.creds.add(key); await bump('credentialWarnings'); await bump('criticalWarnings'); } }
    if (worst) { state.severity = Math.max(state.severity, worst); guardBadge(sender.tab.id); }
    return { ok: true, pinned: true, domain: registrable, drift: drift.map(d => ({ kind: d.kind, actionOrigin: d.actionOrigin, approved: d.approved, severity: d.severity })), severity: worst, surface: policy.surface, suppressible: policy.suppressible };
  }

  // ── Messages from the side panel ─────────────────────────────────────────────────────────────────────────────────────
  async function snapshotTab(tabId) {
    try { return await chrome.tabs.sendMessage(tabId, { type: 'TL_GUARD_SNAPSHOT' }); } catch { return null; }
  }
  async function pinBegin(msg) {
    const tabId = Number.isInteger(msg.tabId) ? msg.tabId : null; if (tabId === null) return { ok: false, error: 'No tab to read.' };
    const snap = await snapshotTab(tabId);
    if (!snap?.ok) return { ok: false, error: 'This page could not be read. Reload it and try again.' };
    const a = G.anatomyOf(engine, snap.pageUrl);
    if (!a.ok || (!a.https && !a.local)) return { ok: false, error: 'Only HTTPS pages can be pinned.' };
    const assessment = localAssessment(snap.pageUrl);
    if (assessment && ['HIGH_RISK', 'SUSPICIOUS'].includes(assessment.riskCategory)) return { ok: false, error: 'This address already shows signs of deception, so it cannot be pinned as a trusted site.' };
    const all = await pins(); const existing = all[a.registrableDomain] || null;
    if (!existing && Object.keys(all).length >= MAX_PINS) return { ok: false, error: `You can pin up to ${MAX_PINS} sites.` };
    const forms = (snap.forms || []).filter(f => f.hasCredentialField).map(f => ({ fingerprint: str(f.fingerprint, 64), method: str(f.method, 8), actionOrigin: str(f.actionOrigin, 300) || null, fieldKinds: [...new Set((f.fields || []).map(x => str(x.kind, 16)))].slice(0, 8), path: str(f.path, 80) }));
    const approvedActionOrigins = [...new Set(forms.map(f => f.actionOrigin).filter(Boolean))].slice(0, 8);
    const diff = existing ? { addedOrigins: approvedActionOrigins.filter(o => !existing.approvedActionOrigins.includes(o)), removedOrigins: existing.approvedActionOrigins.filter(o => !approvedActionOrigins.includes(o)),
      formsBefore: existing.forms.length, formsAfter: forms.length } : null;
    const token = crypto.randomUUID();
    const preview = { domain: a.registrableDomain, hostname: a.hostname, forms, approvedActionOrigins, existing: existing ? { approvedAt: existing.approvedAt, approvedActionOrigins: existing.approvedActionOrigins, forms: existing.forms.length } : null, diff, formsWithoutCredentialFields: (snap.forms || []).length - forms.length };
    pendingPins.set(token, { at: Date.now(), preview });
    for (const [k, v] of pendingPins) if (Date.now() - v.at > PENDING_TTL) pendingPins.delete(k);
    return { ok: true, token, preview };
  }
  async function pinConfirm(msg) {
    const pending = pendingPins.get(str(msg.token, 64)); pendingPins.delete(str(msg.token, 64));
    if (!pending || Date.now() - pending.at > PENDING_TTL) return { ok: false, error: 'That approval expired. Review the details again.' };
    const p = pending.preview; const all = await pins();
    all[p.domain] = { domain: p.domain, hostnames: [...new Set([...(all[p.domain]?.hostnames || []), p.hostname])].slice(0, 8), approvedAt: Date.now(), approvedActionOrigins: p.approvedActionOrigins, forms: p.forms, version: 1 };
    await store.set({ tlPins: all }); return { ok: true, domain: p.domain };
  }
  async function pinRemove(msg) { const all = await pins(); delete all[str(msg.domain, 100)]; await store.set({ tlPins: all }); return { ok: true }; }
  async function setMute(msg) {
    const domain = str(msg.domain, 100); if (!domain) return { ok: false };
    const set = await mutes(); if (msg.muted === true) { if (set.size >= MAX_MUTES) return { ok: false, error: 'Too many muted sites.' }; set.add(domain); } else set.delete(domain);
    await store.set({ tlGuardMutes: [...set] }); return { ok: true, muted: set.has(domain) };
  }
  async function getState() {
    const all = await pins();
    return { ok: true, features: await features(), daily: await readDaily(), mutes: [...(await mutes())].sort(), pins: Object.values(all).map(p => ({ domain: p.domain, hostnames: p.hostnames, approvedAt: p.approvedAt, approvedActionOrigins: p.approvedActionOrigins, forms: p.forms.length })).sort((a, b) => a.domain.localeCompare(b.domain)) };
  }

  // ── Peek Safely: the hand-off, never a fetch ───────────────────────────────────────────────────────────────────────
  // The extension creates (or reuses) its own URL-only case through the service worker's existing scoped hand-off and opens the
  // Console. The Console asks for Mode C consent, showing the exact address, and starts the isolated session itself. This file
  // does not request, fetch or crawl the destination, and the AI investigator is not reachable from here.
  const lastPeek = new Map();
  const peekTarget = raw => { const url = str(raw, 4096); if (!/^https?:\/\//i.test(url)) return null; const safe = safeUrl(url); return safe ? { target: safe, trimmed: safe !== url.split('#')[0] } : null; };
  async function peekPreview(msg) {
    const t = peekTarget(msg.url); if (!t) return { ok: false, error: 'Only http and https addresses can be inspected.' };
    const a = G.anatomyOf(engine, t.target); const pref = await store.get({ extensionToken: '', tokenExpiresAt: 0 });
    return { ok: true, target: t.target, trimmed: t.trimmed, registrableDomain: a.ok ? a.registrableDomain : null, paired: Boolean(pref.extensionToken) && pref.tokenExpiresAt > Date.now() };
  }
  async function peekConfirm(msg, sender) {
    const t = peekTarget(msg.url); if (!t) return { ok: false, error: 'Only http and https addresses can be inspected.' };
    const key = String(sender?.tab?.id ?? 'panel'); const now = Date.now();
    if (now - (lastPeek.get(key) || 0) < 8000) return { ok: false, error: 'Wait a few seconds before starting another peek.' };
    lastPeek.set(key, now);
    return await startInvestigation({ url: t.target, tabId: sender?.tab?.id ?? null, peek: true });
  }
  async function peekStatus(msg) {
    const t = peekTarget(msg.url); if (!t) return { ok: false };
    const known = (await panelCases())[t.target]; if (!known) return { ok: true, known: false };
    const status = await requestJson('/api/extension/cases/' + encodeURIComponent(known.caseId) + '/panel-status', { caseAccessToken: known.caseAccessToken }, { bypassBackoff: true, timeoutMs: 4000 });
    if (!status.ok) return { ok: false, unavailable: status.unavailable, paired: status.paired, error: status.error || 'The Console could not be reached.' };
    return { ok: true, known: true, caseId: known.caseId, activeCaseId: status.activeCaseId, peek: status.peek || null, stages: status.stages };
  }
  async function mutePage(msg, sender) {
    const registrable = registrableOf(sender.tab?.url || ''); if (!registrable) return { ok: false };
    return await setMute({ domain: registrable, muted: true });
  }

  // ── Moment warnings: someone is starting to enter information, or reaching for a download. Is there anything worth saying right now? ──
  const PROGRAM_FILE = /\.(exe|msi|msix|appx|scr|bat|cmd|ps1|vbs|jse|wsf|hta|jar|apk|dmg|pkg|deb|rpm|iso|img|lnk|reg)$/i;
  async function onMoment(msg, sender) {
    if ((await features()).moments === false) return { ok: false };
    const pageUrl = str(msg.pageUrl, 4096), page = G.anatomyOf(engine, pageUrl); if (!page.ok) return { ok: false };
    const download = msg.moment === 'download'; const bucket = ['PASSWORD', 'OTP', 'PAYMENT', 'FILE', 'TEXT'].includes(msg.bucket) ? msg.bucket : 'TEXT';
    const reasons = []; let severity = 0; const add = (level, text) => { severity = Math.max(severity, level); reasons.push(text); };
    const category = localAssessment(pageUrl)?.riskCategory;
    if (category === 'HIGH_RISK' || category === 'SUSPICIOUS') add(3, 'This page’s address shows signs of deception.');
    else if (category === 'CAUTION' && (download || bucket !== 'TEXT')) add(1, 'The address check advises caution for this page.');
    if (!page.https && !page.local) add(2, 'This page is not encrypted (http), so others on the network can read what passes.');
    const scam = await globalThis.__trustLayerOracle?.worst(sender.tab.id);
    if (scam) add(scam.level >= 3 ? 3 : 2, `The pages you have been through resemble a ${scam.title}.`);
    let source = '', subject = '';
    if (download) {
      const href = str(msg.href, 4096), target = G.anatomyOf(engine, href); subject = href.slice(0, 80);
      if (target.ok) {
        const path = href.split(/[?#]/)[0]; const program = PROGRAM_FILE.exec(str(msg.fileName, 120)) || PROGRAM_FILE.exec(path);
        const risk = localAssessment(href)?.riskCategory;
        if (risk === 'HIGH_RISK' || risk === 'SUSPICIOUS') add(3, 'The download’s address shows signs of deception.');
        if (!target.https && !target.local) add(2, 'The file is sent without encryption (http).');
        if (program) add(severity >= 2 ? 3 : 1, `The file is a program (.${program[1].toLowerCase()}). Running it can change your computer.`);
        if (severity && target.registrableDomain !== page.registrableDomain) reasons.push(`The file comes from ${target.registrableDomain}, not from this site.`);
        source = target.registrableDomain || target.hostname || '';
      }
    } else if (severity) {
      const action = G.anatomyOf(engine, str(msg.actionUrl, 4096));
      if (action.ok && action.registrableDomain !== page.registrableDomain) reasons.push(`What you enter here is sent to ${action.registrableDomain}.`);
    }
    if (!severity) return { ok: true, card: null };
    if (severity < 3 && page.registrableDomain && (await mutes()).has(page.registrableDomain)) return { ok: true, card: null };
    const state = stateOf(sender.tab.id); state.severity = Math.max(state.severity, severity >= 3 ? 2 : 1); guardBadge(sender.tab.id);
    const title = download ? (severity >= 3 ? 'Do not download this yet' : 'Check this download') : (severity >= 3 ? 'Stop before you enter anything' : 'Check this page before you type');
    const headline = download ? `${reasons[0]}${source ? ` Download source: ${source}.` : ''}` : `${reasons[0]} You are on ${page.registrableDomain || page.hostname}.`;
    return { ok: true, card: { key: download ? `moment|download|${subject}` : `moment|entry|${bucket}`, severity, title, headline, reasons, link: download ? str(msg.href, 4096) : '' } };
  }

  // ── False-alarm report (panel only): list this tab's findings, and build the exact report the person will see before saving ──
  const findingList = async tabId => { const s = Number.isInteger(tabId) ? tabState.get(tabId) : null; return (s?.findings || []).map(f => ({ id: f.id, kind: f.summary.kind, severity: f.summary.severity, headline: f.summary.headline, domain: f.subject.registrableDomain })); };
  async function exportPreview(msg) {
    const s = Number.isInteger(msg.tabId) ? tabState.get(msg.tabId) : null; const f = s?.findings?.find(x => x.id === str(msg.findingId, 16));
    if (!f) return { ok: false, error: 'That finding is no longer available. Reload the page and try again.' };
    const report = G.buildFalseAlarmReport({ finding: f.summary, subject: f.subject, includeAddress: msg.includeAddress === true, note: str(msg.note, 500),
      versions: { extension: chrome.runtime.getManifest().version, model: engine.modelVersion } });
    return { ok: true, report, json: JSON.stringify(report, null, 2) };
  }
  const isMyConsole = async url => G.isOwnConsole(url, (await store.get({ consoleUrl: 'http://127.0.0.1:3000' })).consoleUrl);
  const PAGE_TYPES = { TL_GUARD_PAGE: onPage, TL_GUARD_MOMENT: onMoment, TL_GUARD_LINK: onLink, TL_GUARD_CREDENTIAL: onCredential, TL_GUARD_FORMS: onForms, TL_GUARD_FRAME_CREDENTIAL: onFrameCredential, TL_GUARD_PEEK_CONFIRM: peekConfirm, TL_GUARD_MUTE_PAGE: mutePage };
  const PANEL_TYPES = {
    TL_GUARD_FINDINGS: async msg => ({ ok: true, findings: await findingList(msg.tabId) }), TL_GUARD_EXPORT_PREVIEW: exportPreview,
    TL_GUARD_GET_STATE: getState, TL_GUARD_MUTE: setMute, TL_GUARD_PEEK_PREVIEW: peekPreview, TL_GUARD_PEEK_CONFIRM: peekConfirm, TL_GUARD_PEEK_STATUS: peekStatus, TL_GUARD_PIN_BEGIN: pinBegin, TL_GUARD_PIN_CONFIRM: pinConfirm, TL_GUARD_PIN_REMOVE: pinRemove,
    TL_GUARD_SET_FEATURES: async msg => { const next = { ...(await rawFeatures()) }; for (const k of Object.keys(DEFAULT_FEATURES)) if (typeof msg.features?.[k] === 'boolean') next[k] = msg.features[k]; await store.set({ tlGuardFeatures: next }); return { ok: true, features: next }; }
  };
  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (!message || typeof message !== 'object' || typeof message.type !== 'string') return false;
    const pageHandler = PAGE_TYPES[message.type], panelHandler = PANEL_TYPES[message.type];
    if (pageHandler && fromPage(sender)) {
      // The person's own Console shows addresses and wording taken from scams. It is not assessed, warned on or paused.
      isMyConsole(sender.url).then(mine => mine ? (message.type === 'TL_GUARD_PAGE' ? { ok: true, features: { lens: false, credential: false, sites: false, oracle: false, moments: false }, muted: true, pinned: null, page: { severity: 0, surface: 'NONE' } } : { ok: false, ownConsole: true }) : pageHandler(message, sender)).then(respond).catch(() => respond({ ok: false }));
      return true;
    }
    if (panelHandler && fromPanel(sender)) { panelHandler(message, sender).then(respond).catch(() => respond({ ok: false })); return true; }
    return false;
  });

  // Tab state never outlives its tab or leaks into another.
  chrome.tabs?.onRemoved?.addListener(tabId => { tabState.delete(tabId); });
  chrome.tabs?.onUpdated?.addListener((tabId, change) => { if (change.status === 'loading' && change.url) tabState.delete(tabId); });

  // ── The guard's page scripts are registered only while protection is on ────────────────────────────────────────────
  let guardSync = Promise.resolve();
  function syncGuardScripts() {
    if (!chrome.scripting?.registerContentScripts) return guardSync;
    guardSync = guardSync.then(async () => {
      const { enabled } = await store.get({ enabled: true }); const wanted = enabled !== false; const matches = ['http://*/*', 'https://*/*'];
      // What the guard injects, and where. The Oracle's clipboard hook is the only script that runs in the page's own world (it has to, to see the page's clipboard calls).
      const DESIRED = [
        { id: 'tl-guard', matches, js: ['shared/guard_core.js', 'content/guard_dom.js', 'shared/oracle_lexicon.js', 'content/guard_ui.js', 'content/guard_lens.js', 'content/guard_credential.js', 'content/guard_moment.js', 'content/guard_intercept.js', 'content/guard_sites.js', 'content/oracle_scan.js'], runAt: 'document_idle', allFrames: false },
        { id: 'tl-guard-frames', matches, js: ['shared/guard_core.js', 'content/guard_dom.js', 'content/guard_frame.js'], runAt: 'document_idle', allFrames: true },
        { id: 'tl-oracle-main', matches, js: ['shared/oracle_command.js', 'content/oracle_clipboard_main.js'], runAt: 'document_start', allFrames: false, world: 'MAIN' }];
      const existing = await chrome.scripting.getRegisteredContentScripts();
      for (const want of DESIRED) {
        const have = existing.find(s => s.id === want.id);
        const same = have && JSON.stringify(have.js) === JSON.stringify(want.js) && (have.world || 'ISOLATED') === (want.world || 'ISOLATED') && Boolean(have.allFrames) === want.allFrames;
        if (have && (!wanted || !same)) await chrome.scripting.unregisterContentScripts({ ids: [want.id] });
        if (wanted && !same) await chrome.scripting.registerContentScripts([want]);
      }
    }).catch(() => {});
    return guardSync;
  }
  syncGuardScripts();
  chrome.runtime.onInstalled?.addListener(() => { syncGuardScripts(); });   // a changed script list is replaced, so an update never leaves stale scripts
  chrome.runtime.onStartup?.addListener(() => { syncGuardScripts(); });
  chrome.storage?.onChanged?.addListener((changes, area) => { if (area === 'local' && changes.enabled) syncGuardScripts(); });

  globalThis.__trustLayerGuardBackground = { syncGuardScripts, tabState, pendingPins, guardSeverity: tabId => tabState.get(tabId)?.severity || 0, localAssessment, registrableOf, recordFinding, features, isMyConsole,
    raiseSeverity: (tabId, severity) => { const s = stateOf(tabId); s.severity = Math.max(s.severity, severity); guardBadge(tabId); }, isMuted: async domain => (await mutes()).has(domain) };
})();
