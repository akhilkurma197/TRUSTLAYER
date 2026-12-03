/**
 * Scam Oracle, background side: journeys, decisions, Puppet Alarm context, and the entry points for page signals, clipboard classifications and field focus.
 *
 * Network: none. Every assessment is the existing local URL engine and the pure Oracle engine. Nothing here fetches, follows or visits anything.
 * State: a journey holds evidence ids with times and counts (no address, no page text, no values). Journeys live in memory per tab and are mirrored to
 * chrome.storage.session so a suspended service worker can resume; session storage is cleared when the browser closes, and evidence expires after 30 minutes anyway.
 * The Puppet Alarm context is a short list of {kind, time} entries, shared across tabs, expiring after 20 minutes, with no site, address or content.
 * Messages from pages are untrusted: every field is validated and bounded before use.
 */
(() => {
  if (typeof chrome === 'undefined' || !chrome.runtime?.onMessage || !globalThis.TrustLayerOracle || !globalThis.__trustLayerGuardBackground) return;
  const O = globalThis.TrustLayerOracle, Lex = globalThis.TrustLayerOracleLexicon, PB = globalThis.TrustLayerOraclePlaybooks, CMD = globalThis.TrustLayerOracleCommand, G = globalThis.TrustLayerGuard, engine = globalThis.TrustLayerUrlIntelligenceV2;
  const GB = globalThis.__trustLayerGuardBackground; const L = O.LEVEL; const D = globalThis.TrustLayerOracleDiscovery; const memory = () => globalThis.__trustLayerPatternMemory;
  const MAX_JOURNEYS = 12; const journeys = new Map();
  let puppet = { signals: [], shownKey: '', dismissedUntil: 0 };
  let hydrated = null, persistTimer = null;
  const str = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');
  const num = v => Math.max(0, Math.min(50, Number.isFinite(Number(v)) ? Math.floor(Number(v)) : 0));

  // ── State that survives a suspended service worker, and not a browser restart ────────────────────────────────────────────────────
  function hydrate() {
    if (hydrated) return hydrated;
    hydrated = (async () => {
      try {
        const d = (await chrome.storage.session.get({ tlOracle: null })).tlOracle; if (!d || d.v !== 1) return;
        for (const [k, j] of Object.entries(d.journeys || {})) { const id = Number(k); if (Number.isInteger(id) && j && typeof j === 'object' && j.evidence && !O.isExpired(j)) journeys.set(id, j); }
        if (d.puppet && Array.isArray(d.puppet.signals)) puppet = { signals: O.activePuppetSignals(d.puppet.signals), shownKey: str(d.puppet.shownKey, 80), dismissedUntil: Number(d.puppet.dismissedUntil) || 0 };
      } catch {}
    })();
    return hydrated;
  }
  function persist() {
    clearTimeout(persistTimer);
    persistTimer = setTimeout(() => { try { const out = {}; for (const [id, j] of journeys) out[id] = j; chrome.storage.session.set({ tlOracle: { v: 1, journeys: out, puppet } }).catch(() => {}); } catch {} }, 400);
  }
  async function journeyOf(tabId) {
    await hydrate(); let j = journeys.get(tabId);
    if (!j || O.isExpired(j)) { j = O.createJourney(); journeys.set(tabId, j); while (journeys.size > MAX_JOURNEYS) journeys.delete([...journeys.keys()][0]); }
    return j;
  }

  // ── Which navigations continue a journey ─────────────────────────────────────────────────────────────────────────────────────────
  // A scam unfolds across pages the person is led through (links, forms, redirects). Typing a new address or opening a bookmark starts afresh, so unrelated browsing
  // never inherits earlier evidence. A link opened in a new tab carries the source tab's journey.
  const FRESH = new Set(['typed', 'auto_bookmark', 'generated', 'start_page', 'keyword', 'keyword_generated']);
  chrome.webNavigation?.onCommitted?.addListener(details => {
    if (details.frameId !== 0) return;
    const redirect = (details.transitionQualifiers || []).some(q => /redirect/i.test(q));
    if (FRESH.has(details.transitionType) && !redirect) { journeys.delete(details.tabId); persist(); return; }
    const j = journeys.get(details.tabId); if (j && details.transitionType !== 'reload') { O.noteHop(j); persist(); }
  });
  chrome.webNavigation?.onCreatedNavigationTarget?.addListener(details => {
    const source = journeys.get(details.sourceTabId); if (!source || O.isExpired(source)) return;
    const copy = JSON.parse(JSON.stringify(source)); copy.id = Math.random().toString(36).slice(2, 10); copy.shown = {}; copy.dismissed = { ...source.dismissed };
    journeys.set(details.tabId, copy); persist();
  });
  chrome.tabs?.onRemoved?.addListener(tabId => { if (journeys.delete(tabId)) persist(); });

  // ── Two layers over the same evidence: named playbooks, and discovery of relationships that have no name ────────────────────────
  async function findingsOf(journey, { learn = false } = {}) {
    const known = O.evaluate(journey, PB.PLAYBOOKS, PB.EVIDENCE_LABELS); const found = D.assess(journey); if (!found) return known;
    // A named pattern that explains things at least as strongly speaks for itself; discovery is never forced into a name.
    if (known.some(f => f.level >= Math.max(found.level, L.SUSPICIOUS))) return known;
    if (found.level >= L.SUSPICIOUS && memory() && journey.tag) {
      const m = learn ? await memory().see(found, journey.tag) : await memory().recall(found, journey.tag); found.memory = m;
      if (m.otherSites > 0) found.inferences.push({ kind: 'INFERRED', text: `This combination was also found on ${m.otherSites} other site${m.otherSites === 1 ? '' : 's'} on this device (${m.status}).`, basis: 'Remembered locally. It does not change how serious this is.' });
      else if (m.similar) found.inferences.push({ kind: 'INFERRED', text: `It resembles a combination found on ${m.similar.sites} other sites.`, basis: 'Remembered locally.' });
      const label = m.next && D.nextLabel(m.next); if (label) found.predictions.unshift({ stage: 'remembered_next', kind: 'PREDICTED', phrase: 'Possible next step', text: `${label}.`, why: 'In similar sequences remembered from other sites, this came next. It has not been observed here.' });
      for (const r of m.rare || []) found.inferences.push({ kind: 'INFERRED', text: `Rare for your browsing: ${String(r.label).toLowerCase()}.`, basis: `Seen on ${r.seen} of ${r.pages} scanned pages.` });
    }
    return [...known, found].sort((a, b) => b.level - a.level);
  }

  // ── Cards ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  const CHIP = { [L.SUSPICIOUS]: 'Suspicious pattern', [L.HIGH_CONFIDENCE]: 'Likely scam sequence', [L.IMMEDIATE]: 'Dangerous action' };
  const ago = ms => { const m = Math.max(0, Math.round((Date.now() - ms) / 60000)); return m < 1 ? 'just now' : `${m} min ago`; };
  function cardFor(f) {
    const immediate = f.level === L.IMMEDIATE; const unfamiliar = f.playbookId === 'unfamiliar';
    const shown = f.evidence.filter(e => !['url.deception'].includes(e.id)).sort((a, b) => b.strength - a.strength).slice(0, 4).map(e => e.label);
    const next = f.predictions[0];
    // When the address warning is already part of this finding's evidence, one card says it: the separate address card is folded away.
    return { key: `oracle|${f.playbookId}`, supersedesPage: f.evidence.some(e => e.id === 'url.deception'), severity: f.level >= L.HIGH_CONFIDENCE ? 3 : 2, level: f.level, chip: unfamiliar && !immediate ? 'Unfamiliar pattern' : CHIP[f.level] || 'Pattern', dismissId: f.playbookId, peek: f.level >= L.HIGH_CONFIDENCE,
      title: immediate ? 'Stop: do not continue' : unfamiliar ? f.title : f.level >= L.HIGH_CONFIDENCE ? `Likely ${f.title}` : `Possible ${f.title}`, headline: immediate ? (f.danger[0] || 'A dangerous action is about to happen.') : unfamiliar ? `Why it is concerning: ${f.relationships.slice(0, 2).join('; ')}.` : '',
      oracle: { observed: f.observed.current || 'Pattern recognised', evidence: shown, next: next ? next.text : '', nextWhy: next ? next.why : '', action: f.action },
      limits: ['A pattern match from the page’s structure and wording, made on this device. It is not proof.'],
      details: [...f.evidence.map(e => ({ label: e.label, detail: `${e.type.toLowerCase()} · ${e.sources.join(', ')} · ${ago(e.firstAt)}`, status: 'OBSERVED' })),
        ...f.inferences.map(i => ({ label: 'Inference', detail: `${i.text} ${i.basis}`, status: 'INFERRED' })), ...f.predictions.map(p => ({ label: 'Possible next step', detail: p.text, status: 'PREDICTED' }))] };
  }
  function puppetCard(kinds) {
    const lines = { support_pressure: 'A tech-support style warning or refund claim was seen', remote_instruction: 'Instructions to install remote-access software were seen', session_code: 'A request to share a remote-access code was seen', remote_tool_visit: 'A remote-access tool’s own site was opened' };
    return { key: 'puppet', severity: 2, level: 2, chip: 'Check with yourself', title: 'Is someone guiding you right now?', dismissLabel: null, dismissId: null,
      headline: 'Are you currently speaking to someone who instructed you to open this banking website or share remote access?',
      limits: ['Trust Layer does not know who you are speaking to. This is a question, not an accusation, and it keeps nothing about the sites involved.'],
      details: kinds.map(k => ({ label: lines[k] || k, detail: 'earlier in this browser session', status: 'OBSERVED' })),
      actions: [{ id: 'puppet_yes', label: 'Yes, someone is guiding me', strong: true, closes: false }, { id: 'puppet_no', label: 'No, I am on my own', closes: true }] };
  }
  const puppetAdvice = () => ({ key: 'puppet', severity: 3, level: 3, chip: 'Stop', title: 'Stop and end the call', dismissLabel: 'I will stop', dismissId: null, headline: 'Do not log in or send money while someone is guiding you.',
    oracle: { observed: 'Remote access or a coaching call may be in progress', evidence: [], next: '', nextWhy: '', action: 'Hang up. Close any remote-access software and disconnect from the internet. Do not share codes. Call your bank using the number printed on your card, not one you were given.' },
    limits: ['Genuine banks and support staff never ask you to share a screen or a code while you log in.'], actions: [] });

  // ── The decision ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  async function decide(tabId, journey, pageUrl, { onBankingPage = false, bypassMute = false } = {}) {
    const registrable = (G.anatomyOf(engine, pageUrl) || {}).registrableDomain || null; const muted = registrable ? await GB.isMuted(registrable) : false;
    const findings = await findingsOf(journey, { learn: true }); const cards = [];
    for (const f of findings) {
      if (f.level >= L.SUSPICIOUS) GB.raiseSeverity(tabId, f.level >= L.IMMEDIATE ? 3 : f.level >= L.HIGH_CONFIDENCE ? 2 : 1);
      // The site mute quietens ordinary (suspicious) notices only, never a high-confidence or immediate one.
      if (muted && f.level === L.SUSPICIOUS && !bypassMute) continue;
      if (!O.shouldShowInPage(journey, f)) continue;
      O.markShown(journey, f); cards.push(cardFor(f));
      GB.recordFinding(tabId, `oracle|${f.playbookId}|${f.level}`, G.findingSummary('SCAM_ORACLE', { severity: f.level >= L.HIGH_CONFIDENCE ? 3 : 2, headline: `${f.inferences[0].text} Observed stage: ${f.observed.current || 'n/a'}.`, reasons: [f.playbookId, ...f.evidence.map(e => e.id).slice(0, 6)],
        evidence: f.evidence.slice(0, 8).map(e => ({ label: e.label, detail: e.type.toLowerCase(), status: 'OBSERVED' })) }), pageUrl);
    }
    if (findings.some(f => f.playbookId === 'tech-support' && f.level >= L.SUSPICIOUS)) puppet.signals = O.addPuppetSignal(puppet.signals, 'support_pressure');
    const p = O.evaluatePuppet(puppet.signals, { onBankingPage });
    if (p.fire) {
      const key = `${p.kinds.slice().sort().join(',')}|${p.expiresAt}`;
      if (Date.now() >= puppet.dismissedUntil && puppet.shownKey !== key) { puppet.shownKey = key; cards.push(puppetCard(p.kinds)); GB.recordFinding(tabId, 'puppet|' + key, G.findingSummary('PUPPET_ALARM', { severity: 2, headline: 'A banking site was opened after tech-support or remote-access signals.', reasons: p.kinds }), pageUrl); }
    }
    persist(); return cards;
  }
  const isBank = (registrable, forms) => Lex.orgKindOfDomain(registrable) === 'BANK' || (/bank|financ/i.test(String(engine.BrandRegistry.findBrandByDomain(registrable)?.industry || '')) && forms.password > 0);

  // ── Messages from the page ────────────────────────────────────────────────────────────────────────────────────────────────────────
  const fromPage = s => Boolean(s.tab && s.id === chrome.runtime.id && /^https?:\/\//i.test(s.url || '') && s.frameId === 0);
  const fromPanel = s => s.id === chrome.runtime.id && String(s.url || '').startsWith(chrome.runtime.getURL(''));
  const featureOn = async () => (await GB.features()).oracle !== false;

  async function onSignals(msg, sender) {
    if (!(await featureOn())) return { ok: false, disabled: true };
    const tabId = sender.tab.id, pageUrl = str(msg.pageUrl, 4096), a = G.anatomyOf(engine, pageUrl); if (!a.ok) return { ok: false };
    const known = id => Lex.CONCEPTS.includes(id) || Lex.COMPOSITE_IDS.includes(id);
    const concepts = (Array.isArray(msg.concepts) ? msg.concepts : []).slice(0, 40).filter(c => c && typeof c.id === 'string' && known(c.id)).map(c => ({ id: c.id, count: Math.min(5, Math.max(1, Number(c.count) || 1)) }));
    const f = msg.forms && typeof msg.forms === 'object' ? msg.forms : {}; const forms = { payment: num(f.payment), otp: num(f.otp), password: num(f.password), identity: num(f.identity), personal: num(f.personal), crossSite: false, insecure: false };
    for (const origin of (Array.isArray(msg.actionOrigins) ? msg.actionOrigins : []).slice(0, 4)) { const d = G.anatomyOf(engine, str(origin, 300)); if (!d.ok) continue; if (d.registrableDomain !== a.registrableDomain) forms.crossSite = true; if (!d.https && !d.local) forms.insecure = true; }
    const orgClaims = (Array.isArray(msg.orgClaims) ? msg.orgClaims : []).slice(0, 4).filter(id => typeof id === 'string' && Lex.orgById(id));
    const assessment = GB.localAssessment(pageUrl);
    const sig = { concepts, forms, orgClaims, registrable: a.registrableDomain, urlCategory: assessment?.riskCategory, knownCaptcha: msg.knownCaptcha === true, remoteProvider: Lex.isRemoteAccessDomain(a.registrableDomain) };
    const j = await journeyOf(tabId);
    const items = O.normaliseSignals(sig, Lex); const see = (id, type, source, strength = 0.85) => items.push({ id, type, source, strength });
    // General observations for discovery: where things go and come from, judged with the existing domain intelligence.
    const unknownSite = origin => { const d = G.anatomyOf(engine, str(origin, 300)); if (!d.ok || d.registrableDomain === a.registrableDomain) return false; return !(engine.BrandRegistry.classifyProvider(d.hostname)?.isKnownProvider || engine.BrandRegistry.findBrandByDomain(d.registrableDomain)); };
    if ((Array.isArray(msg.actionOrigins) ? msg.actionOrigins : []).slice(0, 4).some(unknownSite)) see('form.unknown_destination', 'FORM', 'page-structure');
    const offers = msg.downloads && typeof msg.downloads === 'object' ? msg.downloads : {};
    if (num(offers.count) > 0) { see('offer.program_download', 'LINK', 'page-structure'); if ((Array.isArray(offers.origins) ? offers.origins : []).slice(0, 4).some(unknownSite)) see('offer.cross_site_program', 'LINK', 'page-structure'); }
    if (msg.lateField === true) see('form.late_sensitive_field', 'FORM', 'page-structure', 0.5);
    if (!a.https && !a.local) see('address.insecure', 'URL', 'address');
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(a.hostname || '') && !a.local) see('address.raw_ip', 'URL', 'address');
    if (memory()) {
      const tag = await memory().siteTag(a.registrableDomain || a.hostname);
      if (j.tag && j.tag !== tag && j.hops > 0 && D.atomsOf(j).some(x => x.role === 'PRESSURE' && x.hop < j.hops)) see('nav.moved_after_pressure', 'REDIRECT', 'navigation', 0.75);
      j.tag = tag;
    }
    O.addEvidence(j, items); memory()?.page(items.map(i => D.ATOMS[i.id]).filter(Boolean).map(x => `${x.role}:${x.kind}`)).catch(() => {});
    const ids = concepts.map(c => c.id);
    // A remote-access vendor's own "download our client" or "enter your session code" wording is not somebody instructing this person: on its own site only the visit counts.
    if (sig.remoteProvider) puppet.signals = O.addPuppetSignal(puppet.signals, 'remote_tool_visit');
    else {
      if (ids.includes('remote.install_instruction')) puppet.signals = O.addPuppetSignal(puppet.signals, 'remote_instruction');
      if (ids.includes('remote.session_code')) puppet.signals = O.addPuppetSignal(puppet.signals, 'session_code');
    }
    return { ok: true, cards: await decide(tabId, j, pageUrl, { onBankingPage: isBank(a.registrableDomain, forms) }) };
  }

  const CATEGORIES = new Set(['powershell', 'cmd', 'script', 'encoded', 'download_execute', 'remote_access', 'stealth']);
  async function onClipboard(msg, sender) {
    if (!(await featureOn())) return { ok: false, disabled: true };
    // Only category names arrive. The text was classified and discarded in the page's own world; nothing here could hold it.
    const categories = (Array.isArray(msg.categories) ? msg.categories : []).filter(c => CATEGORIES.has(c)).slice(0, 6);
    const ids = CMD.evidenceIds({ categories }); const items = ids.map(id => ({ id, type: 'CLIPBOARD', source: 'clipboard-hook', strength: 0.9 }));
    if (msg.programmatic === true) items.push({ id: 'clipboard.programmatic_write', type: 'CLIPBOARD', source: 'clipboard-hook', strength: 0.6 });
    if (!items.length) return { ok: true, cards: [] };
    const j = await journeyOf(sender.tab.id); O.addEvidence(j, items);
    return { ok: true, cards: await decide(sender.tab.id, j, sender.tab.url || sender.url) };
  }
  async function onDismiss(msg, sender) {
    const j = await journeyOf(sender.tab.id); const id = str(msg.id, 40); if (isFindingId(id)) { O.dismiss(j, id, Number(msg.level) || L.SUSPICIOUS); persist(); }
    return { ok: true };
  }
  const isFindingId = id => id === 'unfamiliar' || PB.PLAYBOOKS.some(p => p.id === id);
  async function onAction(msg, sender) {
    const id = str(msg.id, 30);
    if (id === 'puppet_yes') return { ok: true, replace: puppetAdvice() };
    if (id === 'puppet_no') { const p = O.evaluatePuppet(puppet.signals, { onBankingPage: true }); puppet.dismissedUntil = p.expiresAt || Date.now() + O.PUPPET_TTL_MS; persist(); return { ok: true }; }
    return { ok: false };
  }

  // Credential Guard and Link Lens feed the Oracle; they are not repeated by it.
  globalThis.__trustLayerOracle = {
    // The strongest pattern on this tab, for a warning raised at the moment of typing or downloading.
    async worst(tabId) {
      if (!(await featureOn())) return null; await hydrate(); const j = journeys.get(tabId); if (!j || O.isExpired(j)) return null;
      const top = (await findingsOf(j)).filter(f => f.level >= L.SUSPICIOUS)[0];
      return top ? { level: top.level, title: top.playbookId === 'unfamiliar' ? 'suspicious pattern that has no name yet' : top.title } : null;
    },
    async onFieldFocus(tab, fieldKind, pageUrl) {
      if (!tab || !(await featureOn())) return; const event = fieldKind === 'PAYMENT' ? 'payment_focus' : fieldKind === 'OTP' ? 'otp_focus' : null; if (!event) return;
      const j = await journeyOf(tab.id); O.addEvidence(j, O.normaliseSignals({ events: [event] }, Lex));
      const cards = (await decide(tab.id, j, pageUrl)).filter(c => c.key.startsWith('oracle|'));
      if (cards.length) chrome.tabs.sendMessage(tab.id, { type: 'TL_ORACLE_SHOW', cards }, { frameId: 0 }).catch(() => {});
    },
    async onLinkMismatch(tab) { if (!tab || !(await featureOn())) return; const j = await journeyOf(tab.id); O.addEvidence(j, O.normaliseSignals({ linkMismatch: true }, Lex)); persist(); }
  };

  // ── The side panel ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  async function stateOf(msg) {
    await hydrate(); const j = Number.isInteger(msg.tabId) ? journeys.get(msg.tabId) : null;
    const findings = j && !O.isExpired(j) ? await findingsOf(j) : [];
    const p = O.evaluatePuppet(puppet.signals, { onBankingPage: false });
    return { ok: true, version: PB.VERSION, findings, puppet: { kinds: p.kinds, expiresAt: p.expiresAt, dismissed: Date.now() < puppet.dismissedUntil }, evidenceCount: j ? Object.keys(j.evidence).length : 0, patternMemory: memory() ? await memory().summary() : null,
      coverage: { clipboard: 'Watches this page’s own clipboard writes (writeText, copy and cut commands, text set on a copy event) and your copy of ordinary page text, in the top frame. Not covered: clipboard reads, copies from inputs, blob writes, other frames.', wording: 'Visible page wording, form field kinds and form destinations. Not covered: text drawn in images, other frames.' } };
  }
  const PANEL = {
    TL_ORACLE_STATE: stateOf,
    TL_ORACLE_CLEAR: async msg => { await hydrate(); if (Number.isInteger(msg.tabId)) journeys.delete(msg.tabId); puppet = { signals: [], shownKey: '', dismissedUntil: 0 }; persist(); return { ok: true }; },
    TL_ORACLE_FORGET_PATTERNS: async () => { await memory()?.clear(); return { ok: true }; },
    TL_ORACLE_PANEL_DISMISS: async msg => { const j = Number.isInteger(msg.tabId) ? journeys.get(msg.tabId) : null; if (j && isFindingId(str(msg.id, 40))) { O.dismiss(j, str(msg.id, 40), L.IMMEDIATE); persist(); } return { ok: true }; }
  };
  const PAGE = { TL_ORACLE_SIGNALS: onSignals, TL_ORACLE_CLIPBOARD: onClipboard, TL_ORACLE_DISMISS: onDismiss, TL_ORACLE_ACTION: onAction };
  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (!message || typeof message !== 'object' || typeof message.type !== 'string') return false;
    const page = PAGE[message.type], panel = PANEL[message.type];
    if (page && fromPage(sender)) { Promise.resolve(GB.isMyConsole?.(sender.url)).then(mine => (mine ? { ok: false, ownConsole: true } : page(message, sender))).then(respond).catch(() => respond({ ok: false })); return true; }
    if (panel && fromPanel(sender)) { panel(message, sender).then(respond).catch(() => respond({ ok: false })); return true; }
    return false;
  });
  globalThis.__trustLayerOracleBackground = { journeys, hydrate, evaluate: () => PB.PLAYBOOKS.length };
})();
