/**
 * Scam Oracle page scanner (content script, top frame). Collects structured, minimal evidence and hands it to the service worker; it decides nothing.
 *
 *   What leaves this file: concept ids with counts, counts of field KINDS, origins of form destinations, a few organisation names the page claims to be,
 *   and category names of clipboard commands. Never page text, never a field value, never a full address.
 *   What it never reads: the contents of inputs, textareas, selects, editable regions, scripts or styles (the text walker skips them), clipboard text
 *   (classified in the page's own world and discarded there), cookies or storage.
 *   Page wording is untrusted input and is only ever matched against fixed patterns.
 *
 * Work is bounded: one scan after load, then at most five debounced re-scans while the page changes, each limited in size, and a clean shutdown.
 */
(() => {
  const TL = globalThis.TLGuard, Lex = globalThis.TrustLayerOracleLexicon, Dom = globalThis.TLGuardDom;
  if (!TL || !Lex || !Dom || globalThis.__tlOracleLoaded) return; globalThis.__tlOracleLoaded = true;
  const MAX_SCANS = 6, MIN_GAP_MS = 1500, WATCH_MS = 120_000, MAX_CHARS = 24000, MAX_NODES = 4000;
  const SKIP = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'INPUT', 'TEXTAREA', 'SELECT', 'OPTION', 'IFRAME', 'SVG', 'CANVAS', 'CODE-EDITOR']);
  let scans = 0, lastScan = 0, timer = null, observer = null, watchTimer = null, lastSignature = '';

  /** Visible wording only. Inputs, textareas, editable regions and hidden elements are never entered, so nothing a person typed can be read. */
  function pageWording() {
    const out = []; let chars = 0, nodes = 0; const root = document.body; if (!root) return '';
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, { acceptNode: n => {
      const p = n.parentElement; if (!p || SKIP.has(p.tagName) || p.isContentEditable || p.closest('#tl-guard-host')) return NodeFilter.FILTER_REJECT;
      return n.nodeValue && n.nodeValue.trim().length > 1 ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT; } });
    for (let n = walker.nextNode(); n && chars < MAX_CHARS && nodes < MAX_NODES; n = walker.nextNode(), nodes++) {
      const p = n.parentElement; if (p.checkVisibility && !p.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) continue;
      const t = n.nodeValue.trim(); out.push(t); chars += t.length;
    }
    return [document.title, ...out].join(' . ');
  }
  const labelOf = input => { try { return (input.labels && input.labels[0]?.textContent || input.getAttribute('aria-label') || '').slice(0, 80); } catch { return ''; } };
  /** Counts of field kinds and where forms with sensitive fields send, from attributes only. */
  function formStructure() {
    const counts = { payment: 0, otp: 0, password: 0, identity: 0, personal: 0 }; const origins = new Set();
    const consider = (input, form) => {
      const type = (input.getAttribute('type') || input.type || '').toLowerCase(); if (['hidden', 'submit', 'button', 'reset', 'image', 'checkbox', 'radio'].includes(type)) return;
      const bucket = Lex.fieldBucket({ type, name: input.getAttribute('name') || '', id: input.id || '', autocomplete: input.getAttribute('autocomplete') || '', placeholder: input.getAttribute('placeholder') || '', label: labelOf(input) });
      if (!bucket) return; counts[bucket]++;
      if (['payment', 'otp', 'password', 'identity'].includes(bucket)) { const meta = Dom.formMeta(form); if (meta?.actionUrl) { try { origins.add(new URL(meta.actionUrl).origin); } catch {} } else origins.add(location.origin); }
    };
    let seen = 0;
    for (const input of document.querySelectorAll('input,textarea,select')) { if (seen++ > 300) break; consider(input, input.form || input.closest('form')); }
    return { counts, origins: [...origins].slice(0, 4) };
  }
  const PROGRAM = /\.(exe|msi|msix|appx|scr|bat|cmd|ps1|vbs|jse|wsf|hta|jar|apk|dmg|pkg|deb|rpm|iso|img|lnk|reg)$/i;
  /** Programs a page offers: how many, and the origins they come from. Never a full address. */
  function programOffers() {
    let count = 0, seen = 0; const origins = new Set();
    for (const a of document.querySelectorAll('a[href]')) { if (seen++ > 600) break; try { const u = new URL(a.getAttribute('href'), location.href); if (/^https?:$/.test(u.protocol) && PROGRAM.test(u.pathname)) { count++; origins.add(u.origin); } } catch {} }
    return { count: Math.min(count, 20), origins: [...origins].slice(0, 4) };
  }
  let firstSensitive = null;
  const knownCaptcha = () => [...document.querySelectorAll('iframe[src]')].slice(0, 20).some(f => Lex.KNOWN_CAPTCHA_HOSTS.some(h => (f.getAttribute('src') || '').includes(h)));

  async function scan(reason) {
    lastScan = Date.now(); scans++;
    const wording = pageWording(); const { concepts } = Lex.scanText(wording); const forms = formStructure(); const claims = TL.claims();
    const payload = { type: 'TL_ORACLE_SIGNALS', pageUrl: location.href, concepts, forms: forms.counts, actionOrigins: forms.origins, orgClaims: Lex.organisationsClaimed(claims), knownCaptcha: knownCaptcha(), downloads: programOffers(), lateField: false, reason };
    const sensitive = forms.counts.password + forms.counts.otp + forms.counts.payment + forms.counts.identity;
    if (firstSensitive === null) firstSensitive = sensitive; else payload.lateField = firstSensitive === 0 && sensitive > 0;
    // Nothing new since the last report is not sent again.
    const signature = JSON.stringify([concepts.map(c => c.id).sort(), forms.counts, forms.origins, payload.orgClaims, payload.knownCaptcha, payload.downloads, payload.lateField]);
    if (signature === lastSignature) return; lastSignature = signature;
    const res = await TL.send(payload); if (res?.ok) for (const card of res.cards || []) present(card);
  }

  // ── Showing a card the service worker decided to raise ───────────────────────────────────────────────────────────────────
  const clip = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');
  function present(card) {
    if (!card || typeof card !== 'object') return;
    const key = clip(card.key, 80); if (!key) return;
    const level = Number.isInteger(card.level) ? card.level : 2;
    // The same finding is shown once. A finding that has climbed to a higher level replaces its older, milder card.
    if (TL.ui.hasBar(key)) { if (level <= TL.ui.barLevel(key)) return; TL.ui.removeBar(key); }
    const strong = card.severity >= 3;
    const actions = [];
    if (card.peek) actions.push({ label: 'Peek safely…', strong: false, run: async () => { const ok = await TL.ui.confirmPeek(location.href); if (ok) TL.send({ type: 'TL_GUARD_PEEK_CONFIRM', url: location.href, source: 'scam-oracle' }); } });
    for (const a of (Array.isArray(card.actions) ? card.actions : []).slice(0, 3)) { const id = clip(a.id, 30); actions.push({ label: clip(a.label, 60), strong: a.strong === true, run: () => { TL.send({ type: 'TL_ORACLE_ACTION', id, cardKey: key }).then(r => { if (r?.replace) { TL.ui.removeBar(key); present(r.replace); } else if (a.closes !== false) TL.ui.removeBar(key); }); } }); }
    TL.ui.showBar({ key, level, supersedes: card.supersedesPage === true ? ['page'] : [], severity: strong ? 3 : 2, chip: clip(card.chip, 40), title: clip(card.title, 120), headline: clip(card.headline, 500), limits: (Array.isArray(card.limits) ? card.limits : []).slice(0, 2).map(l => clip(l, 220)),
      evidence: (Array.isArray(card.details) ? card.details : []).slice(0, 12).map(e => ({ label: clip(e?.label, 70), detail: clip(e?.detail, 160), status: clip(e?.status, 14) })),
      oracle: card.oracle ? { observed: clip(card.oracle.observed, 120), evidence: (Array.isArray(card.oracle.evidence) ? card.oracle.evidence : []).slice(0, 4).map(l => clip(l, 100)), next: clip(card.oracle.next, 160), nextWhy: clip(card.oracle.nextWhy, 220), action: clip(card.oracle.action, 320) } : null,
      actions, dismissLabel: card.dismissLabel === null ? null : clip(card.dismissLabel, 30) || undefined,
      onClose: () => { if (card.dismissId) TL.send({ type: 'TL_ORACLE_DISMISS', id: clip(card.dismissId, 40), level: Number.isInteger(card.level) ? card.level : 2 }); } });
  }
  // The service worker raises a card when something happens that is not a page scan (a field focus, a clipboard write, opening a bank).
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (msg?.type !== 'TL_ORACLE_SHOW' || sender.id !== chrome.runtime.id || !Array.isArray(msg.cards)) return false;
    for (const card of msg.cards.slice(0, 2)) present(card); return false;
  });

  // ── Clipboard coverage: only the page's OWN clipboard writes, classified in the page's world, arrive here as category names ───
  const ALLOWED = new Set(['powershell', 'cmd', 'script', 'encoded', 'download_execute', 'remote_access', 'stealth']);
  let clipSent = 0, clipAt = 0;
  document.addEventListener('tl-oracle-clipboard', event => {
    let d; try { d = JSON.parse(String(event.detail).slice(0, 400)); } catch { return; }
    if (!d || d.v !== 1 || !Array.isArray(d.c) || typeof d.p !== 'boolean') return;
    const categories = [...new Set(d.c.filter(c => ALLOWED.has(c)))].slice(0, 6);
    const now = Date.now(); if (now - clipAt < 800 || clipSent >= 20) return; clipAt = now; clipSent++;      // a page cannot flood the extension
    TL.send({ type: 'TL_ORACLE_CLIPBOARD', categories, programmatic: d.p, high: d.h === true }).then(res => { if (res?.ok) for (const card of res.cards || []) present(card); });
  }, { signal: TL.signal });

  // ── When to scan ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
  const schedule = reason => { if (scans >= MAX_SCANS) return; clearTimeout(timer); timer = setTimeout(() => { if (Date.now() - lastScan < MIN_GAP_MS) return schedule(reason); scan(reason).catch(() => {}); }, 1200); };
  function watch() {
    observer?.disconnect(); if (!document.body) return;
    observer = new MutationObserver(records => { if (records.some(r => [...r.addedNodes].some(n => n.nodeType === 1 && n.id !== 'tl-guard-host'))) schedule('changed'); });
    observer.observe(document.body, { childList: true, subtree: true });
    clearTimeout(watchTimer); watchTimer = setTimeout(() => observer?.disconnect(), WATCH_MS);
  }
  function start() { scans = 0; lastSignature = ''; firstSensitive = null; scan('load').catch(() => {}); watch(); }
  if (document.readyState === 'complete') setTimeout(start, 300); else window.addEventListener('load', () => setTimeout(start, 300), { once: true, signal: TL.signal });
  TL.onNavigate.push(() => { TL.ui.clearBars(); setTimeout(start, 400); });
  TL.disposers.push(() => { observer?.disconnect(); clearTimeout(timer); clearTimeout(watchTimer); });
})();
