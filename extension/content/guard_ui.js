/**
 * Guard page UI and shared helpers (content script, isolated world).
 *
 * Everything here reads page STRUCTURE and WORDING only. No code in the guard reads a field's value, listens to typing or
 * submission, or sends anything but addresses, wording and form configuration. All text reaches the page through textContent.
 */
(() => {
  if (globalThis.TLGuard) return;
  const G = globalThis.TrustLayerGuard;
  if (!G || typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) return;
  const lifecycle = new AbortController();
  const TLGuard = { signal: lifecycle.signal, ready: null, page: null, disposers: [] };
  const send = message => new Promise(resolve => { try { chrome.runtime.sendMessage(message, response => resolve(chrome.runtime.lastError ? null : response)); } catch { resolve(null); } });
  TLGuard.send = send;

  // ── One shadow host for every surface, so page styles cannot reach it ───────────────────────────────────────────────
  let host = null, root = null;
  const CSS = `:host{all:initial}*{box-sizing:border-box;font:13px/1.45 system-ui,Segoe UI,sans-serif}
  .lens{position:fixed;z-index:2147483646;max-width:360px;background:#0b1410;color:#e6f4ea;border:1px solid #2f5d44;border-radius:10px;padding:10px 12px;box-shadow:0 8px 28px rgba(0,0,0,.45)}
  .lens h4{margin:0 0 6px;font-size:12px;letter-spacing:.04em;text-transform:uppercase;color:#86efac}.lens .row{margin:3px 0}.lens .k{color:#9db1a3}
  .dest b{color:#fff;background:#14532d;padding:0 3px;border-radius:3px}.dest i{font-style:normal;color:#fca5a5;text-decoration:line-through dotted}
  .sev-0{border-color:#2f5d44}.sev-1{border-color:#d97706}.sev-2{border-color:#ea580c}.sev-3{border-color:#dc2626}
  .sev-1 h4{color:#fbbf24}.sev-2 h4{color:#fb923c}.sev-3 h4{color:#f87171}
  .foot{margin-top:6px;font-size:11px;color:#8aa597}.btn{cursor:pointer;border:1px solid #3f7f5d;background:#12301f;color:#e6f4ea;border-radius:7px;padding:4px 9px;margin:6px 6px 0 0}
  .btn.strong{background:#7f1d1d;border-color:#dc2626}.btn:focus-visible{outline:2px solid #86efac}
  .stack{position:fixed;top:14px;right:14px;z-index:2147483647;width:min(440px,calc(100vw - 28px));max-height:calc(100vh - 28px);overflow-y:auto;display:flex;flex-direction:column;gap:10px;pointer-events:none;scrollbar-width:thin}
  .bar{pointer-events:auto;position:relative;color:#fde8e8;border-radius:16px;overflow:hidden;background:linear-gradient(155deg,#2b1016 0%,#150a0e 72%);border:1px solid rgba(248,113,113,.4);box-shadow:0 18px 44px rgba(0,0,0,.5),0 0 30px rgba(220,38,38,.16);animation:tl-in .16s ease-out}
  .bar::before{content:"";position:absolute;left:0;top:0;bottom:0;width:5px;background:#dc2626}
  .bar.s2{background:linear-gradient(155deg,#2a160c 0%,#150d09 72%);border-color:rgba(251,146,60,.4);box-shadow:0 18px 44px rgba(0,0,0,.5),0 0 30px rgba(234,88,12,.14)}.bar.s2::before{background:#ea580c}
  .bar.s1{background:linear-gradient(155deg,#2a2009 0%,#151108 72%);border-color:rgba(251,191,36,.38);box-shadow:0 18px 44px rgba(0,0,0,.45)}.bar.s1::before{background:#d97706}
  .bar.folded{display:none}
  .stack.at-top{right:auto;left:50%;transform:translateX(-50%);top:10px;width:min(680px,calc(100vw - 24px));max-height:min(72vh,calc(100vh - 20px))}
  .stack.at-top.low{top:auto;bottom:10px}
  .stack.at-top .o-why{display:none}.stack.at-top .more{align-self:center}.also{margin:6px 16px 0 19px;font-size:11.5px;color:#e8bcbc}
  .modal .box ul{margin:8px 0;padding-left:18px}.modal .box h3{margin:0 0 8px;font-size:15px}.modal .box details{margin:8px 0}
  .bar-head{display:flex;align-items:center;gap:10px;padding:13px 12px 2px 19px}.bar-head svg{flex:none;width:22px;height:22px}
  .chip{flex:none;font-size:10px;font-weight:700;letter-spacing:.09em;text-transform:uppercase;border-radius:999px;padding:2px 9px;background:rgba(220,38,38,.24);color:#fecaca;border:1px solid rgba(248,113,113,.45)}
  .s2 .chip{background:rgba(234,88,12,.24);color:#fed7aa;border-color:rgba(251,146,60,.45)}.s1 .chip{background:rgba(217,119,6,.24);color:#fde68a;border-color:rgba(251,191,36,.45)}
  .ttl{flex:1;font-size:14px;font-weight:700;line-height:1.3;color:#fff}.x{flex:none;width:28px;height:28px;border:0;border-radius:8px;background:transparent;color:#fca5a5;font-size:18px;line-height:1;cursor:pointer}.x:hover{background:rgba(255,255,255,.08)}.x:focus-visible{outline:2px solid #fca5a5}
  .bar-body{padding:4px 16px 4px 19px;font-size:13px;line-height:1.5;color:#f8dede;display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden}.bar-body.open{display:block;-webkit-line-clamp:unset}
  .why{margin:2px 16px 2px 19px;font-size:12px;color:#f3caca}.why summary{cursor:pointer;color:#fecaca;font-weight:600;padding:4px 0}.why ul{margin:4px 0 2px;padding-left:18px}.why li{margin:2px 0}.why .tag{margin-left:6px;opacity:.7;font-size:10px;letter-spacing:.04em}
  .bar .foot{margin:2px 16px 0 19px;font-size:11px;color:#d9aaaa}
  .acts{display:flex;gap:8px;flex-wrap:wrap;padding:8px 14px 14px 19px}.acts .btn{margin:0;border-color:rgba(255,255,255,.22);background:rgba(255,255,255,.07);color:#fde8e8}.acts .btn:hover{background:rgba(255,255,255,.14)}
  .acts .btn.strong{background:#dc2626;border-color:#ef4444;color:#fff}.s2 .acts .btn.strong{background:#ea580c;border-color:#fb923c}
  .more{pointer-events:auto;align-self:flex-end;border:1px solid rgba(255,255,255,.2);background:rgba(20,10,13,.92);color:#fecaca;border-radius:999px;padding:4px 12px;font-size:12px;cursor:pointer}
  .o-sec{margin:6px 16px 2px 19px;font-size:12.5px;line-height:1.45;color:#f6dada}.o-sec b{color:#fff}.o-tag{display:inline-block;margin-right:6px;font-size:10px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;border-radius:6px;padding:1px 6px}
  .o-obs .o-tag{background:rgba(74,222,128,.16);color:#bbf7d0;border:1px solid rgba(74,222,128,.4)}.o-next{border-left:2px dashed rgba(253,224,71,.55);padding-left:10px;margin-left:19px}.o-next .o-tag{background:rgba(253,224,71,.12);color:#fde68a;border:1px solid rgba(253,224,71,.4)}.o-next .o-why{display:block;margin-top:2px;color:#e8c7a0;font-size:12px}
  .o-act .o-tag{background:rgba(255,255,255,.1);color:#fff;border:1px solid rgba(255,255,255,.3)}.o-ev{margin:2px 0 0;padding-left:18px}.o-ev li{margin:1px 0}.o-brand{font-size:10px;letter-spacing:.14em;text-transform:uppercase;color:#fca5a5;padding:12px 16px 0 19px;font-weight:700}
  @keyframes tl-in{from{opacity:0;transform:translateY(-6px)}to{opacity:1;transform:none}}@media (prefers-reduced-motion:reduce){.bar{animation:none}}
  .modal{position:fixed;inset:0;z-index:2147483647;display:flex;align-items:center;justify-content:center;background:rgba(0,0,0,.55)}
  .modal .box{max-width:520px;background:#0b1410;color:#e6f4ea;border:1px solid #2f5d44;border-radius:12px;padding:16px}.modal code{word-break:break-all;display:block;background:#07100b;padding:8px;border-radius:6px;margin:8px 0}`;
  function surface() {
    if (root) return root;
    host = document.createElement('div'); host.id = 'tl-guard-host'; host.setAttribute('data-trust-layer', 'guard');
    host.style.cssText = 'all:initial;position:fixed;inset:0;width:0;height:0;z-index:2147483647;pointer-events:none';
    root = host.attachShadow({ mode: 'open' });
    const style = document.createElement('style'); style.textContent = CSS; root.append(style);
    (document.body || document.documentElement).append(host);
    return root;
  }
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const interactive = node => { node.style.pointerEvents = 'auto'; return node; };
  // A button only acts on a real person's click: page script cannot press it with a synthetic event.
  const button = (label, onClick, cls = '') => { const b = el('button', `btn ${cls}`.trim(), label); b.type = 'button'; b.addEventListener('click', e => { if (e.isTrusted) onClick(e); }); return b; };
  TLGuard.ui = { surface, el, interactive, button };

  // ── Lens card ───────────────────────────────────────────────────────────────────────────────────────────────────────
  let lensNode = null;
  TLGuard.ui.showLens = (anchor, model) => {
    TLGuard.ui.hideLens();
    const r = surface(); lensNode = interactive(el('div', `lens sev-${model.severity}`)); lensNode.setAttribute('role', 'tooltip');
    lensNode.append(el('h4', null, model.title));
    for (const row of model.rows) { const d = el('div', 'row'); if (row.node) d.append(el('span', 'k', `${row.label}: `), row.node); else d.append(el('span', 'k', `${row.label}: `), document.createTextNode(row.detail)); lensNode.append(d); }
    if (model.footer) lensNode.append(el('div', 'foot', model.footer));
    if (model.actions) for (const a of model.actions) lensNode.append(button(a.label, a.run));
    r.append(lensNode);
    const rect = anchor.getBoundingClientRect(), box = lensNode.getBoundingClientRect();
    const top = rect.bottom + 8 + box.height > innerHeight ? Math.max(8, rect.top - box.height - 8) : rect.bottom + 8;
    lensNode.style.top = `${Math.round(top)}px`; lensNode.style.left = `${Math.round(Math.min(Math.max(8, rect.left), Math.max(8, innerWidth - box.width - 8)))}px`;
    lensNode.addEventListener('pointerleave', () => TLGuard.ui.hideLens());
    document.addEventListener('keydown', onEscape, true);
  };
  const onEscape = e => { if (e.key === 'Escape') TLGuard.ui.hideLens(); };
  TLGuard.ui.hideLens = () => { lensNode?.remove(); lensNode = null; document.removeEventListener('keydown', onEscape, true); };
  TLGuard.ui.lensIsPointerOver = () => Boolean(lensNode?.matches(':hover'));

  // ── Warning cards ───────────────────────────────────────────────────────────────────────────────────────────────────────────
  // One compact stack in the corner, never a full-width banner. Findings with the same cause are one card (a key identifies a cause),
  // a card can say it supersedes another, the strongest come first, at most three show at once and the rest fold behind one button,
  // and the stack never grows past the window (it scrolls). Evidence sits behind "Why am I seeing this?"; the privacy statement and the
  // actions are always visible.
  const bars = new Map(), suppressed = new Set(); let stack = null, more = null, expanded = false;
  const SEV = { 3: ['Critical', 'Critical warning'], 2: ['Warning', 'Warning'], 1: ['Note', 'Note'] };
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const shield = severity => { const svg = document.createElementNS(SVG_NS, 'svg'); svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS(SVG_NS, 'path'); path.setAttribute('d', 'M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.7 8-6 8-11V5l-8-3Zm0 6.2 1 .9v4.3h-2V9.1l1-.9Zm0 9.3a1.2 1.2 0 1 1 0-2.4 1.2 1.2 0 0 1 0 2.4Z');
    path.setAttribute('fill', severity >= 3 ? '#f87171' : severity === 2 ? '#fb923c' : '#fbbf24'); svg.append(path); return svg; };
  function reflow() {
    if (!stack) return;
    const items = [...bars.values()].sort((a, b) => Number(b.dataset.severity) - Number(a.dataset.severity) || Number(a.dataset.order) - Number(b.dataset.order));
    const room = 1;                   // one warning at a time: the strongest, which names the others; the rest fold behind a button
    stack.classList.toggle('at-top', atTop);
    items.forEach((bar, i) => { bar.classList.toggle('folded', !expanded && i >= room); stack.append(bar); });
    const hidden = Math.max(0, items.length - room);
    for (const bar of items) bar.querySelector(':scope > .also')?.remove();
    if (hidden && !expanded) items[0].insertBefore(el('div', 'also', `Also noticed: ${items.slice(1, 4).map(b => b.dataset.title).join('; ')}.`), items[0].querySelector(':scope > .acts'));
    if (hidden && !more) { more = interactive(el('button', 'more')); more.type = 'button'; more.addEventListener('click', e => { if (e.isTrusted) { expanded = !expanded; reflow(); } }); }
    if (more) { more.textContent = expanded ? 'Show fewer' : `${hidden} more notice${hidden === 1 ? '' : 's'}`; more.hidden = !hidden; stack.append(more); }
  }
  let order = 0, atTop = true;
  // What the page is currently warned about, kept after a card is closed so that a pause before submitting or downloading still applies.
  let risk = null; const linkRisks = new Map();
  function noteRisk(m) {
    if (m.severity < 2) return;
    const found = { severity: m.severity, title: m.title, headline: m.headline || m.oracle?.observed || '', reasons: (m.oracle?.evidence?.length ? m.oracle.evidence : (m.evidence || []).map(e => e.detail || e.label)).slice(0, 4), action: m.oracle?.action || '' };
    if (m.link) { linkRisks.set(m.link, found); if (linkRisks.size > 40) linkRisks.delete([...linkRisks.keys()][0]); return; }
    if (!risk || found.severity >= risk.severity) risk = found;
  }
  TLGuard.ui.risk = () => risk; TLGuard.ui.linkRisk = href => linkRisks.get(href) || null;
  /** A pause before an action. Resolves true only when a person chooses to continue. */
  TLGuard.ui.confirmRisk = info => new Promise(resolve => {
    const r = surface(); const modal = interactive(el('div', 'modal')); const box = el('div', 'box'); modal.append(box); modal.setAttribute('role', 'alertdialog');
    const done = value => { modal.remove(); resolve(value); };
    box.append(el('h3', null, info.title), el('div', null, `${info.action} ${info.risk.title}.`), el('div', 'foot', info.risk.headline));
    const evidence = el('details'); evidence.append(el('summary', null, 'Inspect evidence')); const list = el('ul'); for (const line of info.risk.reasons || []) list.append(el('li', null, line)); evidence.append(list); box.append(evidence);
    if (info.risk.action) box.append(el('div', null, `Recommended: ${info.risk.action}`));
    const stay = button('Stop', () => done(false), 'strong'); box.append(stay);
    if (history.length > 1) box.append(button('Go back', () => { done(false); history.back(); }));
    box.append(button(info.proceedLabel, () => done(true)));
    r.append(modal); stay.focus();
  });
  // The top position is used while a person is entering information or reaching for a download. It moves aside rather than cover the thing in use.
  function avoid(anchor) {
    if (!stack) return; stack.classList.remove('low'); if (!atTop || !anchor?.getBoundingClientRect || anchor === document.body || anchor === document.documentElement) return;
    const a = anchor.getBoundingClientRect(), s = stack.getBoundingClientRect();
    if (a.bottom > s.top && a.top < s.bottom && a.right > s.left && a.left < s.right) stack.classList.add('low');
  }
  TLGuard.ui.liftToTop = anchor => { if (!bars.size) return false; atTop = true; expanded = false; reflow(); avoid(anchor); return true; };
  /** @param {{ key: string, severity: number, title: string, headline: string, evidence?: {label:string,detail:string,status:string}[], limits?: string[], actions?: {label:string,run:Function,strong?:boolean}[], supersedes?: string[] }} m */
  TLGuard.ui.showBar = m => {
    if (bars.has(m.key) || suppressed.has(m.key)) return;
    // A finding that already explains another one replaces it, and the replaced one is not raised again on this page.
    for (const k of m.supersedes || []) { suppressed.add(k); bars.get(k)?.remove(); bars.delete(k); }
    const r = surface(); const bar = interactive(el('section', `bar s${m.severity}`)); bar.setAttribute('role', m.severity >= 3 ? 'alert' : 'status'); bar.dataset.key = m.key; bar.dataset.severity = String(m.severity); bar.dataset.order = String(order++); bar.dataset.title = m.title; bar.dataset.level = String(m.level || m.severity);
    const close = () => { try { m.onClose?.(); } catch {} bar.remove(); bars.delete(m.key); reflow(); if (!bars.size) { stack?.remove(); stack = null; more = null; expanded = false; atTop = true; } };
    const head = el('div', 'bar-head'); const x = el('button', 'x', '\u00d7'); x.type = 'button'; x.setAttribute('aria-label', 'Dismiss this warning'); x.addEventListener('click', e => { if (e.isTrusted) close(); });
    head.append(shield(m.severity), el('span', 'chip', m.chip || (SEV[m.severity] || SEV[1])[0]), el('span', 'ttl', m.title), x); if (m.oracle) bar.append(el('div', 'o-brand', 'Scam Oracle')); bar.append(head);
    const body = el('div', 'bar-body', m.headline); if (m.headline) bar.append(body);
    // Scam Oracle layout: what was OBSERVED, what the evidence is, what MIGHT come next (marked as a prediction), and what to do. Text only.
    if (m.oracle) {
      const o = m.oracle;
      const obs = el('div', 'o-sec o-obs'); obs.append(el('span', 'o-tag', 'Observed'), el('b', null, o.observed || 'Pattern recognised')); bar.append(obs);
      if (o.evidence?.length) { const ev = el('div', 'o-sec o-evsec'); ev.append(el('b', null, 'Evidence')); const ul = el('ul', 'o-ev'); for (const line of o.evidence.slice(0, 4)) ul.append(el('li', null, line)); ev.append(ul); bar.append(ev); }
      if (o.next) { const nx = el('div', 'o-sec o-next'); nx.append(el('span', 'o-tag', 'Possible next step'), document.createTextNode(o.next)); if (o.nextWhy) nx.append(el('span', 'o-why', o.nextWhy)); bar.append(nx); }
      if (o.action) { const ac = el('div', 'o-sec o-act'); ac.append(el('span', 'o-tag', 'Recommended'), document.createTextNode(o.action)); bar.append(ac); }
    }
    if (m.evidence?.length) { const d = el('details', 'why'); d.append(el('summary', null, 'Why am I seeing this?')); const ul = el('ul'); for (const e of m.evidence) { const li = el('li', null, `${e.label}: ${e.detail}`); li.append(el('span', 'tag', e.status)); ul.append(li); } d.append(ul); d.addEventListener('toggle', () => body.classList.toggle('open', d.open)); bar.append(d); }
    if (m.limits?.length) bar.append(el('div', 'foot', m.limits.join(' ')));
    const acts = el('div', 'acts'); for (const a of m.actions || []) acts.append(button(a.label, a.run, a.strong ? 'strong' : ''));
    // A critical warning can be closed for this moment, and comes back the next time the field is used.
    if (m.severity >= 2 && history.length > 1) acts.prepend(button('Go back', () => history.back()));
    if (m.dismissLabel !== null) acts.append(button(m.dismissLabel || (m.severity >= 3 ? 'I understand' : 'Dismiss'), close)); bar.append(acts);
    if (!stack || !stack.isConnected) { stack = el('div', 'stack'); r.append(stack); }
    if (m.place === 'top') atTop = true;
    noteRisk(m); bars.set(m.key, bar); reflow(); avoid(m.anchor || document.activeElement);
  };
  TLGuard.ui.hasBar = key => bars.has(key);
  TLGuard.ui.barLevel = key => Number(bars.get(key)?.dataset.level || 0);
  TLGuard.ui.removeBar = key => { const b = bars.get(key); if (b) { b.remove(); bars.delete(key); reflow(); if (!bars.size) { stack?.remove(); stack = null; more = null; expanded = false; atTop = true; } } };
  TLGuard.ui.clearBars = () => { risk = null; linkRisks.clear(); for (const b of bars.values()) b.remove(); bars.clear(); suppressed.clear(); stack?.remove(); stack = null; more = null; expanded = false; atTop = true; };

  // ── Peek Safely confirmation: the exact address, then the user's explicit choice ───────────────────────────────────
  TLGuard.ui.confirmPeek = async url => {
    const r = surface();
    return new Promise(resolve => {
      const modal = interactive(el('div', 'modal')); const box = el('div', 'box'); modal.append(box); modal.setAttribute('role', 'dialog');
      box.append(el('h3', null, 'Peek at this link in the isolated browser?'), el('div', null, 'Trust Layer will open this exact address in a sealed browser through your Console. Your own browser does not visit it.'), el('code', null, url),
        el('div', 'foot', 'The Console asks for your consent before it starts. Nothing is sent from this page to the address.'));
      const done = value => { modal.remove(); resolve(value); };
      box.append(button('Cancel', () => done(false)), button('Continue to Console', () => done(true), 'strong'));
      r.append(modal);
    });
  };

  // Form description helpers live in guard_dom.js (shared with the frame guard).
  const Dom = globalThis.TLGuardDom;
  TLGuard.fieldKind = Dom.fieldKind; TLGuard.formMeta = Dom.formMeta; TLGuard.claims = Dom.claims;

  // ── Page handshake and lifecycle ───────────────────────────────────────────────────────────────────────────────────
  TLGuard.init = () => { TLGuard.ui.clearBars(); TLGuard.ready = send({ type: 'TL_GUARD_PAGE', pageUrl: location.href, claims: TLGuard.claims() }).then(res => { TLGuard.page = res?.ok ? res : null; return TLGuard.page; }); return TLGuard.ready; };
  TLGuard.onNavigate = [];
  const navigated = () => { TLGuard.init().then(() => TLGuard.onNavigate.forEach(fn => { try { fn(); } catch {} })); };
  let lastHref = location.href;
  const checkUrl = () => { if (location.href !== lastHref) { lastHref = location.href; navigated(); } };
  window.addEventListener('popstate', checkUrl, { passive: true, signal: TLGuard.signal });
  window.addEventListener('hashchange', checkUrl, { passive: true, signal: TLGuard.signal });
  chrome.runtime.onMessage.addListener(function onMessage(msg) { if (msg?.type === 'TRUST_LAYER_SPA_NAVIGATED') checkUrl(); });
  // history.pushState does not fire an event; the background reports it above, and this cheap check covers a missed report.
  const poll = setInterval(checkUrl, 1500); TLGuard.disposers.push(() => clearInterval(poll));
  window.addEventListener('pagehide', () => { lifecycle.abort(); TLGuard.disposers.forEach(fn => { try { fn(); } catch {} }); host?.remove(); }, { passive: true, once: true });

  globalThis.TLGuard = TLGuard;
  TLGuard.init();
})();
