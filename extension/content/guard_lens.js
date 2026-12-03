/**
 * Link Lens (content script). On hover or keyboard focus of a link, shows where it really goes and why that matters.
 *
 * Quiet by default: ordinary links show nothing. A card appears for a link that deserves attention (a caution-level result, a
 * text/destination mismatch, a misleading prefix), or for any link while Alt is held. Nothing is requested: the assessment is
 * the extension's built-in URL engine, run locally in the service worker. The link is never clicked, fetched or followed.
 *
 * Delegated listeners on the document mean dynamically added links and single-page navigation need no per-link work.
 */
(() => {
  const TL = globalThis.TLGuard; if (!TL || globalThis.__tlLensLoaded) return; globalThis.__tlLensLoaded = true;
  const { el, button } = TL.ui; const results = new WeakMap(); let timer = null, current = null, sequence = 0;

  const textOf = a => (a.getAttribute('aria-label') || a.innerText || a.textContent || a.getAttribute('title') || a.querySelector('img[alt]')?.getAttribute('alt') || '').replace(/\s+/g, ' ').trim().slice(0, 200);
  const linkOf = target => { const a = target instanceof Element ? target.closest('a[href],area[href]') : null; return a && /^https?:/i.test(a.href) ? a : null; };

  function destinationNode(model) {
    const wrap = el('span', 'dest'); const a = model.anatomy;
    if (a.prefix) wrap.append(el('i', null, `${a.prefix}.`));
    wrap.append(el('b', null, a.registrableDomain), document.createTextNode(a.path && a.path !== '/' ? a.path : ''));
    return wrap;
  }
  function model(link, r) {
    const rows = [{ label: 'Link text', detail: r.text || '(no text)' }, { label: 'Goes to', node: destinationNode(r) }];
    if (r.prefix) rows.push({ label: 'Misleading prefix', detail: r.prefix.kind === 'BRAND_IN_PREFIX' ? `“${r.prefix.text}” names ${r.prefix.brand}, but the real site is ${r.anatomy.registrableDomain}` : `“${r.prefix.text}” looks like another address, but the real site is ${r.anatomy.registrableDomain}` });
    if (r.mismatch) rows.push({ label: 'Text and destination differ', detail: r.mismatch.kind === 'TEXT_NAMES_BRAND' ? `the text names ${r.mismatch.claimed}, the destination is ${r.mismatch.actual}` : `the text names ${r.mismatch.claimed}, the destination is ${r.mismatch.actual}` });
    if (r.insecure) rows.push({ label: 'Connection', detail: 'not encrypted (HTTP)' });
    const a = r.assessment;
    if (a) {
      rows.push({ label: 'URL assessment', detail: `${String(a.riskCategory).toLowerCase().replace(/_/g, ' ')}${Number.isFinite(a.riskIndex) ? ` · risk index ${a.riskIndex}/100` : ''}` });
      rows.push({ label: 'Rule engine score', detail: `${a.ruleScore}/100${a.topRule ? ` · top rule ${a.topRule.name}${Number.isFinite(a.topRule.points) ? ` (+${a.topRule.points})` : ''}` : ''}` });
      if (a.topRule?.explanation) rows.push({ label: 'Why', detail: a.topRule.explanation });
      if (a.model && Number.isFinite(a.model.probabilityPhishing)) rows.push({ label: `URL model ${a.modelVersion || ''}`.trim(), detail: `${(a.model.probabilityPhishing * 100).toFixed(1)}% phishing score` });
    }
    const title = r.severity >= 3 ? 'Strong warning: this link is not what it says' : r.severity === 2 ? 'Check this link before you click' : r.severity === 1 ? 'Take a closer look at this link' : 'Where this link goes';
    return { severity: r.severity, title, rows, footer: 'Checked on this device. No request was made to the destination.',
      actions: [{ label: 'Peek safely…', run: async () => { TL.ui.hideLens(); const ok = await TL.ui.confirmPeek(r.anatomy.href || link.href); if (ok) TL.send({ type: 'TL_GUARD_PEEK_CONFIRM', url: link.href, source: 'link-lens' }); } }] };
  }
  const live = (() => { const n = document.createElement('div'); n.setAttribute('aria-live', 'polite'); n.setAttribute('role', 'status'); n.style.cssText = 'position:fixed;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);left:0;top:0'; n.dataset.trustLayer = 'lens-live'; return n; })();

  async function inspect(link, reveal) {
    const mine = ++sequence; current = link;
    let r = results.get(link);
    if (!r || r.href !== link.href) {
      const res = await TL.send({ type: 'TL_GUARD_LINK', href: link.href, text: textOf(link), pageUrl: location.href });
      if (!res?.ok) return; r = { ...res, href: link.href }; results.set(link, r);
    }
    if (mine !== sequence || current !== link) return;
    const quietMuted = r.surface === 'NONE' && r.severity < 3;
    const show = reveal || (r.noteworthy && !quietMuted);
    if (!show) return;
    const m = model(link, r);
    if (!live.isConnected) (document.body || document.documentElement).append(live);
    live.textContent = `${m.title}. Goes to ${r.anatomy.registrableDomain}.`;
    TL.ui.showLens(link, m);
  }
  const schedule = (link, reveal, delay) => { clearTimeout(timer); timer = setTimeout(() => inspect(link, reveal), delay); };
  const leave = () => { clearTimeout(timer); sequence++; current = null; setTimeout(() => { if (!TL.ui.lensIsPointerOver()) TL.ui.hideLens(); }, 120); };

  document.addEventListener('pointerover', e => { const a = linkOf(e.target); if (a && a !== current) schedule(a, e.altKey, 140); }, { capture: true, passive: true, signal: TL.signal });
  document.addEventListener('pointerout', e => { const a = linkOf(e.target); if (a && !a.contains(e.relatedTarget)) leave(); }, { capture: true, passive: true, signal: TL.signal });
  document.addEventListener('focusin', e => { const a = linkOf(e.target); if (a) schedule(a, false, 0); }, { capture: true, passive: true, signal: TL.signal });
  document.addEventListener('focusout', e => { if (linkOf(e.target)) leave(); }, { capture: true, passive: true, signal: TL.signal });
  document.addEventListener('scroll', () => { TL.ui.hideLens(); }, { capture: true, passive: true, signal: TL.signal });
  TL.onNavigate.push(() => { TL.ui.hideLens(); current = null; });
  TL.disposers.push(() => { clearTimeout(timer); live.remove(); });

  // A page-level warning (the address itself shows signs of deception, or looks like a pinned site) appears once per page view.
  TL.ready?.then(page => {
    const p = page?.page; if (!p || p.surface === 'NONE' || p.surface === 'BADGE') return;
    const look = p.lookalike;
    TL.ui.showBar({ key: 'page', severity: p.severity >= 3 ? 3 : 2, title: look ? 'This site looks like one you pinned' : 'This address shows signs of deception',
      headline: look ? `${location.hostname} resembles ${look.pinned}, a site you pinned (${look.kind.toLowerCase().replace(/_/g, ' ')}). It is a different site.`
        : `The URL rules and model flag this address${p.topRule ? ` (top rule: ${p.topRule.name.replace(/_/g, ' ').toLowerCase()})` : ''}. Be careful with anything you type here.`,
      evidence: [{ label: 'Rule engine score', detail: `${p.ruleScore ?? '—'}/100`, status: 'OBSERVED' }, ...(Number.isFinite(p.riskIndex) ? [{ label: 'URL risk index', detail: `${p.riskIndex}/100`, status: 'OBSERVED' }] : [])],
      limits: ['Checked on this device from the address only. This is not a statement about the page content.'],
      actions: [{ label: 'Mute ordinary alerts for this site', run: () => TL.send({ type: 'TL_GUARD_MUTE_PAGE' }) }].filter(() => p.severity < 3) });
  });
})();
