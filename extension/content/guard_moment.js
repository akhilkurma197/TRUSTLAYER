/**
 * Moment warnings (content script): the warning is put at the top of the window at the moment it matters, when a person starts entering
 * information or reaches for a download. A warning already on screen moves there; otherwise the service worker is asked whether anything
 * is worth saying. It never blocks a field, a click or a download.
 *
 * DOM METADATA ONLY: field kind, form destination, link address and button label. Nothing typed is read or listened to.
 */
(() => {
  const TL = globalThis.TLGuard; if (!TL || globalThis.__tlMomentLoaded) return; globalThis.__tlMomentLoaded = true;
  const ENTRY_TYPES = new Set(['', 'text', 'email', 'password', 'tel', 'number', 'file']);
  const FILE = /\.(exe|msi|msix|appx|scr|bat|cmd|ps1|vbs|jse|wsf|hta|jar|apk|dmg|pkg|deb|rpm|iso|img|lnk|reg|zip|rar|7z)$/i;
  const closed = new Set(), asked = new Map(); let dwell = null;
  const clip = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');

  const isEntry = node => node instanceof HTMLTextAreaElement || (node instanceof HTMLInputElement && ENTRY_TYPES.has((node.getAttribute('type') || '').toLowerCase()));
  function downloadTarget(node) {
    const el = node instanceof Element ? node.closest('a[href],button,[role="button"],input[type="button"],input[type="submit"]') : null; if (!el) return null;
    const anchor = el instanceof HTMLAnchorElement ? el : null; let file = false;
    if (anchor) { try { file = FILE.test(new URL(anchor.href, location.href).pathname); } catch {} }
    const label = clip(el.getAttribute('aria-label') || el.getAttribute('title') || (el.textContent || ''), 80);
    if (!anchor?.hasAttribute('download') && !file && !/\bdownload\b/i.test(label)) return null;
    return { el, href: anchor ? clip(anchor.href, 4096) : '', name: clip(anchor?.getAttribute('download') || '', 120) };
  }

  function show(card, anchor) {
    if (!card || typeof card !== 'object') return;
    const key = clip(card.key, 120); if (!key || closed.has(key)) return;
    const severity = card.severity >= 3 ? 3 : card.severity === 2 ? 2 : 1;
    TL.ui.showBar({ key, severity, place: 'top', anchor, link: card.link ? clip(card.link, 4096) : '', chip: severity === 3 ? 'Stop and check' : severity === 2 ? 'Warning' : 'Before you continue', title: clip(card.title, 120), headline: clip(card.headline, 500),
      evidence: (Array.isArray(card.reasons) ? card.reasons : []).slice(0, 6).map(r => ({ label: 'Reason', detail: clip(r, 200), status: 'OBSERVED' })),
      limits: ['Checked on this device. Trust Layer does not block anything: the choice is yours.'], dismissLabel: 'Got it', onClose: () => closed.add(key) });
  }

  async function ask(key, payload, anchor) {
    if (Date.now() - (asked.get(key) || 0) < 4000) return; asked.set(key, Date.now()); if (asked.size > 60) asked.delete([...asked.keys()][0]);
    const page = await TL.ready; if (!page?.features || page.features.moments === false) return;
    const res = await TL.send({ type: 'TL_GUARD_MOMENT', pageUrl: location.href, ...payload }); if (res?.ok && res.card) show(res.card, anchor);
  }

  async function onEntry(field) {
    const page = await TL.ready; if (!page?.features || page.features.moments === false) return;
    if (TL.ui.liftToTop(field)) return;                                   // a warning already on screen moves to the top
    // Give Credential Guard and the Oracle a moment to say something specific before asking for a general check.
    setTimeout(() => {
      if (TL.ui.liftToTop(field)) return;
      const kind = TL.fieldKind(field) || ((field.getAttribute('type') || '').toLowerCase() === 'file' ? 'FILE' : 'TEXT');
      const form = TL.formMeta(field.form || field.closest('form'));
      ask(`entry|${kind}`, { moment: 'entry', bucket: kind, actionUrl: form?.actionUrl || '' }, field).catch(() => {});
    }, 700);
  }
  const onDownload = target => ask(`download|${target.href}`, { moment: 'download', href: target.href, fileName: target.name }, target.el).catch(() => {});

  document.addEventListener('focusin', event => {
    if (isEntry(event.target)) { onEntry(event.target).catch(() => {}); return; }
    const target = downloadTarget(event.target); if (target) onDownload(target);
  }, { capture: true, passive: true, signal: TL.signal });
  document.addEventListener('pointerover', event => {
    const target = downloadTarget(event.target); clearTimeout(dwell); if (target) dwell = setTimeout(() => onDownload(target), 220);
  }, { capture: true, passive: true, signal: TL.signal });
  document.addEventListener('click', event => { const target = downloadTarget(event.target); if (target) { asked.delete(`download|${target.href}`); onDownload(target); } }, { capture: true, passive: true, signal: TL.signal });
  TL.onNavigate.push(() => { closed.clear(); asked.clear(); });
})();
