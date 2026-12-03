/**
 * Credential Guard (content script). When a person focuses a password, one-time-code or payment field, checks the page and its
 * form against what it claims to be, and warns only when the evidence supports it.
 *
 * DOM METADATA ONLY. This file never reads a field's value (no `.value`, no FormData, no selection), never listens to typing,
 * key presses, input events or form submission, never submits or modifies anything, and never stores anything. It reads the
 * field's attributes, its form's method and action, the page's address, and a few short pieces of page wording (title,
 * main heading, site name, logo text) to learn which brand the page claims to be.
 */
(() => {
  const TL = globalThis.TLGuard; if (!TL || globalThis.__tlCredLoaded) return; globalThis.__tlCredLoaded = true;
  let last = null;

  async function onFocus(event) {
    const input = event.target; if (!(input instanceof HTMLInputElement) && !(input instanceof HTMLTextAreaElement)) return;
    const kind = TL.fieldKind(input); if (!kind) return;
    const page = await TL.ready; if (!page?.features?.credential) return;
    const form = TL.formMeta(input.form || input.closest('form'));
    const key = `${location.href.split('#')[0]}|${kind}|${form?.actionUrl || ''}`;
    if (last === key) return; last = key; setTimeout(() => { if (last === key) last = null; }, 4000);
    const res = await TL.send({ type: 'TL_GUARD_CREDENTIAL', pageUrl: location.href, fieldKind: kind, form, claims: TL.claims() });
    if (!res?.ok || res.surface === 'NONE' || res.surface === 'BADGE') return;
    present(kind, res.surface === 'STRONG', res.headline, res.evidence, res.limits, res.reasons);
  }
  // One cause is one card: the same address problem seen from a password field and from a code field is a single warning.
  function present(kind, strong, headline, evidence, limits, reasons) {
    const cause = [...(reasons || [])].sort().join(',') + '|' + (evidence || []).filter(e => e.label === 'Form' || e.label === 'Destination').map(e => e.detail).join('|');
    TL.ui.showBar({ key: `cred|${cause}`, place: 'top', supersedes: (reasons || []).some(r => /^URL_|BRAND|DESTINATION|LOOKALIKE/.test(r)) ? ['page'] : [], severity: strong ? 3 : 2, title: strong ? 'Stop: verify this site before entering anything' : 'Check this site before you continue', headline, evidence, limits,
      actions: [...(strong ? [] : [{ label: 'Mute ordinary alerts for this site', run: () => TL.send({ type: 'TL_GUARD_MUTE_PAGE' }) }]),
        { label: 'Peek safely…', run: async () => { const ok = await TL.ui.confirmPeek(location.href); if (ok) TL.send({ type: 'TL_GUARD_PEEK_CONFIRM', url: location.href, source: 'credential-guard' }); } }] });
  }
  // A warning about a field inside an embedded frame arrives from the background and is shown here, in the page the person is looking at.
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (msg?.type !== 'TL_GUARD_SHOW_BAR' || sender.id !== chrome.runtime.id || !msg.bar || typeof msg.bar !== 'object') return false;
    const b = msg.bar, text = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');
    present(text(b.kind, 12) || 'PASSWORD', b.strong === true, text(b.headline, 700), (Array.isArray(b.evidence) ? b.evidence : []).slice(0, 10).map(e => ({ label: text(e && e.label, 60), detail: text(e && e.detail, 200), status: text(e && e.status, 12) })), (Array.isArray(b.limits) ? b.limits : []).slice(0, 4).map(l => text(l, 200)), (Array.isArray(b.reasons) ? b.reasons : []).slice(0, 8).map(r => text(r, 60)));
    return false;
  });
  document.addEventListener('focusin', event => { onFocus(event).catch(() => {}); }, { capture: true, passive: true, signal: TL.signal });
  TL.onNavigate.push(() => { last = null; });
})();
