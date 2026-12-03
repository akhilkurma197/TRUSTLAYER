/**
 * My Sites Guard (content script). On a site the user pinned, compares the login forms now on the page with the baseline the
 * user approved, and answers the side panel's request for a snapshot when the user is pinning or updating a baseline.
 *
 * Form STRUCTURE only: method, destination origin, and the kinds and names of fields. No values. Nothing becomes trusted unless
 * the user approves it in the side panel; this script only observes and reports.
 */
(() => {
  const TL = globalThis.TLGuard, G = globalThis.TrustLayerGuard; if (!TL || globalThis.__tlSitesLoaded) return; globalThis.__tlSitesLoaded = true;
  let observer = null, timer = null, shown = '';

  async function snapshot() {
    const forms = [];
    const groups = [...document.forms].slice(0, 12).map(form => ({ form, inputs: [...form.querySelectorAll('input,select,textarea')] }));
    // A password field outside any form still counts as a credential form.
    const orphan = [...document.querySelectorAll('input')].filter(i => !i.form && TL.fieldKind(i));
    if (orphan.length) groups.push({ form: null, inputs: orphan });
    for (const { form, inputs } of groups) {
      const meta = TL.formMeta(form);
      const fields = inputs.filter(i => !['hidden', 'submit', 'button', 'reset', 'image'].includes((i.getAttribute('type') || '').toLowerCase())).slice(0, 24)
        .map(i => ({ kind: TL.fieldKind(i)?.toLowerCase() || (i.getAttribute('type') || i.tagName).toLowerCase().slice(0, 16), name: G.clip(i.getAttribute('name') || i.id || '', 40) }));
      const actionOrigin = meta?.actionUrl ? (() => { try { return new URL(meta.actionUrl).origin; } catch { return null; } })() : null;
      const own = actionOrigin && actionOrigin !== location.origin ? actionOrigin : null;   // an action on this same origin is simply "self"
      const entry = { method: meta?.method || 'GET', actionOrigin: own, fields, hasCredentialField: inputs.some(i => TL.fieldKind(i)), path: location.pathname.slice(0, 80) };
      entry.fingerprint = await G.fingerprint(entry); forms.push(entry);
    }
    return { ok: true, pageUrl: location.href, forms };
  }
  chrome.runtime.onMessage.addListener((msg, sender, respond) => {
    if (msg?.type !== 'TL_GUARD_SNAPSHOT' || sender.id !== chrome.runtime.id) return false;
    snapshot().then(respond).catch(() => respond({ ok: false })); return true;
  });

  async function check() {
    const page = await TL.ready; if (!page?.pinned || !page.features?.sites) return;
    const snap = await snapshot(); if (!snap.forms.some(f => f.hasCredentialField)) return;
    const res = await TL.send({ type: 'TL_GUARD_FORMS', pageUrl: location.href, forms: snap.forms });
    if (!res?.ok || !res.drift?.length || res.surface === 'NONE' || res.surface === 'BADGE') return;
    const moved = res.drift.find(d => d.kind === 'ACTION_ORIGIN_CHANGED'); const sig = res.drift.map(d => `${d.kind}|${d.actionOrigin}`).join(',');
    if (shown === sig) return; shown = sig;
    TL.ui.showBar({ key: `pin|${sig}`, severity: moved ? 3 : 2, title: moved ? 'A login form on a site you pinned now sends data somewhere new' : 'A login form on a site you pinned has changed',
      headline: moved ? `This form now sends to ${moved.actionOrigin.replace(/^https?:\/\//, '')}, which is not a destination you approved for ${res.domain}. This may mean the site was tampered with, or you are not on the real site.`
        : `The structure of a login form on ${res.domain} differs from the one you approved. This can be an ordinary site update.`,
      evidence: [{ label: 'Approved destinations', detail: (moved?.approved || []).map(o => o.replace(/^https?:\/\//, '')).join(', ') || 'this site only', status: 'OBSERVED' }, ...(moved ? [{ label: 'Now sends to', detail: moved.actionOrigin.replace(/^https?:\/\//, ''), status: 'OBSERVED' }] : [])],
      limits: ['A pinned site is one you chose to trust. This check does not guarantee it is safe, and nothing was learned or trusted automatically.'] });
  }
  const debounced = () => { clearTimeout(timer); timer = setTimeout(() => { check().catch(() => {}); }, 500); };

  async function start() {
    observer?.disconnect(); observer = null;
    const page = await TL.ready; if (!page?.pinned) return;
    debounced();
    // Only pinned sites are watched for changes, and only for added or removed elements, at most twice a second.
    observer = new MutationObserver(records => { if (records.some(r => r.addedNodes.length || r.removedNodes.length)) debounced(); });
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }
  start();
  TL.onNavigate.push(() => { shown = ''; start(); });
  TL.disposers.push(() => { observer?.disconnect(); clearTimeout(timer); });
})();
