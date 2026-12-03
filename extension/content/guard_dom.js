/**
 * Shared DOM metadata helpers for the guard (content script). Attributes, form configuration and short page wording only: never a
 * field's value, never typing, never submission. Used by the top-frame guard and by the frame guard.
 */
(() => {
  if (globalThis.TLGuardDom) return;
  const G = globalThis.TrustLayerGuard; if (!G) return;
  const TLGuard = {};
  const labelOf = input => { try { return G.clip([...(input.labels || [])].map(l => l.textContent).join(' ') || input.getAttribute('aria-label') || '', 80); } catch { return ''; } };
  TLGuard.fieldKind = input => G.fieldKindOf({ type: input.getAttribute('type') || input.type || '', name: input.getAttribute('name') || '', id: input.id || '', autocomplete: input.getAttribute('autocomplete') || '',
    placeholder: input.getAttribute('placeholder') || '', label: labelOf(input), inputMode: input.getAttribute('inputmode') || '' });
  const resolve = raw => { try { return new URL(raw, location.href).href; } catch { return null; } };
  TLGuard.formMeta = form => {
    if (!form) return null;
    const configured = form.hasAttribute('action') && form.getAttribute('action').trim() !== '';
    const overrides = [...form.querySelectorAll('[formaction]')].map(n => resolve(n.getAttribute('formaction'))).filter(Boolean);
    let actionUrl = configured ? resolve(form.getAttribute('action')) : null;
    // A submit button's own destination overrides the form's: the riskier one is the one that matters.
    for (const o of overrides) if (!actionUrl || new URL(o).origin !== location.origin) { actionUrl = o; break; }
    return { method: (form.getAttribute('method') || 'GET').toUpperCase().slice(0, 8), actionConfigured: Boolean(actionUrl), actionUrl };
  };
  TLGuard.claims = () => {
    const out = [document.title, document.querySelector('h1')?.textContent, document.querySelector('meta[property="og:site_name"]')?.content, document.querySelector('meta[name="application-name"]')?.content];
    for (const img of [...document.querySelectorAll('header img[alt],[class*="logo" i] img[alt],img[alt][class*="logo" i],img[alt][id*="logo" i]')].slice(0, 4)) out.push(img.getAttribute('alt'));
    return out.map(x => G.clip(x, 120)).filter(Boolean).slice(0, 6);
  };


  globalThis.TLGuardDom = Object.freeze({ fieldKind: TLGuard.fieldKind, formMeta: TLGuard.formMeta, claims: TLGuard.claims });
})();
