/**
 * Frame guard (content script, subframes only). A payment or sign-in field inside an embedded frame cannot be seen from the page
 * that embeds it, because the browser keeps frames of different origins apart. Chrome does run a registered content script inside a
 * frame it allows (the extension's existing http/https host access), and that script sees only that frame's own document. This file
 * does nothing in the top page and has no interface: the warning is shown by the top page.
 *
 * DOM METADATA ONLY, exactly like the top-page Credential Guard: the field's attributes, its form's method and destination, and the
 * frame's own address and ancestor origins. Never a value, never typing, never submission. It cannot reach into the parent, and a
 * frame Chrome does not inject into (a sandboxed, opaque or about:blank frame) is simply not inspected.
 */
(() => {
  if (window === window.top || globalThis.__tlFrameLoaded) return; globalThis.__tlFrameLoaded = true;
  const Dom = globalThis.TLGuardDom; if (!Dom || typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) return;
  const lifecycle = new AbortController(); let last = null;
  document.addEventListener('focusin', event => {
    const input = event.target; if (!(input instanceof HTMLInputElement) && !(input instanceof HTMLTextAreaElement)) return;
    const kind = Dom.fieldKind(input); if (!kind) return;
    const form = Dom.formMeta(input.form || input.closest('form'));
    const key = `${location.href.split('#')[0]}|${kind}|${form?.actionUrl || ''}`; if (last === key) return; last = key; setTimeout(() => { if (last === key) last = null; }, 4000);
    try { chrome.runtime.sendMessage({ type: 'TL_GUARD_FRAME_CREDENTIAL', fieldKind: kind, form, ancestors: [...(location.ancestorOrigins || [])].slice(0, 6) }); } catch {}
  }, { capture: true, passive: true, signal: lifecycle.signal });
  window.addEventListener('pagehide', () => lifecycle.abort(), { once: true, passive: true });
})();
