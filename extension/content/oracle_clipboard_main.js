/**
 * Clipboard Bomb Defuser, page side. This file runs in the PAGE'S OWN world (a registered content script with world MAIN, in the top frame only). That is the only way
 * a Manifest V3 extension can see the page's calls to the clipboard APIs: an isolated content script has separate JavaScript objects and cannot observe them.
 *
 * What it observes: the page's own clipboard WRITES. navigator.clipboard.writeText, document.execCommand('copy' | 'cut'), DataTransfer.setData for text, and the user's
 * own copy of ordinary (non-editable) page text.
 * What it does NOT observe: reads of the clipboard, the contents of what the user copies from inputs or editable text (never touched), writes made through
 * navigator.clipboard.write with ClipboardItem blobs, or anything in frames.
 *
 * Privacy: the text passed to a clipboard API is classified here, in memory, by oracle_command.js and dropped immediately. Only category NAMES leave this function, as a JSON string in
 * an event. The text is never stored, logged, sent, evaluated, fetched or changed, and the clipboard is never cleared or replaced: every call goes through to the browser untouched.
 * A page can see and forge this event; that only lets a page warn about itself, and the receiver treats it as untrusted, rate-limited input.
 */
(() => {
  if (window.__tlClipHook || !globalThis.TrustLayerOracleCommand) return;
  try { Object.defineProperty(window, '__tlClipHook', { value: true }); } catch { return; }
  const CMD = globalThis.TrustLayerOracleCommand; let lastAt = 0;
  const emit = (categories, programmatic, high) => {
    const now = Date.now(); if (now - lastAt < 300) return; lastAt = now;
    try { document.dispatchEvent(new CustomEvent('tl-oracle-clipboard', { detail: JSON.stringify({ v: 1, c: categories, p: programmatic, h: high }) })); } catch {}
  };
  // The text is classified and then forgotten: only the result is kept, and only for the length of this function.
  function inspect(text, programmatic) {
    let result; try { result = CMD.classify(text); } catch { return; }
    text = null;
    if (result.categories.length) emit(result.categories, programmatic, result.high); else if (programmatic) emit([], true, false);
  }
  const hook = (owner, name, handler) => { try { const original = owner[name]; if (typeof original !== 'function') return; owner[name] = new Proxy(original, { apply(target, self, args) { try { handler(args, self); } catch {} return Reflect.apply(target, self, args); } }); } catch {} };

  if (typeof Clipboard !== 'undefined') hook(Clipboard.prototype, 'writeText', args => inspect(String(args[0] ?? ''), true));
  if (typeof DataTransfer !== 'undefined') hook(DataTransfer.prototype, 'setData', args => { if (/^text(\/plain)?$/i.test(String(args[0]))) inspect(String(args[1] ?? ''), true); });
  // execCommand copies whatever is selected. A selection inside an input, textarea or editable region is NOT read: that is where a person's own typing lives, so it is reported only as
  // "the page triggered a copy", without a classification.
  hook(document, 'execCommand', args => {
    if (!/^(copy|cut)$/i.test(String(args[0]))) return;
    const selection = getSelection(); const node = selection && selection.anchorNode; const element = node && (node.nodeType === 1 ? node : node.parentElement);
    if (element && element.closest && element.closest('input,textarea,[contenteditable]')) { emit([], true, false); return; }
    inspect(selection ? selection.toString() : '', true);
  });
  // The person's own Ctrl+C or Copy on ordinary page text. Ordinary developer snippets are expected here and are only ever acted on together with a verification pretext.
  document.addEventListener('copy', event => {
    if (!event.isTrusted) return; const selection = getSelection(); const node = selection && selection.anchorNode; const element = node && (node.nodeType === 1 ? node : node.parentElement);
    if (!element || (element.closest && element.closest('input,textarea,[contenteditable]'))) return;
    inspect(selection.toString(), false);
  }, true);
})();
