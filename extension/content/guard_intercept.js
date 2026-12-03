/**
 * A pause before a risky action, only on a page that already carries a warning of at least "warning" strength.
 *
 *   Covered: a person submitting a form with a sensitive field (the browser's submit event), and a person clicking a download link, or any
 *   link the guard has already warned about.
 *   NOT covered: form.submit() called by a script, pages that send data from their own scripts without a form submission, downloads a script
 *   starts by itself, the browser's own menus and address bar, middle-click or "Save link as", and anything inside embedded frames.
 *
 * It reads no field value and no form data. Choosing to continue replays the person's own action once; nothing is submitted otherwise.
 */
(() => {
  const TL = globalThis.TLGuard; if (!TL || globalThis.__tlInterceptLoaded) return; globalThis.__tlInterceptLoaded = true;
  const allowedForms = new WeakSet(), allowedLinks = new WeakSet(); let asking = false;
  const PROGRAM = /\.(exe|msi|msix|appx|scr|bat|cmd|ps1|vbs|jse|wsf|hta|jar|apk|dmg|pkg|deb|rpm|iso|img|lnk|reg|zip|rar|7z)$/i;
  const stop = event => { event.preventDefault(); event.stopImmediatePropagation(); };
  const sensitive = form => { let n = 0; for (const field of form.querySelectorAll('input,textarea')) { if (n++ > 200) break; if (TL.fieldKind(field) || (field.getAttribute('type') || '').toLowerCase() === 'file') return true; } return false; };

  async function pause(info, proceed) {
    if (asking) return; asking = true;
    try { if (await TL.ui.confirmRisk(info)) proceed(); } finally { asking = false; }
  }

  window.addEventListener('submit', event => {
    const form = event.target; if (!(form instanceof HTMLFormElement) || allowedForms.has(form)) return;
    const risk = TL.ui.risk(); if (!risk || (risk.severity < 3 && !sensitive(form))) return;
    const submitter = event.submitter; stop(event);
    pause({ title: 'Before this is sent', action: 'You are about to submit this form.', risk, proceedLabel: 'Submit anyway' }, () => { allowedForms.add(form); try { form.requestSubmit(submitter?.isConnected ? submitter : undefined); } catch { form.requestSubmit(); } });
  }, { capture: true, signal: TL.signal });

  window.addEventListener('click', event => {
    if (!event.isTrusted || event.button !== 0) return;
    const link = event.target instanceof Element ? event.target.closest('a[href]') : null; if (!link || allowedLinks.has(link)) return;
    let download = link.hasAttribute('download'); try { download ||= PROGRAM.test(new URL(link.href, location.href).pathname); } catch {}
    const warned = TL.ui.linkRisk(link.href); const risk = warned || (download ? TL.ui.risk() : null); if (!risk) return;
    stop(event);
    pause({ title: download ? 'Before this download' : 'Before you follow this link', action: download ? 'You are about to download a file.' : 'You are about to open a link that was warned about.', risk, proceedLabel: download ? 'Download anyway' : 'Open anyway' },
      () => { allowedLinks.add(link); link.click(); });
  }, { capture: true, signal: TL.signal });
})();
