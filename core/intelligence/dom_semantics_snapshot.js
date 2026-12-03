/**
 * Trust Layer — In-page DOM semantics collector.
 *
 * `collectDomSemantics` is executed INSIDE an isolated browser page via
 * Playwright's page.evaluate (Mode C worker) or a local test browser. It must
 * stay self-contained: no imports, no closures over module scope.
 *
 * Privacy: it never reads `.value`, `.checked`, `.files`, cookies, storage or
 * any user-entered content. It records structure and author-supplied
 * attributes only (type, name, label text, autocomplete, required, …).
 */
export function collectDomSemantics(options = {}) {
  const LIMITS = { forms: 30, fields: 40, buttons: 120, links: 300, text: 160, headings: 60, dialogs: 10, frames: 20 };
  const maxText = Math.min(Number(options.maxTextChars) || LIMITS.text, 400);
  const clean = value => (typeof value === 'string' ? value.replace(/\s+/g, ' ').trim().slice(0, maxText) : '');
  const attr = (el, name) => clean(el.getAttribute(name) || '');
  const resolve = raw => { if (!raw) return null; try { return new URL(raw, document.baseURI).href; } catch { return null; } };
  const isVisible = el => {
    if (!(el instanceof Element)) return false;
    if (el.closest('[hidden],[aria-hidden="true"]')) return false;
    const style = getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };
  const domPath = el => {
    const parts = [];
    for (let node = el; node && node.nodeType === 1 && parts.length < 6; node = node.parentElement) {
      let part = node.tagName.toLowerCase();
      if (node.id && /^[A-Za-z][\w-]{0,40}$/.test(node.id)) { parts.unshift(`${part}#${node.id}`); break; }
      const parent = node.parentElement;
      if (parent) {
        const same = [...parent.children].filter(child => child.tagName === node.tagName);
        if (same.length > 1) part += `:nth-of-type(${same.indexOf(node) + 1})`;
      }
      parts.unshift(part);
    }
    return parts.join('>');
  };
  const labelFor = el => {
    const labelled = attr(el, 'aria-labelledby').split(' ').map(id => document.getElementById(id)?.textContent || '').join(' ');
    if (clean(labelled)) return clean(labelled);
    if (el.labels && el.labels.length) return clean([...el.labels].map(l => l.textContent || '').join(' '));
    const wrapping = el.closest('label');
    if (wrapping) return clean(wrapping.textContent || '');
    return '';
  };
  const textOf = el => clean(el.innerText || el.textContent || '');
  const accessibleName = el => attr(el, 'aria-label') || labelFor(el) || textOf(el) || attr(el, 'title') || attr(el, 'alt') || attr(el, 'value');

  const landmarks = [];
  const landmarkSelectors = 'header,nav,main,footer,aside,[role="banner"],[role="navigation"],[role="main"],[role="contentinfo"],[role="search"],[role="complementary"],[role="dialog"],[role="alertdialog"]';
  document.querySelectorAll(landmarkSelectors).forEach(el => {
    if (landmarks.length >= 30) return;
    landmarks.push({ role: attr(el, 'role') || el.tagName.toLowerCase(), label: attr(el, 'aria-label'), path: domPath(el) });
  });

  const headings = [];
  document.querySelectorAll('h1,h2,h3').forEach(el => {
    if (headings.length >= LIMITS.headings) return;
    const text = textOf(el);
    if (text) headings.push({ level: Number(el.tagName[1]), text, visible: isVisible(el), path: domPath(el) });
  });

  const forms = [];
  const formIndex = new Map();
  [...document.forms].slice(0, LIMITS.forms).forEach((form, index) => {
    formIndex.set(form, index);
    const fields = [];
    [...form.elements].forEach(el => {
      if (fields.length >= LIMITS.fields) return;
      const tag = el.tagName.toLowerCase();
      if (!['input', 'select', 'textarea'].includes(tag)) return;
      const type = tag === 'input' ? (attr(el, 'type') || 'text').toLowerCase() : tag;
      if (['submit', 'button', 'reset', 'image'].includes(type)) return;
      fields.push({
        tag, type, name: attr(el, 'name'), id: attr(el, 'id'), label: labelFor(el), ariaLabel: attr(el, 'aria-label'),
        placeholder: attr(el, 'placeholder'), autocomplete: attr(el, 'autocomplete').toLowerCase(), inputMode: attr(el, 'inputmode'),
        required: el.hasAttribute('required') || attr(el, 'aria-required') === 'true', pattern: attr(el, 'pattern').slice(0, 80),
        maxLength: el.hasAttribute('maxlength') ? Number(el.getAttribute('maxlength')) : null,
        optionCount: tag === 'select' ? Math.min(el.options.length, 500) : null,
        hidden: type === 'hidden' || !isVisible(el), path: domPath(el)
      });
    });
    const submitControls = [...form.querySelectorAll('button,input[type="submit"],input[type="image"]')]
      .filter(el => el.tagName !== 'BUTTON' || !['button', 'reset'].includes((el.getAttribute('type') || 'submit').toLowerCase()))
      .slice(0, 6).map(el => ({ label: accessibleName(el), path: domPath(el) }));
    const rawAction = form.getAttribute('action');
    forms.push({
      index, id: attr(form, 'id'), name: attr(form, 'name'), ariaLabel: attr(form, 'aria-label'),
      method: (attr(form, 'method') || 'get').toUpperCase(), hasActionAttribute: form.hasAttribute('action'),
      action: resolve(rawAction === null ? '' : rawAction) || location.href, target: attr(form, 'target'),
      enctype: attr(form, 'enctype'), autocompleteOff: attr(form, 'autocomplete').toLowerCase() === 'off',
      hasOnSubmit: form.hasAttribute('onsubmit'), visible: isVisible(form),
      headingContext: textOf(form.querySelector('h1,h2,h3,legend') || document.createElement('i')),
      fields, submitControls, path: domPath(form)
    });
  });

  const buttons = [];
  document.querySelectorAll('button,[role="button"],input[type="submit"],input[type="button"]').forEach(el => {
    if (buttons.length >= LIMITS.buttons) return;
    const form = el.form || el.closest('form');
    buttons.push({ label: accessibleName(el), type: (attr(el, 'type') || (el.tagName === 'BUTTON' ? 'submit' : 'button')).toLowerCase(),
      formIndex: form && formIndex.has(form) ? formIndex.get(form) : null, hasOnClick: el.hasAttribute('onclick'),
      disabled: el.disabled === true || attr(el, 'aria-disabled') === 'true', visible: isVisible(el), path: domPath(el) });
  });

  const links = [];
  document.querySelectorAll('a[href]').forEach(el => {
    if (links.length >= LIMITS.links) return;
    const raw = el.getAttribute('href') || '';
    if (raw.startsWith('#') || /^javascript:/i.test(raw)) {
      links.push({ text: accessibleName(el), href: null, scheme: raw.startsWith('#') ? 'fragment' : 'javascript', path: domPath(el), visible: isVisible(el) });
      return;
    }
    const href = resolve(raw);
    links.push({ text: accessibleName(el), href, scheme: href ? new URL(href).protocol.replace(':', '') : null,
      download: el.hasAttribute('download'), target: attr(el, 'target'), rel: attr(el, 'rel'), visible: isVisible(el), path: domPath(el) });
  });

  const dialogs = [];
  document.querySelectorAll('dialog,[role="dialog"],[role="alertdialog"],[aria-modal="true"]').forEach(el => {
    if (dialogs.length >= LIMITS.dialogs) return;
    const controls = [...el.querySelectorAll('button,a[href],[role="button"]')].slice(0, 8).map(control => {
      const style = getComputedStyle(control);
      const rect = control.getBoundingClientRect();
      return { label: accessibleName(control), area: Math.round(rect.width * rect.height), background: style.backgroundColor,
        fontWeight: style.fontWeight, isLink: control.tagName === 'A', visible: isVisible(control) };
    });
    dialogs.push({ label: attr(el, 'aria-label') || textOf(el.querySelector('h1,h2,h3') || document.createElement('i')),
      open: el.tagName !== 'DIALOG' || el.open, visible: isVisible(el), text: textOf(el).slice(0, 200), controls, path: domPath(el) });
  });

  const frames = [...document.querySelectorAll('iframe')].slice(0, LIMITS.frames).map(el => ({ src: resolve(el.getAttribute('src') || ''), title: attr(el, 'title'), visible: isVisible(el) }));
  const meta = {
    description: clean(document.querySelector('meta[name="description"]')?.getAttribute('content') || ''),
    ogSiteName: clean(document.querySelector('meta[property="og:site_name"]')?.getAttribute('content') || ''),
    applicationName: clean(document.querySelector('meta[name="application-name"]')?.getAttribute('content') || ''),
    lang: attr(document.documentElement, 'lang')
  };
  const copyright = clean([...document.querySelectorAll('footer, [class*="copyright"], [id*="copyright"]')]
    .map(el => el.textContent || '').join(' ').match(/(?:©|\(c\)|copyright)\s*\d{0,4}\s*([^.|]{2,60})/i)?.[1] || '');

  return { schemaVersion: 'dom-semantics-v1', pageUrl: location.href, title: clean(document.title), meta, copyrightHolder: copyright,
    landmarks, headings, forms, buttons, links, dialogs, frames, counts: { forms: document.forms.length, links: document.links.length,
      buttons: document.querySelectorAll('button').length, inputs: document.querySelectorAll('input,select,textarea').length } };
}
