(() => {
  if (window.top !== window || location.protocol === 'chrome-extension:') return;
  const CONTROLLER_KEY = Symbol.for('trust-layer.hover-controller.v2');
  const HOST_ID = 'trust-layer-hover-root';
  const DISMISS_DELAY_MS = 260;
  if (window[CONTROLLER_KEY]?.dispose) window[CONTROLLER_KEY].dispose();
  // Clean up roots left by older content-script executions before owning this page.
  document.querySelectorAll(`#${HOST_ID}`).forEach(root => root.remove());

  const SENSITIVE = /(?:password|passwd|otp|one.?time|secret|token|auth|email|phone|card|cvv|account|credential)/i;
  let host = null, shadow = null, card = null, timer = null, requestId = 0, lastKey = '', currentTarget = null;
  let latestPointer = { x: 12, y: 12 }, enabled = true, disposed = false, focused = false, interacting = false;
  let mutationTimer = null;
  let lastPageHref = location.href;
  let handoffInFlight = false;
  const listeners = new AbortController();
  const root = window[CONTROLLER_KEY] = { dispose };

  const text = value => (value || '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 180);
  function mounted() {
    if (host?.isConnected) return true;
    host = document.createElement('div'); host.id = HOST_ID;
    host.style.cssText = 'all:initial;position:fixed;z-index:2147483647;pointer-events:none;left:0;top:0;width:0;height:0;overflow:visible;';
    shadow = host.attachShadow({ mode: 'open' });
    const style = document.createElement('style');
    style.textContent = `:host{all:initial} .card[hidden]{display:none!important} .card{position:fixed;width:min(324px,calc(100vw - 24px));max-height:min(240px,calc(100vh - 24px));display:flex;flex-direction:column;box-sizing:border-box;padding:12px 14px;border:1px solid rgba(57,255,20,.45);border-radius:9px;background:#07110ef5;color:#e8f5ec;font:12px/1.5 system-ui,-apple-system,sans-serif;box-shadow:0 8px 32px #0009;pointer-events:auto;overflow:hidden;contain:layout paint;overscroll-behavior:contain} .brand{flex:none;font:700 10px ui-monospace,monospace;letter-spacing:.14em;color:#39ff14}.title{flex:none;font-weight:700;font-size:13px;margin-top:5px;overflow-wrap:anywhere}.meta{flex:none;color:#9ca3af;font-size:10px;margin:2px 0 6px;overflow-wrap:anywhere}.status{flex:none;font:700 9px ui-monospace,monospace;color:#facc15}.body{overflow-wrap:anywhere}.details-scroll{min-height:0;overflow:auto;overscroll-behavior:contain;scrollbar-width:thin;scrollbar-color:#49764a #101913}.card details[open] .details-scroll{max-height:96px}.actions{flex:none;display:flex;gap:8px;margin-top:9px}.actions button,.card summary{border:1px solid #39ff14;border-radius:5px;background:#102419;color:#b7ffb0;padding:5px 8px;font:600 10px system-ui;cursor:pointer}.dismiss{border-color:#475569!important;color:#cbd5e1!important}.card summary{display:inline-block;margin-top:8px}.card button:focus-visible,.card summary:focus-visible{outline:2px solid #b7ffb0;outline-offset:2px} @media(max-width:420px){.card{width:calc(100vw - 24px);max-height:calc(100vh - 24px)}} @media(prefers-reduced-motion:no-preference){.card{animation:in .12s ease-out}@keyframes in{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}}`;
    card = document.createElement('section'); card.className = 'card'; card.setAttribute('role', 'region'); card.setAttribute('aria-label', 'Trust Layer hover intelligence');
    card.hidden = true;
    const brand = document.createElement('div'); brand.className = 'brand'; brand.textContent = 'TRUST LAYER | LIVE';
    const title = document.createElement('div'); title.className = 'title'; title.dataset.part = 'title';
    const meta = document.createElement('div'); meta.className = 'meta'; meta.dataset.part = 'meta';
    const status = document.createElement('div'); status.className = 'status'; status.dataset.part = 'status';
    const body = document.createElement('div'); body.className = 'body'; body.dataset.part = 'body';
    const details = document.createElement('details'); details.dataset.part = 'details';
    const summary = document.createElement('summary'); summary.textContent = 'Evidence and limitations';
    const detailsBody = document.createElement('div'); detailsBody.className = 'details-scroll'; detailsBody.dataset.part = 'evidence';
    details.append(summary, detailsBody);
    const actions = document.createElement('div'); actions.className = 'actions';
    const investigate = document.createElement('button'); investigate.type = 'button'; investigate.textContent = 'Investigate further'; investigate.dataset.part = 'investigate';
    const close = document.createElement('button'); close.type = 'button'; close.className = 'dismiss'; close.textContent = 'Close'; close.addEventListener('click', hide);
    actions.append(investigate, close);
    card.append(brand, title, meta, status, body, details, actions); shadow.append(style, card); document.documentElement.append(host);
    card.addEventListener('pointerenter', () => { interacting = true; cancelDismiss(); });
    card.addEventListener('pointerleave', event => { interacting = false; scheduleDismiss(event.relatedTarget); });
    card.addEventListener('focusin', () => { focused = true; cancelDismiss(); });
    card.addEventListener('focusout', event => { if (!card.contains(event.relatedTarget)) { focused = false; scheduleDismiss(event.relatedTarget); } });
    card.addEventListener('wheel', event => { if (details.open && detailsBody.scrollHeight > detailsBody.clientHeight) event.stopPropagation(); }, { passive: true });
    card.addEventListener('pointerdown', () => { interacting = true; cancelDismiss(); });
    card.addEventListener('pointerup', () => { interacting = false; });
    return true;
  }
  function actionable(target) {
    if (!(target instanceof Element)) return null;
    const element = target.closest('a[href],area[href],button,input:not([type="hidden"]),select,textarea,summary,[role="button"],[role="link"],[role="menuitem"],[role="tab"],[role="checkbox"],[role="switch"],[role="radio"],[role="option"],[tabindex]:not([tabindex="-1"]),[contenteditable="true"]');
    if (!element || element.id === HOST_ID || element.hidden || element.getAttribute('aria-hidden') === 'true') return null;
    const style = getComputedStyle(element), rect = element.getBoundingClientRect();
    if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0 || rect.width <= 0 || rect.height <= 0) return null;
    return element;
  }
  function accessibleName(element, visibleLabel) {
    const aria = element.getAttribute('aria-label'); if (aria) return text(aria);
    const ids = (element.getAttribute('aria-labelledby') || '').split(/\s+/).filter(Boolean);
    const labelled = ids.map(id => document.getElementById(id)?.innerText || '').join(' '); if (labelled) return text(labelled);
    if (element.labels?.length) return text([...element.labels].map(label => label.innerText).join(' '));
    return text(visibleLabel || element.getAttribute('title') || element.getAttribute('alt') || element.querySelector('img[alt]')?.getAttribute('alt') || '');
  }
  function nearbyLinks(element, form) {
    const rootNode = form || element.parentElement;
    if (!rootNode) return [];
    const walker = document.createTreeWalker(rootNode, NodeFilter.SHOW_ELEMENT);
    const links = []; let visited = 0, node;
    while ((node = walker.nextNode()) && visited++ < 128 && links.length < 5) {
      if (!node.matches('a[href]') || node === element || element.contains(node)) continue;
      const label = text(node.innerText || node.getAttribute('aria-label') || node.title);
      let origin = null; try { origin = new URL(node.href, location.href).origin; } catch {}
      if (label || origin) links.push({ label, origin });
    }
    return links;
  }
  function formFields(form) {
    if (!form) return [];
    const walker = document.createTreeWalker(form, NodeFilter.SHOW_ELEMENT);
    const fields = []; let visited = 0, field;
    while ((field = walker.nextNode()) && visited++ < 512 && fields.length < 24) {
      if (!field.matches('input,select,textarea') || ['hidden', 'submit', 'button', 'reset', 'image'].includes(String(field.getAttribute('type') || '').toLowerCase())) continue;
      fields.push({
        type: text(field.getAttribute('type') || (field.tagName === 'SELECT' ? 'select' : field.tagName === 'TEXTAREA' ? 'textarea' : 'text')).toLowerCase(),
        label: text(field.labels?.length ? [...field.labels].map(item => item.innerText).join(' ') : field.getAttribute('aria-label') || field.getAttribute('placeholder') || field.name || ''),
        required: field.required === true, disabled: field.disabled === true
      });
    }
    return fields;
  }
  function observation(element) {
    const isLink = element.matches('a[href],area[href]') || element.getAttribute('role') === 'link' && Boolean(element.getAttribute('href'));
    const isField = element.matches('input:not([type="submit"]):not([type="button"]),select,textarea'), form = element.form || element.closest('form');
    const label = text(element.innerText || (element.matches('input[type="submit"],input[type="button"]') ? element.value : ''));
    const fields = formFields(form);
    // Arbitrary nearby page copy is not evidence of this control's behavior.
    const context = '';
    return { kind: isLink ? 'link' : isField ? 'field' : 'button', label, accessibleName: accessibleName(element, label),
      href: isLink ? element.href || element.getAttribute('href') : null, target: isLink ? element.target || '_self' : null,
      download: isLink && element.hasAttribute('download'),
      buttonType: isLink ? null : `${element.tagName.toLowerCase()}:${String(element.getAttribute('type') || (element.tagName === 'BUTTON' ? 'submit' : element.tagName.toLowerCase())).slice(0, 16)}`,
      enabled: !element.disabled && element.getAttribute('aria-disabled') !== 'true', pageUrl: location.href,
      pageOrigin: location.origin, nearbyLinks: [],
      form: form ? { method: String(form.method || 'get').toUpperCase().slice(0, 12), actionConfigured: form.hasAttribute('action'),
        action: form.hasAttribute('action') ? form.action : location.origin, fields } : null, context: text(context) };
  }
  function actionPayload(data) {
    let destinationOrigin = null;
    if (data.kind === 'link') { try { destinationOrigin = new URL(data.href, data.pageUrl).origin; } catch {} }
    const form = data.form ? { method: data.form.method, actionConfigured: data.form.actionConfigured,
      actionOrigin: data.form.actionConfigured ? TrustLayerAnalysis.safeOrigin(data.form.action) : null,
      fields: data.form.fields.slice(0, 24).map(field => ({ type: field.type, label: field.label, required: field.required, disabled: field.disabled })) } : null;
    return { kind: data.kind, label: data.label, accessibleName: data.accessibleName, elementType: data.buttonType || (data.kind === 'link' ? 'a' : 'field'),
      enabled: data.enabled, pageOrigin: data.pageOrigin, destinationOrigin, download: data.download === true, context: data.context, form };
  }
  function findActionable(event) {
    for (const item of event.composedPath()) {
      if (item === host) break;
      const found = actionable(item);
      if (found) return found;
    }
    return actionable(event.target);
  }
  function position() {
    if (!host?.isConnected || !currentTarget?.isConnected || host.dataset.trustLayerVisible !== 'true') return;
    const margin = 12, rect = currentTarget.getBoundingClientRect(), width = Math.min(324, innerWidth - margin * 2);
    const height = Math.min(card.getBoundingClientRect().height, innerHeight - margin * 2);
    const maxLeft = Math.max(margin, innerWidth - width - margin), maxTop = Math.max(margin, innerHeight - height - margin);
    const clamp = (value, max) => Math.max(margin, Math.min(max, value));
    const px = latestPointer.x, py = latestPointer.y, gap = 14;
    const candidates = [[px + gap, py + gap], [px - width - gap, py + gap], [px + gap, py - height - gap], [px - width - gap, py - height - gap],
      [rect.right + gap, rect.top], [rect.left - width - gap, rect.top], [rect.left, rect.bottom + gap], [rect.left, rect.top - height - gap]]
      .map(([x, y]) => [clamp(x, maxLeft), clamp(y, maxTop)]);
    const selector = 'a[href],area[href],button,input:not([type="hidden"]),select,textarea,summary,[role="button"],[role="link"],[role="menuitem"],[role="tab"],[role="checkbox"],[role="switch"],[role="radio"],[role="option"],[tabindex]:not([tabindex="-1"]),[contenteditable="true"]';
    const nearbyTargets = [], walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_ELEMENT);
    let node, scanned = 0;
    while ((node = walker.nextNode()) && scanned++ < 512 && nearbyTargets.length < 64) {
      if (!node.matches(selector) || node === currentTarget || node.hidden || host?.contains(node)) continue;
      const other = node.getBoundingClientRect(); if (other.width && other.height) nearbyTargets.push(other);
    }
    const overlap = (a,b) => Math.max(0,Math.min(a.x+width,b.right)-Math.max(a.x,b.left)) * Math.max(0,Math.min(a.y+height,b.bottom)-Math.max(a.y,b.top));
    const targetRect = { left: rect.left, right: rect.right, top: rect.top, bottom: rect.bottom };
    const score = ([x,y]) => {
      const box = { x, y };
      const targetPenalty = overlap(box,targetRect) * 1_000_000;
      const nearbyPenalty = nearbyTargets.reduce((sum, other) => sum + overlap(box,other), 0) * 10_000;
      return targetPenalty + nearbyPenalty + Math.abs(x-(px+gap)) + Math.abs(y-(py+gap));
    };
    const [left, top] = candidates.reduce((best, point) => score(point) < score(best) ? point : best);
    card.style.left = `${left}px`; card.style.top = `${top}px`;
  }
  function cancelDismiss() { clearTimeout(timer); timer = null; }
  function scheduleDismiss(relatedTarget) {
    if (relatedTarget && (relatedTarget === currentTarget || currentTarget?.contains(relatedTarget) || host?.contains(relatedTarget))) { cancelDismiss(); return; }
    cancelDismiss(); timer = setTimeout(() => { timer = null; if (!focused && !interacting && !isPointerOverTarget() && !isPointerOverCard()) hide(); }, DISMISS_DELAY_MS);
  }
  function isPointerOverTarget() { return currentTarget?.matches(':hover') || false; }
  function isPointerOverCard() { return card?.matches(':hover') || false; }
  function hide() {
    cancelDismiss(); requestId++; currentTarget = null; lastKey = ''; focused = false; interacting = false;
    if (host) host.dataset.trustLayerVisible = 'false';
    if (card) card.hidden = true;
  }
  function render(result, element, id) {
    if (disposed || id !== requestId || !element.isConnected || currentTarget !== element) return;
    const analysis = result?.analysis; if (!analysis || !mounted()) return;
    card.hidden = false;
    card.querySelector('[data-part="title"]').textContent = analysis.accessibleName || analysis.label || 'Unlabeled control';
    const type = analysis.kind === 'button' && /submit/.test(analysis.elementType) ? 'SUBMIT BUTTON' : analysis.kind.toUpperCase();
    let destinationHost = ''; try { destinationHost = analysis.destination ? new URL(analysis.destination).hostname : ''; } catch {}
    card.querySelector('[data-part="meta"]').textContent = `${type}${destinationHost ? ` · ${destinationHost}` : ''}`;
    const urlResult = analysis.urlAnalysis;
    const localResult = analysis.localUrlAnalysis;
    const actionIntelligence = analysis.actionIntelligence;
    const selectedAction = actionIntelligence?.requestedActions?.find(item => item.classification !== 'UNKNOWN');
    const intentLabel = `${analysis.accessibleName || ''} ${analysis.label || ''}`;
    const explicitIntentLabel = /\b(sign in|log in|login|register|sign up|create account|pay now|make payment|checkout|verify identity|verify your identity|enter otp|verification code|upload (?:a )?(?:file|document)|download|search|find|send message|contact us)\b/i.test(intentLabel);
    const purpose = (explicitIntentLabel ? selectedAction?.classification : null) || (actionIntelligence?.pagePurpose?.primary !== 'UNKNOWN' && actionIntelligence?.pagePurpose?.evidenceStrength === 'STRONG' ? actionIntelligence.pagePurpose.primary : null);
    card.querySelector('[data-part="status"]').textContent = urlResult ? `SERVER ANALYSIS · ${urlResult.classification}`
      : analysis.serverUnavailable ? `SERVER UNAVAILABLE · LOCAL ONLY${localResult?.status && localResult.status !== 'INSUFFICIENT_INFORMATION' ? ` (${localResult.status})` : ''}` : analysis.pending ? 'ANALYSIS PENDING · LOCAL ONLY'
        : analysis.notPaired ? `LOCAL ONLY · NOT CONNECTED${localResult?.status && localResult.status !== 'INSUFFICIENT_INFORMATION' ? ` (${localResult.status})` : ''}`
        : actionIntelligence ? `SERVER ANALYSIS${purpose ? ` · ${purpose.replaceAll('_', ' ')}` : ''}` : 'LOCAL ONLY';
    const requested = [...new Set((actionIntelligence?.requestedInformation || []).map(item => item.classification).filter(value => value && value !== 'UNKNOWN'))];
    const formInfo = actionIntelligence?.form || analysis.form;
    const observedFields = formInfo?.fields || [];
    const lowerName = `${analysis.accessibleName || ''} ${analysis.label || ''}`.toLowerCase();
    const fieldText = observedFields.map(field => `${field.type || ''} ${field.label || ''}`).join(' ').toLowerCase();
    const localPurpose = /\b(sign in|log in|login)\b/.test(lowerName) && /email/.test(fieldText) && /password/.test(fieldText) ? 'account login'
      : /\b(create account|register|sign up)\b/.test(lowerName) && /email/.test(fieldText) && /password/.test(fieldText) ? 'account registration'
        : /\b(pay now|make payment|checkout)\b/.test(lowerName) && /card|payment/.test(fieldText) ? 'payment' : null;
    const facts = [];
    if (analysis.enabled === false) facts.push('Disabled.');
    if (formInfo) {
      const categories = requested.length ? requested.slice(0,3).map(value => value.replaceAll('_',' ').toLowerCase()) : [...new Set(observedFields.map(field => field.label || field.type).filter(Boolean))].slice(0,3);
      facts.push(`Form requests ${categories.join(', ') || 'information'}.`);
      const configuredDestination = formInfo.destinationOrigin || formInfo.actionOrigin;
      if (configuredDestination) { try { facts.push(`Configured destination: ${new URL(configuredDestination).hostname}.`); } catch {} }
    } else if (analysis.kind === 'link' && destinationHost) facts.push(`Destination: ${destinationHost}.`);
    else if (analysis.kind === 'button') facts.push('No associated form or navigation observed.');
    const assessment = urlResult ? (urlResult.reasons || []).slice(0, 2).join(' ')
      : localResult ? (localResult.reasons || []).slice(0, 2).join(' ')
      : purpose ? `Appears to initiate ${purpose.replaceAll('_',' ').toLowerCase()}; completion not observed.` : localPurpose ? `Appears to initiate ${localPurpose}; submission not observed.` : formInfo ? 'Configured form observed; submission not observed.' : analysis.kind === 'link' ? 'Destination reputation not yet verified.' : 'Purpose not established.';
    card.querySelector('[data-part="body"]').textContent = `${facts.slice(0,3).join(' ')} ${assessment}`.trim();
    const probability = Number.isFinite(urlResult?.model?.probabilityPhishing) ? ` Model phishing probability ${(urlResult.model.probabilityPhishing * 100).toFixed(1)}%.` : '';
    const traceEvidence = actionIntelligence?.actionTrace?.steps?.map(step => `${step.knowledge}: ${step.explanation}`) || [];
    const actionEvidence = (actionIntelligence?.requestedActions || []).filter(item => item.classification !== 'UNKNOWN')
      .map(item => `INFERRED: Page Intent supports ${item.classification} from ${item.signals.join('; ')}.`);
    const informationEvidence = (actionIntelligence?.requestedInformation || []).map(item => `${item.status === 'DERIVED' ? 'INFERRED' : 'UNKNOWN'}: ${item.classification}${item.name ? ` from field label “${item.name}”` : ''} (${item.type || 'type unknown'}).`);
    const urlEvidence = urlResult
      ? `${(urlResult.limitations || []).join(' ')} Model: ${urlResult.model?.prediction || 'UNKNOWN'}${urlResult.model?.abstained ? ' (abstained)' : ''}.${probability} Rules: ${urlResult.rules?.classification || 'UNKNOWN'}; agreement: ${urlResult.agreement || 'UNKNOWN'}.`
      : localResult ? `${(localResult.limitations || []).join(' ')} Rules triggered: ${localResult.rulesTriggered?.join(', ') || 'none'}.` : '';
    const passiveEvidence = actionIntelligence ? [...traceEvidence.slice(0,3), ...actionEvidence.slice(0,2), ...informationEvidence.slice(0,4)].join(' ') : '';
    card.querySelector('[data-part="evidence"]').textContent = [urlEvidence, passiveEvidence || 'Local DOM inspection only. No action was performed.'].filter(Boolean).join(' ');
    const investigate = card.querySelector('[data-part="investigate"]');
    investigate.disabled = handoffInFlight;
    investigate.onclick = event => {
      event.stopPropagation();
      if (handoffInFlight) return;
      handoffInFlight = true;
      investigate.disabled = true;
      investigate.textContent = 'Opening…';
      chrome.runtime.sendMessage({ type: 'TRUST_LAYER_OPEN_INVESTIGATION', url: analysis.handoffUrl || element.ownerDocument.location.href,
        sourceObservation: { kind: analysis.kind, elementType: analysis.elementType, enabled: analysis.enabled, accessibleName: analysis.accessibleName, label: analysis.label, download: analysis.download === true,
          context: analysis.context, nearbyHeading: analysis.context, pageOrigin: element.ownerDocument.location.origin, form: analysis.form || null } }, response => {
        handoffInFlight = false;
        investigate.disabled = false;
        investigate.textContent = 'Investigate further';
        if (chrome.runtime.lastError || !response?.ok) { analysis.serverUnavailable = response?.unavailable === true; analysis.concern = response?.error || 'Trust Layer Console is unavailable.'; render({ analysis }, element, id); }
      });
    };
    host.dataset.trustLayerVisible = 'true'; position();
  }
  function onPointer(event) {
    latestPointer = { x: event.clientX, y: event.clientY };
    const path = event.composedPath();
    if (path.includes(host)) { cancelDismiss(); return; }
    const element = findActionable(event);
    if (!element) { if (currentTarget && !isPointerOverCard()) scheduleDismiss(); return; }
    const data = observation(element), key = JSON.stringify(data);
    cancelDismiss();
    if (key === lastKey && currentTarget === element) { position(); return; }
    requestId++; const id = requestId; currentTarget = element; lastKey = key;
    if (!mounted() || !enabled) return;
    const startedAt = performance.now();
    const result = { analysis: TrustLayerAnalysis.analyze(data) };
    result.analysis.pending = true;
    render(result, element, id);
    const localLatency = performance.now();
    host.dataset.trustLayerLocalLatencyMs = String(Math.round(localLatency - startedAt));
    chrome.runtime.sendMessage({ type: 'TRUST_LAYER_ANALYZE_ACTION', observation: actionPayload(data) }, response => {
      if (disposed || id !== requestId || currentTarget !== element) return;
      if (response?.ok && response.analysis) result.analysis.actionIntelligence = response.analysis;
      if (data.kind !== 'link') {
        result.analysis.pending = false;
        if (!response?.ok) { result.analysis.serverUnavailable = response?.unavailable === true; result.analysis.notPaired = response?.paired === false; }
      }
      render(result, element, id);
    });
    if (data.kind !== 'link') return;
    chrome.runtime.sendMessage({ type: 'TRUST_LAYER_ANALYZE_URL', url: data.href }, response => {
      if (disposed || id !== requestId || currentTarget !== element) return;
      result.analysis.pending = false;
      if (response?.ok && response.analysis) result.analysis.urlAnalysis = response.analysis;
      else {
        result.analysis.serverUnavailable = response?.unavailable === true || chrome.runtime.lastError !== undefined;
        result.analysis.notPaired = response?.paired === false;
        if (response?.localAnalysis) result.analysis.localUrlAnalysis = response.localAnalysis;
        result.analysis.concern = 'Local URL observations remain available. Server intelligence is unavailable, so no server risk classification is available.';
      }
      render(result, element, id);
    });
  }
  function refreshPointerTarget() {
    if (disposed || !enabled) return;
    let target = document.elementFromPoint(latestPointer.x, latestPointer.y);
    for (let depth = 0; depth < 4 && target?.shadowRoot?.elementFromPoint; depth++) target = target.shadowRoot.elementFromPoint(latestPointer.x, latestPointer.y) || target;
    if (!target || host?.contains(target)) return;
    const path = []; let node = target;
    while (node && path.length < 32) { path.push(node); node = node.parentElement || node.getRootNode?.().host || null; }
    path.push(document, window);
    onPointer({ target, clientX: latestPointer.x, clientY: latestPointer.y, relatedTarget: null, composedPath: () => path });
  }
  function onPageScroll(event) {
    if (host?.contains(event.target)) return;
    refreshPointerTarget();
    position();
  }
  let pageMutationTimer = null;
  let lastStructuralFingerprint = '';

  function resetSpaState() {
    if (location.href !== lastPageHref) {
      lastPageHref = location.href;
      lastStructuralFingerprint = '';
      lastKey = '';
      hide();
    }
  }

  function checkPageStructuralChanges(records) {
    if (disposed || !enabled) return;
    resetSpaState();
    let foundMeaningful = false;
    const limit = Math.min(records.length, 256);
    for (let i = 0; i < limit; i++) {
      const record = records[i];
      if (record.type === 'childList') {
        for (const node of record.addedNodes) {
          if (node.nodeType !== 1 || node.id === HOST_ID) continue;
          if (node.tagName === 'FORM' || node.matches?.('input[type="password"], [role="dialog"], dialog, [aria-modal="true"]') ||
              node.querySelector?.('form, input[type="password"], [role="dialog"], dialog, [aria-modal="true"]')) {
            foundMeaningful = true;
            break;
          }
        }
      } else if (record.type === 'attributes') {
        if (['action', 'method', 'type'].includes(record.attributeName)) {
          foundMeaningful = true;
          break;
        }
      }
      if (foundMeaningful) break;
    }
    if (!foundMeaningful) return;

    clearTimeout(pageMutationTimer);
    pageMutationTimer = setTimeout(() => {
      if (disposed || !enabled) return;
      const forms = Array.from(document.querySelectorAll('form')).slice(0, 4);
      const sensitiveInputs = Array.from(document.querySelectorAll('input[type="password"], input[name*="otp" i], input[name*="pin" i], input[name*="token" i]')).slice(0, 8);
      const dialogs = Array.from(document.querySelectorAll('[role="dialog"], dialog, [aria-modal="true"]')).slice(0, 2);

      if (!forms.length && !sensitiveInputs.length && !dialogs.length) return;

      const actions = forms.map(f => {
        try { return new URL(f.action || '', location.href).origin; } catch { return 'unknown'; }
      }).join(',');
      const inputTypes = sensitiveInputs.map(i => i.type || 'text').join(',');
      const fingerprint = `${location.origin}:${actions}:${inputTypes}:dialogs=${dialogs.length}`;

      if (fingerprint === lastStructuralFingerprint) return;
      lastStructuralFingerprint = fingerprint;

      const mainForm = forms[0];
      const formFields = sensitiveInputs.map(input => ({
        type: (input.type || 'text').toLowerCase().slice(0, 24),
        label: (input.getAttribute('aria-label') || input.name || input.placeholder || 'field').slice(0, 120),
        required: input.required === true,
        disabled: input.disabled === true
      })).slice(0, 12);

      const observation = {
        kind: 'field',
        label: (sensitiveInputs[0]?.getAttribute('aria-label') || sensitiveInputs[0]?.name || 'credentials').slice(0, 120),
        accessibleName: (sensitiveInputs[0]?.getAttribute('aria-label') || 'credentials').slice(0, 120),
        elementType: 'input:password',
        enabled: true,
        pageOrigin: location.origin,
        context: dialogs.length ? 'Modal overlay / dialog observed' : 'Dynamic form injected',
        download: false,
        form: mainForm ? {
          actionConfigured: Boolean(mainForm.getAttribute('action')),
          method: (mainForm.method || 'GET').toUpperCase().slice(0, 10),
          actionOrigin: mainForm.action ? (() => { try { return new URL(mainForm.action).origin; } catch { return null; } })() : null,
          fields: formFields
        } : null
      };

      chrome.runtime.sendMessage({
        type: 'TRUST_LAYER_PAGE_MUTATION_ASSESSMENT',
        observation
      }, () => {});
    }, 250);
  }

  const mutations = new MutationObserver(records => {
    if (disposed || !records.length) return;
    if (currentTarget) {
      clearTimeout(mutationTimer);
      mutationTimer = setTimeout(refreshPointerTarget, 100);
    }
    checkPageStructuralChanges(records);
  });
  mutations.observe(document.documentElement, { subtree: true, childList: true, attributes: true,
    attributeFilter: ['href', 'aria-label', 'aria-labelledby', 'aria-describedby', 'title', 'type', 'disabled', 'required', 'name', 'placeholder', 'action', 'method', 'role', 'hidden', 'aria-hidden', 'aria-disabled', 'aria-checked', 'aria-selected', 'aria-expanded', 'aria-modal'] });
  function onPointerOut(event) {
    if (!currentTarget) return;
    const fromTarget = actionable(event.target) === currentTarget || currentTarget.contains(event.target);
    const fromCard = event.composedPath().includes(host);
    if (!fromTarget && !fromCard) return;
    const toTarget = event.relatedTarget instanceof Node && (event.relatedTarget === currentTarget || currentTarget.contains(event.relatedTarget));
    const toCard = event.composedPath().includes(host) || (event.relatedTarget instanceof Node && host?.contains(event.relatedTarget));
    if (!toTarget && !toCard) scheduleDismiss(event.relatedTarget);
  }
  document.addEventListener('pointerover', onPointer, { passive: true, capture: true, signal: listeners.signal });
  document.addEventListener('pointerout', onPointerOut, { passive: true, capture: true, signal: listeners.signal });
  document.addEventListener('focusin', event => { if (host?.contains(event.target)) { focused = true; cancelDismiss(); } }, { capture: true, signal: listeners.signal });
  document.addEventListener('focusout', event => { if (host?.contains(event.target) && !host.contains(event.relatedTarget)) { focused = false; scheduleDismiss(event.relatedTarget); } }, { capture: true, signal: listeners.signal });
  document.addEventListener('scroll', onPageScroll, { passive: true, capture: true, signal: listeners.signal });
  window.addEventListener('resize', position, { passive: true, signal: listeners.signal });
  window.addEventListener('popstate', () => { resetSpaState(); refreshPointerTarget(); }, { passive: true, signal: listeners.signal });
  window.addEventListener('hashchange', refreshPointerTarget, { passive: true, signal: listeners.signal });
  window.addEventListener('pagehide', dispose, { passive: true, signal: listeners.signal });
  chrome.runtime.onMessage.addListener(onRuntimeMessage);
  function onRuntimeMessage(msg) {
    if (msg?.type === 'TRUST_LAYER_SPA_NAVIGATED') resetSpaState();
  }
  chrome.runtime.sendMessage({ type: 'TRUST_LAYER_GET_PREFERENCES' }, pref => { if (!chrome.runtime.lastError) enabled = pref?.enabled !== false; });
  chrome.storage.onChanged.addListener(onStorageChanged);
  function onStorageChanged(changes) { if (changes.enabled) { enabled = changes.enabled.newValue !== false; if (!enabled) hide(); } }
  function dispose() {
    if (disposed) return; disposed = true; cancelDismiss(); clearTimeout(mutationTimer); clearTimeout(pageMutationTimer); mutations.disconnect(); listeners.abort(); chrome.storage.onChanged.removeListener(onStorageChanged); chrome.runtime.onMessage.removeListener(onRuntimeMessage);
    requestId++; host?.remove(); if (window[CONTROLLER_KEY] === root) delete window[CONTROLLER_KEY];
  }
})();
