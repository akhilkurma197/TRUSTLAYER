(() => {
  const MAX_LABEL = 180;
  const clean = value => String(value || '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, MAX_LABEL);
  const safeOrigin = value => { try { const u = new URL(value); return ['http:', 'https:'].includes(u.protocol) ? u.origin : null; } catch { return null; } };
  const sensitiveParam = /token|auth|secret|password|passwd|otp|one.?time|verification.?code|code$|(?:api|client|access|refresh)[_-]?key|credential|email|phone|account|state|nonce|jwt|bearer|ticket|assertion|sso|session|signature|(?:^|[_-])sig(?:$|[_-])/i;
  const sanitizeTarget = value => {
    const url = new URL(value);
    url.username = ''; url.password = '';
    for (const key of [...url.searchParams.keys()]) if (sensitiveParam.test(key)) url.searchParams.delete(key);
    url.hash = '';
    return url.toString();
  };
  function analyze(element) {
    if (!element || !['link', 'button', 'field'].includes(element.kind)) return null;
    const label = clean(element.label) || 'Unlabelled control';
    const context = clean(element.context);
    if (element.kind === 'link') {
      let destination;
      try { destination = new URL(element.href, element.pageUrl); } catch { return { label, kind: 'link', status: 'UNKNOWN', concern: 'The destination could not be parsed safely.', destination: null }; }
      if (!['http:', 'https:'].includes(destination.protocol)) return { label, kind: 'link', status: 'REVIEW', concern: `Unsupported destination scheme: ${destination.protocol}`, destination: null };
      const origin = destination.origin;
      const relation = origin === element.pageOrigin ? 'same-origin' : 'external origin';
      const host = destination.hostname.toLowerCase();
      const unicodeHost = /[^\x00-\x7f]/.test(host);
      const ipHost = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
      const userInfo = Boolean(destination.username || destination.password);
      const suspicious = unicodeHost || ipHost || userInfo || destination.protocol !== 'https:';
      const notes = [];
      if (relation === 'external origin') notes.push('The destination is on a different origin; that alone does not indicate harm.');
      if (destination.protocol === 'http:') notes.push('The destination uses unencrypted HTTP.');
      if (unicodeHost) notes.push('The hostname contains non-ASCII characters.');
      if (ipHost) notes.push('The destination uses an IP address as its host.');
      if (userInfo) notes.push('The URL includes user information.');
      return { label, accessibleName: clean(element.accessibleName) || label, kind: 'link', elementType: 'a', enabled: element.enabled !== false, status: 'LOADING', destination: origin, relation,
        concern: notes.join(' ') || 'URL-only production intelligence is loading.', context, pageOrigin: safeOrigin(element.pageUrl),
        download: element.download === true, handoffUrl: sanitizeTarget(destination.href) };
    }
    const form = element.form;
    const actionConfigured = form?.actionConfigured === true;
    const destinationOrigin = actionConfigured && form?.action ? safeOrigin(form.action) : null;
    const defaultActionOrigin = form && !actionConfigured ? safeOrigin(element.pageOrigin) : null;
    const categories = [...new Set((form?.fields || []).map(field => clean(field.type).toLowerCase()).filter(Boolean))].slice(0, 12);
    const external = destinationOrigin && destinationOrigin !== element.pageOrigin;
    const fieldNames = [...new Set((form?.fields || []).map(field => clean(field.label)).filter(Boolean))].slice(0, 12);
    const pieces = [];
    if (element.enabled === false) pieces.push(`OBSERVED: ${element.kind === 'field' ? 'The field' : 'The control'} is disabled.`);
    else pieces.push(`OBSERVED: ${element.kind === 'field' ? 'The field' : 'The control'} is enabled; no action was performed.`);
    if (clean(element.accessibleName) || label !== 'Unlabelled control') pieces.push(`INFERRED: It appears intended to ${clean(element.accessibleName || label)} based on its accessible or visible label.`);
    if (form) {
      pieces.push(`OBSERVED: An associated form is configured with ${form.method || 'an unknown method'}.`);
      if (categories.length) pieces.push(`OBSERVED: Field types include ${categories.join(', ')}.`);
      if (fieldNames.length) pieces.push(`OBSERVED: Field labels include ${fieldNames.join(', ')}.`);
      if (actionConfigured && destinationOrigin) pieces.push(`OBSERVED: Its explicit action attribute resolves to ${destinationOrigin}.`);
      else if (!actionConfigured) pieces.push('OBSERVED: The form has no explicit action attribute.');
      if (defaultActionOrigin) pieces.push(`INFERRED: Without an action attribute, the browser normally targets the current page origin ${defaultActionOrigin}.`);
      pieces.push('UNKNOWN: No submission or information transmission was observed.');
      if (destinationOrigin) pieces.push(`PREDICTED: If submitted by the user, the form may send its configured fields to ${destinationOrigin}.`);
    } else pieces.push('UNKNOWN: No link destination or form association was observed; actual behavior cannot be established passively.');
    if (context) pieces.push(`INFERRED: Nearby heading: ${context}; this context does not prove behavior.`);
    return { label, accessibleName: clean(element.accessibleName) || label, kind: element.kind, elementType: clean(element.buttonType).toLowerCase() || 'button', enabled: element.enabled !== false, status: form ? 'OBSERVED' : 'UNKNOWN', destination: destinationOrigin || defaultActionOrigin,
      relation: external ? 'external form destination' : destinationOrigin ? 'same-origin form destination' : defaultActionOrigin ? 'browser default uses current page origin' : null,
      concern: pieces.join(' '), context, evidenceStages: ['OBSERVED', 'INFERRED', 'UNKNOWN'],
      form: form ? { method: form.method, actionConfigured, actionOrigin: destinationOrigin, defaultActionOrigin, fields: (form.fields || []).slice(0, 24).map(field => ({ type: clean(field.type).toLowerCase(), label: clean(field.label), required: field.required === true, disabled: field.disabled === true })) } : null,
      handoffUrl: element.pageUrl ? sanitizeTarget(element.pageUrl) : null };
  }
  function assessUrlLocally(value, { degraded = true, reasonPrefix = '' } = {}) {
    const engine = globalThis.TrustLayerUrlIntelligenceV2?.URLDecisionEngine;
    if (!engine) return null;
    let safe;
    try { safe = sanitizeTarget(value); } catch {
      return {
        status: 'ANALYSIS_FAILED',
        state: 'ANALYSIS_FAILED',
        source: degraded ? 'LOCAL_DEGRADED' : 'LOCAL_EARLY',
        degraded,
        headline: 'URL could not be parsed safely',
        summary: 'Local URL parsing failed for this destination.',
        reasons: ['Malformed or unsupported URL structure.'],
        rulesTriggered: [],
        limitations: ['Local-only canonical URL parsing failed.']
      };
    }

    const res = engine.evaluateUrl({ targetUrl: safe });
    const rawDecision = res.decision || 'INSUFFICIENT_INFORMATION';
    // Critical Milestone 7 rule: never report missing backend analysis as LOW_CONCERN or SAFE.
    const downgradedFromLowConcern = degraded && rawDecision === 'LOW_CONCERN';
    const state = downgradedFromLowConcern ? 'INSUFFICIENT_INFORMATION' : rawDecision;

    const triggered = (res.rules?.rulesTriggered || []).map(r => r.name || r.id).filter(Boolean).slice(0, 5);
    const reasons = [];
    if (reasonPrefix) reasons.push(reasonPrefix);
    if (downgradedFromLowConcern) {
      reasons.push('Local URL checks found no structural risk, but server analysis is unavailable so safety cannot be verified.');
    } else if (res.explanation) {
      reasons.push(res.explanation);
    }
    if (res.identity?.isImpersonation && res.identity?.targetedBrand) {
      reasons.push(`Possible brand impersonation targeting ${res.identity.targetedBrand}.`);
    }
    if (res.ml?.status === 'SUCCESS' && !res.ml.abstain && Number.isFinite(res.ml.probabilityPhishing)) {
      reasons.push(`Local URL model phishing probability: ${(res.ml.probabilityPhishing * 100).toFixed(1)}%.`);
    } else if (res.ml?.abstain) {
      reasons.push('Local URL model abstained due to uncertainty.');
    }

    const headlineMap = {
      HIGH_RISK: 'High risk signals detected locally',
      CAUTION: 'Caution: suspicious URL indicators detected locally',
      INSUFFICIENT_INFORMATION: degraded
        ? 'Insufficient information (local checks only)'
        : 'Insufficient information',
      ANALYSIS_FAILED: 'Local URL analysis failed',
      LOW_CONCERN: 'Low concern locally (checking server...)'
    };

    return {
      status: state,
      state,
      rawLocalDecision: rawDecision,
      source: degraded ? 'LOCAL_DEGRADED' : 'LOCAL_EARLY',
      degraded,
      headline: headlineMap[state] || 'Local URL assessment',
      summary: reasons[0] || res.explanation || 'Local URL Intelligence V2 evaluation completed.',
      reasons: reasons.slice(0, 6),
      rulesTriggered: triggered,
      ruleScore: res.rules?.ruleScore ?? 0,
      riskCategory: res.riskCategory || null,
      riskIndex: res.riskIndex ?? null,
      explanation: res.explanation || null,
      // What this device found, each with the reason the rule or model gave. Nothing here comes from the server.
      signals: [
        ...(res.rules?.rulesTriggered || []).slice(0, 6).map(r => ({ title: String(r.name || r.ruleId || 'URL rule').replace(/_/g, ' ').toLowerCase(), line: String(r.explanation || '').slice(0, 240), severity: r.severity || null, basis: 'rule' })),
        ...(res.identity?.isImpersonation && res.identity?.targetedBrand ? [{ title: 'possible brand imitation', line: `The address resembles ${String(res.identity.targetedBrand).slice(0, 40)}.`, severity: null, basis: 'rule' }] : []),
        ...(res.ml?.status === 'SUCCESS' && !res.ml.abstain && res.ml.prediction === 'PHISHING' ? [{ title: 'URL model', line: `The URL model (version ${res.ml.modelVersion}) places this address with known phishing addresses. The model is not calibrated.`, severity: null, basis: 'model' }] : [])
      ],
      // Set only when no category could be given, so "no result" always says why.
      unavailableReason: res.riskCategory === 'INSUFFICIENT_EVIDENCE' || res.ml?.status !== 'SUCCESS'
        ? [res.explanation, res.ml?.status && res.ml.status !== 'SUCCESS' ? `URL model status: ${res.ml.status}.` : null, res.ml?.abstainReason].filter(Boolean).join(' ').slice(0, 300) || 'The URL model could not score this address.' : null,
      modelVersion: res.ml?.modelVersion || null,
      model: res.ml ? {
        name: res.ml.modelName || null,
        version: res.ml.modelVersion || null,
        prediction: res.ml.prediction || 'UNKNOWN',
        probabilityPhishing: res.ml.probabilityPhishing ?? null,
        abstained: res.ml.abstain === true
      } : null,
      identity: res.identity || null,
      limitations: [
        'Local-only canonical URL Intelligence V2 assessment.',
        ...(degraded ? ['Backend Quick Protection is unavailable; full server intelligence was not applied.'] : []),
        ...(res.limitations || [])
      ].slice(0, 6)
    };
  }

  globalThis.TrustLayerAnalysis = Object.freeze({ analyze, clean, safeOrigin, sanitizeTarget, assessUrlLocally });
})();
