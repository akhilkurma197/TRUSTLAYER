/**
 * Scam Oracle engine. Pure and deterministic: no DOM, no network, no storage, no chrome APIs, no model. It reads structured evidence (concept ids
 * with a type and a source), matches it against versioned playbooks, and returns findings that keep three things apart:
 *   OBSERVED   what the evidence actually shows (stages, evidence, where each piece came from)
 *   INFERRED   what that evidence resembles ("this resembles a parcel-fee scam"), with the reasoning
 *   PREDICTED  what might come next. Always phrased as possible, never as a fact, and never counted toward confidence.
 *
 * Confidence is built from independent evidence, not from how often a word appears: each distinct indicator counts once, evidence of a single
 * kind can never rise above a note, structure that supports the claim (a real form) matters more than wording, and contradicting or
 * legitimate context reduces it multiplicatively. Page content is untrusted: the engine never follows or executes anything it contains.
 */
(() => {
  const L = Object.freeze({ NONE: 0, INFORMATIONAL: 1, SUSPICIOUS: 2, HIGH_CONFIDENCE: 3, IMMEDIATE: 4 });
  const JOURNEY_IDLE_MS = 30 * 60_000, EVIDENCE_TTL_MS = 30 * 60_000, PUPPET_TTL_MS = 20 * 60_000, MAX_EVIDENCE = 80, MAX_SOURCES = 4;
  const clamp = (x, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, x));
  const TYPES = new Set(['TEXT', 'FORM', 'URL', 'BRAND', 'LINK', 'CLIPBOARD', 'EVENT', 'CONTEXT', 'REDIRECT']);
  const STRUCTURE_TYPES = new Set(['FORM', 'CLIPBOARD', 'EVENT', 'BRAND', 'REDIRECT']);

  // ── Journeys: the evidence of one sequence of related pages, in memory, expiring ───────────────────────────────────────────────────
  const createJourney = (now = Date.now()) => ({ v: 1, id: Math.random().toString(36).slice(2, 10), startedAt: now, lastAt: now, hops: 0, evidence: {}, shown: {}, dismissed: {} });
  const isExpired = (journey, now = Date.now()) => !journey || now - journey.lastAt > JOURNEY_IDLE_MS;
  function expire(journey, now = Date.now()) {
    for (const [id, ev] of Object.entries(journey.evidence)) if (now - ev.lastAt > EVIDENCE_TTL_MS) delete journey.evidence[id];
    return journey;
  }
  /** @param {{ id: string, type: string, source: string, strength?: number }[]} items */
  function addEvidence(journey, items, now = Date.now()) {
    const added = [];
    for (const item of items || []) {
      if (!item || typeof item.id !== 'string' || !/^[a-z0-9_.]{3,60}$/.test(item.id) || !TYPES.has(item.type)) continue;
      const strength = clamp(Number.isFinite(item.strength) ? item.strength : 0.5);
      const had = journey.evidence[item.id];
      if (had) { had.lastAt = now; had.strength = Math.max(had.strength, strength); had.count = Math.min(99, had.count + 1); if (!had.sources.includes(item.source) && had.sources.length < MAX_SOURCES) had.sources.push(String(item.source).slice(0, 30)); continue; }
      if (Object.keys(journey.evidence).length >= MAX_EVIDENCE) continue;
      journey.evidence[item.id] = { id: item.id, type: item.type, sources: [String(item.source || 'unknown').slice(0, 30)], strength, count: 1, firstAt: now, lastAt: now, hop: journey.hops };
      added.push(item.id);
    }
    journey.lastAt = now; return added;
  }
  const noteHop = (journey, now = Date.now()) => { journey.hops = Math.min(99, journey.hops + 1); journey.lastAt = now; };

  // ── Matching and confidence ────────────────────────────────────────────────────────────────────────────────────────────────────
  function evaluatePlaybook(pb, ev) {
    const has = id => Object.prototype.hasOwnProperty.call(ev, id);
    const matched = Object.entries(pb.indicators).filter(([id]) => has(id)).map(([id, spec]) => ({ id, spec, ev: ev[id], p: clamp(spec.w * ev[id].strength) }));
    if (!matched.some(m => m.spec.role === 'initial')) return null;                                   // needs a real starting indicator, not just supporting words
    for (const rule of pb.suppress || []) if (rule.whenAll.every(has) && !(rule.unlessAny || []).some(has)) return { playbook: pb, level: L.NONE, confidence: 0, suppressed: true, reason: rule.reason };
    // Each distinct indicator counts once, however often it appears: repeated copies are not independent evidence.
    const base = 1 - matched.reduce((miss, m) => miss * (1 - m.p), 1);
    const types = new Set(matched.map(m => m.ev.type));
    const diversity = types.size >= 3 ? 1 : types.size === 2 ? 0.93 : 0.62;
    const observed = pb.stages.map((s, index) => ({ s, index, ok: (s.requires.all ? s.requires.all.every(has) : true) && (s.requires.any ? s.requires.any.some(has) : true) }));
    const stagesObserved = observed.filter(o => o.ok), stagesMentioned = observed.filter(o => !o.ok && (o.s.mentionedBy || []).some(has));
    const sequence = Math.min(0.16, 0.07 * Math.max(0, stagesObserved.length - 1));
    const contradicting = Object.entries(pb.contradictions || {}).filter(([id]) => has(id));
    const factor = contradicting.reduce((f, [, penalty]) => f * (1 - penalty), 1);
    let confidence = clamp((base * diversity + sequence) * factor, 0, 0.99);
    // Wording and an address score cannot show that a page actually asks for anything. For playbooks about requests (payments, details), something the page itself
    // does or is (a form, a claimed identity, a clipboard write, an action the person took, a redirect) must support the claim before it can be more than a note.
    if ((pb.needsStructure ?? true) && !matched.some(m => STRUCTURE_TYPES.has(m.ev.type))) confidence = Math.min(confidence, pb.thresholds.suspicious - 0.01);
    if (types.size === 1) confidence = Math.min(confidence, pb.singleTypeCap ?? 0.44);               // one kind of evidence can never be more than a note (unless a playbook says wording alone may reach suspicious)
    const danger = (pb.dangerous || []).filter(d => d.evidence.some(has));
    let level = confidence < pb.thresholds.info ? L.NONE : confidence < pb.thresholds.suspicious ? L.INFORMATIONAL : confidence < pb.thresholds.high ? L.SUSPICIOUS : L.HIGH_CONFIDENCE;
    if (level === L.HIGH_CONFIDENCE && !(types.size >= 2 && stagesObserved.length >= 2)) level = L.SUSPICIOUS;   // a high-confidence call needs independent kinds and a sequence
    if (danger.length && level >= L.SUSPICIOUS) level = L.IMMEDIATE;
    return { playbook: pb, level, confidence: +confidence.toFixed(3), matched, types: [...types], stagesObserved, stagesMentioned, contradicting, danger, base: +base.toFixed(3), diversity, sequence, factor: +factor.toFixed(3) };
  }

  const labelOf = (labels, id) => labels[id] || id;
  function describe(r, labels) {
    const pb = r.playbook; const stages = pb.stages;
    const observed = r.stagesObserved.map(o => ({ id: o.s.id, label: o.s.label, evidence: [...(o.s.requires.any || []), ...(o.s.requires.all || [])].filter(id => r.matched.some(m => m.id === id)) }));
    const current = observed.length ? observed.reduce((a, b) => (stages.findIndex(s => s.id === b.id) > stages.findIndex(s => s.id === a.id) ? b : a)) : null;
    const seen = new Set(observed.map(o => o.id));
    // Predictions come only from what has been observed, are limited to three, and are labelled as possible.
    const predictions = []; const added = new Set();
    for (const o of observed) for (const n of pb.next?.[o.id] || []) if (!seen.has(n.stage) && !added.has(n.stage) && predictions.length < 3) { added.add(n.stage); predictions.push({ stage: n.stage, kind: 'PREDICTED', phrase: 'Possible next step', text: n.text, why: n.why }); }
    const finding = {
      playbookId: pb.id, playbookVersion: pb.version, category: pb.category, title: pb.title, level: r.level, levelName: ['NONE', 'INFORMATIONAL', 'SUSPICIOUS', 'HIGH_CONFIDENCE', 'IMMEDIATE'][r.level], confidence: r.confidence,
      observed: { stages: observed, current: current ? current.label : null, mentioned: r.stagesMentioned.map(o => ({ id: o.s.id, label: o.s.label, note: 'mentioned in wording, not supported by the page’s structure' })) },
      evidence: r.matched.map(m => ({ id: m.id, label: labelOf(labels, m.id), type: m.ev.type, sources: [...m.ev.sources], strength: +m.ev.strength.toFixed(2), firstAt: m.ev.firstAt, lastAt: m.ev.lastAt, provenance: 'OBSERVED' })),
      inferences: [{ kind: 'INFERRED', text: `This page resembles a ${pb.title}.`, basis: `${r.matched.length} distinct indicator${r.matched.length === 1 ? '' : 's'} from ${r.types.length} kind${r.types.length === 1 ? '' : 's'} of evidence (${r.types.join(', ').toLowerCase()}).` },
        ...r.contradicting.map(([id]) => ({ kind: 'INFERRED', text: `${labelOf(labels, id)} argues against this.`, basis: 'It reduces the confidence.' }))],
      predictions, risk: pb.risk, action: pb.action, danger: r.danger.map(d => d.label), contradictions: r.contradicting.map(([id, penalty]) => ({ id, label: labelOf(labels, id), penalty })),
      model: { base: r.base, independentKinds: r.types.length, sequenceBonus: +r.sequence.toFixed(2), contradictionFactor: r.factor }
    };
    return finding;
  }

  /** @returns {object[]} findings, strongest first. Only playbooks that matched and were not suppressed are returned. */
  function evaluate(journey, playbooks, labels = {}, now = Date.now()) {
    expire(journey, now);
    const out = [];
    for (const pb of playbooks) { const r = evaluatePlaybook(pb, journey.evidence); if (r && !r.suppressed && r.level > L.NONE) out.push(describe(r, labels)); }
    return out.sort((a, b) => b.level - a.level || b.confidence - a.confidence);
  }

  // ── What to show, and not to repeat ───────────────────────────────────────────────────────────────────────────────────────────────
  /**
   * Quiet by design: informational matches stay in the panel. An in-page card appears when a finding first reaches a level, or climbs to a higher one,
   * never twice for the same level, never after it was dismissed (unless it climbs), and at most three cards per journey.
   */
  function shouldShowInPage(journey, finding, maxCards = 3) {
    if (finding.level < L.SUSPICIOUS) return false;
    const shown = journey.shown[finding.playbookId] || 0, dismissedAt = journey.dismissed[finding.playbookId] || 0;
    if (finding.level <= shown) return false;
    if (dismissedAt && finding.level <= dismissedAt) return false;
    return Object.keys(journey.shown).length < maxCards || shown > 0;
  }
  const markShown = (journey, finding) => { journey.shown[finding.playbookId] = Math.max(journey.shown[finding.playbookId] || 0, finding.level); };
  const dismiss = (journey, playbookId, level) => { journey.dismissed[playbookId] = Math.max(journey.dismissed[playbookId] || 0, level || L.SUSPICIOUS); };

  // ── Puppet Alarm: a short-lived, minimal cross-site context ─────────────────────────────────────────────────────────────────────────
  /**
   * Signals are only {kind, at}: no address, no page content. The alarm needs a meaningful combination: at least two different kinds of signal,
   * at least one of which is an instruction or pressure (visiting a remote-access tool's own site is ordinary and never enough), and then a banking page.
   */
  const PUPPET_KINDS = Object.freeze(['support_pressure', 'remote_instruction', 'session_code', 'remote_tool_visit']);
  function activePuppetSignals(signals, now = Date.now()) { return (signals || []).filter(s => PUPPET_KINDS.includes(s.kind) && now - s.at <= PUPPET_TTL_MS && now - s.at >= 0).slice(-8); }
  function addPuppetSignal(signals, kind, now = Date.now()) {
    if (!PUPPET_KINDS.includes(kind)) return signals || [];
    const kept = activePuppetSignals(signals, now).filter(s => s.kind !== kind); kept.push({ kind, at: now }); return kept.slice(-8);
  }
  function evaluatePuppet(signals, { onBankingPage }, now = Date.now()) {
    const active = activePuppetSignals(signals, now); const kinds = [...new Set(active.map(s => s.kind))];
    const guiding = kinds.filter(k => k !== 'remote_tool_visit');
    const fire = Boolean(onBankingPage) && kinds.length >= 2 && guiding.length >= 1;
    return { fire, kinds, expiresAt: active.length ? Math.min(...active.map(s => s.at)) + PUPPET_TTL_MS : null };
  }

  // ── Evidence normalisation: what the page and the extension's existing checks reported, as typed evidence ───────────────────────────
  /**
   * @param {{ concepts?: {id:string,count:number}[], forms?: object, orgClaims?: string[], registrable?: string, urlCategory?: string, linkMismatch?: boolean,
   *           knownCaptcha?: boolean, remoteProvider?: boolean, events?: string[], clipboard?: { ids: string[], programmatic: boolean }, redirectAfterPayment?: boolean }} sig
   * Nothing here carries page text: concepts are ids, forms are counts of field kinds, and the URL result is the existing URL Model 4.0.0 category.
   */
  function normaliseSignals(sig, lex) {
    const items = [];
    for (const c of sig.concepts || []) items.push({ id: c.id, type: 'TEXT', source: 'page-wording', strength: lex.strengthOf(c.id) });
    for (const id of lex.formEvidence(sig.forms || {})) items.push({ id, type: 'FORM', source: 'page-structure', strength: 0.85 });
    // A name on the page is only meaningful against the address it appears on, and the existing domain intelligence says which it is.
    for (const orgId of sig.orgClaims || []) {
      const org = lex.orgById(orgId); if (!org || !sig.registrable) continue;
      items.push(lex.isOfficialFor(org, sig.registrable) ? { id: 'context.official_domain', type: 'CONTEXT', source: 'domain-intelligence', strength: 1 } : { id: 'brand.org_mismatch', type: 'BRAND', source: 'domain-intelligence', strength: 0.85 });
    }
    // The URL model's verdict only ever adds evidence. A quiet result is not evidence of safety and removes nothing.
    const urlStrength = { HIGH_RISK: 0.9, SUSPICIOUS: 0.7, CAUTION: 0.4 }[sig.urlCategory]; if (urlStrength) items.push({ id: 'url.deception', type: 'URL', source: 'url-model', strength: urlStrength });
    if (sig.linkMismatch) items.push({ id: 'link.mismatch', type: 'LINK', source: 'link-lens', strength: 0.8 });
    if (sig.knownCaptcha) items.push({ id: 'context.known_captcha_provider', type: 'CONTEXT', source: 'page-structure', strength: 1 });
    if (sig.remoteProvider) items.push({ id: 'context.remote_access_provider', type: 'CONTEXT', source: 'domain-intelligence', strength: 0.8 });
    for (const e of sig.events || []) if (['payment_focus', 'otp_focus'].includes(e)) items.push({ id: `event.${e}`, type: 'EVENT', source: 'credential-guard', strength: 0.9 });
    if (sig.clipboard) { for (const id of sig.clipboard.ids || []) items.push({ id, type: 'CLIPBOARD', source: 'clipboard-hook', strength: 0.9 }); if (sig.clipboard.programmatic) items.push({ id: 'clipboard.programmatic_write', type: 'CLIPBOARD', source: 'clipboard-hook', strength: 0.6 }); }
    if (sig.redirectAfterPayment) items.push({ id: 'redirect.after_payment', type: 'REDIRECT', source: 'navigation', strength: 0.7 });
    return items;
  }

  globalThis.TrustLayerOracle = Object.freeze({ normaliseSignals, LEVEL: L, JOURNEY_IDLE_MS, EVIDENCE_TTL_MS, PUPPET_TTL_MS, MAX_EVIDENCE, PUPPET_KINDS, createJourney, isExpired, expire, addEvidence, noteHop, evaluate, shouldShowInPage, markShown, dismiss, activePuppetSignals, addPuppetSignal, evaluatePuppet });
})();
