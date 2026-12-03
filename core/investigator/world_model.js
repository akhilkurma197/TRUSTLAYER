/**
 * Trust Layer 2.0 — Behavioural Digital Twin (investigator world model).
 *
 * An evidence-backed model of the website built ONLY from verified observations:
 * states, elements, transitions, information requests, destinations, claims and an
 * exploration frontier. Every record carries an epistemic label and evidence refs.
 * Coverage is reported as explored/discovered — never as "complete".
 */
import { createHash } from 'node:crypto';
import { parseDomainAnatomy } from '../identity/public_suffix.js';
import { classifyField } from '../intelligence/page_understanding.js';
import { NODE, TIER, TwinGraph } from './behavioural_twin.js';
import { DOWNLOAD_EXT } from './route_shape.js';
import { classifyControl, controlSignature, coverageDimensions, pageRecords, similarityGroup, SAMPLE_LIMIT } from './exploration.js';

export const EPISTEMIC = Object.freeze({ OBSERVED: 'DIRECTLY_OBSERVED', CORRELATED: 'CORRELATED', INFERRED: 'INFERRED', PREDICTED: 'PREDICTED', UNKNOWN: 'UNKNOWN' });
export const FRONTIER_STATUS = Object.freeze({ UNEXPLORED: 'UNEXPLORED', EXPLORED: 'EXPLORED', BLOCKED: 'BLOCKED', SKIPPED: 'SKIPPED', DEFERRED: 'DEFERRED', FAILED: 'FAILED' });

const SENSITIVE_INFO = new Set(['PASSWORD', 'OTP', 'PAYMENT_CARD', 'BANK_ACCOUNT', 'UPI_IDENTIFIER', 'GOVERNMENT_ID']);
const CTA = /\b(sign\s*in|log\s*in|login|continue|next|verify|confirm|proceed|get\s*started|submit|unlock|claim|update|access|view\s*document|download)\b/i;
const ACCEPT = /^(accept|accept all|allow all|agree|i agree|accept cookies|accept all cookies|got it|ok|allow cookies|yes,? i agree)$/i;
const REJECT = /^(reject|reject all|decline|deny|refuse|necessary only|only necessary|essential only|reject cookies|decline all|use necessary cookies only|no,? thanks)$/i;
const SETTINGS = /(manage|preferences|settings|customi[sz]e|options|more choices)/i;

export const siteOf = url => { try { return parseDomainAnatomy(url).registrableDomain || new URL(url).hostname; } catch { return null; } };
export const originOf = url => { try { return new URL(url).origin; } catch { return null; } };
const stripQuery = url => { try { const u = new URL(url); return `${u.origin}${u.pathname}`; } catch { return url; } };
const short = value => createHash('sha256').update(value).digest('hex').slice(0, 10);

export class WorldModel {
  constructor(targetUrl) {
    this.targetUrl = targetUrl;
    this.site = siteOf(targetUrl);
    this.states = new Map();
    this.transitions = [];
    this.informationRequests = new Map();
    this.destinations = new Map();
    this.claims = [];
    this.frontier = new Map();
    this.signatureIndex = new Map();
    this.currentStateId = null;
    this.variantObservations = new Map();
    this.latestPerception = null;
    // The single shared behavioural twin; every projection in the report is a query over it.
    this.graph = new TwinGraph();
    this.siteNode = this.graph.node(`site:${this.site}`, NODE.SITE, { label: this.site }).id;
  }

  pageNodeId(route, url) { return route?.routeKey ? `page:${route.routeKey}` : `page:${stripQuery(url)}`; }

  relation(url) {
    const site = siteOf(url);
    if (!site || !this.site) return 'UNKNOWN';
    return site === this.site ? 'FIRST_PARTY' : 'THIRD_PARTY';
  }

  addDestination(url, basis, epistemic, evidenceRef, fromNode = null) {
    const origin = originOf(url);
    if (!origin || !/^https?:/.test(origin)) return null;
    const dest = this.graph.node(`dest:${origin}`, NODE.DESTINATION, { label: origin, props: { site: siteOf(url), relation: this.relation(url) }, epistemic: TIER.OBSERVED, evidenceRef });
    const edgeType = { CONFIGURED_FORM_ACTION: 'FORM_CONFIGURED_TO_SUBMIT_TO', CANARY_MATCH: 'TYPED_DATA_OBSERVED_SENT_TO', OBSERVED_NAVIGATION: 'NAVIGATES_TO_SITE', REDIRECT: 'REDIRECTS_TO', LINK_TARGET: 'LINKS_TO_SITE' }[basis] || 'CONTACTS';
    if (fromNode && this.graph.nodes.has(fromNode)) this.graph.edge(fromNode, dest.id, edgeType, { epistemic, evidenceRef });
    else if (basis !== 'LINK_TARGET') this.graph.edge(this.siteNode, dest.id, edgeType, { epistemic, evidenceRef });
    const entry = this.destinations.get(origin) || { origin, site: siteOf(url), relation: this.relation(url), bases: [], epistemic, evidenceRefs: [] };
    if (!entry.bases.includes(basis)) entry.bases.push(basis);
    // An observed transmission outranks a configured destination.
    if (epistemic === EPISTEMIC.OBSERVED) entry.epistemic = EPISTEMIC.OBSERVED;
    if (evidenceRef && !entry.evidenceRefs.includes(evidenceRef)) entry.evidenceRefs.push(evidenceRef);
    this.destinations.set(origin, entry);
    return entry;
  }

  stateKey(perception) {
    const names = (perception.elements || []).filter(e => e.visible).map(e => `${e.tag}:${e.name}`).slice(0, 50).sort().join('|');
    // Route keys (one-way, computed in the worker) distinguish pages whose URLs are path-redacted.
    return `S-${short(`${perception.route?.routeKey || stripQuery(perception.url)}|${perception.openDialogs}|${names}`)}`;
  }

  /** Absorb a verified observation. Returns { stateId, isNew, newFrontier, informationRequests }. */
  absorbObservation(observation, { evidenceRef, step, source = 'PRIMARY' } = {}) {
    const p = observation.perception;
    // Only the primary session defines "what is on screen now"; fresh-session variants do not.
    if (source === 'PRIMARY') this.latestPerception = p;
    const stateId = this.stateKey(p);
    const isNew = !this.states.has(stateId);
    const barrier = p.challengeSignals ? 'BOT_PROTECTION_OR_CHALLENGE' : null;
    const state = this.states.get(stateId) || { stateId, url: p.url, title: p.title, epistemic: EPISTEMIC.OBSERVED, firstSeenStep: step, source,
      openDialogs: p.openDialogs, barrier, visualHash: observation.visualHash || null, evidenceRefs: [], elementCount: p.elements.length };
    if (evidenceRef && !state.evidenceRefs.includes(evidenceRef)) state.evidenceRefs.push(evidenceRef);
    state.lastSeenStep = step;
    this.states.set(stateId, state);
    if (source === 'PRIMARY') this.currentStateId = stateId;
    if (source === 'PRIMARY' && !this.entryStateId) this.entryStateId = stateId;
    const g = this.graph;
    const pageId = this.pageNodeId(p.route, p.url);
    // Exact paths seen are kept beside the template; an address that is not a web page is labelled as unresolved.
    const seenPaths = extra => [...new Set([...(g.nodes.get(pageId)?.props.observedPaths || []), extra].filter(Boolean))].slice(0, 20);
    g.node(pageId, NODE.PAGE, { label: p.route?.routeShape || 'Unresolved address', epistemic: TIER.OBSERVED, evidenceRef, props: { routeShape: p.route?.routeShape || null, origin: p.route?.origin || null, observedPaths: seenPaths(p.route?.observedPath), title: p.title || null, site: siteOf(p.url) } });
    g.edge(this.siteNode, pageId, 'HAS_PAGE', { evidenceRef });
    state.pageId = pageId;
    // Same URL, different in-page state: label states by what distinguishes them from the entry state.
    const visibleNames = (p.elements || []).filter(e => e.visible && e.name).map(e => e.name);
    if (source === 'PRIMARY' && !this.entryNames) this.entryNames = new Set(visibleNames);
    if (!state.label) {
      const added = this.entryNames ? [...new Set(visibleNames.filter(n => !this.entryNames.has(n)))] : [];
      const removed = this.entryNames && stateId !== this.entryStateId ? [...this.entryNames].filter(n => !visibleNames.includes(n)) : [];
      const detail = added.length ? ` · +${added.slice(0, 3).join(', ')}` : removed.length ? ` · −${removed.slice(0, 3).join(', ')}` : '';
      state.label = `${p.title || p.route?.routeShape || 'state'}${detail}${p.openDialogs ? ' (dialog open)' : ''}${source !== 'PRIMARY' ? ` [${source.toLowerCase()}]` : ''}`;
    }
    g.node(stateId, NODE.STATE, { label: state.label, evidenceRef, props: { source, openDialogs: p.openDialogs, challenge: Boolean(p.challengeSignals), pageId } });
    g.edge(pageId, stateId, 'PAGE_HAS_STATE', { evidenceRef, props: { source } });
    for (const r of (p.resourceOrigins || []).slice(0, 60)) {
      const rid = `res:${r.origin}`;
      g.node(rid, NODE.RESOURCE_ORIGIN, { label: r.origin, props: { site: siteOf(r.origin), relation: this.relation(r.origin) }, evidenceRef });
      g.edge(pageId, rid, 'LOADS_RESOURCE_FROM', { evidenceRef, props: { initiatorType: r.initiatorType, count: r.count } });
    }
    // Components are keyed by structural signature, so the same navigation or form on several pages is one component.
    const formSig = new Map();
    for (const e of (p.elements || []).filter(x => x.formRef)) { const l = formSig.get(e.formRef) || []; l.push(e.tag === 'button' ? 'button' : (e.type || e.tag)); formSig.set(e.formRef, l); }
    for (const [ref, sig] of formSig) {
      const cid = `comp:form:${short(sig.join('|'))}`;
      g.node(cid, NODE.COMPONENT, { label: `Form (${sig.join(', ')})`, evidenceRef, props: { kind: 'FORM', signature: sig } });
      g.edge(pageId, cid, 'PAGE_HAS_COMPONENT', { evidenceRef, props: { ref } });
      g.node(`form:${stateId}:${ref}`, NODE.FORM, { label: `Form on ${p.route?.routeShape || 'page'}`, evidenceRef, props: { ref, componentId: cid } });
      g.edge(stateId, `form:${stateId}:${ref}`, 'STATE_CONTAINS', { evidenceRef });
    }
    const navGroups = new Map();
    for (const e of (p.elements || []).filter(x => x.tag === 'a' && x.visible)) { const parent = e.ref.split('>').slice(0, -1).join('>'); const l = navGroups.get(parent) || []; l.push(e.name); navGroups.set(parent, l); }
    for (const names of navGroups.values()) if (names.length >= 4) {
      const cid = `comp:nav:${short(names.slice().sort().join('|'))}`;
      g.node(cid, NODE.COMPONENT, { label: `Navigation (${names.length} links)`, evidenceRef, props: { kind: 'NAVIGATION', labels: names.slice(0, 12) } });
      g.edge(pageId, cid, 'PAGE_HAS_COMPONENT', { evidenceRef });
    }
    for (const r of (p.regions || []).slice(0, 20)) {
      // Visual regions are grounded in DOM landmarks that have on-screen boxes.
      const rid = `comp:region:${r.kind}:${short(r.label || r.ref)}`;
      g.node(rid, NODE.COMPONENT, { label: `${r.kind}${r.label ? `: ${r.label}` : ''}`, evidenceRef, props: { kind: 'VISUAL_REGION', regionKind: r.kind } });
      g.edge(pageId, rid, 'PAGE_HAS_COMPONENT', { evidenceRef, props: { box: r.box, stateId } });
    }
    for (const t of (p.pointerTargets || []).slice(0, 25)) {
      // Looks clickable (cursor:pointer) but is not marked up as a control: INFERRED, never treated as observed behaviour.
      const eid = `el:${stateId}:${t.ref}`;
      g.node(eid, NODE.ELEMENT, { label: t.name, epistemic: TIER.INFERRED, props: { ref: t.ref, tag: t.tag, visualOnly: true, box: t.box, basis: 'cursor:pointer without control semantics' } });
      g.edge(stateId, eid, 'STATE_CONTAINS', { epistemic: TIER.INFERRED });
    }
    if ((p.consentContainers || []).length) { g.node('comp:consent', NODE.COMPONENT, { label: 'Consent banner', evidenceRef, props: { kind: 'CONSENT' } }); g.edge(pageId, 'comp:consent', 'PAGE_HAS_COMPONENT', { evidenceRef }); }
    for (const e of (p.elements || []).filter(x => x.visible && !x.disabled).slice(0, 80)) {
      const eid = `el:${stateId}:${e.ref}`;
      g.node(eid, NODE.ELEMENT, { label: e.name || e.tag, evidenceRef, props: { ref: e.ref, tag: e.tag, role: e.role, type: e.type } });
      g.edge(stateId, eid, 'STATE_CONTAINS', { evidenceRef });
      if (e.tag === 'a' && e.hrefRoute && this.relation(e.href) === 'FIRST_PARTY' && !e.download && !DOWNLOAD_EXT.test(e.hrefRoute.routeShape || '')) {
        // A link proves a destination is configured; the target page's content stays PREDICTED until observed.
        const target = this.pageNodeId(e.hrefRoute, e.href);
        g.node(target, NODE.PAGE, { label: e.hrefRoute.routeShape, epistemic: TIER.PREDICTED, props: { routeShape: e.hrefRoute.routeShape, origin: e.hrefRoute.origin || null, observedPaths: [...new Set([...(g.nodes.get(target)?.props.observedPaths || []), e.hrefRoute.observedPath].filter(Boolean))].slice(0, 20), site: siteOf(e.href) } });
        g.edge(pageId, target, 'LINKS_TO_PAGE', { evidenceRef, props: { label: e.name } });
        g.edge(eid, target, 'ELEMENT_TRIGGERS', { epistemic: TIER.PREDICTED, props: { basis: 'link href (not yet activated)' } });
      }
      if (['input', 'textarea', 'select'].includes(e.tag) && e.formRef) {
        g.node(`field:${stateId}:${e.ref}`, NODE.FIELD, { label: e.name || e.type || 'field', evidenceRef, props: { ref: e.ref, type: e.type, autocomplete: e.autocomplete } });
        g.edge(`field:${stateId}:${e.ref}`, `form:${stateId}:${e.formRef}`, 'FIELD_IN_FORM', { evidenceRef });
      }
      if (e.formAction && e.formRef && formSig.has(e.formRef)) this.addDestination(e.formAction, 'CONFIGURED_FORM_ACTION', EPISTEMIC.OBSERVED, evidenceRef, `form:${stateId}:${e.formRef}`);
    }
    if (p.challengeSignals) {
      g.node(`unobs:challenge:${pageId}`, NODE.UNOBSERVABLE, { label: 'Content behind a challenge / bot-protection page', epistemic: TIER.UNKNOWN, props: { reason: 'BOT_PROTECTION_NOT_BYPASSED' } });
      g.edge(stateId, `unobs:challenge:${pageId}`, 'BLOCKED_BY_POLICY', { evidenceRef });
    }

    // Exploration inventory (the frontier). Only the primary session adds explorable items: fresh-session
    // variants are separate browser contexts the investigator cannot act in afterwards.
    const newFrontier = [];
    const visible = p.elements.filter(e => e.visible && !e.disabled);
    const formFields = new Map();
    for (const e of p.elements.filter(x => x.formRef && ['input', 'select', 'textarea'].includes(x.tag))) {
      const list = formFields.get(e.formRef) || []; list.push({ type: e.type || e.tag, name: e.fieldName || '', autocomplete: e.autocomplete || '', label: e.name || '' }); formFields.set(e.formRef, list);
    }
    const consent = Boolean((p.consentContainers || []).length);
    if (source === 'PRIMARY') for (const e of visible) {
      const isControl = e.tag === 'a' ? /^https?:/i.test(e.href || '') : ['button', 'summary', 'select', 'input', 'textarea'].includes(e.tag) || ['button', 'link', 'tab', 'menuitem', 'checkbox', 'switch', 'radio', 'combobox'].includes(e.role);
      if (!isControl) continue;
      const signature = controlSignature(e, pageId);
      const kind = e.tag === 'a' ? 'LINK' : (e.expanded === false || e.hasPopup || e.tag === 'summary' || e.role === 'tab') ? 'EXPANDABLE' : ['input', 'select', 'textarea'].includes(e.tag) && !['submit', 'button', 'checkbox', 'radio', 'image', 'reset'].includes(e.type) ? 'FIELD' : 'CONTROL';
      const existingId = this.signatureIndex.get(signature);
      if (existingId) {
        const item = this.frontier.get(existingId);
        if (item.pageId !== pageId && !item.seenPages.includes(pageId)) { item.seenPages.push(pageId); item.duplicates = (item.duplicates || 0) + 1; }
        if (!item.seenIn.includes(stateId)) item.seenIn.push(stateId);
        item.lastSeenStateId = stateId; item.ref = e.ref; item.point = e.point; item.expanded = e.expanded;
        continue;
      }
      const relation = e.tag === 'a' ? this.relation(e.href) : 'UNKNOWN';
      const c = classifyControl(e, { relation, formFields, consent });
      const group = similarityGroup(e, pageId, c.category);
      let status = c.status, reason = c.reason, method = c.method;
      if (status === 'UNEXPLORED' && group && [...this.frontier.values()].filter(x => x.group === group && ['UNEXPLORED', 'EXPLORED'].includes(x.status)).length >= SAMPLE_LIMIT) {
        status = 'DEFERRED'; reason = `Sampled: ${SAMPLE_LIMIT} similar items in this group are explored; the rest are deferred as near-duplicates.`;
      }
      let infoType = null;
      if (['input', 'textarea'].includes(e.tag)) {
        const info = classifyField({ type: e.type || (e.tag === 'textarea' ? 'textarea' : 'text'), autocomplete: e.autocomplete, name: e.fieldName, label: e.name, hidden: false });
        infoType = info?.type || null;
        // Eligible fields are tested with the synthetic typed-information watch (never submitted).
        if (method === 'FIELD' && ['EMAIL', 'ACCOUNT_IDENTIFIER', 'PASSWORD', 'FREE_TEXT', 'NAME'].includes(infoType)) { status = 'UNEXPLORED'; method = 'CANARY'; reason = null; }
      }
      const id = `F-${short(signature)}`;
      const item = { id, signature, stateId, lastSeenStateId: stateId, seenIn: [stateId], seenPages: [pageId], pageId, duplicates: 0, kind, category: c.category, method, status: FRONTIER_STATUS[status] || status,
        blockedCode: c.blockedCode, reason, purpose: c.purpose, purposeBasis: c.purposeBasis, group, ref: e.ref, label: e.name, tag: e.tag, type: e.type, href: e.tag === 'a' ? e.href : null, relation,
        targetPageId: e.tag === 'a' && e.hrefRoute ? this.pageNodeId(e.hrefRoute, e.href) : null, cta: ['a', 'button'].includes(e.tag) && CTA.test(e.name), formRef: e.formRef, formMethod: e.formMethod, point: e.point, expanded: e.expanded, infoType, sensitive: SENSITIVE_INFO.has(infoType), attempts: 0, evidenceRef };
      this.frontier.set(id, item); this.signatureIndex.set(signature, id); newFrontier.push(item);
    }
    for (const e of visible) {
      if (e.tag === 'a' && e.href && /^https?:/i.test(e.href)) this.addDestination(e.href, 'LINK_TARGET', EPISTEMIC.OBSERVED, evidenceRef);
      else if (e.formAction) this.addDestination(e.formAction, 'CONFIGURED_FORM_ACTION', EPISTEMIC.OBSERVED, evidenceRef);
    }

    // Information requests from visible fields (structure only — values are never read).
    const requests = [];
    for (const e of visible.filter(el => ['input', 'textarea', 'select'].includes(el.tag))) {
      const info = classifyField({ type: e.type || (e.tag === 'textarea' ? 'textarea' : 'text'), autocomplete: e.autocomplete, name: e.fieldName, label: e.name, hidden: false });
      if (!info) continue;
      const key = `${stateId}|${e.ref}`;
      const entry = { key, stateId, fieldRef: e.ref, fieldType: e.type, label: e.name, infoType: info.type, basis: info.basis, cue: info.cue,
        sensitive: SENSITIVE_INFO.has(info.type), formRef: e.formRef, formMethod: e.formMethod,
        configuredDestination: e.formAction ? { url: e.formAction, origin: originOf(e.formAction), relation: this.relation(e.formAction) } : null,
        epistemic: info.basis === 'DOM_OBSERVED' ? EPISTEMIC.OBSERVED : EPISTEMIC.INFERRED, evidenceRefs: evidenceRef ? [evidenceRef] : [] };
      if (!this.informationRequests.has(key)) { this.informationRequests.set(key, entry); requests.push(entry); }
    }

    // Consent / preference choices.
    const buttons = visible.filter(e => ['button', 'a', 'input'].includes(e.tag) || e.role === 'button');
    const accept = buttons.find(b => ACCEPT.test((b.name || '').trim()));
    const reject = buttons.find(b => REJECT.test((b.name || '').trim()));
    const settings = buttons.find(b => SETTINGS.test(b.name || '') && /(cookie|consent|privacy|preference)/i.test(`${b.name} ${(p.consentContainers || []).map(c => c.text).join(' ')}`));
    if (source === 'PRIMARY' && ((p.consentContainers || []).length || accept || reject)) {
      const choiceSignature = `choice|${accept?.name || ''}|${reject?.name || ''}`;
      if (!this.signatureIndex.has(choiceSignature)) {
        const id = `F-${short(choiceSignature)}`;
        const item = { id, signature: choiceSignature, kind: 'CHOICE', category: 'CONSENT', method: 'CHOICE', status: FRONTIER_STATUS.UNEXPLORED, stateId, lastSeenStateId: stateId, seenIn: [stateId], seenPages: [pageId], pageId, attempts: 0,
          label: 'consent', acceptLabel: accept?.name || null, rejectLabel: reject?.name || null, settingsLabel: settings?.name || null, containerText: (p.consentContainers || [])[0]?.text?.slice(0, 200) || null };
        this.frontier.set(id, item); this.signatureIndex.set(choiceSignature, id); newFrontier.push(item);
      }
    }

    // Claims: self-descriptions that can be checked against observed identity.
    for (const text of [p.title, ...(observation.domSemantics?.headings || []).map(h => h.text || h)].filter(Boolean).slice(0, 8)) {
      if (!this.claims.some(c => c.text === text)) this.claims.push({ text: String(text).slice(0, 200), stateId, epistemic: EPISTEMIC.OBSERVED, evidenceRef });
    }
    return { stateId, isNew, newFrontier, informationRequests: requests, barrier, state };
  }

  recordTransition({ from, to, via, epistemic, evidenceRef }) {
    if (!from || !to) return;
    if (this.graph.nodes.has(from) && this.graph.nodes.has(to)) {
      this.graph.edge(from, to, 'TRANSITIONS_TO', { epistemic, evidenceRef, props: { action: via?.action, label: via?.label, experimentId: via?.experimentId, identity: via?.identity || null, visualDiff: via?.visualDiff || null, replayed: via?.replayed === true } });
      if (via?.ref) this.graph.edge(`el:${from}:${via.ref}`, to, 'ELEMENT_TRIGGERS', { epistemic, evidenceRef, props: { action: via.action } });
    }
    this.transitions.push({ from, to, via, epistemic, evidenceRef, changed: from !== to });
  }

  /** A policy stop marks the edge of what can be observed (e.g. what happens after a form submission). */
  recordPolicyBoundary({ stateId, ref, label, code, reason, evidenceRef }) {
    const id = `unobs:${code}:${stateId}:${ref || ''}`;
    const submission = code === 'FORM_SUBMISSION' || code === 'SENSITIVE_FORM';
    this.graph.node(id, NODE.UNOBSERVABLE, { label: submission ? `What happens after submitting via "${label}"` : `Effect of "${label}" (not activated)`, epistemic: TIER.UNKNOWN, props: { code, reason } });
    if (this.graph.nodes.has(stateId)) this.graph.edge(stateId, id, 'BLOCKED_BY_POLICY', { evidenceRef, props: { label, code } });
    if (ref && this.graph.nodes.has(`el:${stateId}:${ref}`)) this.graph.edge(`el:${stateId}:${ref}`, id, 'ELEMENT_TRIGGERS', { epistemic: TIER.UNKNOWN, props: { basis: 'stopped by policy before activation' } });
  }

  recordTypedFlow({ stateId, fieldRef, verdict, destinations = [], evidenceRef }) {
    const fid = `field:${stateId}:${fieldRef}`;
    if (!this.graph.nodes.has(fid)) return;
    if (!destinations.length) {
      const id = 'unobs:typed-data-local';
      this.graph.node(id, NODE.UNOBSERVABLE, { label: 'No outgoing transmission observed (window and encodings limited)', epistemic: TIER.UNKNOWN });
      this.graph.edge(fid, id, 'TYPED_DATA_NOT_OBSERVED_LEAVING', { epistemic: TIER.OBSERVED, evidenceRef, props: { verdict } });
    }
    for (const d of destinations) {
      const dest = this.graph.node(`dest:${d.origin}`, NODE.DESTINATION, { label: d.origin, props: { relation: d.relation, site: siteOf(d.origin) }, evidenceRef });
      this.graph.edge(fid, dest.id, 'TYPED_DATA_OBSERVED_SENT_TO', { epistemic: TIER.OBSERVED, evidenceRef, props: { verdict, matchTypes: [...new Set(d.events.map(e => e.matchType))] } });
    }
  }

  recordVariant({ profile, visits = 1, classification, changes = [], evidenceRef }) {
    const vid = `variant:${profile}${visits === 2 ? ':returning' : ''}`;
    this.graph.node(vid, NODE.VARIANT, { label: `${profile}${visits === 2 ? ' (returning visit)' : ''}`, evidenceRef, props: { profile, visits, classification } });
    const target = this.states.get(this.currentStateId)?.pageId || [...this.graph.nodes.values()].find(n => n.type === NODE.PAGE && n.epistemic === TIER.OBSERVED)?.id;
    if (target) this.graph.edge(target, vid, changes.some(c => c.kind === 'BEHAVIOURAL') ? 'VARIANT_DIFFERS' : 'VARIANT_OBSERVED', { evidenceRef, props: { classification, changes: changes.map(c => c.detail).slice(0, 6) } });
  }

  /**
   * Workflows derived from observed transitions. Equivalent journeys (same purpose, same requested information,
   * same action sequence and boundary) are merged, keeping every occurrence's evidence. Pages are never merged
   * merely because their titles match. Names come from observed behaviour; otherwise they stay neutral.
   */
  workflows() {
    const g = this.graph;
    // Workflow nodes are a derivation of the current transitions: rebuild them rather than accumulate stale ones.
    for (const [id, n] of g.nodes) if (n.type === NODE.WORKFLOW) { g.nodes.delete(id); for (const [key, e] of g.edges) if (e.from === id || e.to === id) g.edges.delete(key); }
    const transitions = g.links({ type: 'TRANSITIONS_TO' }).filter(e => e.epistemic === TIER.OBSERVED && e.from !== e.to);
    const boundaries = g.links({ type: 'BLOCKED_BY_POLICY' });
    const pageText = sid => { const st = this.states.get(sid); const els = g.links({ type: 'STATE_CONTAINS', from: sid }).map(e => g.nodes.get(e.to)?.label || '').join(' '); return `${st?.title || ''} ${st?.label || ''} ${els}`.toLowerCase(); };
    const nameFor = (requests, text, vias) => {
      if (requests.includes('PAYMENT_CARD') || requests.includes('BANK_ACCOUNT')) return ['PAYMENT', 'Payment', 'The steps request payment details.'];
      if (requests.includes('PASSWORD')) {
        if (/(create|register|sign up|signup|join)/.test(text)) return ['ACCOUNT_CREATION', 'Account creation', 'A password is requested alongside account-creation wording.'];
        if (/(forgot|reset|recover)/.test(vias)) return ['PASSWORD_RECOVERY', 'Password recovery', 'A recovery action was followed.'];
        return ['AUTHENTICATION', /(sign|log)\s?in/.test(text) ? 'Login' : 'Password entry', 'The steps request a password.'];
      }
      if (/(forgot|reset password|recover)/.test(vias)) return ['PASSWORD_RECOVERY', 'Password recovery', 'The actions name password recovery.'];
      if (requests.includes('SEARCH_QUERY') || /search/.test(vias)) return ['SEARCH', 'Search', 'A search field or search action is involved.'];
      if (/(accept|reject).*(cookie|all)|cookie|consent/.test(vias)) return ['CONSENT', 'Consent selection', 'The actions make a consent choice.'];
      if (/(settings|preferences|theme|appearance|language)/.test(vias)) return ['SETTINGS', 'Settings', 'The actions open settings.'];
      if (/(checkout|basket|cart)/.test(vias)) return ['CHECKOUT', 'Checkout navigation', 'The actions name a basket or checkout.'];
      if (requests.length) return ['FORM_SUBMISSION', 'Form entry', 'The steps request information.'];
      return ['NAVIGATION', 'Navigation', 'No more specific purpose is established by the observed behaviour.'];
    };
    const build = (startId, chain) => {
      const stateIds = [startId, ...chain.map(e => e.to)];
      const seen = new Set(stateIds);
      const requests = [...new Set([...this.informationRequests.values()].filter(r => seen.has(r.stateId)).map(r => r.infoType))].sort();
      const vias = chain.map(e => e.props.label || e.props.action || '').join(' ').toLowerCase();
      // A field that merely sits on the starting page (e.g. a header search box) does not define the journey:
      // purpose comes from the information requested on the states the actions led to, or from the actions themselves.
      const purposeStates = chain.length ? new Set(stateIds.slice(1)) : seen;
      const purposeRequests = [...new Set([...this.informationRequests.values()].filter(r => purposeStates.has(r.stateId) && !(r.infoType === 'SEARCH_QUERY' && !/search/.test(vias))).map(r => r.infoType))].sort();
      let [kind, name, nameBasis] = nameFor(purposeRequests, pageText(startId), vias);
      if (kind === 'NAVIGATION') { const end = this.states.get(stateIds.at(-1)); const where = chain.at(-1)?.props.label || end?.title; if (where) name = `Navigation: ${String(where).slice(0, 40)}`; }
      const ends = boundaries.filter(e => seen.has(e.from));
      const endsAt = [...new Map(ends.map(e => [g.nodes.get(e.to)?.label, { unobservable: g.nodes.get(e.to)?.label, code: e.props.code }])).values()];
      const steps = stateIds.map((sid, i) => ({ stateId: sid, label: g.nodes.get(sid)?.label, via: i ? chain[i - 1].props.label : null, evidenceRefs: i ? chain[i - 1].evidenceRefs : (this.states.get(sid)?.evidenceRefs || []).slice(0, 2),
        screenshot: this.states.get(sid)?.screenshots?.[0]?.artifactId || null, information: [...this.informationRequests.values()].filter(r => r.stateId === sid).map(r => r.infoType) }));
      return { kind, name, nameBasis, startStateId: startId, endStateId: stateIds.at(-1), steps, informationRequested: requests, endsAt,
        transitions: chain.map(e => ({ from: e.from, to: e.to, via: e.props.label, replayed: e.props.replayed === true, evidenceRefs: e.evidenceRefs, epistemic: e.epistemic, at: e.lastSeenAt })) };
    };

    const chains = [];
    const infoStates = new Set([...this.informationRequests.values()].map(r => r.stateId));
    // Journeys start at the entry state; other information-collecting states only when no observed path reaches them.
    const reachable = new Set([this.entryStateId]);
    for (const queue = [this.entryStateId]; queue.length;) { const c = queue.shift(); for (const e of transitions.filter(x => x.from === c)) if (!reachable.has(e.to)) { reachable.add(e.to); queue.push(e.to); } }
    const starts = [...this.states.values()].filter(st => st.source === 'PRIMARY' && (st.stateId === this.entryStateId || (infoStates.has(st.stateId) && !reachable.has(st.stateId))));
    const maxDepth = 6;
    for (const st of starts) {
      const walk = (current, chain, seen) => {
        if (chains.length > 150) return;
        const next = transitions.filter(e => e.from === current && !seen.has(e.to));
        // A journey that reaches a state requesting information ends there: that is where its purpose lies.
        const arrived = chain.length && [...this.informationRequests.values()].some(r => r.stateId === current && r.infoType !== 'SEARCH_QUERY');
        if (arrived || !next.length || chain.length >= maxDepth) { if (chain.length || infoStates.has(st.stateId)) chains.push([st.stateId, chain]); return; }
        for (const e of next.slice(0, 6)) walk(e.to, [...chain, e], new Set([...seen, e.to]));
      };
      walk(st.stateId, [], new Set([st.stateId]));
    }

    const merged = new Map();
    // Shortest first, so the representative of a merged journey is its most direct observed path.
    for (const [startId, chain] of chains.sort((x, y) => x[1].length - y[1].length)) {
      const w = build(startId, chain);
      // Journeys that collect information are equivalent when they request the same things on the same
      // destination page and reach the same boundary (shared site navigation makes the route incidental).
      // Pure navigation journeys are equivalent only when their pages and actions match.
      const endPage = this.states.get(w.endStateId)?.pageId;
      const signature = (w.kind !== 'NAVIGATION' && w.informationRequested.length
        ? [w.kind, w.informationRequested.join('+'), endPage, w.endsAt.map(e => e.code).sort().join('+')]
        : [w.kind, w.informationRequested.join('+'), w.steps.map(x => this.states.get(x.stateId)?.pageId).join('>'), chain.map(e => (e.props.label || '').toLowerCase()).join('>'), w.endsAt.map(e => e.code).sort().join('+')]).join('|');
      const existing = merged.get(signature);
      if (existing) {
        existing.occurrences++;
        existing.alternativePaths = [...(existing.alternativePaths || []), chain.map(e => e.props.label)].slice(0, 8);
        for (const t of w.transitions) for (const ref of t.evidenceRefs) if (!existing.evidenceRefs.includes(ref)) existing.evidenceRefs.push(ref);
        continue;
      }
      merged.set(signature, { ...w, signature, occurrences: 1, alternativePaths: [], evidenceRefs: [...new Set(w.steps.flatMap(x => x.evidenceRefs || []))] });
    }
    // A shorter journey that is only the beginning of a longer one is the same journey, not a separate workflow.
    const all = [...merged.values()].sort((x, y) => y.steps.length - x.steps.length);
    const kept = [];
    for (const w of all) {
      const prefix = kept.find(k => k.startStateId === w.startStateId && w.steps.every((x, i) => k.steps[i]?.stateId === x.stateId));
      if (prefix) { prefix.occurrences += w.occurrences; for (const r of w.evidenceRefs) if (!prefix.evidenceRefs.includes(r)) prefix.evidenceRefs.push(r); continue; }
      kept.push(w);
    }
    const names = new Map();
    return kept.slice(0, 40).map(w => {
      const idx = (names.get(w.name) || 0) + 1; names.set(w.name, idx);
      const reach = new Set(w.steps.map(x => x.stateId));
      const outDegree = new Map(); for (const e of transitions.filter(x => reach.has(x.from))) outDegree.set(e.from, (outDegree.get(e.from) || 0) + 1);
      const unexplored = [...this.frontier.values()].filter(f => f.status === FRONTIER_STATUS.UNEXPLORED && f.seenIn?.some(sid => reach.has(sid)));
      const failed = [...this.frontier.values()].filter(f => f.status === FRONTIER_STATUS.FAILED && f.seenIn?.some(sid => reach.has(sid)));
      const epistemic = w.transitions.length ? TIER.OBSERVED : TIER.INFERRED;
      const id = `wf:${short(w.signature)}`;
      g.node(id, NODE.WORKFLOW, { label: `${w.name}${idx > 1 ? ` (${idx})` : ''}`, epistemic, props: { kind: w.kind } });
      w.steps.forEach((step, i) => g.edge(id, step.stateId, 'WORKFLOW_STEP', { props: { order: i } }));
      for (const e of boundaries.filter(x => reach.has(x.from))) g.edge(id, e.to, 'WORKFLOW_ENDS_AT', { epistemic: TIER.UNKNOWN });
      return { id, ...w, name: `${w.name}${idx > 1 ? ` (${idx})` : ''}`, epistemic,
        branches: [...outDegree].filter(([, n]) => n > 1).map(([sid, n]) => ({ stateId: sid, label: g.nodes.get(sid)?.label, alternatives: n })),
        unexploredBranches: unexplored.slice(0, 20).map(f => ({ stateId: f.lastSeenStateId, label: f.label, kind: f.kind })),
        failedTransitions: failed.slice(0, 10).map(f => ({ label: f.label, reason: f.reason })),
        observedPortion: w.transitions.length, inferredPortion: w.transitions.length ? 'Workflow purpose' : 'Workflow purpose and its steps',
        note: w.endsAt.length ? 'The workflow continues beyond a policy boundary that Trust Layer does not cross; that part is unobservable.' : null };
    });
  }

  /** Everything the reconstruction knows it does not know. */
  unknowns(board = null) {
    const g = this.graph;
    return {
      unvisitedPages: g.find({ type: NODE.PAGE, epistemic: TIER.PREDICTED }).map(n => ({ id: n.id, routeShape: n.props.routeShape })),
      unexploredFrontier: [...this.frontier.values()].filter(f => f.status === FRONTIER_STATUS.UNEXPLORED).map(f => ({ id: f.id, kind: f.kind, label: f.label })),
      unobservable: g.find({ type: NODE.UNOBSERVABLE }).map(n => ({ id: n.id, label: n.label, reason: n.props.code || n.props.reason || null })),
      untestedVariants: ['mobile', 'referrer_search', 'referrer_webmail', 'locale_alt'].filter(p => !this.variantObservations.has(p)),
      openQuestions: board ? board.open().map(h => ({ id: h.id, proposition: h.proposition, status: h.status })) : [],
      neverObservable: ['Server-side logic, databases and back-end processing', 'Behaviour after form submission (forms are never submitted)',
        'Authenticated or account-only areas', 'Behaviour that depends on geography or IP reputation']
    };
  }

  /** Inventory items that are visible in the current primary observation, matched by stable signature. */
  currentItems() {
    const p = this.latestPerception;
    const state = this.states.get(this.currentStateId);
    if (!p || !state) return [];
    const out = [];
    for (const e of p.elements.filter(x => x.visible && !x.disabled)) {
      const id = this.signatureIndex.get(controlSignature(e, state.pageId));
      const item = id ? this.frontier.get(id) : null;
      if (item) out.push({ item, element: e });
    }
    return out;
  }

  /** Record a failed attempt; an item is only FAILED after two attempts, so one stale target does not end it. */
  noteFailure(id, reason) {
    const item = this.frontier.get(id);
    if (!item) return;
    item.attempts++; item.reason = reason;
    (item.failures ||= []).push({ at: Date.now(), reason });
    if (item.attempts >= 2) item.status = FRONTIER_STATUS.FAILED;
  }

  pageRecords() { return pageRecords(this); }
  coverageBreakdown(replays = []) { return coverageDimensions(this, { replays }); }

  markFrontier(id, status, reason) {
    const item = this.frontier.get(id);
    if (!item) return;
    item.status = status; item.reason = reason || item.reason || null; item.attempts++;
  }

  coverage() {
    const items = [...this.frontier.values()];
    const by = status => items.filter(i => i.status === status).length;
    return { statesObserved: this.states.size, frontierDiscovered: items.length, explored: by(FRONTIER_STATUS.EXPLORED), blocked: by(FRONTIER_STATUS.BLOCKED),
      skipped: by(FRONTIER_STATUS.SKIPPED), failed: by(FRONTIER_STATUS.FAILED), unexplored: by(FRONTIER_STATUS.UNEXPLORED),
      ratio: items.length ? Number(((by(FRONTIER_STATUS.EXPLORED) + by(FRONTIER_STATUS.BLOCKED)) / items.length).toFixed(2)) : 0,
      statement: 'Coverage counts only what this investigation discovered; undiscovered pages, states and workflows are not included, so full-site coverage is never claimed.' };
  }

  snapshot() {
    return { targetUrl: this.targetUrl, site: this.site, currentStateId: this.currentStateId, graph: this.graph.export(),
      states: [...this.states.values()].map(({ visualHash, ...s }) => ({ ...s, hasVisualHash: Boolean(visualHash) })),
      transitions: this.transitions.slice(-80), informationRequests: [...this.informationRequests.values()],
      destinations: [...this.destinations.values()], claims: this.claims.slice(0, 30),
      frontier: [...this.frontier.values()].map(({ point, ...f }) => f).slice(0, 200), coverage: this.coverage() };
  }
}
