/**
 * Trust Layer 2.0 — Deterministic specialist analyses.
 *
 * Each specialist turns verified observations into a structured result with
 * explicit epistemic labels and alternative explanations. Specialists never act
 * on the browser and never decide what runs next; the central investigator does.
 */
import { AUTHORITATIVE_BRANDS, KNOWN_SERVICE_PROVIDERS } from '../identity/brand_registry.js';
import { buildPageUnderstanding } from '../intelligence/page_understanding.js';
import { compareVisualHashes, regionName, REGION_MATCH_MAX_DISTANCE } from './visual_hash.js';
import { EPISTEMIC, originOf, siteOf } from './world_model.js';

const hostOf = url => { try { return new URL(url).hostname.toLowerCase(); } catch { return ''; } };
const onDomain = (host, domain) => host === domain || host.endsWith(`.${domain}`);

// ── Identity ────────────────────────────────────────────────────────────────
export function identitySpecialist({ perception, domSemantics }) {
  const host = hostOf(perception.url);
  const text = `${perception.title} ${(domSemantics?.headings || []).map(h => h.text || h).join(' ')} ${(perception.visibleTextExcerpt || '').slice(0, 1500)}`.toLowerCase();
  const official = AUTHORITATIVE_BRANDS.find(b => [...b.officialDomains, ...(b.authDomains || [])].some(d => onDomain(host, d)));
  const cues = [];
  for (const brand of AUTHORITATIVE_BRANDS) {
    const hits = brand.keywords.filter(k => new RegExp(`\\b${k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i').test(text));
    if (!hits.length) continue;
    const inTitle = brand.keywords.some(k => perception.title.toLowerCase().includes(k));
    cues.push({ brandId: brand.id, brandName: brand.name, keywords: hits, inTitle, officialDomains: brand.officialDomains.slice(0, 6) });
  }
  const strongest = cues.sort((a, b) => Number(b.inTitle) - Number(a.inTitle) || b.keywords.length - a.keywords.length)[0] || null;
  const mismatch = strongest && (!official || official.id !== strongest.brandId) ? strongest : null;
  return { host, site: siteOf(perception.url), officialBrand: official ? { brandId: official.id, brandName: official.name } : null, brandCues: cues.slice(0, 5), claimedBrand: strongest,
    identityMismatch: mismatch ? { brandId: mismatch.brandId, brandName: mismatch.brandName, basis: mismatch.inTitle ? 'Brand name appears in the page title' : 'Brand name appears in page text',
      epistemic: EPISTEMIC.INFERRED, alternatives: ['A legitimate reseller, partner, review or news page can mention a brand.', 'The brand may use a domain missing from the registry.'] } : null };
}

export function pageUnderstandingFor(observation, identity) {
  if (!observation?.domSemantics) return null;
  try {
    return buildPageUnderstanding({ semantics: observation.domSemantics, identity: identity?.claimedBrand ? { claimedBrand: identity.claimedBrand.brandName,
      officialDomains: identity.claimedBrand.officialDomains } : null });
  } catch { return null; }
}

// ── Information flow (canary) ───────────────────────────────────────────────
const knownProvider = origin => {
  const host = hostOf(origin);
  return KNOWN_SERVICE_PROVIDERS.find(p => (p.domains || []).some(d => onDomain(host, d))) || null;
};

export function informationFlowSpecialist(result, { pageSite, fieldRequest }) {
  if (!result?.ok || result.outcome !== 'COMPLETED') {
    return { verdict: 'INSUFFICIENT_EVIDENCE', reason: result?.reason || result?.error || `Probe outcome: ${result?.outcome || 'unknown'}.`, epistemic: EPISTEMIC.UNKNOWN };
  }
  const destinations = new Map();
  for (const m of result.matches) {
    const relation = siteOf(m.destinationOrigin) === pageSite ? 'FIRST_PARTY' : 'THIRD_PARTY';
    const key = m.destinationOrigin;
    const d = destinations.get(key) || { origin: key, relation, provider: knownProvider(key)?.name || null, events: [] };
    d.events.push({ method: m.method, resourceType: m.resourceType, transport: m.transport, matchLocation: m.matchLocation, encoding: m.encoding, matchType: m.matchType, phase: m.phase, msAfterTypingStarted: m.msAfterTypingStarted, delivery: m.delivery });
    destinations.set(key, d);
  }
  const list = [...destinations.values()];
  const full = list.filter(d => d.events.some(e => e.matchType === 'FULL' || e.matchType === 'ENCODED'));
  const external = full.filter(d => d.relation === 'THIRD_PARTY');
  const configured = fieldRequest?.configuredDestination?.origin || null;
  let verdict;
  if (!list.length) verdict = 'NO_TRANSMISSION_OBSERVED';
  else if (external.length) verdict = 'OBSERVED_AT_EXTERNAL_DESTINATION';
  else if (full.length) verdict = 'OBSERVED_AT_FIRST_PARTY_DESTINATION';
  else verdict = 'PARTIAL_MATCH_ONLY';
  const statements = {
    NO_TRANSMISSION_OBSERVED: 'The synthetic value was not observed in any outgoing request during the observation window. This does not prove the value stays local: encrypted or custom encodings and later transmission would not be seen.',
    OBSERVED_AT_EXTERNAL_DESTINATION: `The synthetic value appeared in an outgoing request to ${external.map(d => d.origin).join(', ')} before any form submission.`,
    OBSERVED_AT_FIRST_PARTY_DESTINATION: 'The synthetic value appeared in an outgoing request to the page\'s own site before any form submission (for example, live validation or analytics).',
    PARTIAL_MATCH_ONLY: 'Only a prefix of the synthetic value was observed, consistent with keystroke-level transmission but not conclusive.'
  };
  return { verdict, statement: statements[verdict], destinations: list, configuredDestination: configured, configuredMatchesObserved: configured ? full.some(d => d.origin === configured) : null,
    fieldKind: result.fieldKind, markerId: result.markerId, encodingsChecked: result.encodingsChecked, pageSubmitAttemptsBlocked: result.pageSubmitAttemptsBlocked,
    epistemic: list.length ? EPISTEMIC.OBSERVED : EPISTEMIC.UNKNOWN, limitations: result.limitations,
    interpretationCaution: 'Transmission of typed input is not, by itself, evidence of theft or malicious intent: validation, autosave and analytics also send input.' };
}

// ── Choice integrity ────────────────────────────────────────────────────────
const TRACKERISH = /(doubleclick|google-analytics|googletagmanager|facebook|fbcdn|hotjar|segment|mixpanel|criteo|taboola|outbrain|adservice|adnxs|scorecardresearch|tiktok|bing\.com|clarity\.ms|linkedin)/i;

export function choiceIntegritySpecialist({ accept, reject, pageSite }) {
  const summarise = probe => {
    if (!probe) return null;
    if (!probe.ok) return { outcome: 'FAILED', error: probe.error };
    if (probe.outcome !== 'ACTIVATED') return { outcome: probe.outcome, policy: probe.policy || null };
    const after = probe.after;
    const thirdAfter = (after.requestOriginsAfterChoice || []).filter(o => siteOf(o) !== pageSite);
    return { outcome: 'ACTIVATED', dismissed: after.choiceControlStillVisible === false, furtherDialog: (after.openDialogs || 0) > (probe.before.openDialogs || 0) || after.choiceControlStillVisible === true,
      thirdPartyCookiesAfter: after.storage.thirdPartyCookieCount, cookiesAfter: after.storage.cookieCount, cookiesBefore: probe.before.storage.cookieCount,
      thirdPartyOriginsAfterChoice: thirdAfter, trackerLikeOriginsAfterChoice: thirdAfter.filter(o => TRACKERISH.test(o)), buttonsAfter: after.newButtons };
  };
  const a = summarise(accept), r = summarise(reject);
  const observations = [];
  let rejectRespected = 'INCONCLUSIVE', parity = 'INCONCLUSIVE';
  if (a?.outcome === 'ACTIVATED' && r?.outcome === 'ACTIVATED') {
    observations.push(`Accept: ${a.dismissed ? 'the choice control disappeared' : 'the choice control remained visible'}; ${a.cookiesAfter} cookies afterwards; ${a.trackerLikeOriginsAfterChoice.length} tracker-like third-party origins contacted after the choice.`);
    observations.push(`Reject: ${r.dismissed ? 'the choice control disappeared' : 'the choice control remained visible'}; ${r.cookiesAfter} cookies afterwards; ${r.trackerLikeOriginsAfterChoice.length} tracker-like third-party origins contacted after the choice.`);
    parity = a.dismissed && !r.dismissed ? 'REJECT_NEEDS_MORE_STEPS' : a.dismissed === r.dismissed ? 'EQUAL_STEPS_OBSERVED' : 'ACCEPT_NEEDS_MORE_STEPS';
    rejectRespected = r.trackerLikeOriginsAfterChoice.length === 0 && r.thirdPartyCookiesAfter <= Math.max(0, a.thirdPartyCookiesAfter - 1) ? 'CONSISTENT_WITH_RESPECTED'
      : r.trackerLikeOriginsAfterChoice.length > 0 ? 'TRACKER_ACTIVITY_AFTER_REJECT' : 'NO_MEASURABLE_DIFFERENCE';
  } else if (a?.outcome === 'ACTIVATED' && (!r || r.outcome === 'CHOICE_NOT_FOUND')) {
    parity = 'NO_FIRST_LAYER_REJECT';
    observations.push('An accept choice was available at the first layer; no equivalent reject choice was found there.');
  }
  return { accept: a, reject: r, rejectRespected, parity, observations, epistemic: EPISTEMIC.OBSERVED,
    interpretationCaution: 'These are observed differences between two fresh sessions. Whether a design is deceptive is an interpretation; some third-party requests are necessary services, and server-side processing is not visible.' };
}

// ── Differential visitors ──────────────────────────────────────────────────
export function summariseVariantVisit(visit, pageSite) {
  if (!visit?.ok || !visit.perception) return { available: false, error: visit?.error || visit?.navigation?.error || 'No observation.' };
  const p = visit.perception;
  const fields = p.elements.filter(e => e.visible && ['input', 'textarea', 'select'].includes(e.tag)).map(e => e.type || e.tag);
  const formDest = [...new Set(p.elements.filter(e => e.formAction).map(e => originOf(e.formAction)))];
  const linkSites = [...new Set(p.elements.filter(e => e.visible && e.href).map(e => siteOf(e.href)).filter(Boolean))];
  return { available: true, finalUrl: visit.navigation.finalUrl, status: visit.navigation.status, finalSite: siteOf(visit.navigation.finalUrl), title: p.title,
    challenge: p.challengeSignals, passwordField: fields.includes('password'), fieldTypes: fields.sort(), formDestinations: formDest.sort(),
    externalLinkSites: linkSites.filter(s => s !== pageSite).sort(), buttonNames: p.elements.filter(e => e.visible && (e.tag === 'button' || e.role === 'button')).map(e => e.name).filter(Boolean).slice(0, 25),
    understanding: pageUnderstandingFor(visit, identitySpecialist(visit))?.primaryPurpose || null, visualHash: visit.visualHash, requestOrigins: visit.requestOrigins?.length || 0 };
}

export function differentialSpecialist(baseline, variant, { profileLabel }) {
  if (!baseline?.available || !variant?.available) return { comparable: false, reason: 'One of the two observations is unavailable.', changes: [] };
  const changes = [];
  const add = (area, kind, detail) => changes.push({ area, kind, detail });
  if (baseline.finalSite !== variant.finalSite) add('destination', 'BEHAVIOURAL', `Final site differs: ${baseline.finalSite} vs ${variant.finalSite}.`);
  else if (baseline.finalUrl !== variant.finalUrl) add('navigation', 'BEHAVIOURAL', 'The final URL differs within the same site.');
  if (baseline.status !== variant.status) add('response', 'BEHAVIOURAL', `HTTP status ${baseline.status} vs ${variant.status}.`);
  if (baseline.challenge !== variant.challenge) add('access', 'ACCESS', `Challenge page shown only ${variant.challenge ? 'in the variant' : 'in the baseline'}.`);
  if (baseline.passwordField !== variant.passwordField) add('information-request', 'BEHAVIOURAL', `A password field is present only ${variant.passwordField ? 'in the variant' : 'in the baseline'}.`);
  else if (baseline.fieldTypes.join() !== variant.fieldTypes.join()) add('information-request', 'BEHAVIOURAL', 'The set of visible input fields differs.');
  if (baseline.formDestinations.join() !== variant.formDestinations.join()) add('form-destination', 'BEHAVIOURAL', 'Configured form destinations differ.');
  if (baseline.externalLinkSites.join() !== variant.externalLinkSites.join()) add('links', 'MINOR', 'External link destinations differ.');
  if ((baseline.understanding?.purpose || null) !== (variant.understanding?.purpose || null)) add('page-purpose', 'BEHAVIOURAL', `Inferred page purpose differs: ${baseline.understanding?.purpose || 'unknown'} vs ${variant.understanding?.purpose || 'unknown'}.`);
  if (baseline.title !== variant.title) add('title', 'COSMETIC', 'Page title differs.');
  const visual = compareVisualHashes(baseline.visualHash, variant.visualHash);
  if (visual.comparable && visual.matchedRegionCount < 8) add('visual', 'COSMETIC', `Only ${visual.matchedRegionCount}/16 screen regions are visually similar (layouts differ by viewport, which is expected for mobile).`);
  const behavioural = changes.filter(c => c.kind === 'BEHAVIOURAL');
  const sensitive = changes.some(c => ['information-request', 'form-destination', 'destination'].includes(c.area));
  return { comparable: true, profileLabel, changes, behaviouralChangeCount: behavioural.length,
    classification: !changes.length ? 'NO_DIFFERENCE_OBSERVED' : sensitive ? 'CONDITIONAL_INFORMATION_REQUEST_OR_DESTINATION' : behavioural.length ? 'CONDITIONAL_BEHAVIOUR' : 'PRESENTATION_DIFFERENCES_ONLY',
    epistemic: EPISTEMIC.OBSERVED,
    interpretationCaution: 'Responsive design, localisation, A/B tests and bot protection all produce differences. A difference is evidence of conditional behaviour, not proof of cloaking.' };
}

// ── Visual brand impersonation ─────────────────────────────────────────────
export function visualBrandSpecialist({ visualHash, identity, references }) {
  if (!visualHash) return { status: 'NOT_COMPARABLE', reason: 'No screenshot hash was captured.' };
  if (!references.length) return { status: 'NO_REFERENCES', reason: 'Trust Memory has no reference screenshots from official brand domains yet. References are added automatically when official brand pages are investigated.' };
  const results = references.map(ref => ({ ref, cmp: compareVisualHashes(visualHash, ref.visualHash) })).filter(r => r.cmp.comparable)
    .sort((a, b) => b.cmp.matchedRegionCount - a.cmp.matchedRegionCount || a.cmp.globalDistance - b.cmp.globalDistance);
  const best = results[0];
  if (!best) return { status: 'NOT_COMPARABLE', reason: 'No comparable references (blank screenshots or version mismatch).' };
  const strong = best.cmp.matchedRegionCount >= 11 && best.cmp.globalDistance <= 14;
  const onOfficial = identity?.officialBrand?.brandId === best.ref.brandId;
  return { status: strong ? (onOfficial ? 'MATCHES_OFFICIAL_REFERENCE_ON_OFFICIAL_DOMAIN' : 'RESEMBLES_BRAND_ON_UNRELATED_DOMAIN') : 'NO_STRONG_VISUAL_MATCH',
    bestMatch: { brandName: best.ref.brandName, referenceUrl: best.ref.url, referenceRecordedAt: best.ref.recordedAt, matchedRegions: best.cmp.matchedRegions.map(regionName),
      matchedRegionCount: best.cmp.matchedRegionCount, globalDistance: best.cmp.globalDistance, metric: best.cmp.metric },
    identityConflict: strong && !onOfficial ? `The page resembles ${best.ref.brandName}'s reference page but is not on a registered ${best.ref.brandName} domain.` : null,
    epistemic: EPISTEMIC.PREDICTED, alternatives: ['Shared design systems or generic login layouts can look alike.', 'The reference may be outdated.'],
    caution: `Visual similarity alone is not proof of phishing. Region matching uses dHash distance ≤ ${REGION_MATCH_MAX_DISTANCE}; thresholds are uncalibrated.` };
}

// ── Campaign / infrastructure graph ────────────────────────────────────────
export function buildCampaignGraph({ caseId, world, kitMatches = [], dns = null, tls = null, memoryEdges = [] }) {
  const nodes = new Map(), edges = [];
  const node = (id, type, label) => { if (!nodes.has(id)) nodes.set(id, { id, type, label: label || id }); return id; };
  const edge = (from, to, type, epistemic, note, evidenceRefs = []) => edges.push({ from, to, type, epistemic, note, evidenceRefs, caseIds: [caseId] });
  const site = node(`site:${world.site}`, 'SITE', world.site);
  for (const d of world.destinations.values()) {
    if (d.relation !== 'THIRD_PARTY') continue;
    const target = node(`site:${d.site}`, 'SITE', d.site);
    // Each edge is a directly observed fact of its own kind: a configured form action, a link
    // target, a redirect or a canary match. The edge type keeps those kinds distinct.
    for (const basis of d.bases) edge(site, target, basis === 'CONFIGURED_FORM_ACTION' ? 'FORM_CONFIGURED_TO_SUBMIT_TO' : basis === 'CANARY_MATCH' ? 'TYPED_DATA_OBSERVED_SENT_TO'
      : basis === 'REDIRECT' ? 'REDIRECTS_TO' : basis === 'LINK_TARGET' ? 'LINKS_TO' : 'CONTACTS', 'DIRECTLY_OBSERVED',
    `${basis.replace(/_/g, ' ').toLowerCase()}`, d.evidenceRefs);
  }
  for (const t of world.transitions.filter(t => t.via?.redirect)) edge(site, node(`site:${siteOf(t.via.redirect)}`, 'SITE', siteOf(t.via.redirect)), 'REDIRECTS_TO', 'DIRECTLY_OBSERVED', 'Observed navigation', [t.evidenceRef]);
  for (const ip of dns?.addresses || []) edge(site, node(`ip:${ip}`, 'IP', ip), 'RESOLVES_TO', 'DIRECTLY_OBSERVED', 'DNS observation (shared hosting is common and does not imply common ownership).');
  if (tls?.fingerprint) edge(site, node(`cert:${tls.fingerprint.slice(0, 16)}`, 'CERTIFICATE', tls.issuer || 'certificate'), 'PRESENTS_CERTIFICATE', 'DIRECTLY_OBSERVED', 'TLS observation.');
  for (const m of kitMatches) {
    const other = node(`site:${m.site}`, 'SITE', m.site);
    edge(site, other, m.relationship === 'STRUCTURALLY_RELATED' ? 'STRUCTURALLY_RELATED_TO' : 'PARTIALLY_SIMILAR_TO', 'INFERRED',
      `Matched components: ${m.matchedComponents.join(', ')}. Structural similarity does not establish shared ownership.`, []);
  }
  for (const e of memoryEdges) { node(e.from, e.from.split(':')[0].toUpperCase(), e.from.split(':').slice(1).join(':')); node(e.to, e.to.split(':')[0].toUpperCase(), e.to.split(':').slice(1).join(':')); edges.push({ ...e, historical: true }); }
  return { nodes: [...nodes.values()], edges, caution: 'Shared IPs, CDNs, certificate issuers, hosting providers or templates are common on the web and are never treated as proof of common ownership.' };
}

// ── Behavioural change vs memory ───────────────────────────────────────────
export function changeSpecialist(previous, current) {
  if (!previous) return { status: 'NO_HISTORY', changes: [] };
  const changes = [];
  const diff = (area, a, b, kind) => {
    const A = new Set(a || []), B = new Set(b || []);
    const added = [...B].filter(x => !A.has(x)), removed = [...A].filter(x => !B.has(x));
    if (added.length || removed.length) changes.push({ area, kind, added: added.slice(0, 10), removed: removed.slice(0, 10) });
  };
  diff('information-requests', previous.informationTypes, current.informationTypes, 'BEHAVIOURAL');
  diff('form-destinations', previous.formDestinations, current.formDestinations, 'BEHAVIOURAL');
  diff('third-party-destinations', previous.thirdPartySites, current.thirdPartySites, 'BEHAVIOURAL');
  diff('page-titles', previous.titles, current.titles, 'COSMETIC');
  for (const [template, status] of Object.entries(current.hypothesisOutcomes || {})) {
    const before = previous.hypothesisOutcomes?.[template];
    if (before && before !== status) changes.push({ area: `hypothesis:${template}`, kind: 'BEHAVIOURAL', before, after: status });
  }
  return { status: changes.length ? 'CHANGES_OBSERVED' : 'NO_CHANGES_OBSERVED', previousAt: previous.recordedAt, changes,
    caution: 'Historical observations come from an earlier investigation and may have been partial. A change is not, by itself, evidence of compromise.' };
}
