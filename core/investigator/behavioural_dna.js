/**
 * Trust Layer — Behavioural atoms and Behavioural DNA.
 *
 * An ATOM is a discrete, evidence-linked behavioural fact derived only from verified
 * observations (e.g. "FLOW:password->THIRD_PARTY", "COND:mobile:information-request").
 * Atoms are the shared vocabulary of the discovery engine and the immune memory.
 *
 * BEHAVIOURAL DNA groups facts into independent DIMENSIONS. Dimensions are compared
 * separately (Jaccard per dimension) and are never collapsed into one percentage.
 */
import { compareFingerprints } from './fingerprint.js';
import { H_STATUS, H_TEMPLATE } from './hypotheses.js';
import { siteOf } from './world_model.js';

export const DNA_VERSION = 'tl-behavioural-dna-v1';
export const DNA_DIMENSIONS = Object.freeze(['structure', 'visual', 'interaction', 'workflow', 'resources', 'network', 'redirects', 'informationFlow', 'variation', 'identity']);

const bucket = n => (n === 0 ? '0' : n <= 3 ? '1-3' : n <= 10 ? '4-10' : '>10');
const jaccard = (a, b) => { const A = new Set(a), B = new Set(b); if (!A.size && !B.size) return null; let i = 0; for (const x of A) if (B.has(x)) i++; return i / (A.size + B.size - i); };

/**
 * @returns {{ atom: string, kind: string, evidenceRefs: string[], basis: string }[]}
 */
export function extractAtoms({ world, board, specialists }) {
  const atoms = new Map();
  const add = (atom, basis, evidenceRefs = []) => {
    const kind = atom.split(':')[0];
    const a = atoms.get(atom) || { atom, kind, evidenceRefs: [], basis };
    for (const r of evidenceRefs) if (r && !a.evidenceRefs.includes(r)) a.evidenceRefs.push(r);
    atoms.set(atom, a);
  };
  const reqs = [...world.informationRequests.values()].filter(r => !String(world.states.get(r.stateId)?.source || 'PRIMARY').startsWith('VARIANT'));
  for (const r of reqs) {
    add(`INFO:${r.infoType}`, 'Visible field classified from its attributes', r.evidenceRefs);
    if (r.configuredDestination) add(`FORMDEST:${r.sensitive || ['PASSWORD', 'EMAIL', 'ACCOUNT_IDENTIFIER'].includes(r.infoType) ? 'credential' : 'other'}@${r.configuredDestination.relation}`, 'Configured form action', r.evidenceRefs);
  }
  if ([...world.states.values()].some(s => s.requestsCredentials)) add('PAGE:credential-request', 'A state requests credentials');
  for (const f of specialists.infoFlow || []) {
    const kind = f.fieldKind || 'field';
    if (f.verdict === 'NO_TRANSMISSION_OBSERVED') add(`FLOW:${kind}:none-observed`, 'Canary probe', []);
    for (const d of f.destinations || []) {
      add(`FLOW:${kind}->${d.provider ? 'KNOWN_PROVIDER' : d.relation}`, d.provider ? `Synthetic marker observed going to a registered provider (${d.provider})` : 'Synthetic marker observed in an outgoing request', []);
      for (const e of d.events) add(`FLOWENC:${String(e.encoding).split('(')[0].replace('-prefix', '')}`, 'Encoding of the observed marker');
      if (d.events.some(e => e.phase === 'TYPING')) add(`FLOW:${kind}:during-typing`, 'Marker observed while typing');
    }
  }
  for (const d of specialists.differential || []) {
    if (!d.comparable) continue;
    const name = d.visits === 2 ? 'returning' : d.profile;
    if (d.classification === 'NO_DIFFERENCE_OBSERVED' || d.classification === 'PRESENTATION_DIFFERENCES_ONLY') add(`COND:${name}:none`, 'Fresh-session comparison');
    for (const c of d.changes.filter(x => x.kind !== 'COSMETIC')) add(`COND:${name}:${c.area}`, 'Fresh-session comparison');
  }
  const ch = specialists.choice;
  if (ch) { add(`CHOICE:reject:${ch.rejectRespected}`, 'Fresh-session choice comparison'); add(`CHOICE:parity:${ch.parity}`, 'Fresh-session choice comparison'); }
  const id = specialists.identity;
  if (id?.identityMismatch) add('IDENTITY:brand-claim-unregistered-domain', 'Brand registry comparison');
  if (id?.officialBrand) add('IDENTITY:official-brand-domain', 'Brand registry comparison');
  if (specialists.visualBrand?.status === 'RESEMBLES_BRAND_ON_UNRELATED_DOMAIN') add('IDENTITY:visual-brand-resemblance', 'Perceptual-hash comparison');
  if (specialists.injection?.hidden?.length || specialists.injection?.comments?.length) add('HIDDEN:ai-directed-text', 'Pattern scan of hidden text');
  for (const h of board.all()) {
    if (h.template === H_TEMPLATE.CTA_DESTINATION && h.status === H_STATUS.SUPPORTED) add('NAV:cta-offsite', 'Element trace', h.evidenceRefs);
    if (h.template === H_TEMPLATE.CTA_DESTINATION && h.status === H_STATUS.CONTRADICTED) add('NAV:cta-same-site', 'Element trace', h.evidenceRefs);
  }
  const g = world.graph;
  if (g.links({ type: 'BLOCKED_BY_POLICY' }).some(e => ['FORM_SUBMISSION', 'SENSITIVE_FORM'].includes(e.props.code))) add('BOUNDARY:submission-required', 'Policy stopped a form submission');
  const thirdRes = new Set(g.find({ type: 'RESOURCE_ORIGIN' }).filter(n => n.props.relation === 'THIRD_PARTY').map(n => n.props.site));
  add(`RES:third-party-sites:${bucket(thirdRes.size)}`, 'Resource timing origins');
  if (g.links({ type: 'LOADS_RESOURCE_FROM' }).some(e => e.props.initiatorType === 'script' && g.nodes.get(e.to)?.props.relation === 'THIRD_PARTY')) add('RES:third-party-script', 'Resource timing origins');
  if ([...world.states.values()].some(s => s.barrier)) add('ACCESS:challenge-page', 'Challenge text observed');
  if ([...world.states.values()].some(s => s.source === 'PRIMARY' && s.openDialogs > 0)) add('UI:dialog-present', 'Open dialog observed');
  const shape = world.latestPerception?.route?.routeShape;
  if (shape && /\.(php|aspx?|jsp|cgi)/.test(shape)) add('ROUTE:server-script-extension', 'Route shape');
  return [...atoms.values()];
}

export function buildDNA({ world, atoms, fingerprint }) {
  const g = world.graph;
  const of = prefix => atoms.filter(a => a.atom.startsWith(prefix)).map(a => a.atom);
  return {
    version: DNA_VERSION,
    dimensions: {
      structure: fingerprint || null,
      visual: fingerprint?.components?.visual || null,
      interaction: g.links({ type: 'TRANSITIONS_TO' }).filter(e => e.epistemic === 'DIRECTLY_OBSERVED')
        .map(e => `${e.props.action || 'action'}->${g.nodes.get(e.to)?.props?.pageId === g.nodes.get(e.from)?.props?.pageId ? 'same-page' : 'other-page'}`),
      workflow: world.workflows().map(w => `${w.kind}:${w.steps.length}:${w.informationRequested.sort().join('+')}${w.endsAt.length ? ':boundary' : ''}`),
      resources: [...new Set(g.find({ type: 'RESOURCE_ORIGIN' }).map(n => `${n.props.relation}:${n.props.relation === 'THIRD_PARTY' ? n.props.site : 'self'}`))].sort(),
      network: [...new Set(g.find({ type: 'DESTINATION' }).filter(n => n.props.relation === 'THIRD_PARTY').map(n => n.props.site).filter(Boolean))].sort(),
      redirects: [...new Set(g.links({ type: ['REDIRECTS_TO', 'NAVIGATES_TO_SITE'] }).map(e => g.nodes.get(e.to)?.props?.site).filter(s => s && s !== world.site))].sort(),
      informationFlow: [...of('FLOW'), ...of('FORMDEST'), ...of('INFO')].sort(),
      variation: of('COND').sort(),
      identity: [...of('IDENTITY'), ...of('HIDDEN')].sort()
    }
  };
}

/** Per-dimension comparison. Each dimension states its own metric; there is no combined score. */
export function compareDNA(a, b) {
  const out = {};
  for (const dim of DNA_DIMENSIONS) {
    const x = a.dimensions[dim], y = b.dimensions[dim];
    if (dim === 'structure') {
      if (!x || !y) { out[dim] = { comparable: false }; continue; }
      const cmp = compareFingerprints(x, y);
      out[dim] = { comparable: true, relationship: cmp.relationship, matchedComponents: cmp.matchedComponents, metric: 'Component-wise structural fingerprint comparison' };
    } else if (dim === 'visual') {
      out[dim] = { comparable: false, note: 'Compared inside the structural fingerprint (visual component).' };
    } else {
      const s = jaccard(x || [], y || []);
      out[dim] = s === null ? { comparable: false } : { comparable: true, similarity: Number(s.toFixed(2)), shared: (x || []).filter(v => (y || []).includes(v)).slice(0, 8), metric: 'Jaccard similarity of the dimension’s behavioural tokens' };
    }
  }
  const comparable = Object.entries(out).filter(([, v]) => v.comparable);
  const close = comparable.filter(([, v]) => (v.similarity ?? 0) >= 0.6 || v.relationship === 'STRUCTURALLY_RELATED').map(([k]) => k);
  return { dimensions: out, closeDimensions: close, comparableDimensions: comparable.map(([k]) => k) };
}

export const siteOfDNA = siteOf;
