/**
 * Trust Layer — Unknown Threat Discovery Engine.
 *
 * Statistical, corpus-relative discovery over behavioural atoms (no threat signatures):
 *   RARE_BEHAVIOUR        an atom seen in few prior investigations;
 *   UNUSUAL_COMBINATION   two individually common atoms that rarely co-occur;
 *   NOVEL_PROFILE         behavioural DNA far from every prior investigation in several dimensions.
 * Anomalies become structured hypotheses with competing benign and threat explanations,
 * discriminating evidence, safe experiments and disproof conditions. Recurring anomaly
 * signatures across sites become CANDIDATE patterns; a candidate is only called a
 * candidate THREAT family once independent members carry verified supporting evidence.
 *
 * Honest limits: with a small corpus no statistical claim is made. Explanations come
 * from a documented catalogue keyed by behaviour kind; an optional model may add more,
 * but model text never changes a hypothesis status.
 */
import { compareDNA } from './behavioural_dna.js';

export const MIN_CORPUS = 5;
const RARE = 0.3, COMMON = 0.3;
// Facets of one behaviour (e.g. a leak, its encoding and its timing) form one anomaly about one subject.
export const subjectOf = atom => { const [kind, rest = ''] = atom.split(/:(.*)/s); const k = kind === 'FLOWENC' ? 'FLOW' : kind;
  if (k === 'FLOW') return `FLOW:${atom.startsWith('FLOWENC') ? '*' : rest.split(/->|:/)[0]}`; if (k === 'COND') return `COND:${rest.split(':')[0]}`; return k; };
const jaccard = (a, b) => { const A = new Set(a), B = new Set(b); let i = 0; for (const x of A) if (B.has(x)) i++; return A.size + B.size - i ? i / (A.size + B.size - i) : 0; };

// Explanation catalogue keyed by atom KIND (not by specific threat). Each entry names
// what would discriminate the explanations and which safe experiment gathers it.
export const EXPLANATIONS = Object.freeze({
  FLOW: { benign: ['Live input validation or autosave by the site itself', 'A disclosed analytics or session-replay service'], threat: ['Keystroke-level capture of typed information before the user chooses to submit'],
    threatIf: [/^FLOW:(password|email|username)->THIRD_PARTY$/], benignIf: [/^FLOW:[a-z]+->(FIRST_PARTY|KNOWN_PROVIDER)$/, /^FLOW:[a-z]+:none-observed$/], experiments: [{ type: 'CANARY_FIELD' }],
    disproof: 'The marker is not observed leaving for any other site across repeated probes of each credential field.' },
  FORMDEST: { benign: ['A legitimate third-party identity or payment provider'], threat: ['Credential collection by a site other than the one displayed'],
    threatIf: [/^FORMDEST:credential@THIRD_PARTY$/, /^IDENTITY:brand-claim-unregistered-domain$/], benignIf: [/^FORMDEST:credential@FIRST_PARTY$/], experiments: [{ type: 'TRACE_CONTROL' }],
    disproof: 'The destination is the page’s own site or a registered provider of the claimed brand.' },
  COND: { benign: ['Responsive design, localisation or an A/B experiment'], threat: ['Conditional presentation that shows a different information request to selected visitors (cloaking)'],
    threatIf: [/^COND:[a-z_]+:(information-request|form-destination|destination)$/], benignIf: [/^COND:[a-z_]+:none$/], experiments: [{ type: 'VARIANT_COMPARE', profile: 'mobile' }, { type: 'VARIANT_COMPARE', profile: 'referrer_webmail' }],
    disproof: 'Every tested visitor configuration shows the same information requests and destinations.' },
  CHOICE: { benign: ['Strictly necessary services that run regardless of consent'], threat: ['A consent choice that is displayed but not honoured'],
    threatIf: [/^CHOICE:reject:TRACKER_ACTIVITY_AFTER_REJECT$/, /^CHOICE:parity:(REJECT_NEEDS_MORE_STEPS|NO_FIRST_LAYER_REJECT)$/], benignIf: [/^CHOICE:reject:CONSISTENT_WITH_RESPECTED$/], experiments: [{ type: 'CHOICE_COMPARE' }],
    disproof: 'Rejecting produces no additional tracker-like activity and takes no more steps than accepting.' },
  IDENTITY: { benign: ['A reseller, partner, review or news page mentioning the brand', 'A brand domain missing from the registry'], threat: ['Impersonation of a known brand'],
    threatIf: [/^IDENTITY:(brand-claim-unregistered-domain|visual-brand-resemblance)$/], benignIf: [/^IDENTITY:official-brand-domain$/], experiments: [{ type: 'BRAND_VISUAL_COMPARE' }],
    disproof: 'The page is on a registered domain of the brand it presents.' },
  HIDDEN: { benign: ['Leftover template or accessibility text that happens to match'], threat: ['Deliberate manipulation of automated security tools'],
    threatIf: [/^HIDDEN:ai-directed-text$/], benignIf: [], experiments: [], disproof: 'The text is visible to people and is about AI as a topic.' },
  NAV: { benign: ['A legitimate hand-off to a partner or single sign-on'], threat: ['A call to action that silently sends the visitor to another site'],
    threatIf: [/^NAV:cta-offsite$/], benignIf: [/^NAV:cta-same-site$/], experiments: [{ type: 'TRACE_CONTROL' }], disproof: 'Calls to action lead to the same site or the claimed brand.' },
  RES: { benign: ['Common CDNs, fonts and analytics'], threat: ['Unusually broad third-party dependency for the page type'], threatIf: [], benignIf: [], experiments: [], disproof: 'The dependencies are typical for comparable pages.' },
  BOUNDARY: { benign: ['Any ordinary sign-in or contact form'], threat: ['A collection flow whose consequences can only be seen by submitting'], threatIf: [], benignIf: [], experiments: [], disproof: 'Not applicable: post-submission behaviour is outside what Trust Layer observes.' },
  DEFAULT: { benign: ['Ordinary site behaviour not yet common in the corpus'], threat: ['A behaviour pattern not yet characterised'], threatIf: [], benignIf: [], experiments: [], disproof: 'The behaviour becomes common across ordinary investigations.' }
});

const plain = atom => atom.replace(/^FLOW:([a-z]+)->(\w+)$/, 'typed $1 observed going to a $2 destination').replace(/^FORMDEST:(\w+)@(\w+)$/, '$1 form configured to submit to a $2 destination')
  .replace(/^COND:([a-z_]+):(.+)$/, '$1 visitors differ in $2').replace(/_/g, ' ');

export class DiscoveryEngine {
  /**
   * @param {{ atoms: object[], dna: object, corpus: object[], priorAnomalies: object[], families: object[], site: string }} input
   */
  analyse({ atoms, dna, corpus, priorAnomalies = [], families = [], site }) {
    const others = corpus.filter(c => c.site !== site);
    const N = others.length;
    const present = new Set(atoms.map(a => a.atom));
    const df = atom => others.filter(c => c.atoms.includes(atom)).length;
    const anomalies = [];
    const statsNote = N < MIN_CORPUS ? `Corpus has ${N} prior investigations of other sites; at least ${MIN_CORPUS} are needed before rarity or unusual combinations are claimed.` : null;
    if (N >= MIN_CORPUS) {
      const rate = a => df(a) / N;
      const groups = new Map();
      for (const a of atoms) {
        if (['RES', 'UI'].includes(a.kind) || a.atom.endsWith(':none') || a.atom.endsWith(':none-observed')) continue;
        if (rate(a.atom) >= RARE) continue;
        const g = groups.get(subjectOf(a.atom)) || { atoms: [], seen: [], evidenceRefs: [] };
        g.atoms.push(a.atom); g.seen.push(`${a.atom}: ${df(a.atom)}/${N}`); g.evidenceRefs.push(...a.evidenceRefs);
        groups.set(subjectOf(a.atom), g);
      }
      // Encoding facets attach to the flow they describe rather than standing alone.
      const enc = groups.get('FLOW:*');
      if (enc) { const flow = [...groups.keys()].find(k => k.startsWith('FLOW:') && k !== 'FLOW:*'); if (flow) { groups.get(flow).atoms.push(...enc.atoms); groups.get(flow).seen.push(...enc.seen); groups.delete('FLOW:*'); } }
      for (const [subject, g] of groups) anomalies.push({ kind: 'RARE_BEHAVIOUR', subject, atoms: g.atoms, statistics: { corpusSize: N, occurrences: g.seen, threshold: `< ${RARE * 100}% of prior investigations` },
        whyUnusual: `Rare in the corpus: ${g.seen.join('; ')} prior investigations of other sites.`, evidenceRefs: g.evidenceRefs });
      const common = atoms.filter(a => rate(a.atom) >= COMMON && !a.atom.endsWith(':none'));
      for (let i = 0; i < common.length; i++) for (let j = i + 1; j < common.length; j++) {
        const x = common[i].atom, y = common[j].atom;
        if (x.split(':')[0] === y.split(':')[0]) continue;
        const together = others.filter(c => c.atoms.includes(x) && c.atoms.includes(y)).length;
        const expected = N * (df(x) / N) * (df(y) / N);
        if (expected >= 1.5 && together <= expected * 0.25) anomalies.push({ kind: 'UNUSUAL_COMBINATION', atoms: [x, y], statistics: { corpusSize: N, seenTogether: together, expectedIfIndependent: Number(expected.toFixed(2)) },
          whyUnusual: `Each behaviour is common, but they appeared together in ${together} investigations where ${expected.toFixed(1)} would be expected if unrelated.`,
          evidenceRefs: [...common[i].evidenceRefs, ...common[j].evidenceRefs] });
      }
      if (dna) {
        const comparisons = others.filter(c => c.dna).map(c => ({ c, cmp: compareDNA(dna, c.dna) }));
        const farEverywhere = ['interaction', 'workflow', 'informationFlow', 'variation', 'network'].filter(dim =>
          comparisons.every(({ cmp }) => !cmp.dimensions[dim]?.comparable || (cmp.dimensions[dim].similarity ?? 0) < 0.3) && dna.dimensions[dim]?.length);
        if (farEverywhere.length >= 3) anomalies.push({ kind: 'NOVEL_PROFILE', atoms: atoms.filter(a => ['FLOW', 'COND', 'FORMDEST', 'NAV'].includes(a.kind)).map(a => a.atom).slice(0, 8),
          statistics: { corpusSize: N, dissimilarDimensions: farEverywhere }, whyUnusual: `Behaviour in ${farEverywhere.join(', ')} resembles no prior investigation (all Jaccard < 0.3).`, evidenceRefs: [] });
      }
    }
    // Resemblance to earlier anomalies and to candidate patterns, independent of corpus size.
    for (const an of anomalies) {
      an.signature = [...new Set(an.atoms)].sort();
      an.resembles = priorAnomalies.filter(p => p.site !== site && jaccard(p.signature, an.signature) >= 0.5).slice(0, 5).map(p => ({ site: p.site, investigationId: p.investigationId, kind: p.kind, overlap: Number(jaccard(p.signature, an.signature).toFixed(2)) }));
      an.families = families.filter(f => jaccard(f.signature, an.signature) >= 0.5).map(f => ({ id: f.id, status: f.status }));
    }
    const patternMatches = families.map(f => {
      const matched = f.distinguishingAtoms.filter(a => present.has(a));
      return { id: f.id, status: f.status, matched, missing: f.distinguishingAtoms.filter(a => !present.has(a)), coverage: matched.length / Math.max(1, f.distinguishingAtoms.length) };
    }).filter(m => m.matched.length && m.coverage >= 0.25);
    return { corpusSize: N, statsNote, anomalies, patternMatches };
  }

  /** Build the structured hypothesis for an anomaly and evaluate it against the current atoms. */
  hypothesise(anomaly, presentAtoms) {
    const kinds = [...new Set(anomaly.atoms.map(a => a.split(':')[0]))];
    const cats = kinds.map(k => EXPLANATIONS[k] || EXPLANATIONS.DEFAULT);
    // Only behaviours about the same subject (the same field, the same visitor profile) can discriminate.
    const subjects = new Set(anomaly.atoms.map(subjectOf).map(s => (s === 'FLOW:*' ? null : s)).filter(Boolean));
    const present = new Set(presentAtoms.filter(a => subjects.has(subjectOf(a)) || !['FLOW', 'COND', 'FLOWENC'].includes(a.split(':')[0])));
    const threatEvidence = [...present].filter(a => cats.some(c => c.threatIf.some(re => re.test(a))));
    const benignEvidence = [...present].filter(a => cats.some(c => c.benignIf.some(re => re.test(a))));
    const experiments = cats.flatMap(c => c.experiments);
    const status = threatEvidence.length && !benignEvidence.length ? 'SUPPORTED' : benignEvidence.length && !threatEvidence.length ? 'CONTRADICTED'
      : threatEvidence.length && benignEvidence.length ? 'PARTIALLY_SUPPORTED' : 'INCONCLUSIVE';
    return {
      observed: anomaly.atoms.map(plain), whyUnusual: anomaly.whyUnusual, statistics: anomaly.statistics, resembles: anomaly.resembles, families: anomaly.families,
      benignExplanations: cats.flatMap(c => c.benign), threatExplanations: cats.flatMap(c => c.threat),
      evidenceForThreat: threatEvidence.map(plain), evidenceForBenign: benignEvidence.map(plain),
      missingEvidence: threatEvidence.length || benignEvidence.length ? [] : ['No discriminating observation yet; the proposed experiments would provide one.'],
      proposedExperiments: experiments, disproofConditions: cats.map(c => c.disproof),
      favouredExplanation: status === 'SUPPORTED' ? 'THREAT' : status === 'CONTRADICTED' ? 'BENIGN' : 'UNDETERMINED', status,
      caution: 'Discovered patterns are hypotheses. They are not classified as malicious without independent verified evidence.'
    };
  }

  /**
   * Cluster anomaly signatures across investigations into candidate patterns (leader clustering,
   * Jaccard ≥ 0.6). Promotion to CANDIDATE_THREAT_FAMILY requires ≥ 2 distinct sites whose
   * member anomaly was SUPPORTED by verified evidence. Distinguishing atoms: present in ≥ 80%
   * of members and ≤ 20% of non-member corpus records.
   */
  updateFamilies({ families, anomalies, corpus }) {
    const updated = families.map(f => ({ ...f, members: [...f.members] }));
    for (const an of anomalies) {
      let fam = updated.find(f => jaccard(f.signature, an.signature) >= 0.6);
      if (!fam) {
        const peers = anomalies.filter(o => o !== an && o.site !== an.site && jaccard(o.signature, an.signature) >= 0.6);
        if (!peers.length) continue;
        fam = { id: `TP-${an.signature.join('|').split('').reduce((h, ch) => (h * 31 + ch.charCodeAt(0)) >>> 0, 7).toString(16)}`, signature: an.signature, members: [], status: 'CANDIDATE_PATTERN', createdAt: Date.now(), predictionMisses: [] };
        updated.push(fam);
      }
      if (!fam.members.some(m => m.investigationId === an.investigationId)) fam.members.push({ investigationId: an.investigationId, site: an.site, supported: an.hypothesisStatus === 'SUPPORTED', at: an.at || Date.now() });
    }
    for (const f of updated) {
      const sites = new Set(f.members.map(m => m.site));
      const memberIds = new Set(f.members.map(m => m.investigationId));
      const memberRecords = corpus.filter(c => memberIds.has(c.investigationId));
      const nonMembers = corpus.filter(c => !memberIds.has(c.investigationId));
      const candidates = [...new Set(memberRecords.flatMap(c => c.atoms))];
      f.distinguishingAtoms = candidates.filter(a => memberRecords.filter(c => c.atoms.includes(a)).length >= 0.8 * memberRecords.length &&
        (!nonMembers.length || nonMembers.filter(c => c.atoms.includes(a)).length <= 0.2 * nonMembers.length)).slice(0, 12);
      if (!f.distinguishingAtoms.length) f.distinguishingAtoms = f.signature;
      const supportedSites = new Set(f.members.filter(m => m.supported).map(m => m.site));
      f.status = sites.size >= 2 && supportedSites.size >= 2 ? 'CANDIDATE_THREAT_FAMILY' : sites.size >= 2 ? 'RECURRING_PATTERN' : 'CANDIDATE_PATTERN';
      f.siteCount = sites.size; f.supportedSiteCount = supportedSites.size;
      f.strategy = this.strategyFor(f.distinguishingAtoms);
      f.statusBasis = f.status === 'CANDIDATE_THREAT_FAMILY' ? 'Recurs on several sites and at least two members on different sites have verified supporting evidence. Still a hypothesis.'
        : 'Recurs, but independent verified evidence on at least two sites is not yet available.';
    }
    // Patterns reached through different anomaly subjects but with the same distinguishing behaviours are one pattern.
    const merged = [];
    for (const f of updated) {
      const same = merged.find(m => jaccard(m.distinguishingAtoms, f.distinguishingAtoms) >= 0.8);
      if (!same) { merged.push(f); continue; }
      for (const mem of f.members) if (!same.members.some(x => x.investigationId === mem.investigationId)) same.members.push(mem);
      same.signature = [...new Set([...same.signature, ...f.signature])].sort();
      same.predictionMisses = [...(same.predictionMisses || []), ...(f.predictionMisses || [])];
    }
    return merged;
  }

  /** Investigation strategy inherited from a pattern: the experiments that test its distinguishing behaviours. */
  strategyFor(atoms) {
    const out = [];
    for (const a of atoms) {
      const cat = EXPLANATIONS[a.split(':')[0]];
      const m = a.match(/^COND:([a-z_]+):/);
      if (m && ['mobile', 'referrer_search', 'referrer_webmail', 'locale_alt'].includes(m[1])) out.push({ type: 'VARIANT_COMPARE', profile: m[1], tests: a });
      else if (m && m[1] === 'returning') out.push({ type: 'VARIANT_COMPARE', profile: 'desktop', visits: 2, tests: a });
      else for (const e of cat?.experiments || []) out.push({ ...e, tests: a });
    }
    const seen = new Set();
    return out.filter(e => { const k = `${e.type}|${e.profile || ''}|${e.visits || ''}`; if (seen.has(k)) return false; seen.add(k); return true; });
  }
}
