/**
 * Trust Layer — The application map of one investigation: a projection of what that run actually observed.
 *
 * Every node and edge carries provenance (evidence ids that exist in this run's ledger, or the stated basis for the
 * site itself). Anything without provenance is left out and counted, never kept to fill the picture. Built when an
 * investigation finishes, saved beside its signed report, and also used for the live view while it runs.
 */
import { createHash } from 'node:crypto';
import { MAP_POSSIBILITY } from './reconstruction_outcome.js';

export const MAP_STATUS = Object.freeze({ PENDING: 'PENDING', GENERATING: 'GENERATING', COMPLETED: 'COMPLETED', INCOMPLETE: 'INCOMPLETE', EMPTY: 'EMPTY', FAILED: 'FAILED' });

const BROKEN = /^\s*$|^(?:undefined|null|\[object Object\])$|\{seg\}|\{num\}|\{id\}/;
const cleanLabel = (label, type) => (BROKEN.test(String(label ?? '')) ? `Unnamed ${String(type || 'item').toLowerCase().replace(/_/g, ' ')}` : String(label));

/** The graph with provenance on everything, and template claims only where two or more paths support them. */
export function provenGraph(inv, outcome = null) {
  const raw = inv.world.graph.export();
  const known = new Set(inv.ledger.records.map(r => r.id));
  const real = refs => [...new Set((refs || []).filter(ref => known.has(ref)))];
  const workflowRefs = new Map(inv.world.workflows().map(w => [w.id, real(w.evidenceRefs)]));

  const nodes = new Map(raw.nodes.map(n => [n.id, { ...n, label: cleanLabel(n.label, n.type), props: { ...n.props }, evidenceRefs: real([...(n.evidenceRefs || []), ...(workflowRefs.get(n.id) || [])]) }]));
  const edges = raw.edges.map(e => ({ ...e, props: { ...e.props }, evidenceRefs: real(e.evidenceRefs) }));
  // A relationship without its own record is supported only by what supports both of its ends.
  for (const e of edges) {
    if (e.evidenceRefs.length) continue;
    const from = nodes.get(e.from), to = nodes.get(e.to);
    const shared = [...new Set([...(from?.evidenceRefs || []), ...(to?.evidenceRefs || []), ...(workflowRefs.get(e.from) || [])])];
    if (shared.length) { e.evidenceRefs = shared.slice(0, 4); e.props.basis ||= 'derived from the records of the two things it joins'; if (e.epistemic === 'DIRECTLY_OBSERVED') e.epistemic = 'INFERRED'; }
  }
  // A node is supported by its own records or by those of the relationships that put it there.
  for (const e of edges) for (const id of [e.from, e.to]) {
    const node = nodes.get(id);
    if (node && !node.evidenceRefs.length && e.evidenceRefs.length) node.evidenceRefs = e.evidenceRefs.slice(0, 4);
  }
  for (const node of nodes.values()) if (node.type === 'SITE' && !node.props.historical) node.props.basis = 'the address this investigation was authorised for';

  const kept = new Map([...nodes].filter(([, n]) => n.evidenceRefs.length || n.props.basis));
  const keptEdges = edges.filter(e => kept.has(e.from) && kept.has(e.to) && (e.evidenceRefs.length || e.type === 'HAS_PAGE'));

  // A page that answered with an error, or that never rendered, is kept as an observed attempt and marked as failed, so
  // it is never counted or drawn as a page that was observed.
  if (outcome) {
    const renderedRoutes = new Set(outcome.states.filter(s => s.quality.kind === 'RENDERED').map(s => s.route));
    const failedByRoute = new Map(outcome.states.filter(s => s.quality.kind !== 'RENDERED' && !renderedRoutes.has(s.route)).map(s => [s.route, s]));
    for (const n of kept.values()) {
      if (n.type !== 'PAGE') continue;
      const failed = (n.props.observedPaths || []).map(p => failedByRoute.get(p)).find(Boolean);
      if (failed) { n.props.outcome = 'FAILED'; n.props.failure = { kind: failed.quality.kind, httpStatus: failed.quality.httpStatus, error: failed.quality.error }; }
    }
  }

  // "/products/:id/details" is a template only when at least two different paths showed it.
  const pathsByShape = new Map();
  for (const n of kept.values()) if (n.type === 'PAGE' && n.props.routeShape) {
    const set = pathsByShape.get(n.props.routeShape) || pathsByShape.set(n.props.routeShape, new Set()).get(n.props.routeShape);
    for (const path of n.props.observedPaths || []) set.add(path);
  }
  for (const n of kept.values()) {
    if (n.type !== 'PAGE') continue;
    const variable = /\/:[a-z]+/.test(n.props.routeShape || '');
    n.props.templateConfirmed = variable && (pathsByShape.get(n.props.routeShape)?.size || 0) >= 2;
    n.props.templateUnknown = variable && !n.props.templateConfirmed;
    n.props.discoverySource = n.epistemic === 'DIRECTLY_OBSERVED' ? 'visited by the investigator' : 'linked from a visited page, not itself visited';
  }
  return { nodes: [...kept.values()], edges: keptEdges, stats: raw.stats, droppedWithoutEvidence: { nodes: nodes.size - kept.size, edges: edges.length - keptEdges.length } };
}

export function mapCounts(graph, inv) {
  const of = type => graph.nodes.filter(n => n.type === type);
  const pages = of('PAGE');
  const failedPages = pages.filter(p => p.props.outcome === 'FAILED');
  const visited = pages.filter(p => p.epistemic === 'DIRECTLY_OBSERVED' && p.props.outcome !== 'FAILED');
  const shapes = new Set(pages.map(p => p.props.routeShape).filter(Boolean));
  return {
    pagesObserved: visited.length, failedPages: failedPages.length, pagesLinkedOnly: pages.length - visited.length - failedPages.length, uniqueRoutes: shapes.size,
    routeTemplates: new Set(pages.filter(p => p.props.templateConfirmed).map(p => p.props.routeShape)).size,
    pageStates: of('STATE').length, forms: of('FORM').length, formFields: of('FIELD').length, controls: of('ELEMENT').length, workflows: of('WORKFLOW').length,
    externalDependencies: graph.nodes.filter(n => ['DESTINATION', 'RESOURCE_ORIGIN'].includes(n.type) && n.props.relation === 'THIRD_PARTY').length,
    redirects: graph.edges.filter(e => e.type === 'REDIRECTS_TO').length,
    unresolved: pages.filter(p => !p.props.routeShape).length + of('UNOBSERVABLE').length,
    inaccessible: [...inv.world.states.values()].filter(s => s.barrier).length + (inv.humanAssistance?.length || 0)
  };
}

function judge(inv, counts, outcome) {
  const live = !['CANCELLED', 'FAILED'].includes(inv.status);
  // A site that answered but could not be observed has no meaningful map; one observed in part has a partial map.
  if (outcome?.mapPossibility === MAP_POSSIBILITY.NONE && outcome.kind !== 'NOT_STARTED') return { status: MAP_STATUS.EMPTY, reason: outcome.headline };
  if (live && [MAP_POSSIBILITY.PARTIAL, MAP_POSSIBILITY.UNRESOLVED].includes(outcome?.mapPossibility)) return { status: MAP_STATUS.INCOMPLETE, reason: outcome.headline };
  if (!counts.pagesObserved && !counts.pageStates) return { status: MAP_STATUS.EMPTY, reason: 'No page was observed, so there is nothing to reconstruct.' };
  if (['CANCELLED', 'FAILED'].includes(inv.status)) return { status: MAP_STATUS.INCOMPLETE, reason: `The investigation was ${inv.status === 'CANCELLED' ? 'stopped' : 'interrupted by a failure'}; the map covers only what had been observed.` };
  if (inv.humanAssistance?.length) return { status: MAP_STATUS.INCOMPLETE, reason: 'Part of the site was behind an access barrier and is not in the map.' };
  return { status: MAP_STATUS.COMPLETED, reason: inv.completion()?.explanation || null };
}

export function buildApplicationMap(inv) {
  const outcome = inv.reconstructionOutcome ? inv.reconstructionOutcome() : null;
  const graph = provenGraph(inv, outcome);
  const counts = mapCounts(graph, inv);
  const states = [...inv.world.states.values()].map(st => {
    const seen = inv.stateObservations.get(st.stateId);
    const quality = outcome?.states.find(x => x.stateId === st.stateId)?.quality || null;
    return { stateId: st.stateId, quality: quality && { kind: quality.kind, httpStatus: quality.httpStatus, failedResources: quality.failedResources, scriptErrors: quality.scriptErrors, error: quality.error }, title: cleanLabel(st.label || st.title, 'state'), source: st.source, pageId: st.pageId, openDialogs: st.openDialogs, barrier: st.barrier,
      firstSeenAt: seen?.first?.at || null, latestSeenAt: seen?.latest?.at || null, route: seen?.latest?.perception?.route?.routeShape || null,
      elements: (seen?.latest?.perception?.elements || []).filter(e => e.visible).slice(0, 120).map(e => ({ tag: e.tag, type: e.type, name: e.name, ref: e.ref })),
      resourceOrigins: (seen?.latest?.perception?.resourceOrigins || []).map(x => x.origin),
      screenshots: st.screenshots || [], revisits: st.revisits || [], replayFailures: st.replayFailures || [], evidenceRefs: st.evidenceRefs, firstSeenStep: st.firstSeenStep,
      outgoing: inv.world.graph.links({ type: ['TRANSITIONS_TO', 'BLOCKED_BY_POLICY'], from: st.stateId }).map(e => ({ to: e.to, type: e.type, label: e.props.label, replayed: e.props.replayed, visualDiff: e.props.visualDiff, evidenceRefs: e.evidenceRefs, epistemic: e.epistemic })),
      unexplored: [...inv.world.frontier.values()].filter(f => f.lastSeenStateId === st.stateId && f.status === 'UNEXPLORED').map(f => ({ kind: f.kind, label: f.label })) };
  });
  return {
    investigationId: inv.id, caseId: inv.caseId, targetUrl: inv.targetUrl, builtAt: Date.now(), mode: inv.mode, status: inv.status, startStateId: inv.startStateId, currentStateId: inv.world.currentStateId,
    revision: inv.steps.length + inv.ledger.records.length, completion: inv.completion(), mapStatus: judge(inv, counts, outcome),
    http: inv.httpSummary ? inv.httpSummary() : null,
    privacyGraph: inv.http ? inv.http.privacyGraph() : null,
    reconstruction: outcome ? { kind: outcome.kind, stage: outcome.stage, mapPossibility: outcome.mapPossibility, headline: outcome.headline, explanation: outcome.explanation, observed: outcome.observed, failed: outcome.failed, unknown: outcome.unknown, sessionVariants: outcome.sessionVariants } : null, counts, pages: inv.world.pageRecords(),
    inventory: [...inv.world.frontier.values()].map(f => ({ id: f.id, kind: f.kind, category: f.category, label: f.label, status: f.status, method: f.method, reason: f.reason, blockedCode: f.blockedCode, purpose: f.purpose, purposeBasis: f.purposeBasis, pageId: f.pageId, seenIn: f.seenIn, duplicates: f.duplicates || 0, attempts: f.attempts, failures: f.failures || [] })).slice(0, 800),
    informationRequests: [...inv.world.informationRequests.values()], evidence: inv.ledger.records.map(x => ({ id: x.id, kind: x.kind, title: x.title, recordedAt: x.recordedAt, epistemic: x.epistemic })),
    history: inv.memory.corpus().filter(d => d.site === inv.world.site).map(d => ({ version: d.version, investigationId: d.investigationId, recordedAt: d.recordedAt, atoms: d.atoms, snapshot: d.snapshot || null, current: d.investigationId === inv.id })),
    currentSnapshot: inv.snapshotSummary(), coverage: inv.world.coverageBreakdown(inv.replays), replays: inv.replays, states, graph, workflows: inv.world.workflows(), unknowns: inv.world.unknowns(inv.board),
    discovery: inv.report?.discovery || inv._discoveryReport(),
    intelligence: inv.report?.intelligence || { retrieved: inv.retrieved ? { previousVersions: inv.retrieved.previousVersions, corpusSize: inv.retrieved.corpusSize, families: inv.retrieved.families.length } : null }
  };
}

/** What the signed report says about its map, with the hash that ties the saved file to it. */
export function mapReference(map) {
  const text = JSON.stringify(map);
  return { text, reference: { status: map.mapStatus.status, reason: map.mapStatus.reason, counts: map.counts, sha256: createHash('sha256').update(text).digest('hex') } };
}
