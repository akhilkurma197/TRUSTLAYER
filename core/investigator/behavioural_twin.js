/**
 * Trust Layer — Behavioural Digital Twin graph (the single shared application model).
 *
 * One typed, provenance-carrying graph holds every projection the investigator and the
 * report need: pages, states, components, interactions, transitions, workflows,
 * information flows, network dependencies, identity/infrastructure relationships, and
 * explicitly UNOBSERVABLE regions. Projections are queries over this graph, not copies.
 *
 * Epistemic rule: a node or edge is only ever upgraded to DIRECTLY_OBSERVED by a write
 * that carries an observation evidence reference. Predictions never promote themselves.
 */
export const TIER = Object.freeze({ OBSERVED: 'DIRECTLY_OBSERVED', CORRELATED: 'CORRELATED', INFERRED: 'INFERRED', PREDICTED: 'PREDICTED', UNATTRIBUTED: 'UNATTRIBUTED', UNKNOWN: 'UNKNOWN' });
const RANK = { DIRECTLY_OBSERVED: 5, CORRELATED: 4, INFERRED: 3, PREDICTED: 2, UNATTRIBUTED: 1, UNKNOWN: 0 };

export const NODE = Object.freeze({ SITE: 'SITE', PAGE: 'PAGE', STATE: 'STATE', COMPONENT: 'COMPONENT', ELEMENT: 'ELEMENT', FIELD: 'FIELD', FORM: 'FORM',
  DESTINATION: 'DESTINATION', RESOURCE_ORIGIN: 'RESOURCE_ORIGIN', VARIANT: 'VARIANT', WORKFLOW: 'WORKFLOW', UNOBSERVABLE: 'UNOBSERVABLE' });

export const PROJECTIONS = Object.freeze({
  pages: { nodes: ['SITE', 'PAGE'], edges: ['HAS_PAGE', 'LINKS_TO_PAGE'] },
  components: { nodes: ['PAGE', 'COMPONENT'], edges: ['PAGE_HAS_COMPONENT'] },
  interactions: { nodes: ['STATE', 'ELEMENT'], edges: ['STATE_CONTAINS', 'ELEMENT_TRIGGERS'] },
  transitions: { nodes: ['STATE', 'UNOBSERVABLE'], edges: ['TRANSITIONS_TO', 'BLOCKED_BY_POLICY'] },
  workflows: { nodes: ['WORKFLOW', 'STATE', 'UNOBSERVABLE'], edges: ['WORKFLOW_STEP', 'WORKFLOW_ENDS_AT'] },
  informationFlow: { nodes: ['FIELD', 'FORM', 'DESTINATION'], edges: ['FIELD_IN_FORM', 'FORM_CONFIGURED_TO_SUBMIT_TO', 'TYPED_DATA_OBSERVED_SENT_TO', 'TYPED_DATA_NOT_OBSERVED_LEAVING'] },
  network: { nodes: ['PAGE', 'RESOURCE_ORIGIN', 'DESTINATION'], edges: ['LOADS_RESOURCE_FROM', 'NAVIGATES_TO_SITE', 'REDIRECTS_TO'] },
  variants: { nodes: ['PAGE', 'VARIANT'], edges: ['VARIANT_OBSERVED', 'VARIANT_DIFFERS'] }
});

export class TwinGraph {
  constructor() { this.nodes = new Map(); this.edges = new Map(); }

  node(id, type, { label = id, epistemic = TIER.OBSERVED, props = {}, evidenceRef = null } = {}) {
    const existing = this.nodes.get(id);
    if (!existing) {
      const n = { id, type, label: String(label).slice(0, 160), epistemic, props: { ...props }, evidenceRefs: evidenceRef ? [evidenceRef] : [], firstSeenAt: Date.now(), lastSeenAt: Date.now() };
      this.nodes.set(id, n);
      return n;
    }
    existing.lastSeenAt = Date.now();
    Object.assign(existing.props, props);
    if (label && existing.label === existing.id) existing.label = String(label).slice(0, 160);
    // Promotion requires evidence; a prediction never overwrites an observation.
    if (RANK[epistemic] > RANK[existing.epistemic] && (epistemic !== TIER.OBSERVED || evidenceRef)) existing.epistemic = epistemic;
    if (evidenceRef && !existing.evidenceRefs.includes(evidenceRef)) existing.evidenceRefs.push(evidenceRef);
    return existing;
  }

  edge(from, to, type, { epistemic = TIER.OBSERVED, props = {}, evidenceRef = null } = {}) {
    if (!this.nodes.has(from) || !this.nodes.has(to)) return null;
    const key = `${from}|${type}|${to}`;
    const existing = this.edges.get(key);
    if (!existing) {
      const e = { key, from, to, type, epistemic, props: { ...props }, evidenceRefs: evidenceRef ? [evidenceRef] : [], count: 1, firstSeenAt: Date.now(), lastSeenAt: Date.now() };
      this.edges.set(key, e);
      return e;
    }
    existing.count++; existing.lastSeenAt = Date.now(); Object.assign(existing.props, props);
    if (RANK[epistemic] > RANK[existing.epistemic] && (epistemic !== TIER.OBSERVED || evidenceRef)) existing.epistemic = epistemic;
    if (evidenceRef && !existing.evidenceRefs.includes(evidenceRef)) existing.evidenceRefs.push(evidenceRef);
    return existing;
  }

  // ── query interface used by the investigator, the discovery engine and Q&A ──
  find({ type, epistemic, where } = {}) {
    return [...this.nodes.values()].filter(n => (!type || (Array.isArray(type) ? type.includes(n.type) : n.type === type)) && (!epistemic || n.epistemic === epistemic) && (!where || where(n)));
  }
  links({ type, from, to } = {}) {
    return [...this.edges.values()].filter(e => (!type || (Array.isArray(type) ? type.includes(e.type) : e.type === type)) && (!from || e.from === from) && (!to || e.to === to));
  }
  neighbours(id, edgeTypes) { return this.links({ type: edgeTypes, from: id }).map(e => ({ edge: e, node: this.nodes.get(e.to) })); }

  /** Shortest observed transition path between two states (used to plan revisits). */
  pathBetween(fromState, toState) {
    if (fromState === toState) return [];
    const queue = [[fromState, []]], seen = new Set([fromState]);
    while (queue.length) {
      const [current, path] = queue.shift();
      for (const e of this.links({ type: 'TRANSITIONS_TO', from: current })) {
        if (e.epistemic !== TIER.OBSERVED || seen.has(e.to)) continue;
        const next = [...path, e];
        if (e.to === toState) return next;
        seen.add(e.to); queue.push([e.to, next]);
      }
    }
    return null;
  }

  project(name) {
    const spec = PROJECTIONS[name];
    if (!spec) return null;
    const edges = this.links({ type: spec.edges });
    const ids = new Set(edges.flatMap(e => [e.from, e.to]));
    const nodes = [...this.nodes.values()].filter(n => ids.has(n.id) || (spec.nodes.includes(n.type) && !edges.length));
    return { name, nodes, edges };
  }

  stats() {
    const byType = {}, byTier = {};
    for (const n of this.nodes.values()) { byType[n.type] = (byType[n.type] || 0) + 1; byTier[n.epistemic] = (byTier[n.epistemic] || 0) + 1; }
    return { nodes: this.nodes.size, edges: this.edges.size, nodesByType: byType, nodesByTier: byTier };
  }

  export() { return { nodes: [...this.nodes.values()], edges: [...this.edges.values()], stats: this.stats() }; }
}
