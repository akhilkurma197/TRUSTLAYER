/**
 * Trust Layer — Reconstruction report export.
 *
 * A view over the existing behavioural twin, evidence ledger and memory; nothing new is stored.
 * Partial reconstruction is stated first, and hidden server-side logic is never claimed.
 */
export function buildReconstructionReport(inv) {
  const world = inv.world;
  const completion = inv.completion();
  const coverage = world.coverageBreakdown(inv.replays);
  const unknowns = world.unknowns(inv.board);
  const g = world.graph;
  const label = id => g.nodes.get(id)?.label || id;
  const inventory = [...world.frontier.values()];
  const states = [...world.states.values()].map(s => ({ stateId: s.stateId, label: s.label || s.title, source: s.source, route: inv.stateObservations.get(s.stateId)?.latest?.perception?.route?.routeShape || null,
    screenshots: (s.screenshots || []).map(x => ({ artifactId: x.artifactId, at: x.at, evidenceRef: x.evidenceRef })), evidenceRefs: s.evidenceRefs,
    revisits: (s.revisits || []).map(r => ({ at: r.at, unchanged: Boolean(r.unchanged), added: r.diff?.elementsAdded?.length || 0, removed: r.diff?.elementsRemoved?.length || 0 })) }));
  return {
    reportType: 'APPLICATION_RECONSTRUCTION', investigationId: inv.id, caseId: inv.caseId, generatedAt: new Date().toISOString(),
    target: { url: inv.targetUrl, site: world.site }, completion, coverage,
    summary: `Reconstruction ${completion.reconstruction.replace(/_/g, ' ').toLowerCase()}. ${completion.explanation}`,
    pages: world.pageRecords(), states,
    components: g.find({ type: 'COMPONENT' }).map(n => ({ label: n.label, kind: n.props.kind, epistemic: n.epistemic })),
    controls: inventory.filter(i => i.kind !== 'CHOICE').map(i => ({ label: i.label, category: i.category, status: i.status, reason: i.reason || null, page: label(i.pageId), purpose: i.purpose, basis: i.purposeBasis })),
    workflows: world.workflows(),
    transitions: g.links({ type: 'TRANSITIONS_TO' }).map(e => ({ from: label(e.from), to: label(e.to), via: e.props.label, replayed: e.props.replayed === true, epistemic: e.epistemic, evidenceRefs: e.evidenceRefs })),
    dependencies: g.find({ type: ['RESOURCE_ORIGIN', 'DESTINATION'] }).map(n => ({ origin: n.label, relation: n.props.relation, kind: n.type, evidenceRefs: n.evidenceRefs })),
    informationFlows: g.links({ type: ['FORM_CONFIGURED_TO_SUBMIT_TO', 'TYPED_DATA_OBSERVED_SENT_TO', 'TYPED_DATA_NOT_OBSERVED_LEAVING'] }).map(e => ({ from: label(e.from), to: label(e.to), relationship: e.type, epistemic: e.epistemic, evidenceRefs: e.evidenceRefs })),
    history: inv.historicalComparison || null,
    unexplored: unknowns.unexploredFrontier, unvisitedPages: unknowns.unvisitedPages,
    failedAttempts: inventory.filter(i => i.status === 'FAILED').map(i => ({ label: i.label, reason: i.reason })),
    replayFailures: inv.replays.filter(r => r.result === 'FAILED').map(r => ({ id: r.id, reason: r.reason })),
    policyBoundaries: inventory.filter(i => i.status === 'BLOCKED').map(i => ({ label: i.label, code: i.blockedCode, reason: i.reason })),
    unobservable: unknowns.unobservable, neverObservable: unknowns.neverObservable,
    hypotheses: inv.board.snapshot().map(h => ({ id: h.id, proposition: h.proposition, status: h.status, evidenceRefs: h.evidenceRefs, unknowns: h.unknowns })),
    evidence: inv.ledger.records.map(r => ({ id: r.id, kind: r.kind, title: r.title, epistemic: r.epistemic, recordedAt: r.recordedAt, hash: r.hash })),
    evidenceHead: inv.ledger.head,
    limitations: ['Only behaviour reachable through policy-permitted, reversible actions is reconstructed.', 'Server-side code, databases and internal logic are not observable.', 'Forms are never submitted.',
      'Counts describe discovered items only; undiscovered pages and actions are not counted.']
  };
}

const row = cells => `| ${cells.map(c => String(c ?? '').replace(/\|/g, '/').replace(/\n/g, ' ')).join(' | ')} |`;
const table = (head, rows) => (rows.length ? [row(head), row(head.map(() => '---')), ...rows.map(row)].join('\n') : '_None recorded._');

export function reconstructionMarkdown(r) {
  const c = r.coverage;
  return [`# Application reconstruction — ${r.target.site}`, '', `Investigation ${r.investigationId} · case ${r.caseId} · generated ${r.generatedAt}`, '',
    `## Status`, `**Execution:** ${r.completion.execution} · **Reconstruction:** ${r.completion.reconstruction.replace(/_/g, ' ')}`, '', r.completion.explanation, '', c.scope,
    '', '## Coverage', table(['Dimension', 'Discovered', 'Explored / visited'], [['Pages', c.pages.discovered, c.pages.visited], ['States', c.states.discovered, c.states.explored], ['Controls', c.controls.discovered, c.controls.explored],
      ['Navigation links', c.navigationLinks.discovered, c.navigationLinks.explored], ['Workflow branches', c.branches.discovered, c.branches.explored], ['Replays', c.replays.attempted, c.replays.succeeded]]),
    `Deferred: ${c.controls.deferred} · blocked by policy: ${c.controls.blockedByPolicy} · failed: ${c.controls.failed} · unobservable boundaries: ${c.unobservableBoundaries}`,
    '', '## Pages', table(['Route', 'Visited', 'States', 'Controls explored', 'Queued', 'Blocked'], r.pages.map(p => [p.routeShape, p.visited ? 'yes' : 'no', p.states, `${p.controls.verified}/${p.controls.safeRelevant}`, p.controls.queued, p.controls.blocked])),
    '', '## States', table(['State', 'Route', 'Screenshots', 'Evidence'], r.states.map(s => [s.label, s.route, s.screenshots.length, s.evidenceRefs.slice(0, 4).join(' ')])),
    '', '## Workflows', ...(r.workflows.length ? r.workflows.map(w => `### ${w.name || w.kind} (${w.epistemic})\n${w.steps.map((s, i) => `${i + 1}. ${s.label}${s.via ? ` (via "${s.via}")` : ''}`).join('\n')}${w.endsAt.length ? `\n- Ends at a policy boundary: ${w.endsAt.map(e => e.unobservable).join('; ')}` : ''}`) : ['_None reconstructed._']),
    '', '## Transitions', table(['From', 'Action', 'To', 'Evidence'], r.transitions.map(t => [t.from, t.via, t.to, t.evidenceRefs.join(' ')])),
    '', '## Information flows', table(['From', 'Relationship', 'To', 'Classification', 'Evidence'], r.informationFlows.map(f => [f.from, f.relationship.toLowerCase().replace(/_/g, ' '), f.to, f.epistemic, f.evidenceRefs.join(' ')])),
    '', '## External dependencies', table(['Origin', 'Kind', 'Relation'], r.dependencies.filter(d => d.relation === 'THIRD_PARTY').map(d => [d.origin, d.kind, d.relation])),
    '', '## Hypotheses', table(['Id', 'Status', 'Proposition', 'Evidence'], r.hypotheses.map(h => [h.id, h.status, h.proposition, h.evidenceRefs.join(' ')])),
    '', '## Unexplored', ...(r.unexplored.length ? r.unexplored.slice(0, 200).map(u => `- ${u.kind}: ${u.label}`) : ['_Nothing discovered remains queued._']),
    '', '## Policy boundaries', table(['Control', 'Reason'], r.policyBoundaries.map(p => [p.label, p.reason])),
    '', '## Failed attempts', table(['Control', 'Reason'], r.failedAttempts.map(p => [p.label, p.reason])),
    '', '## Unobservable', ...r.unobservable.map(u => `- ${u.label}`), ...r.neverObservable.map(u => `- Never observable: ${u}`),
    '', '## Limitations', ...r.limitations.map(l => `- ${l}`), '', `Evidence chain head: \`${r.evidenceHead}\``, ''].join('\n');
}
