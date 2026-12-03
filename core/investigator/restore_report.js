/**
 * Trust Layer — A finished investigation reopened from its signed report, for reading and questions only.
 *
 * The signature, payload hash and evidence chain are verified first. The restored object has no browser: it cannot
 * act, and nothing is written back to the report.
 */
import { AutonomousInvestigator } from './autonomous_investigator.js';
import { verifySignedReport } from './evidence_chain.js';
import { ModelAdapter } from './model_adapter.js';

const NO_BROWSER = Object.freeze({ async act() { return { ok: false, error: 'A saved investigation has no browser.' }; } });

export function restoreInvestigation(signed, memory) {
  const verification = verifySignedReport(signed);
  if (!verification.signatureValid || !verification.payloadHashMatches || !verification.chain.valid) throw new Error('The saved report failed verification.');
  const report = signed.report;
  const inv = new AutonomousInvestigator({ caseId: report.caseId, targetUrl: report.targetUrl, driver: NO_BROWSER, memory, model: new ModelAdapter({}) });
  Object.assign(inv, { id: report.investigationId, status: report.status, stopCode: report.stopCode, stopReason: report.stopReason, completedAt: report.completedAt, startedAt: report.startedAt, phase: 'DONE', liveStatus: 'COMPLETED', restored: true });
  const copy = value => structuredClone(value);
  for (const h of copy(report.hypotheses || [])) { h.history ||= []; inv.board.items.set(h.key, h); }
  inv.board.counter = report.hypotheses?.length || 0;
  inv.ledger.records = copy(report.evidence || []);
  inv.ledger.head = report.evidenceHead;
  inv.steps = copy(report.steps || []);
  inv.specialistResults = copy(report.specialists || {});
  inv.replays = copy(report.reconstruction?.replays || []);
  const world = inv.world, twin = copy(report.digitalTwin);
  world.graph.nodes = new Map(twin.graph.nodes.map(n => [n.id, n]));
  world.graph.edges = new Map(twin.graph.edges.map(e => [e.key, e]));
  world.states = new Map(twin.states.map(s => [s.stateId, s]));
  world.informationRequests = new Map(twin.informationRequests.map(r => [r.key, r]));
  world.destinations = new Map(twin.destinations.map(d => [d.origin, d]));
  world.frontier = new Map(twin.frontier.map(f => [f.id, f]));
  world.currentStateId = twin.currentStateId;
  world.entryStateId = twin.states[0]?.stateId || null;
  inv.startStateId = world.entryStateId;
  inv.report = report;
  return inv;
}
