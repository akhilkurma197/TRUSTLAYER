// A route is called a template only when two different paths showed it; unsupported or placeholder items never survive.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPairSync } from 'node:crypto';
import { AutonomousInvestigator } from '../core/investigator/autonomous_investigator.js';
import { verifySignedReport } from '../core/investigator/evidence_chain.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { ModelAdapter } from '../core/investigator/model_adapter.js';
import { provenGraph } from '../core/investigator/application_map.js';

const page = (id, routeShape, observedPaths, extra = {}) => ({ id, type: 'PAGE', label: routeShape, epistemic: 'DIRECTLY_OBSERVED', props: { routeShape, observedPaths }, evidenceRefs: ['E1'], ...extra });
const inv = (nodes, edges = []) => ({ ledger: { records: [{ id: 'E1' }] }, world: { graph: { export: () => ({ nodes, edges, stats: {} }) }, workflows: () => [] } });

test('templates need two observed paths', () => {
  const graph = provenGraph(inv([page('a', '/products/:id/details', ['/products/123/details', '/products/456/details']), page('b', '/orders/:id', ['/orders/9'])]));
  const [a, b] = graph.nodes;
  assert.deepEqual([a.props.templateConfirmed, a.props.templateUnknown], [true, false]);
  assert.deepEqual([b.props.templateConfirmed, b.props.templateUnknown], [false, true]);
});

test('invented evidence, unsupported items and placeholder labels are removed', () => {
  const graph = provenGraph(inv([page('a', '/', ['/'], { label: '{seg}' }), page('ghost', '/x', ['/x'], { evidenceRefs: ['E999'] })], [{ from: 'a', to: 'missing', type: 'LINKS_TO', props: {}, evidenceRefs: ['E1'] }]));
  assert.deepEqual(graph.nodes.map(n => n.id), ['a']);
  assert.equal(graph.nodes[0].label, 'Unnamed page');
  assert.deepEqual(graph.edges, []);
  assert.deepEqual(graph.droppedWithoutEvidence, { nodes: 1, edges: 1 });
});

test('a map that cannot be built leaves a signed report that says why', async () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const driver = { async act() { return { ok: false, errorCode: 'OBSERVE_FAILED' }; } };
  const inv = new AutonomousInvestigator({ caseId: 'TL-MAPFAIL', targetUrl: 'https://shop.invalid/', driver, memory: new InvestigatorMemory({ persist: false }), model: new ModelAdapter({}), signingKeyLoader: () => privateKey });
  inv.buildMap = () => { throw new Error('projection broke'); };
  await inv.run();
  assert.ok(inv.report && inv.signed, 'the report stands');
  assert.equal(inv.report.applicationMap.status, 'FAILED');
  assert.match(inv.report.applicationMap.reason, /projection broke/);
  assert.equal(inv.mapText, null);
  assert.ok(verifySignedReport(inv.signed).signatureValid);
});
