import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';

const html = fs.readFileSync(new URL('../investigation.html', import.meta.url), 'utf8');
const start = html.indexOf('function verifiedActionTraces(schema) {');
const end = html.indexOf('\nfunction renderAutonomousInspection(schema)', start);
assert.ok(start >= 0 && end > start, 'Action Trace renderer stays isolated for focused checks');
const source = `${html.slice(start, end)}\nthis.renderActionTrace = renderActionTrace; this.verifiedActionTraces = verifiedActionTraces;`;

class Element {
  constructor(tag = 'div') { this.tagName = tag; this.children = []; this.style = {}; this.dataset = {}; this.attributes = {}; this.textContent = ''; this.className = ''; }
  replaceChildren(...items) { this.children = items; this.textContent = ''; }
  append(...items) { this.children.push(...items); }
  appendChild(item) { this.children.push(item); return item; }
  addEventListener() {}
  setAttribute(key, value) { this.attributes[key] = String(value); }
}

function mount(schema) {
  const ids = ['action-trace-case-heading', 'action-trace-source-status', 'action-trace-identity', 'action-trace-element-list', 'action-trace-steps', 'destination-investigation-list'];
  const elements = new Map(ids.map(id => [id, new Element(id)]));
  const context = { window: { activeCase: { schema } }, selectedActionTraceElementId: null, actionTraceActiveStep: 0, actionTraceTimer: null, document: {
    getElementById: id => elements.get(id) || new Element(id),
    createElement: tag => new Element(tag),
    createTextNode: text => ({ textContent: String(text), children: [] })
  } };
  vm.runInNewContext(source, context);
  context.renderActionTrace(schema);
  return { context, elements };
}

function schemaFixture() {
  const extraction = { autonomousObservation: { source: 'RENDERED_BROWSER_DOM' }, interactiveElements: [
    { elementId: 'ACT-a1', kind: 'button', tag: 'button', type: 'submit', label: 'Sign in', enabled: true, visible: true,
      form: { method: 'POST', actionConfigured: true, action: 'https://collector.test/[path-redacted]', destinationOrigin: 'https://collector.test', fields: [
        { type: 'password', label: 'Password', required: true, disabled: false }
      ] } }
  ] };
  const trace = { caseId: 'TL-2026-1107-1200-AT', pageOrigin: 'https://example.test', element: { elementId: 'ACT-a1', kind: 'button', label: 'Sign in', type: 'submit', enabled: true },
    sourceEvidence: { caseId: 'TL-2026-1107-1200-AT', evidenceId: 'E-004', type: 'OBSERVED', category: 'page' },
    steps: [{ number: 1, title: 'Element observed', explanation: 'Button was captured.', knowledge: 'OBSERVED', provenance: { source: 'liveInspection.pageExtraction', path: 'pageExtraction.interactiveElements[0]' }, evidenceReferences: ['E-004'], sourceDetail: { label: 'Sign in' } }], limitations: ['Passive observation only.'] };
  return { id: 'TL-2026-1107-1200-AT', target: 'https://example.test/a?token=secret', inspectionMode: 'ISOLATED_LIVE', autonomousInspection: { enabled: true },
    actionTraceEvidenceId: 'E-004', liveInspection: { finalUrl: 'https://example.test/a?token=secret', pageExtraction: extraction },
    evidence: [{ id: 'E-004', type: 'OBSERVED', category: 'page', data: structuredClone(extraction) }], actionTraces: [trace] };
}

test('frontend resolves only same-case observed extraction, renders safe evidence text, and excludes URL secrets', () => {
  const schema = schemaFixture();
  const ui = mount(schema);
  assert.equal(ui.context.verifiedActionTraces(schema).length, 1);
  const collect = element => [element.textContent || '', ...(element.children || []).map(collect)].join('\n');
  const rendered = [...ui.elements.values()].map(collect).join('\n');
  assert.match(rendered, /CASE TL-2026-1107-1200-AT/);
  assert.match(rendered, /E-004/);
  assert.match(rendered, /Sign in/);
  assert.doesNotMatch(rendered, /token=secret|<script|onerror/);
  assert.match(source, /textContent = JSON\.stringify\(item\.sourceDetail/);
  assert.doesNotMatch(source, /\.innerHTML\s*=/);
});

test('frontend rejects simulated source, mismatched snapshot, and cross-case trace references', () => {
  const schema = schemaFixture();
  schema.evidence[0].type = 'SIMULATED';
  assert.equal(mount(schema).context.verifiedActionTraces(schema).length, 0);
  const mismatched = schemaFixture();
  mismatched.evidence[0].data.interactiveElements[0].label = 'different observation';
  assert.equal(mount(mismatched).context.verifiedActionTraces(mismatched).length, 0);
  const crossCase = schemaFixture();
  crossCase.actionTraces[0].caseId = 'different-case';
  assert.equal(mount(crossCase).context.verifiedActionTraces(crossCase).length, 0);
});

test('renders linked destination status and same-case observed evidence metadata without raw URLs', () => {
  const schema = schemaFixture();
  const observedElement = schema.liveInspection.pageExtraction.interactiveElements[0];
  observedElement.kind = 'link'; observedElement.label = 'Read service information';
  observedElement.destinationUrl = 'https://example.test/[path-redacted]';
  schema.actionTraces[0].element.kind = 'link'; schema.actionTraces[0].element.label = observedElement.label;
  schema.actionTraces[0].steps.push({ number: 2, title: 'Destination intelligence', explanation: 'Not visited.', knowledge: 'UNKNOWN',
    provenance: { source: 'liveInspection.pageExtraction', path: 'pageExtraction.interactiveElements[0].destinationUrl' }, evidenceReferences: ['E-004'] });
  schema.evidence[0].data = structuredClone(schema.liveInspection.pageExtraction);
  schema.destinationInvestigations = [{ caseId: schema.id, elementId: 'ACT-a1', label: 'Read service information',
    eligibility: 'ELIGIBLE', status: 'INSPECTED', reason: null, destinationUrl: 'https://example.test/[path-redacted]',
    destinationOrigin: 'https://example.test', finalOrigin: 'https://example.test', sourceEvidenceId: 'E-004',
    pageEvidenceId: 'E-005', pageIntent: { primary: 'CONTENT_READING' }, requestedInformation: ['EMAIL'],
    configuredForms: [{ destinationOrigin: 'https://example.test', submission: 'NOT_OBSERVED' }],
    intelligence: { websiteClaims: [{ text: 'We provide information.' }], claimComparisons: [{ status: 'CONSISTENT', explanation: 'Observed content is consistent.' }] } }];
  schema.evidence.push({ id: 'E-005', type: 'OBSERVED', category: 'page', data: { title: 'Service information' } });
  const ui = mount(schema);
  const collect = element => [element.textContent || '', ...(element.children || []).map(collect)].join('\n');
  const rendered = [...ui.elements.values()].map(collect).join('\n');
  assert.match(rendered, /Read service information · INSPECTED/);
  assert.match(rendered, /Destination page rendered/);
  assert.match(rendered, /Observed page evidence: E-005/);
  assert.match(rendered, /Page purpose: CONTENT_READING/);
  assert.match(rendered, /submission not observed/);
  assert.match(rendered, /Displayed claims: We provide information/);
  assert.match(rendered, /Claim comparisons: CONSISTENT/);
  assert.doesNotMatch(rendered, /token=secret|fixture-password|<script/i);
});
