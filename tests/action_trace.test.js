import assert from 'node:assert/strict';
import test from 'node:test';
import { buildActionTraces, buildLiveHoverActionTrace } from '../core/action_trace.js';

function fixture({ evidenceType = 'OBSERVED', evidenceCaseId = undefined, elements = null } = {}) {
  const extraction = {
    autonomousObservation: { source: 'RENDERED_BROWSER_DOM' },
    interactiveElements: elements || [
      { elementId: 'ACT-link1', kind: 'link', tag: 'a', type: 'link', label: 'Continue to portal', enabled: true, visible: true,
        destinationUrl: 'https://outside.test/[path-redacted]', targetBlank: true, observedAt: 100, domPath: 'a:nth-of-type(1)' },
      { elementId: 'ACT-button1', kind: 'button', tag: 'button', type: 'submit', label: 'Sign in', enabled: true, visible: true,
        form: { method: 'POST', actionConfigured: true, action: 'https://outside.test/[path-redacted]', fields: [
          { type: 'email', label: 'Email address', required: true, disabled: false, value: 'must-not-appear' },
          { type: 'password', label: 'Password', required: false, disabled: false, value: 'never-show-this' }
        ] }, observedAt: 101, domPath: 'form:nth-of-type(1)>button:nth-of-type(1)' }
    ]
  };
  const caseId = 'TL-2026-1107-1200-AT';
  const evidence = { id: 'E-004', type: evidenceType, category: 'page', data: extraction };
  if (evidenceCaseId !== undefined) evidence.caseId = evidenceCaseId;
  return { caseId, extraction, schema: { id: caseId, inspectionMode: 'ISOLATED_LIVE', autonomousInspection: { enabled: true },
    target: 'https://current.test/start?token=secret', liveInspection: { finalUrl: 'https://current.test/start?token=secret', pageExtraction: extraction },
    evidence: [evidence] } };
}

test('builds evidence-backed link and form traces while separating observation, inference, prediction, and unknown outcome', () => {
  const value = fixture();
  const traces = buildActionTraces({ caseSchema: value.schema, sourceEvidenceId: 'E-004' });
  assert.equal(traces.length, 2);
  const link = traces[0];
  assert.equal(link.sourceEvidence.evidenceId, 'E-004');
  assert.ok(link.steps.some(step => step.knowledge === 'OBSERVED' && /destination/.test(step.title)));
  assert.ok(link.steps.some(step => step.knowledge === 'INFERRED' && /origin relationship/i.test(step.title)));
  assert.ok(link.steps.some(step => step.knowledge === 'PREDICTED' && /may navigate/.test(step.explanation)));
  assert.match(link.steps.at(-1).explanation, /did not activate/i);
  const form = traces[1];
  assert.ok(form.steps.some(step => step.knowledge === 'OBSERVED' && /configured form destination/i.test(step.title)));
  assert.ok(form.steps.some(step => step.knowledge === 'PREDICTED' && /No submission or transmission is established/.test(step.explanation)));
  assert.match(JSON.stringify(traces), /password/);
  assert.doesNotMatch(JSON.stringify(traces), /never-show-this|must-not-appear|token=secret|\/start\?/);
});

test('does not produce traces from simulated, cross-case, unbound, or malformed sources', () => {
  const simulated = fixture({ evidenceType: 'SIMULATED' });
  assert.deepEqual(buildActionTraces({ caseSchema: simulated.schema, sourceEvidenceId: 'E-004' }), []);
  const crossCase = fixture({ evidenceCaseId: 'another-case' });
  assert.deepEqual(buildActionTraces({ caseSchema: crossCase.schema, sourceEvidenceId: 'E-004' }), []);
  const unbound = fixture();
  unbound.schema.evidence[0] = { ...unbound.schema.evidence[0], data: structuredClone(unbound.extraction) };
  assert.deepEqual(buildActionTraces({ caseSchema: unbound.schema, sourceEvidenceId: 'E-004' }), []);
  assert.deepEqual(buildActionTraces({ caseSchema: null, sourceEvidenceId: 'E-004' }), []);
});

test('button without observed form has unknown behavior and duplicate element IDs are ignored', () => {
  const button = { elementId: 'ACT-noform', kind: 'button', tag: 'button', label: 'Open account', enabled: true, visible: true };
  const value = fixture({ elements: [button, { ...button }] });
  const traces = buildActionTraces({ caseSchema: value.schema, sourceEvidenceId: 'E-004' });
  assert.equal(traces.length, 1);
  assert.ok(traces[0].steps.some(step => step.knowledge === 'UNKNOWN' && /Action context unavailable/.test(step.title)));
  assert.match(traces[0].steps.at(-1).explanation, /not activate/i);
});

test('live hover traces use current worker metadata and remain transient without evidence references', () => {
  const value = fixture();
  value.schema.interactiveSession = { status: 'RUNNING', currentUrl: 'https://example.test/current' };
  const trace = buildLiveHoverActionTrace({ caseSchema: value.schema, observation: {
    elementId: 'LIVE-abcd1234', kind: 'button', tag: 'button', label: 'Continue', type: 'submit', enabled: true,
    form: { method: 'POST', actionConfigured: true, action: 'https://collector.test/[path-redacted]',
      fields: [{ type: 'password', required: true }] }, transient: true
  } });
  assert.equal(trace.transient, true);
  assert.equal(trace.caseId, value.schema.id);
  assert.ok(trace.steps.some(step => step.knowledge === 'PREDICTED'));
  assert.ok(trace.steps.every(step => step.evidenceReferences.length === 0));
  assert.match(JSON.stringify(trace), /not persisted/);
  assert.doesNotMatch(JSON.stringify(trace), /never-show-this|must-not-appear/);
  assert.equal(buildLiveHoverActionTrace({ caseSchema: value.schema, observation: { transient: true, kind: 'button' } }), null);
});
