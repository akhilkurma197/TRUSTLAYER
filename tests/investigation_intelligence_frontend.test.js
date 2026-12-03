import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';

const html = fs.readFileSync(new URL('../investigation.html', import.meta.url), 'utf8');
const rendererStart = html.indexOf('function renderInvestigationIntelligence(report, caseSchema = null) {');
const rendererEnd = html.indexOf('\nwindow.copyCaseJson =', rendererStart);
assert.ok(rendererStart >= 0 && rendererEnd > rendererStart, 'renderer should remain extractable for DOM-free tests');
const rendererSource = `${html.slice(rendererStart, rendererEnd)}\nthis.render = renderInvestigationIntelligence;`;
const failureRendererStart = html.indexOf('function renderBrowserFailureSummary(schema) {');
const failureRendererEnd = html.indexOf('\nfunction updateCaseUI(schema)', failureRendererStart);
assert.ok(failureRendererStart >= 0 && failureRendererEnd > failureRendererStart, 'browser failure renderer should remain extractable for DOM-free tests');
const failureRendererSource = `${html.slice(failureRendererStart, failureRendererEnd)}\nthis.render = renderBrowserFailureSummary;`;

class TestElement {
  constructor(tagName) { this.tagName = tagName; this.children = []; this.style = {}; this._text = ''; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text || this.children.map(child => child.textContent).join(''); }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...children) { this.children = children; this._text = ''; }
}

function mount(report, schema = { id: 'case-1', evidence: [], claimDiscrepancyEvidence: [] }) {
  const elements = new Map([
    ['ov-investigation-intelligence', new TestElement('section')],
    ['ov-investigation-intelligence-content', new TestElement('div')],
    ['ov-investigation-intelligence-status', new TestElement('span')]
  ]);
  const context = {
    document: { getElementById: id => elements.get(id), createElement: tag => new TestElement(tag) },
    URL
  };
  vm.runInNewContext(rendererSource, context);
  context.render(report, schema);
  const card = elements.get('ov-investigation-intelligence');
  const content = elements.get('ov-investigation-intelligence-content');
  const allNodes = [];
  const visit = item => { allNodes.push(item); item.children.forEach(visit); };
  visit(content);
  return { card, content, badge: elements.get('ov-investigation-intelligence-status'), allNodes, text: allNodes.map(item => item.textContent).join('\n') };
}

function mountBrowserFailure(schema) {
  const elements = new Map(['ov-browser-failure', 'ov-browser-failure-category', 'ov-browser-failure-details']
    .map(id => [id, new TestElement(id)]));
  const context = { document: { getElementById: id => elements.get(id) } };
  vm.runInNewContext(failureRendererSource, context);
  context.render(schema);
  return { card: elements.get('ov-browser-failure'), badge: elements.get('ov-browser-failure-category'),
    details: elements.get('ov-browser-failure-details') };
}

test('partial reports render actual purpose and report completeness without implying full completion', () => {
  const ui = mount({ completeness: { status: 'PARTIAL', value: 'DOM_ONLY' }, pagePurpose: { primary: 'LOGIN', evidenceStrength: 'MODERATE' }, evidenceStrength: { pagePurpose: 'MODERATE', requestedActions: ['STRONG'], requestedInformation: [], claimComparisons: [] }, limitations: ['DOM-only observation'] });
  assert.equal(ui.card.style.display, 'block');
  assert.match(ui.text, /Primary: LOGIN/);
  assert.match(ui.text, /Observation completeness: PARTIAL/);
  assert.match(ui.text, /DOM-only observation/);
  assert.match(ui.text, /Evidence strength — pagePurpose: MODERATE/);
  assert.equal(ui.badge.textContent, 'PARTIAL');
});

test('multiple purposes and requested actions render independently', () => {
  const ui = mount({ pagePurpose: { primary: 'BANKING', secondary: ['LOGIN', 'IDENTITY_VERIFICATION'] }, requestedActions: [{ classification: 'SIGN_IN' }, { classification: 'UPLOAD_DOCUMENT' }] });
  for (const value of ['Primary: BANKING', 'Secondary: LOGIN, IDENTITY_VERIFICATION', 'SIGN_IN', 'UPLOAD_DOCUMENT']) assert.ok(ui.text.includes(value));
});

test('console renders safe browser failure facts and omits raw worker diagnostics', () => {
  assert.match(html, /id="ov-browser-failure"/);
  assert.match(html, /responseDocumentRendered/);
  assert.match(html, /targetContentAvailable/);
  assert.match(html, /partialObservationsCollected/);
  assert.match(html, /outside Trust Layer control/);
  assert.match(html, /details\.textContent = facts\.join\(' '\)/);
  const ui = mountBrowserFailure({ liveInspection: { status: 'PARTIAL', failureCategory: 'HTTP_ACCESS_DENIED',
    failureSummary: { failureCategory: 'HTTP_ACCESS_DENIED', httpStatus: 403, responseDocumentRendered: true,
      targetContentAvailable: false, partialObservationsCollected: true, outsideTrustLayerControl: true,
      explanation: '<img src=x onerror=alert(1)> proxy=http://internal:3128 C:\\worker\\trace' },
    workerError: 'C:\\worker\\stack trace', proxyAddress: 'http://internal:3128' } });
  assert.equal(ui.card.style.display, 'block');
  assert.equal(ui.badge.textContent, 'HTTP ACCESS DENIED');
  assert.match(ui.details.textContent, /HTTP status: 403/);
  assert.match(ui.details.textContent, /Response document rendered: Yes/);
  assert.match(ui.details.textContent, /Target website content available: No/);
  assert.match(ui.details.textContent, /Partial observations collected: Yes/);
  assert.match(ui.details.textContent, /outside Trust Layer control: Yes/);
  assert.doesNotMatch(ui.details.textContent, /internal:3128|C:\\worker|<img|onerror|stack trace/i);
  assert.equal(mountBrowserFailure({ liveInspection: { status: 'SUCCESS' } }).card.style.display, 'none');
});

test('website claims and every known comparison status retain explanation and provenance', () => {
  const statuses = ['CONSISTENT', 'DISCREPANCY', 'UNVERIFIED', 'INSUFFICIENT_EVIDENCE', 'NOT_APPLICABLE'];
  const ui = mount({ websiteClaims: [{ text: 'Claims to be Acme', category: 'ORGANIZATION', provenance: [{ source: 'live', path: 'page.text', field: 'title' }] }], claimComparisons: statuses.map(status => ({ status, explanation: `Explanation for ${status}` })) });
  assert.match(ui.text, /Claims to be Acme/);
  assert.match(ui.text, /Source: live \/ page.text \/ title/);
  for (const status of statuses) assert.ok(ui.text.includes(status));
  assert.match(ui.text, /not a safety verdict/i);
});

test('missing report hides the additive card', () => {
  const ui = mount(null);
  assert.equal(ui.card.style.display, 'none');
});

test('autonomous inspection card shows persisted execution and bounded observation metadata as text', () => {
  const start = html.indexOf('function renderAutonomousInspection(schema) {');
  const end = html.indexOf('\n// Investigation Intelligence is additive', start);
  assert.ok(start >= 0 && end > start, 'autonomous renderer remains extractable for DOM-free tests');
  const elements = new Map([
    ['ov-autonomous-inspection', new TestElement('section')],
    ['ov-autonomous-status', new TestElement('span')],
    ['ov-autonomous-details', new TestElement('div')]
  ]);
  const context = { document: { getElementById: id => elements.get(id), createElement: tag => new TestElement(tag) }, URL };
  vm.runInNewContext(`${html.slice(start, end)}\nthis.render = renderAutonomousInspection;`, context);
  context.render({ autonomousInspection: { enabled: true, status: 'PARTIAL', observations: {
    snapshotCount: 2, scrollOperations: 2, scrolledPixels: 1200, textCharacters: 2400, stopReason: 'TIME_LIMIT_REACHED'
  }, limitations: ['No controls activated.'] }, liveInspection: { finalUrl: 'https://example.test/path?token=synthetic-secret#fragment' } });
  assert.equal(elements.get('ov-autonomous-inspection').style.display, 'block');
  assert.equal(elements.get('ov-autonomous-status').textContent, 'PARTIAL');
  assert.match(elements.get('ov-autonomous-details').textContent, /2 viewport snapshots; 2 scroll operations/);
  assert.match(elements.get('ov-autonomous-details').textContent, /TIME_LIMIT_REACHED/);
  assert.match(elements.get('ov-autonomous-details').textContent, /No controls activated/);
  assert.match(elements.get('ov-autonomous-details').textContent, /https:\/\/example\.test/);
  assert.doesNotMatch(elements.get('ov-autonomous-details').textContent, /synthetic-secret|fragment/);
  assert.equal(elements.get('ov-autonomous-details').children.some(node => node.innerHTML), false);
});

test('integration failure is explicit and preserves the fact that existing investigation results remain available', () => {
  const ui = mount({ status: 'INTEGRATION_FAILED', error: 'Report unavailable.' });
  assert.equal(ui.badge.textContent, 'INTEGRATION FAILED');
  assert.match(ui.text, /Report unavailable/);
  assert.match(ui.text, /Existing investigation results remain available/);
});

test('adapter failure is shown as a partial component failure', () => {
  const ui = mount({ components: { liveObservationAdapter: 'FAILED', pageIntentInterpreter: 'SKIPPED', claimedVsObservedAnalyzer: 'SKIPPED' }, errors: [{ component: 'LiveObservationAdapter', message: 'Adapter failed.' }] });
  assert.equal(ui.badge.textContent, 'PARTIAL — COMPONENT FAILURE');
  assert.match(ui.text, /LiveObservationAdapter: Adapter failed/);
});

test('interpreter failure is shown without hiding adapter data', () => {
  const ui = mount({ components: { liveObservationAdapter: 'COMPLETED', pageIntentInterpreter: 'FAILED', claimedVsObservedAnalyzer: 'SKIPPED' }, observationSummary: { completeness: { status: 'PARTIAL' } }, errors: [{ component: 'PageIntentInterpreter', message: 'Interpreter failed.' }] });
  assert.equal(ui.badge.textContent, 'PARTIAL — COMPONENT FAILURE');
  assert.match(ui.text, /Observation completeness: PARTIAL/);
  assert.match(ui.text, /Interpreter failed/);
});

test('analyzer failure leaves classifications visible and reports the component error', () => {
  const ui = mount({ components: { liveObservationAdapter: 'COMPLETED', pageIntentInterpreter: 'COMPLETED', claimedVsObservedAnalyzer: 'FAILED' }, pagePurpose: { primary: 'INFORMATIONAL' }, errors: [{ component: 'ClaimedVsObservedAnalyzer', message: 'Analyzer failed.' }] });
  assert.match(ui.text, /Primary: INFORMATIONAL/);
  assert.match(ui.text, /Analyzer failed/);
});

test('missing optional properties and empty arrays render safely', () => {
  const ui = mount({ requestedActions: [], requestedInformation: [], websiteClaims: [], claimComparisons: [], errors: [], limitations: [], completeness: { status: 'UNAVAILABLE', value: null } });
  assert.match(ui.text, /Observation completeness: UNAVAILABLE/);
  assert.equal(ui.card.style.display, 'block');
});

test('untrusted HTML and script-like strings stay in text nodes', () => {
  const payload = '<img src=x onerror="alert(1)"><script>run()</script>';
  const ui = mount({ websiteClaims: [{ text: payload }], limitations: [payload] });
  assert.ok(ui.text.includes(payload));
  assert.equal(ui.allNodes.some(node => ['script', 'img'].includes(node.tagName)), false);
  assert.equal(ui.allNodes.some(node => Object.hasOwn(node, 'innerHTML')), false);
});

test('requested information renders categories but excludes raw entered values', () => {
  const ui = mount({ requestedInformation: [{ classification: 'OTP', observedField: { label: 'Verification code', value: 'TOP_SECRET_OTP' }, provenance: [] }] });
  assert.match(ui.text, /OTP/);
  assert.equal(ui.text.includes('TOP_SECRET_OTP'), false);
  assert.equal(ui.text.includes('Verification code'), false);
});

test('destination summaries omit URL credentials, query strings and fragments and are not clickable', () => {
  const ui = mount({ observedBehaviour: { actualNetworkDestinations: { status: 'OBSERVED', value: ['https://user:pass@example.com/collect?token=URL_SECRET#private'] } } });
  assert.match(ui.text, /example\.com\/collect/);
  assert.equal(ui.text.includes('URL_SECRET'), false);
  assert.equal(ui.text.includes('user:pass'), false);
  assert.equal(ui.allNodes.some(node => node.tagName === 'a'), false);
});

test('snapshot semantics state whether future events are included', () => {
  const ui = mount({ snapshotSemantics: { kind: 'INITIAL_INVESTIGATION_SNAPSHOT', includesFutureInteractiveEvents: false, limitation: 'Later interactive events are not included.' } });
  assert.match(ui.text, /INITIAL_INVESTIGATION_SNAPSHOT/);
  assert.match(ui.text, /Includes future interactive events: no/);
  assert.match(ui.text, /Later interactive events are not included/);
});

test('legacy Page Intent, eight-question summary, evidence report, DOM and interactive panels remain in place', () => {
  for (const marker of ['ov-page-intelligence-summary', 'ov-summary-content', 'web-intel-8q-content', 'ov-evidence-report-card', 'view-website', 'page-nodes', 'ov-interactive-browser-card']) assert.ok(html.includes(marker), `${marker} should remain in the Console`);
  const updateStart = html.indexOf('function updateCaseUI(schema)');
  const updateBlock = html.slice(updateStart, html.indexOf('\n}', updateStart) + 2);
  assert.match(updateBlock, /renderInvestigationIntelligence\(schema\.investigationIntelligence, schema\)/);
  assert.match(updateBlock, /renderInteractivePanel\(schema\)/);
  assert.match(updateBlock, /loadEvidenceReport\(schema\)/);
});

test('unknown future comparison statuses are shown without assigning them a verdict', () => {
  const ui = mount({ claimComparisons: [{ status: 'FUTURE_STATUS' }] });
  assert.match(ui.text, /FUTURE_STATUS/);
  assert.match(ui.text, /meaning is not defined by this interface/);
});

const sourceProvenance = [
  { source: 'liveInspection.pageExtraction', path: 'pageExtraction.title', field: 'title' },
  { source: 'liveInspection.pageExtraction', path: 'pageExtraction.headings[0]', field: 'heading' }
];
function discrepancyFixture(overrides = {}) {
  return {
    report: {
      websiteClaims: [{ claimId: 'claim-1', text: 'Claims to be Northstar Bank', normalizedClaim: { topic: 'PURPOSE' } }],
      claimComparisons: [{ claimRef: 'claim-1', status: 'DISCREPANCY', explanation: 'Observed page purpose differs.', provenance: sourceProvenance }]
    },
    schema: {
      id: 'case-1',
      evidence: [{ id: 'ev-page-1', type: 'OBSERVED', category: 'page', title: 'Page structure', detail: 'Captured page title and headings.', ts: 1700000000000, data: { title: 'Northstar Bank' } }],
      claimDiscrepancyEvidence: [{
        id: 'CD-case-1-claim-1', caseId: 'case-1', claimId: 'claim-1', claimIdentityScope: 'CASE_REPORT_SNAPSHOT',
        originalComparisonStatus: 'DISCREPANCY', evidenceStrength: 'MODERATE',
        evidenceReferences: [{ caseId: 'case-1', evidenceId: 'ev-page-1', provenance: sourceProvenance }], ...overrides
      }]
    }
  };
}

function installDomPreview(fixture, { data, provenance } = {}) {
  const evidence = fixture.schema.evidence[0];
  evidence.title = 'DOM Analysis: 1 Form(s), 2 Input(s)';
  evidence.data = data || {
    title: 'Northstar Bank',
    headings: ['Claims to be Northstar Bank'],
    buttons: ['Sign in', '<img src=x onerror=alert(1)>'],
    forms: [{ action: 'https://user:pass@submit.example.test/collect?token=DESTINATION_SECRET#fragment', method: 'post', inputs: [
      { type: 'password', name: 'password', value: 'PASSWORD_VALUE_SECRET', required: true },
      { type: 'email', name: 'email', value: 'EMAIL_VALUE_SECRET', required: false }
    ] }],
    rawHtml: '<script>RAW_SCRIPT_SECRET</script>', scripts: ['SCRIPT_ARRAY_SECRET']
  };
  fixture.schema.claimDiscrepancyEvidence[0].evidenceReferences[0].provenance = provenance || [
    { source: 'liveInspection.pageExtraction', path: 'pageExtraction.forms', field: 'requestedInformation' },
    { source: 'liveInspection.pageExtraction', path: 'pageExtraction.headings[0]', field: 'headings' }
  ];
  fixture.report.websiteClaims[0].sourceObservation = { field: 'headings' };
  return fixture;
}

test('supported discrepancy displays its claim and source ledger evidence', () => {
  const fixture = discrepancyFixture();
  const ui = mount(fixture.report, fixture.schema);
  for (const text of ['Claim discrepancy evidence', 'Claims to be Northstar Bank', 'PURPOSE', 'DISCREPANCY', 'Observed page purpose differs.', 'ev-page-1', 'OBSERVED', 'Page structure', 'Captured page title and headings.', '2023-11-14T22:13:20.000Z', 'Supporting observed evidence']) assert.ok(ui.text.includes(text), text);
});

test('observed DOM preview shows safe password and email descriptors without entered values', () => {
  const fixture = installDomPreview(discrepancyFixture());
  const ui = mount(fixture.report, fixture.schema);
  assert.match(ui.text, /Safe DOM observation preview/);
  assert.match(ui.text, /Field observed: PASSWORD · input type: password · required: yes/);
  assert.match(ui.text, /Field observed: EMAIL · input type: email · required: no/);
  assert.match(ui.text, /Observed heading: Claims to be Northstar Bank/);
  for (const secret of ['PASSWORD_VALUE_SECRET', 'EMAIL_VALUE_SECRET', 'DESTINATION_SECRET', 'fragment', 'RAW_SCRIPT_SECRET', 'SCRIPT_ARRAY_SECRET', '<img']) {
    assert.equal(ui.text.includes(secret), false, `${secret} must not be rendered`);
  }
  assert.match(ui.text, /Relevant observed button text: Sign in/);
  assert.equal(ui.text.includes('onerror'), false);
});

test('configured form destination is reduced to an origin and does not imply submission', () => {
  const fixture = installDomPreview(discrepancyFixture());
  const ui = mount(fixture.report, fixture.schema);
  assert.match(ui.text, /Configured destination origin: https:\/\/submit\.example\.test/);
  assert.doesNotMatch(ui.text, /user:pass|\/collect|token=|#fragment/);
  assert.match(ui.text, /Form 1: observed · observed method: POST/);
  assert.match(ui.text, /Interaction: not established by this DOM evidence/);
  assert.match(ui.text, /Submission: not established by this DOM evidence/);
  assert.doesNotMatch(ui.text, /successful submission|submitted successfully/i);
});

test('missing required metadata is reported as not captured rather than guessed', () => {
  const fixture = installDomPreview(discrepancyFixture(), { data: { forms: [{ action: '(same-origin)', method: 'GET', inputs: [{ type: 'password', name: 'password' }] }] } });
  const ui = mount(fixture.report, fixture.schema);
  assert.match(ui.text, /Field observed: PASSWORD · input type: password · required: not captured/);
  assert.match(ui.text, /Configured destination origin: unavailable or no explicit action captured/);
});

test('interaction acknowledgement cannot turn DOM presence into submission success', () => {
  const fixture = installDomPreview(discrepancyFixture());
  fixture.report.observedBehaviour = { attemptedInteractions: [{ action: 'click sign in', actionAcknowledged: true, operationOutcome: 'UNKNOWN' }] };
  const ui = mount(fixture.report, fixture.schema);
  assert.match(ui.text, /Acknowledged: yes · Outcome: UNKNOWN/);
  assert.match(ui.text, /Submission: not established by this DOM evidence/);
  assert.doesNotMatch(ui.text, /login successful|payment successful|submission successful/i);
});

test('malformed DOM payload falls back to ledger metadata only', () => {
  for (const data of [{ forms: 'not-an-array' }, { forms: [{ inputs: 'not-an-array' }] }, { forms: [{ inputs: [null] }] }]) {
    const fixture = installDomPreview(discrepancyFixture(), { data });
    const ui = mount(fixture.report, fixture.schema);
    assert.match(ui.text, /Supporting observed evidence/);
    assert.match(ui.text, /Field preview unavailable/);
    assert.equal(ui.text.includes('Safe DOM observation preview'), false);
  }
});

test('cross-case, inferred, and simulated records never produce a DOM preview', () => {
  for (const mode of ['cross-case', 'INFERRED', 'SIMULATED']) {
    const fixture = installDomPreview(discrepancyFixture());
    if (mode === 'cross-case') fixture.schema.claimDiscrepancyEvidence[0].evidenceReferences[0].caseId = 'other-case';
    else fixture.schema.evidence[0].type = mode;
    const ui = mount(fixture.report, fixture.schema);
    assert.equal(ui.text.includes('Safe DOM observation preview'), false, mode);
    assert.equal(ui.text.includes('PASSWORD_VALUE_SECRET'), false, mode);
  }
});

test('multiple provenance paths are grouped under one ledger evidence record', () => {
  const fixture = discrepancyFixture();
  const ui = mount(fixture.report, fixture.schema);
  assert.equal(ui.allNodes.filter(node => node.tagName === 'strong' && node.textContent.startsWith('Supporting observed evidence')).length, 1);
  assert.match(ui.text, /pageExtraction\.title/);
  assert.match(ui.text, /pageExtraction\.headings\[0\]/);
});

test('missing and cross-case references are explicitly unavailable', () => {
  const missing = discrepancyFixture();
  missing.schema.claimDiscrepancyEvidence[0].evidenceReferences[0].evidenceId = 'not-in-ledger';
  assert.match(mount(missing.report, missing.schema).text, /does not resolve uniquely in this case/);
  const crossCase = discrepancyFixture();
  crossCase.schema.claimDiscrepancyEvidence[0].evidenceReferences[0].caseId = 'other-case';
  assert.match(mount(crossCase.report, crossCase.schema).text, /malformed or belongs to another case/);
});

test('a non-DISCREPANCY projection is never resolved as discrepancy evidence', () => {
  const fixture = discrepancyFixture();
  fixture.schema.claimDiscrepancyEvidence[0].originalComparisonStatus = 'UNVERIFIED';
  const ui = mount(fixture.report, fixture.schema);
  assert.match(ui.text, /does not contain a DISCREPANCY comparison status/);
  assert.equal(ui.text.includes('Supporting observed evidence'), false);
});

test('inferred and simulated evidence are not presented as observed source evidence', () => {
  for (const type of ['INFERRED', 'SIMULATED']) {
    const fixture = discrepancyFixture();
    fixture.schema.evidence[0].type = type;
    const ui = mount(fixture.report, fixture.schema);
    assert.match(ui.text, /not presented as observed source evidence/);
    assert.equal(ui.text.includes('Supporting observed evidence'), false);
  }
});

test('sensitive evidence metadata is redacted and structured payload values are omitted', () => {
  const fixture = discrepancyFixture();
  fixture.schema.evidence[0].detail = 'Authorization: Bearer SUPER_SECRET password=hunter2';
  fixture.schema.evidence[0].data = { password: 'PAYLOAD_SECRET', value: 'OTP_SECRET' };
  const ui = mount(fixture.report, fixture.schema);
  for (const secret of ['SUPER_SECRET', 'hunter2', 'PAYLOAD_SECRET', 'OTP_SECRET']) assert.equal(ui.text.includes(secret), false);
  assert.match(ui.text, /\[redacted\]/);
  assert.match(ui.text, /Field preview unavailable/);
});

test('no discrepancy records preserve the existing intelligence card without a drill-down section', () => {
  const ui = mount({ pagePurpose: { primary: 'INFORMATIONAL' } }, { id: 'case-1', evidence: [], claimDiscrepancyEvidence: [] });
  assert.match(ui.text, /Primary: INFORMATIONAL/);
  assert.equal(ui.text.includes('Claim discrepancy evidence'), false);
});

test('initial and SSE case rendering both pass the active schema ledger to the intelligence renderer', () => {
  const updateStart = html.indexOf('function updateCaseUI(schema)');
  const updateBlock = html.slice(updateStart, html.indexOf('\n}', updateStart) + 2);
  assert.match(html, /evtSource\.onmessage\s*=\s*\(event\)\s*=>/);
  assert.match(html, /const acceptedSchema = acceptCaseSchema\(schema\)/);
  assert.match(html, /updateCaseUI\(accepted\)/);
  assert.match(html, /updateCaseUI\(schema\)/);
});

test('interactive observation summary renders separately, in sequence order, with unknown outcomes explicit', () => {
  const ui = mount({ pagePurpose: { primary: 'INFORMATIONAL' } }, {
    id: 'case-1', evidence: [], claimDiscrepancyEvidence: [],
    interactiveObservationSummary: {
      version: 1, caseId: 'case-1', observationCount: 2, latestObservationAt: 1_800_000_000_002,
      actions: [{ sequence: 2, timestamp: 1_800_000_000_002, action: 'click', acknowledgement: 'COMPLETED_RESPONSE', operationOutcome: 'UNKNOWN' }],
      navigation: [{ sequence: 1, timestamp: 1_800_000_000_001, status: 'OBSERVED', phase: 'url_changed', url: 'https://fixture.test/path?secret=hidden' }],
      networkRequests: [{ sequence: 3, timestamp: 1_800_000_000_003, phase: 'response', method: 'GET', resourceType: 'document', responseStatus: 200, outcome: 'COMPLETED', url: 'https://fixture.test/path' }],
      pageStateChanges: [{ sequence: 4, timestamp: 1_800_000_000_004, mutationCount: 2, elementCategories: ['form'], status: 'INCOMPLETE' }],
      blockedRequests: [{ sequence: 5, timestamp: 1_800_000_000_005, method: 'POST', resourceType: 'fetch', blockingSource: 'WORKER_ROUTE_POLICY', blockingReason: 'NON_READ_METHOD', url: 'https://fixture.test/[path-redacted]' }],
      unknownOutcomes: [], limitations: ['Action acknowledgements do not establish operation success.']
    }
  });
  assert.ok(ui.text.indexOf('Initial Website Intelligence') < ui.text.indexOf('Interactive Investigation'));
  assert.match(ui.text, /#1 .*Observed URL change/);
  assert.match(ui.text, /#2 .*Attempted action: click .*Acknowledgement: COMPLETED_RESPONSE .*Operation outcome: UNKNOWN/);
  assert.match(ui.text, /Latest observation received/);
  assert.match(ui.text, /Network response: GET document.*HTTP 200.*status: COMPLETED/);
  assert.match(ui.text, /DOM mutation metadata: 2 mutations.*element categories: form/);
  assert.match(ui.text, /Request blocked by WORKER_ROUTE_POLICY/);
  assert.match(ui.text, /Server receipt is not established/);
  assert.match(ui.text, /Action acknowledgements do not establish operation success/);
  assert.equal(ui.text.includes('secret=hidden'), false);
});

test('interactive summary is case scoped and refreshes after accepted SSE events', () => {
  const ui = mount({ pagePurpose: { primary: 'INFORMATIONAL' } }, {
    id: 'case-1', evidence: [], claimDiscrepancyEvidence: [],
    interactiveObservationSummary: { version: 1, caseId: 'other-case', observationCount: 900 }
  });
  assert.match(ui.text, /No accepted interactive observations are available/);
  const sseBranch = html.slice(html.indexOf("msg.event === 'evidence_event'"), html.indexOf("msg.event === 'complete' || msg.event === 'stage'"));
  assert.match(sseBranch, /trustLayerApiFetch\(`\/api\/cases\/\$\{caseId\}`\)/);
  assert.match(sseBranch, /acceptCaseSchema\(latest\)/);
  assert.match(html, /heading\('Interactive Investigation'\)/);
});

test('interactive observations remain visible when the initial intelligence report is unavailable', () => {
  const ui = mount(null, { id: 'case-1', evidence: [], claimDiscrepancyEvidence: [],
    interactiveObservationSummary: { version: 1, caseId: 'case-1', observationCount: 1,
      actions: [{ sequence: 1, timestamp: 1_800_000_000_001, action: 'click', acknowledgement: 'COMPLETED_RESPONSE', operationOutcome: 'UNKNOWN' }] } });
  assert.equal(ui.card.style.display, 'block');
  assert.match(ui.badge.textContent, /INITIAL REPORT UNAVAILABLE/);
  assert.match(ui.text, /Initial Website Intelligence is unavailable/);
  assert.match(ui.text, /Attempted action: click/);
});
