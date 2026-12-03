import assert from 'node:assert/strict';
import fs from 'node:fs';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import {
  adaptModeBRedirect, buildCaseIntelligenceViews, buildDriftComparison, buildEvidenceCoverage, DRIFT_CLASS, REQUEST_OUTCOME
} from '../core/intelligence/case_intelligence_views.js';
import { createApp } from '../backend/server.js';
import { InvestigationEngine } from '../core/investigation_engine.js';
import { globalTrustMemoryStore } from '../core/memory/index.js';

const TIERS = new Set(['DIRECTLY_OBSERVED', 'CORRELATED', 'INFERRED', 'PREDICTED', 'UNATTRIBUTED', 'UNKNOWN']);

function modeCSchema() {
  return {
    id: 'TL-2026-1126-0000-AAAAAAAAAAAA', target: 'https://login.paypal.com.secure-check.test/signin?token=SECRET-QUERY-VALUE',
    inspectionMode: 'ISOLATED_LIVE', status: 'COMPLETED', completedAt: Date.now(),
    interactiveSession: { enabled: true, events: [
      { type: 'user_action', telemetry: { actionType: 'pointer_move' } }, { type: 'user_action', telemetry: { actionType: 'pointer_scroll' } },
      { type: 'user_action', telemetry: { actionType: 'trace_element' }, observation: 'Element trace', sequence: 3 }] },
    evidence: [{ id: 'E-001', category: 'url', title: 'URL' }, { id: 'E-002', category: 'page', title: 'Rendered page extraction' }, { id: 'OE-001', category: 'identity', title: 'Domain anatomy' }],
    identityAnalysis: {
      observedDomainIdentity: { misleadingSubdomains: true, impersonationDetails: { isImpersonation: true, targetedBrand: 'PayPal', brandRecord: { officialDomains: ['paypal.com'] } } },
      mismatchFindings: [{ findingType: 'EMBEDDED_BRAND', title: 'Brand mismatch', claimed: 'PayPal', observed: 'secure-check.test', severity: 'HIGH', epistemicTier: 'INFERRED' }]
    },
    liveInspection: {
      status: 'SUCCESS', finalUrl: 'https://login.paypal.com.secure-check.test/signin',
      responseDiagnostics: { tls: { subjectName: 'login.paypal.com.secure-check.test', issuer: 'Test CA', protocol: 'TLS 1.3', validFrom: 1700000000, validTo: 1900000000 } },
      redirectChain: [{ url: 'https://short.test/a', status: 302 }, { url: 'https://login.paypal.com.secure-check.test/signin', status: 200, final: true }],
      networkEvents: [
        { method: 'GET', url: 'https://login.paypal.com.secure-check.test/signin', status: 200, type: 'document', timingMs: 5 },
        { method: 'POST', url: 'https://collect.sink.test/x?session=SECRET-QUERY-VALUE', status: 200, type: 'xhr', timingMs: 900 },
        { method: 'GET', url: 'https://js.stripe.com/v3', status: 200, type: 'script', timingMs: 40 },
        { method: 'GET', url: 'https://ads.blocked.test/p', status: 'FAILED', error: 'net::ERR_BLOCKED_BY_CLIENT' },
        { method: 'GET', url: 'https://down.test/', status: 'FAILED', error: 'net::ERR_CONNECTION_RESET' }
      ],
      blockedRequests: [{ method: 'POST', url: 'https://evil.test/drop' }],
      pageExtraction: { forms: [{ action: 'https://collect.sink.test/login', method: 'POST', hasPassword: true, isExternal: true }] }
    },
    pageUnderstanding: { status: 'COMPLETED', forms: [{ index: 0, path: 'form#login', method: 'POST', purpose: 'LOGIN', destination: { host: 'collect.sink.test', relation: 'CROSS_SITE' },
      informationRequested: ['EMAIL', 'PASSWORD'], submitControls: ['Sign in'] }],
    concerns: [{ code: 'SENSITIVE_FORM_CROSS_SITE_DESTINATION', dimension: 'SECURITY', severity: 'HIGH', title: 'PASSWORD requested; form is configured to submit to sink.test',
      whyItMatters: 'Different site', doesNotProve: 'That any information was transmitted.', evidencePath: 'form#login', classification: 'DIRECTLY_OBSERVED' }] },
    elementTraces: [{ traceId: 'ET-1', evidenceId: 'E-009', element: { label: 'Continue' }, decision: 'ACTIVATE', outcome: { summary: 'navigated', finalDestination: 'https://next.test/home', destinationEstablished: true },
      steps: [{ step: 1, action: 'Identify element', observation: 'x', classification: 'DIRECTLY_OBSERVED', evidenceRef: 'ET:1', result: 'IDENTIFIED' }], correlatedActivity: [{ method: 'GET' }] }]
  };
}
const memoryVersion = (version, dest, password, extra = {}) => ({ version, observedAt: 1.7e12 + version * 86_400_000, sourceCaseId: version === 2 ? 'TL-2026-1126-0000-AAAAAAAAAAAA' : 'TL-OLD',
  registrableDomain: 'secure-check.test', collectionCompleteness: 'COMPLETE', evidenceRefs: [`E-10${version}`], fingerprints: { page: `p${version}` },
  normalizedSnapshot: { registrableDomain: 'secure-check.test', primaryIntent: 'LOGIN', identity: { subdomainHierarchy: 'login', claimedBrand: null },
    page: { forms: [{ destinationOrigin: dest, isCrossOrigin: dest.includes('sink'), fieldCategories: password ? ['password_credential'] : ['text_input'] }], hasPasswordInput: password, hasPaymentInput: false },
    behaviour: { externalDomains: extra.external || [], redirects: [] } } });

test('no query values, userinfo or bodies appear anywhere in the view models', () => {
  const json = JSON.stringify(buildCaseIntelligenceViews(modeCSchema(), { memoryVersions: [memoryVersion(1, 'https://s', false)] }));
  assert.equal(json.includes('SECRET-QUERY-VALUE'), false);
});

test('every classification uses the six epistemic tiers', () => {
  const v = buildCaseIntelligenceViews(modeCSchema());
  const tiers = [v.domain.anatomy.classification, v.domain.dns.classification, v.domain.tls.classification, ...v.network.requests.map(r => r.attribution),
    ...v.topology.edges.map(e => e.classification), ...v.breakpoints.all.map(b => b.classification)];
  for (const t of tiers) assert.ok(TIERS.has(t), t);
});

test('Domain & Host: anatomy, structure indicators, honest DNS/TLS status and provider-based relationships', () => {
  const { domain } = buildCaseIntelligenceViews(modeCSchema());
  assert.equal(domain.anatomy.registrableDomain, 'secure-check.test');
  assert.deepEqual(domain.anatomy.queryParameterNames, ['token']);
  const brandToken = domain.structureIndicators.find(s => s.code === 'BRAND_TOKEN_IN_SUBDOMAIN');
  assert.equal(brandToken.kind, 'INDICATOR');
  assert.equal(brandToken.corroborated, true, 'corroborated by the identity mismatch for this registrable domain');
  assert.equal(brandToken.severity, 'MEDIUM', 'indicators are never HIGH, even when corroborated');
  assert.equal(domain.dns.status, 'NOT_RUN', 'no DNS answers recorded → not run, never invented');
  assert.equal(domain.tls.status, 'OBSERVED');
  assert.equal(domain.tls.hostnameMatch, 'MATCH');
  assert.equal(domain.tls.sanStatus, 'NOT_CAPTURED');
  assert.equal(domain.brand.ownershipVerified, false);
  const form = domain.relationships.find(r => r.kind === 'FORM_DESTINATION');
  assert.equal(form.status, 'CONFIGURED');
  assert.equal(form.category, 'UNKNOWN_THIRD_PARTY');
});

test('Network & Behaviour: outcome states, attribution and actor separation', () => {
  const { network } = buildCaseIntelligenceViews(modeCSchema());
  const by = host => network.requests.find(r => r.host === host);
  assert.equal(by('evil.test').outcome, REQUEST_OUTCOME.POLICY_BLOCKED);
  assert.equal(by('ads.blocked.test').outcome, REQUEST_OUTCOME.CLIENT_BLOCKED);
  assert.equal(by('down.test').outcome, REQUEST_OUTCOME.NETWORK_ERROR);
  assert.equal(by('collect.sink.test').outcome, REQUEST_OUTCOME.ORIGIN_RESPONSE);
  assert.equal(by('collect.sink.test').attribution, 'UNATTRIBUTED', 'no initiator captured → never attributed by timing');
  assert.equal(by('login.paypal.com.secure-check.test').attribution, 'DIRECTLY_OBSERVED', 'navigation chain document');
  assert.equal(network.destinationGroups.find(d => d.site === 'stripe.com').category, 'PAYMENT_PROVIDER');
  assert.match(network.destinationGroups.find(d => d.site === 'stripe.com').categoryBasis, /provider registry/);
  assert.equal(network.activity.operator.meaningfulActions, 1);
  assert.equal(network.activity.operator.pointerAndScrollEvents, 2, 'pointer and scroll are counted, not narrated');
  assert.equal(network.journeys[0].correlatedRequests, 1);
});

test('Data Flow Topology: configured submission is never transmission; blocked is never communication', () => {
  const { topology } = buildCaseIntelligenceViews(modeCSchema());
  const relations = topology.edges.map(e => e.relation);
  assert.ok(!relations.some(r => /TRANSMIT/.test(r)));
  const cfg = topology.edges.find(e => e.relation === 'CONFIGURED_TO_SUBMIT_TO');
  assert.equal(cfg.configuredOnly, true);
  assert.ok(topology.edges.some(e => e.from === 'form:0' && e.to === 'info:PASSWORD' && e.relation === 'REQUESTS'));
  assert.ok(!topology.edges.some(e => e.from === 'info:PASSWORD'), 'an input category has no outgoing edge');
  const evil = topology.edges.find(e => e.to === 'dest:evil.test');
  assert.equal(evil.relation, 'REQUESTS');
  assert.equal(evil.blockedOnly, true);
  assert.ok(topology.edges.some(e => e.relation === 'NAVIGATES_TO' && e.to === 'dest:next.test'), 'element trace destination');
  assert.ok(topology.edges.some(e => e.relation === 'OBSERVED_AFTER' && e.classification === 'CORRELATED'));
  assert.match(topology.explanation, /No evidence establishes that any form values were transmitted/);
});

test('URL-only case: limited topology, no breakpoints from missing data, insufficient history', () => {
  const schema = { id: 'TL-2026-1126-0000-BBBBBBBBBBBB', target: 'https://www.example.com/', inspectionMode: 'URL_ONLY', completedAt: Date.now(), status: 'COMPLETED' };
  const v = buildCaseIntelligenceViews(schema);
  assert.equal(v.coverage.mode, 'URL_ONLY');
  assert.ok(v.coverage.missing.some(m => /Mode C/.test(m)));
  assert.equal(v.topology.edges.length, 1);
  assert.match(v.topology.explanation, /not rendered/);
  assert.equal(v.breakpoints.all.length, 0);
  assert.equal(v.drift.classification, DRIFT_CLASS.INSUFFICIENT_HISTORICAL_DATA);
  assert.equal(v.network.requests.length, 0);
});

test('Trust Breakpoints: stable shared ids, deduplicated, security separate from integrity, no uncalibrated confidence', () => {
  const a = buildCaseIntelligenceViews(modeCSchema());
  const b = buildCaseIntelligenceViews(modeCSchema());
  assert.deepEqual(a.breakpoints.all.map(x => x.findingId), b.breakpoints.all.map(x => x.findingId), 'ids are deterministic');
  assert.equal(new Set(a.breakpoints.all.map(x => x.findingId)).size, a.breakpoints.all.length);
  const mismatch = a.breakpoints.all.find(x => x.category === 'BRAND_IDENTITY_MISMATCH');
  assert.equal(mismatch.findingId, a.domain.brand.mismatches[0].findingId, 'same finding id in Domain & Host and Breakpoints');
  assert.equal(a.breakpoints.all.filter(x => x.category === 'UNEXPECTED_FORM_DESTINATION').length, 1, 'legacy and page-understanding form findings are not duplicated');
  for (const bp of a.breakpoints.all) { assert.equal(bp.confidence, null); assert.ok(['SECURITY', 'INTEGRITY', 'VERIFICATION'].includes(bp.dimension)); }
  const integrity = buildCaseIntelligenceViews({ ...modeCSchema(), integrityAssessment: { findings: [{ category: 'CHOICE_ASYMMETRY', title: 'Reject hidden', severity: 'MEDIUM', epistemicTier: 'DIRECTLY_OBSERVED' }] } });
  assert.equal(integrity.breakpoints.all.find(x => x.title === 'Reject hidden').dimension, 'INTEGRITY', 'a dark pattern is an integrity finding, not phishing');
});

test('Drift: compares only attributes recorded in both observations and classifies changes', () => {
  const schema = modeCSchema();
  const drift = buildDriftComparison(schema, [memoryVersion(1, 'https://login.paypal.com.secure-check.test', false), memoryVersion(2, 'https://collect.sink.test', true)]);
  assert.equal(drift.classification, DRIFT_CLASS.SECURITY_RELEVANT_CHANGE);
  assert.ok(drift.differences.some(d => d.key === 'formDestinations'));
  assert.ok(drift.notComparable.some(d => d.label === 'TLS issuer'), 'never compared when not recorded');
  for (const d of drift.differences) { assert.ok(d.previousObservedAt < d.currentObservedAt); assert.ok(d.previousEvidence.length && d.currentEvidence.length); }
  const views = buildCaseIntelligenceViews(schema, { memoryVersions: [memoryVersion(1, 'https://login.paypal.com.secure-check.test', false), memoryVersion(2, 'https://collect.sink.test', true)] });
  const driftBps = views.breakpoints.all.filter(b => b.sources.includes('drift'));
  assert.ok(driftBps.length <= 2, 'related attribute changes are grouped per area');
  const same = buildDriftComparison(schema, [memoryVersion(1, 'https://s.test', false), memoryVersion(2, 'https://s.test', false)]);
  assert.equal(same.classification, DRIFT_CLASS.NO_SIGNIFICANT_CHANGE);
  const providerOnly = buildDriftComparison(schema, [memoryVersion(1, 'https://s.test', false), memoryVersion(2, 'https://s.test', false, { external: ['js.stripe.com'] })]);
  // A provider-registry match is not enough context to call a new destination benign.
  assert.equal(providerOnly.classification, DRIFT_CLASS.UNEXPLAINED_CHANGE);
  assert.match(providerOnly.differences[0].whyItMatters, /registry: Stripe Checkout/);
  assert.match(providerOnly.differences[0].whyItMatters, /cannot be classified as benign/);
  assert.equal(buildDriftComparison(schema, [memoryVersion(2, 'https://s.test', false)]).classification, DRIFT_CLASS.INSUFFICIENT_HISTORICAL_DATA);
});

test('coverage reports mode and blocked status', () => {
  assert.equal(buildEvidenceCoverage({ inspectionMode: 'ISOLATED_LIVE', autonomousInspection: { enabled: true } }).mode, 'AUTONOMOUS_MODE_C');
  assert.equal(buildEvidenceCoverage({ inspectionMode: 'ISOLATED_LIVE', liveInspection: { status: 'BLOCKED' } }).status, 'BLOCKED');
  assert.equal(buildEvidenceCoverage({ inspectionMode: 'MODE_B' }).mode, 'MODE_B');
});

test('intelligence-views API requires case access and uses only the operator’s Trust Memory', async () => {
  const apiToken = randomBytes(32).toString('base64url');
  const cases = new Map();
  const server = createApp({ apiToken, cases, investigateCase: async () => {} }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const created = await (await fetch(`${base}/api/cases`, { method: 'POST', headers: { Authorization: `Bearer ${apiToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: 'https://views-api.example/', inspectionMode: 'URL_ONLY' }) })).json();
    globalTrustMemoryStore.saveObservation('other:owner', { registrableDomain: 'views-api.example', normalizedSnapshot: {} });
    assert.equal((await fetch(`${base}/api/cases/${created.caseId}/intelligence-views`, { headers: { Authorization: `Bearer ${apiToken}` } })).status, 404, 'case credential required');
    const res = await fetch(`${base}/api/cases/${created.caseId}/intelligence-views`, { headers: { Authorization: `Bearer ${apiToken}`, 'X-TrustLayer-Case-Access': created.caseAccessToken } });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.caseId, created.caseId);
    // The case's own background orchestration may already have stored an operator observation;
    // the other owner's record (no source case) must never appear.
    assert.ok(body.drift.timeline.every(entry => entry.sourceCaseId === created.caseId), 'another owner’s history is never used');
    globalTrustMemoryStore.deleteDomainMemory('local:default', 'views-api.example');
  } finally {
    globalTrustMemoryStore.clearScopeMemory('other:owner');
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
});

test('console wires all five views to the shared endpoint without hardcoded findings', () => {
  const html = fs.readFileSync(new URL('../investigation.html', import.meta.url), 'utf8');
  for (const id of ['vi-domain-root', 'vi-network-root', 'vi-dataflow-root', 'vi-breakpoints-root', 'vi-drift-root']) assert.match(html, new RegExp(`id="${id}"`));
  assert.match(html, /\/intelligence-views`/);
  assert.match(html, /function drawTopology\(t\)/);
  assert.match(html, /addEventListener\('wheel'/);
  assert.doesNotMatch(html, /EXTERNAL EXFIL/, 'a configured destination is never labelled exfiltration');
});

test('hostname indicators alone never produce an impersonation finding', () => {
  const schema = { id: 'TL-2026-1126-0000-CCCCCCCCCCCC', target: 'https://a.b.c.paypal.login.example.net:8443/', inspectionMode: 'URL_ONLY', completedAt: Date.now(),
    identityAnalysis: { observedDomainIdentity: { misleadingSubdomains: true, impersonationDetails: { isImpersonation: false } }, mismatchFindings: [] } };
  const v = buildCaseIntelligenceViews(schema);
  for (const i of v.domain.structureIndicators) { assert.equal(i.severity, 'LOW'); assert.equal(i.corroborated, false); assert.match(i.conclusion, /Indicator only/); }
  assert.ok(v.domain.structureIndicators.some(i => i.code === 'NON_STANDARD_PORT') && v.domain.structureIndicators.some(i => i.code === 'DEEP_SUBDOMAINS'));
  assert.equal(v.domain.brand.targetedBrand, null);
  assert.ok(!v.breakpoints.all.some(b => b.category === 'BRAND_IDENTITY_MISMATCH'));
  assert.ok(v.breakpoints.all.filter(b => b.category === 'SUSPICIOUS_HOSTNAME_STRUCTURE').every(b => b.severity === 'LOW' && b.indicatorOnly));
  assert.equal(v.breakpoints.priority.length, 0);
  // Incomplete anatomy (IP literal): no brand conclusion even if the identity service reported one.
  const ip = buildCaseIntelligenceViews({ ...schema, target: 'http://203.0.113.7/login', identityAnalysis: { observedDomainIdentity: { impersonationDetails: { isImpersonation: true, targetedBrand: 'PayPal' } },
    mismatchFindings: [{ findingType: 'X', title: 'm', claimed: 'PayPal', observed: '203.0.113.7', severity: 'HIGH' }] } });
  assert.equal(ip.domain.brand.anatomyComplete, false);
  assert.equal(ip.domain.brand.mismatches.length, 0);
  assert.ok(ip.domain.brand.conclusionNote);
});

test('Mode B adapter reads the real probe contract and reports absent or malformed data honestly', () => {
  assert.equal(adaptModeBRedirect({}).status, 'NOT_RUN');
  const real = adaptModeBRedirect({ redirectAssessment: { status: 'SUCCESS', hopsCount: 1, initialUrl: 'https://a.test/x?token=SECRET-QUERY-VALUE', finalUrl: 'https://b.test/',
    redirectChain: [{ hop: 1, fromUrl: 'https://a.test/x?token=SECRET-QUERY-VALUE', toUrl: 'https://b.test/', method: 'GET', status: 301, location: 'https://b.test/', latencyMs: 12, isFinal: false, blocked: false },
      { hop: 2, fromUrl: 'https://b.test/', toUrl: 'https://b.test/', method: 'GET', status: 200, isFinal: true, blocked: false }] } });
  assert.equal(real.status, 'SUCCESS');
  assert.equal(real.hops.length, 2);
  assert.equal(real.hops[0].crossSite, true);
  assert.equal(real.hops[0].outcome, 'ORIGIN_RESPONSE');
  assert.deepEqual(real.issues, []);
  assert.equal(JSON.stringify(real).includes('SECRET-QUERY-VALUE'), false);
  const blocked = adaptModeBRedirect({ redirectAssessment: { status: 'BLOCKED', redirectChain: [{ hop: 1, fromUrl: 'http://10.0.0.1/', toUrl: 'http://10.0.0.1/', status: null, blocked: true, blockedReason: 'private address' }] } });
  assert.equal(blocked.hops[0].outcome, 'POLICY_BLOCKED');
  assert.match(blocked.note, /not evidence about the destination/);
  const malformed = adaptModeBRedirect({ redirectAssessment: { status: 'WEIRD', redirectChain: 'nope' } });
  assert.equal(malformed.status, 'MALFORMED');
  assert.ok(malformed.issues.length >= 2);
  const partial = adaptModeBRedirect({ redirectAssessment: { status: 'SUCCESS', hopsCount: 3, redirectChain: [null, { hop: 1, toUrl: 'not a url' }] } });
  assert.equal(partial.hops.length, 1);
  assert.equal(partial.hops[0].status, null, 'missing status is never invented');
  assert.ok(partial.hops[0].issues.includes('HTTP status not recorded'));
  assert.ok(partial.issues.some(i => /not an object/.test(i)) && partial.issues.some(i => /differs/.test(i)));
  const orchestrated = adaptModeBRedirect({ orchestrationResult: { taskResults: { task_comm: { output: { redirectAssessment: { status: 'FAILED', redirectChain: [], error: 'x' } } } } } });
  assert.equal(orchestrated.source, 'Communication Intelligence');
  assert.equal(orchestrated.status, 'FAILED');
});

void InvestigationEngine; // imported so the module graph matches server runtime in this test file
