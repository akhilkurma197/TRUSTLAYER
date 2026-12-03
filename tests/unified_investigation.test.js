import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPairSync } from 'node:crypto';
import { AutonomousInvestigator } from '../core/investigator/autonomous_investigator.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { ModelAdapter } from '../core/investigator/model_adapter.js';
import { verifySignedReport } from '../core/investigator/evidence_chain.js';

// One coordinated investigation: the browser's observed requests, Mode B's result, the page's content and the map are one record.
const SITE = 'http://shop.test';
const el = o => ({ role: null, type: null, visible: true, inViewport: true, disabled: false, expanded: null, hasPopup: null, href: null, targetBlank: false, fieldName: null, autocomplete: null, required: false, formRef: null, formMethod: null, formAction: null,
  point: { x: 5000, y: 5000 }, box: { x: 10, y: 10, w: 100, h: 30 }, ...o });
const entry = o => ({ method: 'GET', type: 'script', origin: SITE, route: '/app.js', path: '/app.js', status: 200, error: null, upstreamError: null, policyBlocked: false, corsBlocked: false, cancelled: false, sensitiveParams: [], initiator: { type: 'parser', origin: null, route: null }, main: false, ...o });
const perception = () => ({ url: `${SITE}/`, route: { routeShape: '/', observedPath: '/' }, title: 'Cleaner', lang: 'en', viewport: { width: 1280, height: 800, scrollY: 0, scrollHeight: 800 },
  elements: [el({ ref: 'a#dl', tag: 'a', name: 'Download cleaner', href: 'http://files.example/cleaner.exe', hrefRoute: { routeShape: '/cleaner.exe' } })],
  hiddenText: [], comments: [], skeleton: Array.from({ length: 40 }, (_, i) => `${i % 4}:div`), scripts: [`${SITE}/app.js`], stylesheets: [], images: [], icons: [], metaGenerator: null, openDialogs: 0, consentContainers: [], overlays: [],
  visibleTextExcerpt: 'WARNING: Your computer is infected! 3 viruses detected. 100% safe download.', challengeSignals: false, health: { popups: 0 },
  network: { documentUrl: `${SITE}/`, dropped: 0, total: 5, entries: [entry({ type: 'document', main: true, route: '/', path: '/' }), entry({ route: '/app.js' }), entry({ type: 'script', route: '/missing.js', status: 404 }),
    entry({ type: 'fetch', route: '/api/session', status: 503, initiator: { type: 'script', origin: SITE, route: '/app.js' } }), entry({ type: 'image', origin: 'http://ads.test', route: '/p.gif', sensitiveParams: ['email'], initiator: null })] } });

test('requests, Mode B, content and the map come out of one investigation, with one evidence trail', async () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const driver = { async act(a) { return a.type === 'observe' ? { ok: true, investigator: { ok: true, perception: perception(), domSemantics: null, visualHash: null } } : { ok: false, errorCode: 'UNSUPPORTED' }; } };
  const caseBridge = { caseFacts: () => ({ urlRisk: { riskCategory: 'NO_MAJOR_INDICATORS', classification: 'SAFE' }, httpRecon: { status: 'COMPLETED', statusCode: 200, error: null, finalOrigin: SITE, redirects: [{ status: 302, toOrigin: 'http://elsewhere.test', crossOrigin: true }],
    securityHeaders: { 'strict-transport-security': false, 'content-security-policy': true } } }) };
  const inv = new AutonomousInvestigator({ caseId: 'TL-UNIFIED', targetUrl: `${SITE}/`, driver, caseBridge, memory: new InvestigatorMemory({ persist: false }), model: new ModelAdapter({}), signingKeyLoader: () => privateKey });
  const report = await inv.run();
  assert.equal(report.status, 'COMPLETED');

  // HTTP forensics, grouped, with distinct categories and an evidence reference on every row.
  const http = report.httpIntelligence;
  assert.equal(http.totals.requests, 5);
  assert.deepEqual(http.failures.map(f => f.category).sort(), ['NOT_FOUND', 'SERVER_ERROR']);
  const evidenceIds = new Set(report.evidence.map(e => e.id));
  assert.ok(http.failures.every(f => f.evidenceRefs.length && f.evidenceRefs.every(r => evidenceIds.has(r))), 'failed resources point at real evidence');
  assert.equal(http.apis[0].request, 'GET /api/session');
  assert.deepEqual(http.apis[0].category, 'SERVER_ERROR');
  assert.deepEqual(http.external.map(e => e.host), ['ads.test']);
  assert.equal(http.privacyLevels[3], 1, 'a personal-looking parameter name is a potential exposure, nothing more');
  assert.equal(http.privacyLevels[5], 0);
  assert.equal(http.modeB.available, true);
  assert.deepEqual(http.modeB.missingSecurityHeaders, ['strict-transport-security']);
  assert.ok(report.evidence.some(e => e.kind === 'http_recon'), 'Mode B is part of the same evidence trail');
  assert.ok(http.pages[0].resources.find(r => r.request === 'GET /api/session').initiators[0].origin === SITE, 'the browser-reported initiator is kept');
  assert.equal(http.pages[0].resources.find(r => r.request === 'GET /p.gif').initiators[0].type, 'unknown', 'an unreported initiator stays unknown');

  // Content intelligence and the separate assessment, with the URL result left as it was.
  const content = report.contentIntelligence;
  assert.ok(content.signals.some(s => s.id === 'FAKE_SYSTEM_WARNING') && content.signals.some(s => s.id === 'DOWNLOAD_DESTINATION_MISMATCH'));
  assert.ok(['ELEVATED', 'HIGH'].includes(content.level));
  const assessment = report.investigationAssessment;
  assert.equal(assessment.components.urlRisk.level, 'NO_MAJOR_INDICATORS');
  assert.match(assessment.combined.explanation[0], /URL itself did not produce a strong phishing signal/);
  assert.ok(assessment.combined.explanation.some(l => /does not establish credential theft/.test(l)));

  // The map carries the same request facts, and the state is the same object the Overview reads.
  const map = inv.buildMap();
  assert.equal(map.http.totals.requests, 5);
  assert.ok(map.privacyGraph.nodes.some(n => n.type === 'DESTINATION' && n.label === 'ads.test'));
  assert.equal(inv.state().insights.assessment.combined.level, assessment.combined.level);
  assert.ok(verifySignedReport(inv.signed).signatureValid);
});

test('where Mode B has no result the investigation says so and carries on', async () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const driver = { async act(a) { return a.type === 'observe' ? { ok: true, investigator: { ok: true, perception: perception(), domSemantics: null, visualHash: null } } : { ok: false, errorCode: 'UNSUPPORTED' }; } };
  const inv = new AutonomousInvestigator({ caseId: 'TL-NOB', targetUrl: `${SITE}/`, driver, caseBridge: { caseFacts: () => ({ httpRecon: null }) }, memory: new InvestigatorMemory({ persist: false }), model: new ModelAdapter({}), signingKeyLoader: () => privateKey });
  const report = await inv.run();
  assert.equal(report.httpIntelligence.modeB.available, false);
  assert.match(report.httpIntelligence.modeB.reason, /No Mode B result/);
  assert.equal(report.httpIntelligence.totals.requests, 5);
});
