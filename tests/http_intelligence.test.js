import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyEntry, CATEGORY, HttpIntelligence } from '../core/investigator/http_intelligence.js';

const SITE = 'http://site.test';
const entry = (over = {}) => ({ method: 'GET', type: 'script', origin: SITE, route: '/app.js', path: '/app.js', status: 200, error: null, upstreamError: null, policyBlocked: false, corsBlocked: false, cancelled: false, sensitiveParams: [], initiator: null, main: false, ...over });
const relation = origin => (origin === SITE ? 'FIRST_PARTY' : 'THIRD_PARTY');
const perceive = (entries, route = '/') => ({ route: { routeShape: route }, network: { documentUrl: SITE + route, entries, dropped: 0, total: entries.length } });

test('status codes and failures are classified as distinct categories', () => {
  const cat = over => classifyEntry(entry(over)).category;
  assert.equal(cat({ status: 200 }), CATEGORY.SUCCESS);
  assert.equal(cat({ status: 301 }), CATEGORY.REDIRECT);
  assert.equal(cat({ status: 302 }), CATEGORY.REDIRECT);
  assert.equal(cat({ status: 404 }), CATEGORY.NOT_FOUND);
  assert.equal(cat({ status: 410 }), CATEGORY.GONE);
  assert.equal(cat({ status: 403 }), CATEGORY.ACCESS_DENIED);
  assert.equal(cat({ status: 422 }), CATEGORY.CLIENT_ERROR);
  for (const s of [500, 502, 503]) assert.equal(cat({ status: s }), CATEGORY.SERVER_ERROR);
  assert.equal(cat({ status: null, error: 'ERR_NAME_NOT_RESOLVED' }), CATEGORY.DNS_FAILURE);
  assert.equal(cat({ status: null, error: 'ERR_CERT_AUTHORITY_INVALID' }), CATEGORY.TLS_FAILURE);
  assert.equal(cat({ status: null, error: 'ERR_CONNECTION_REFUSED' }), CATEGORY.CONNECTION_FAILURE);
  assert.equal(cat({ status: null, error: 'ERR_TIMED_OUT' }), CATEGORY.TIMEOUT);
  assert.equal(cat({ status: null, error: 'ERR_TOO_MANY_REDIRECTS' }), CATEGORY.REDIRECT_LOOP);
  assert.equal(cat({ status: 502, upstreamError: 'DNS' }), CATEGORY.DNS_FAILURE);
  assert.equal(cat({ status: 502, upstreamError: 'TLS' }), CATEGORY.TLS_FAILURE);
  assert.equal(cat({ status: 502, upstreamError: 'TIMEOUT' }), CATEGORY.TIMEOUT);
  assert.equal(cat({ status: 403, policyBlocked: true }), CATEGORY.POLICY_BLOCKED);
  assert.equal(cat({ status: 200, corsBlocked: true }), CATEGORY.CORS_BLOCKED);
  assert.equal(cat({ status: null, error: 'ERR_ABORTED', cancelled: true }), CATEGORY.CANCELLED);
  assert.equal(cat({ status: null }), CATEGORY.UNKNOWN);
  assert.equal(cat({ status: 404, error: 'ERR_ABORTED', cancelled: true }), CATEGORY.NOT_FOUND, 'an answer outranks the browser aborting its body');
});

test('missing scripts, images and a broken API are failed resources with meanings, grouped not repeated', () => {
  const http = new HttpIntelligence({ relation });
  http.ingest(perceive([
    entry({ status: 404, route: '/missing.js' }), entry({ type: 'image', status: 404, route: '/logo.png' }), entry({ type: 'image', status: 404, route: '/logo.png' }),
    entry({ type: 'fetch', route: '/api/session', status: 503 }), entry({ route: '/ok.js' })
  ]), { stateId: 's1', evidenceRef: 'ev-1' });
  const s = http.summarize();
  assert.equal(s.totals.requests, 5);
  assert.equal(s.totals.failed, 4);
  assert.equal(s.failures.length, 3, 'a repeated failing image is one grouped row');
  assert.equal(s.failures.find(f => f.request === 'GET /logo.png').count, 2);
  assert.match(s.failures.find(f => f.category === 'SERVER_ERROR').meaning, /5xx/);
  assert.equal(s.apis.length, 1);
  assert.ok(s.failures.every(f => f.evidenceRefs.includes('ev-1')));
  assert.equal(s.health.level, 'BROKEN');
  assert.match(s.health.meaning, /not, by themselves, a privacy or security finding/);
});

test('an unfailed page is healthy and failures never become privacy findings', () => {
  const http = new HttpIntelligence({ relation });
  http.ingest(perceive([entry({ route: '/a.js' }), entry({ type: 'fetch', route: '/api/x', status: 404 })]));
  const s = http.summarize();
  assert.equal(s.privacy.length, 0);
  assert.equal(s.privacyLevels[4], 0);
  assert.equal(s.privacyLevels[5], 0);
});

test('external dependencies and cross-origin requests are levels 1 and 2, with unknown initiator kept unknown', () => {
  const http = new HttpIntelligence({ relation });
  http.ingest(perceive([
    entry({ origin: 'http://cdn.test', route: '/lib.js', initiator: { type: 'parser', origin: null, route: null } }),
    entry({ origin: 'http://stats.test', type: 'fetch', method: 'POST', route: '/collect', initiator: null })
  ]));
  const s = http.summarize();
  assert.equal(s.privacyLevels[1], 2);
  assert.equal(s.privacyLevels[2], 1);
  assert.equal(s.external.length, 2);
  const stats = s.privacy.find(f => f.destination === 'http://stats.test' && f.level === 2);
  assert.deepEqual(stats.initiators.map(i => i.type), ['unknown']);
  assert.equal(stats.dataCategory, 'NONE_OBSERVED');
});

test('a sensitive parameter name is level 3, kept by name only, observed apart from suspected', () => {
  const http = new HttpIntelligence({ relation });
  http.ingest(perceive([entry({ origin: 'http://ads.test', route: '/pixel', type: 'image', sensitiveParams: ['email'], initiator: { type: 'script', origin: SITE, route: '/app.js' } })]));
  const s = http.summarize();
  const finding = s.privacy.find(f => f.level === 3);
  assert.equal(finding.dataCategory, 'EMAIL');
  assert.equal(finding.parameter, 'email');
  assert.equal(finding.redacted, true);
  const graph = http.privacyGraph();
  const suspected = graph.edges.find(e => e.kind === 'ADDRESS_NAMES_PARAMETER');
  assert.equal(suspected.evidence, 'SUSPECTED');
  assert.equal(graph.edges.find(e => e.kind === 'REQUESTS').evidence, 'OBSERVED');
  assert.ok(graph.nodes.some(n => n.type === 'SCRIPT') && graph.nodes.some(n => n.type === 'DATA'));
  assert.doesNotMatch(JSON.stringify(graph), /@|email=|password=/i);
});

test('a synthetic typed value seen in a request is level 4, and level 5 is never assigned', () => {
  const http = new HttpIntelligence({ relation });
  http.ingest(perceive([entry()]));
  http.addTypedFlows([{ field: 'email', destinationOrigin: 'http://collector.test', blocked: true, evidenceRef: 'ev-9' }]);
  const s = http.summarize();
  const f = s.privacy.find(x => x.level === 4);
  assert.equal(f.synthetic, true);
  assert.equal(f.blocked, true);
  assert.match(f.explanation, /receipt by any server is not established/);
  assert.equal(s.privacy.filter(x => x.level === 5).length, 0);
  assert.equal(s.privacyLevels[5], 0);
});

test('workflow whose page had a failed API request is not verified', () => {
  const http = new HttpIntelligence({ relation });
  http.ingest(perceive([entry({ type: 'fetch', route: '/api/session', status: 500 })], '/login'), { stateId: 'st-login' });
  http.ingest(perceive([entry()], '/'), { stateId: 'st-home' });
  const stateRoute = id => ({ 'st-login': '/login', 'st-home': '/' })[id];
  const impacts = http.workflowImpacts([{ id: 'w1', name: 'Home → Login', steps: [{ stateId: 'st-home' }, { stateId: 'st-login' }] }, { id: 'w2', name: 'Home only', steps: [{ stateId: 'st-home' }] }], stateRoute);
  assert.equal(impacts.length, 1);
  assert.equal(impacts[0].verified, false);
  assert.match(impacts[0].note, /could not be fully verified/);
  assert.equal(impacts[0].affected[0].category, 'SERVER_ERROR');
});

test('redirect chains record origin and route only and flag cross-origin hops', () => {
  const http = new HttpIntelligence({ relation });
  http.ingest(perceive([entry({ type: 'document', main: true, status: 302, route: '/go', location: { origin: 'http://other.test', route: '/landing' } })]));
  const [hop] = http.summarize().redirects;
  assert.equal(hop.crossOrigin, true);
  assert.equal(hop.to, 'other.test/landing');
});

test('observations without network facts are ignored, and the entry budget is respected', () => {
  const http = new HttpIntelligence({ relation, maxEntries: 3 });
  assert.equal(http.ingest({ route: { routeShape: '/' } }), false);
  http.ingest(perceive(Array.from({ length: 6 }, (_, i) => entry({ route: `/r${i}.js` }))));
  const s = http.summarize();
  assert.equal(s.totals.requests, 3);
  assert.equal(s.dropped, 3);
});
