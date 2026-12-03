import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { createApp } from '../backend/server.js';
import { normalizeLandingTarget, buildUrlAssessmentView, LANDING_DECISIONS } from '../core/url_assessment_view.js';

const apiToken = randomBytes(32).toString('base64url');

async function withServer(fn, options = {}) {
  let dockerOrLegacyStarted = 0;
  const server = createApp({ apiToken, cases: new Map(), investigateCase: async () => { dockerOrLegacyStarted++; }, ...options })
    .listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const assess = async (url, headers = { Authorization: `Bearer ${apiToken}` }) => {
    const response = await fetch(`${base}/api/url-assessment`, {
      method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ url })
    });
    return { status: response.status, body: await response.json() };
  };
  try { await fn({ assess, base, legacyStarts: () => dockerOrLegacyStarted }); }
  finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}

test('landing target normalisation rejects unsupported and malformed input before analysis', () => {
  assert.equal(normalizeLandingTarget('example.com').url, 'https://example.com/');
  assert.equal(normalizeLandingTarget('javascript:alert(1)').code, 'UNSUPPORTED_SCHEME');
  assert.equal(normalizeLandingTarget('ftp://files.example.com').code, 'UNSUPPORTED_SCHEME');
  assert.equal(normalizeLandingTarget('data:text/html,hi').code, 'UNSUPPORTED_SCHEME');
  assert.equal(normalizeLandingTarget('http://').code, 'MALFORMED');
  assert.equal(normalizeLandingTarget('not a url').code, 'MALFORMED');
  assert.equal(normalizeLandingTarget('').code, 'EMPTY');
  assert.equal(normalizeLandingTarget(`https://a.com/${'x'.repeat(3000)}`).code, 'TOO_LONG');
  assert.equal(normalizeLandingTarget('localhost:3000').ok, true);
});

test('URL assessment API returns the canonical decision with evidence, identity and unknowns', async () => {
  await withServer(async ({ assess, legacyStarts }) => {
    const legit = await assess('https://www.wikipedia.org/');
    assert.equal(legit.status, 200);
    assert.equal(legit.body.security.decision, 'LOW_CONCERN');
    assert.notEqual(legit.body.security.decision, 'SAFE');
    assert.equal(legit.body.header.registrableDomain, 'wikipedia.org');
    assert.equal(legit.body.header.model.name, 'trustlayer-url-model', 'the promoted host model is in production');
    assert.ok(legit.body.unknowns.some(text => /not fetched or rendered/.test(text)), 'unrendered page must be reported as unknown');
    assert.equal(legit.body.identity.ownershipVerified, false);
    assert.equal(legit.body.indicators.redirects.status, 'NOT_OBSERVED');

    const suspicious = await assess('https://paypa1-secure-login.xyz/verify');
    assert.equal(suspicious.body.security.decision, 'HIGH_RISK');
    assert.equal(suspicious.body.identity.targetedBrand, 'PayPal');
    assert.ok(suspicious.body.indicators.rules.length >= 2);
    assert.ok(suspicious.body.evidence.length > 0);
    for (const item of suspicious.body.evidence) assert.ok(['DIRECTLY_OBSERVED', 'CORRELATED', 'INFERRED', 'PREDICTED', 'UNATTRIBUTED', 'UNKNOWN'].includes(item.classification));
    assert.equal(suspicious.body.indicators.model.classification, 'PREDICTED');

    const homoglyph = await assess('https://xn--pypal-4ve.com/login');
    assert.equal(homoglyph.body.identity.isPunycode, true);
    assert.equal(homoglyph.body.identity.targetedBrand, 'PayPal');
    assert.ok(['CAUTION', 'HIGH_RISK'].includes(homoglyph.body.security.decision));

    const insufficient = await assess('localhost:3000');
    assert.equal(insufficient.body.security.decision, 'INSUFFICIENT_INFORMATION');

    const malformed = await assess('http://');
    assert.equal(malformed.status, 400);
    assert.equal(malformed.body.security.decision, 'ANALYSIS_FAILED');
    const scheme = await assess('javascript:alert(1)');
    assert.equal(scheme.status, 400);
    assert.equal(scheme.body.error.code, 'UNSUPPORTED_SCHEME');

    // Repeated analyses are independent results with distinct identifiers.
    const again = await assess('https://paypa1-secure-login.xyz/verify');
    assert.notEqual(again.body.analysisId, suspicious.body.analysisId);
    assert.equal(again.body.security.decision, suspicious.body.security.decision);

    assert.equal(legacyStarts(), 0, 'landing assessment must never start the legacy/Mode C pipeline');
  });
});

test('embedded credentials are assessed but never echoed', async () => {
  await withServer(async ({ assess }) => {
    const result = await assess('https://user:hunter2secret@paypal.com.evil.top/x');
    assert.equal(result.status, 200);
    const serialized = JSON.stringify(result.body);
    assert.equal(serialized.includes('hunter2secret'), false);
    assert.match(result.body.header.normalizedUrl, /REDACTED/);
  });
});

test('URL assessment requires operator authentication and degrades to ANALYSIS_FAILED on engine failure', async () => {
  await withServer(async ({ assess }) => {
    assert.equal((await assess('https://example.com', {})).status, 401);
  });
  const failingOrchestrator = { quickProtect: async () => { throw new Error('engine down'); }, registry: { getAll: () => [] } };
  await withServer(async ({ assess }) => {
    const failed = await assess('https://example.com');
    assert.equal(failed.status, 500);
    assert.equal(failed.body.security.decision, 'ANALYSIS_FAILED');
    assert.equal(JSON.stringify(failed.body).includes('engine down'), false, 'internal errors are not leaked');
  }, { orchestrator: failingOrchestrator });
});

test('projection never invents a decision outside the canonical set', () => {
  const view = buildUrlAssessmentView({ assessment: { state: 'SAFE' } }, { analysisId: 'x', requestedUrl: 'https://a.example/' });
  assert.ok(LANDING_DECISIONS.includes(view.security.decision));
  assert.equal(view.security.decision, 'ANALYSIS_FAILED');
});
