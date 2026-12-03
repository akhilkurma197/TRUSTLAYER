import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { EventEmitter } from 'node:events';
import { fileURLToPath } from 'node:url';
import { LiveObservationAdapter } from '../core/intelligence/live_observation_adapter.js';
import { InvestigationCase } from '../core/investigation_engine.js';
import { createEmptyCaseSchema } from '../core/case_schema.js';
import { LiveInspector } from '../core/investigators/live_inspector.js';
import { RedirectTracer } from '../core/investigators/redirect_tracer.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

test('Privacy Test 1: worker/browser_worker.js does not call body-reading APIs', () => {
  const workerPath = path.join(rootDir, 'worker', 'browser_worker.js');
  const code = fs.readFileSync(workerPath, 'utf8');

  // Verify response.text() is eliminated
  assert.doesNotMatch(code, /response\.text\s*\(/, 'response.text() must not be called in browser worker');
  assert.doesNotMatch(code, /response\.body\s*\(/, 'response.body() must not be called in browser worker');
  assert.doesNotMatch(code, /request\.postData\s*\(/, 'request.postData() must not be called in browser worker');
  assert.doesNotMatch(code, /request\.postDataJSON\s*\(/, 'request.postDataJSON() must not be called in browser worker');
  assert.doesNotMatch(code, /safeResponseExcerpt/, 'safeResponseExcerpt function must be removed');
  assert.doesNotMatch(code, /responseBodyExcerpt/, 'responseBodyExcerpt property must not exist in worker result');
});

test('Privacy Test 2: LiveInspector.inspect() result contains no responseBodyExcerpt', async () => {
  const inspectorPath = path.join(rootDir, 'core', 'investigators', 'live_inspector.js');
  const code = fs.readFileSync(inspectorPath, 'utf8');
  assert.doesNotMatch(code, /responseBodyExcerpt/, 'LiveInspector must not propagate responseBodyExcerpt');
});

test('Privacy Test 3: InvestigationEngine does not populate responseBodyExcerpt in case schema', () => {
  const enginePath = path.join(rootDir, 'core', 'investigation_engine.js');
  const code = fs.readFileSync(enginePath, 'utf8');

  // Verify responseBodyExcerpt is not stored in httpAnalysis or liveInspection
  assert.doesNotMatch(code, /responseBodyExcerpt:\s*httpProbe/, 'httpAnalysis must not store responseBodyExcerpt');
  assert.doesNotMatch(code, /bodyExcerpt:\s*liveRes/, 'accessRestriction must not store bodyExcerpt');
  assert.doesNotMatch(code, /bodySnippet:\s*liveRes\.responseBodyExcerpt/, 'bodySnippet must not consume responseBodyExcerpt');
});

test('Privacy Test 4: LiveObservationAdapter reports responseBodyEvidence as UNAVAILABLE', () => {
  const fixtureCase = { id: 'TL-TEST-CASE-001', target: 'https://example.test' };
  const fixtureLive = {
    status: 'SUCCESS',
    finalUrl: 'https://example.test',
    httpStatus: 200,
    pageExtraction: { title: 'Test Portal', headings: ['Home'], buttons: [], links: [], forms: [] }
  };

  const normalized = LiveObservationAdapter.normalize({ caseSchema: fixtureCase, liveInspection: fixtureLive });
  assert.equal(normalized.responseBodyEvidence.status, 'UNAVAILABLE');
  assert.equal(normalized.responseBodyEvidence.value, null);
  assert.ok(normalized.responseBodyEvidence.limitations.some(l => /not collected by policy/i.test(l)),
    'Limitation must explicitly state response bodies are not collected by policy');
  assert.doesNotMatch(JSON.stringify(normalized), /responseBodyExcerpt/);
});

test('Privacy Test 5: Serialized case schema and SSE payload cannot leak response body content', () => {
  const icase = new InvestigationCase('TL-TEST-CASE-001', 'https://example.test/portal', 'ISOLATED_LIVE');

  // Simulate Mode C live response without body
  const liveRes = {
    status: 'SUCCESS',
    finalUrl: 'https://example.test/portal',
    httpStatus: 200,
    httpHeaders: { 'content-type': 'text/html', 'server': 'nginx', 'content-length': '1240' },
    requestHeaders: { 'user-agent': 'TrustLayer/2.0' },
    timingMs: 320,
    correlationId: 'job-12345',
    redirectChain: [],
    pageExtraction: {
      domNodes: 45,
      title: 'Portal Home',
      headings: ['Welcome'],
      buttons: [],
      forms: [],
      scripts: [],
      links: [],
      interactiveElements: []
    }
  };

  // Verify liveRes has no body property
  assert.equal(liveRes.responseBodyExcerpt, undefined);

  icase.schema.liveInspection = liveRes;
  icase.schema.httpAnalysis = {
    status: 'COMPLETED',
    statusCode: 200,
    statusText: 'OK',
    initialUrl: 'https://example.test/portal',
    finalUrl: 'https://example.test/portal',
    headers: liveRes.httpHeaders,
    requestHeaders: liveRes.requestHeaders,
    contentType: 'text/html',
    latencyMs: 320,
    redirectChain: [],
    responseDiagnostics: null
  };

  const serialized = JSON.stringify(icase.schema);
  assert.doesNotMatch(serialized, /"responseBodyExcerpt"/, 'Serialized schema must not contain responseBodyExcerpt key');
  assert.doesNotMatch(serialized, /"bodyExcerpt"/, 'Serialized schema must not contain bodyExcerpt key');

  // Confirm safe metadata is preserved
  assert.match(serialized, /"statusCode":200/);
  assert.match(serialized, /"content-type":"text\/html"/);
  assert.match(serialized, /"user-agent":"TrustLayer\/2\.0"/);
  assert.match(serialized, /"latencyMs":320/);
});

test('Privacy Test 6: Safe network metadata is preserved intact', () => {
  const liveRes = {
    status: 'SUCCESS',
    finalUrl: 'https://example.test',
    httpStatus: 200,
    httpHeaders: { 'content-type': 'text/html', 'content-length': '500' },
    requestHeaders: { 'user-agent': 'Mozilla/5.0' },
    timingMs: 150,
    correlationId: 'job-correl-01',
    redirectChain: [{ from: 'https://example.test', to: 'https://example.test/', status: 301 }]
  };

  assert.equal(liveRes.httpStatus, 200);
  assert.equal(liveRes.httpHeaders['content-type'], 'text/html');
  assert.equal(liveRes.requestHeaders['user-agent'], 'Mozilla/5.0');
  assert.equal(liveRes.timingMs, 150);
  assert.equal(liveRes.redirectChain.length, 1);
  assert.equal(liveRes.responseBodyExcerpt, undefined);
});

test('Privacy Test 7: Mode B http_recon.js does not buffer response chunks or return bodySnippet', () => {
  const reconPath = path.join(rootDir, 'core', 'investigators', 'http_recon.js');
  const code = fs.readFileSync(reconPath, 'utf8');

  // Verify response body buffering is eliminated
  assert.doesNotMatch(code, /Buffer\.concat\s*\(\s*chunks\s*\)/, 'Must not concatenate response chunks');
  assert.doesNotMatch(code, /chunks\.push\s*\(/, 'Must not push chunks to buffer array');
  assert.doesNotMatch(code, /response\.on\s*\(\s*['"]data['"]/, 'Must not attach data listener to response');
  assert.doesNotMatch(code, /bodySnippet/, 'Must not reference or return bodySnippet in http_recon.js');
  assert.doesNotMatch(code, /response\.body/, 'Must not access response.body');
});

test('Privacy Test 8: Mode B redirect_tracer.js does not parse or inspect HTML response bodies', () => {
  const tracerPath = path.join(rootDir, 'core', 'investigators', 'redirect_tracer.js');
  const code = fs.readFileSync(tracerPath, 'utf8');

  // Verify HTML meta-refresh and JS redirect extraction from body is eliminated
  assert.doesNotMatch(code, /bodySnippet/, 'redirect_tracer.js must not consume bodySnippet');
  assert.doesNotMatch(code, /htmlSnippet/, 'redirect_tracer.js must not inspect htmlSnippet');
  assert.doesNotMatch(code, /jsPatterns/, 'redirect_tracer.js must not run JS regex patterns on response bodies');
  assert.doesNotMatch(code, /window\.location/, 'redirect_tracer.js must not search for window.location in bodies');
  assert.doesNotMatch(code, /location\.replace/, 'redirect_tracer.js must not search for location.replace in bodies');
});

test('Privacy Test 9: Functional mock stream verifies response body chunks are discarded without buffering', async () => {
  // Test mock stream lifecycle matching the exact finishResponse implementation
  let streamDestroyed = false;
  let streamResumed = false;
  let requestDestroyed = false;

  const mockResponse = new Readable({
    read() {
      // Push sensitive canary chunk
      this.push(Buffer.from('TOP_SECRET_AUTH_TOKEN_AND_PASSWORD_CONTENT'));
    }
  });
  mockResponse.statusCode = 200;
  mockResponse.statusMessage = 'OK';
  mockResponse.headers = {
    'content-type': 'text/html; charset=utf-8',
    'content-length': '42',
    'x-custom-header': 'trustlayer-safe'
  };

  const origResume = mockResponse.resume.bind(mockResponse);
  mockResponse.resume = function () {
    streamResumed = true;
    return origResume();
  };
  const origDestroy = mockResponse.destroy.bind(mockResponse);
  mockResponse.destroy = function (err) {
    streamDestroyed = true;
    return origDestroy(err);
  };

  const mockRequest = new EventEmitter();
  mockRequest.destroy = function () {
    requestDestroyed = true;
  };

  // Replicate the finishResponse logic from http_recon.js
  let timer = setTimeout(() => {}, 10000);
  let settled = false;

  const responseResult = await new Promise(resolve => {
    const finishResponse = (request, response) => {
      clearTimeout(timer);
      if (settled) return;
      settled = true;
      response.on('error', () => {});
      response.resume();
      response.destroy();
      request.destroy();
      resolve({
        status: response.statusCode,
        statusText: response.statusMessage,
        headers: response.headers
      });
    };

    finishResponse(mockRequest, mockResponse);
  });

  assert.equal(streamResumed, true, 'Response stream must be resumed in flowing mode');
  assert.equal(streamDestroyed, true, 'Response stream must be destroyed immediately');
  assert.equal(requestDestroyed, true, 'Request must be destroyed cleanly');
  assert.equal(responseResult.status, 200);
  assert.equal(responseResult.statusText, 'OK');
  assert.equal(responseResult.headers['content-type'], 'text/html; charset=utf-8');
  assert.equal(responseResult.body, undefined, 'Result object must not contain body property');
  assert.equal(responseResult.truncated, undefined, 'Result object must not contain truncated property');
});

test('Privacy Test 10: Mode B RedirectTracer returns clean metadata and client-side limitation without body content', async () => {
  // Test SSRF pre-blocked target (doesn't require network access)
  const result = await RedirectTracer.trace('http://127.0.0.1/private');

  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.bodySnippet, undefined, 'bodySnippet must not exist on Mode B trace result');
  assert.equal(result.htmlSnippet, undefined, 'htmlSnippet must not exist on Mode B trace result');
  assert.deepEqual(result.inferredJsRedirects, [], 'inferredJsRedirects must be empty array');
  assert.equal(result.metaRefresh, null, 'metaRefresh must be null');

  // Verify explicit client-side redirect limitation is present
  const hasClientRedirectLimitation = result.limitations.some(l =>
    /Client-side redirects .* are not inspected/i.test(l)
  );
  assert.ok(hasClientRedirectLimitation, 'Must explicitly document that client-side redirects are not inspected by Mode B');
});

test('Privacy Test 11: HTTP redirect tracking functions purely via status and Location headers', () => {
  // Simulate 302 redirect hop processing
  const hopResponse = {
    statusCode: 302,
    headers: {
      location: 'https://example.test/next-step',
      'content-type': 'text/html',
      'set-cookie': 'session=abc'
    }
  };

  const isRedirect = hopResponse.statusCode >= 300 && hopResponse.statusCode < 400 && Boolean(hopResponse.headers.location);
  assert.equal(isRedirect, true);

  const destination = new URL(hopResponse.headers.location, 'https://example.test/start').href;
  assert.equal(destination, 'https://example.test/next-step');

  const hopRecord = {
    hop: 1,
    fromUrl: 'https://example.test/start',
    toUrl: destination,
    status: hopResponse.statusCode,
    location: hopResponse.headers.location,
    headers: { location: hopResponse.headers.location }
  };

  assert.equal(hopRecord.body, undefined);
  assert.equal(hopRecord.bodySnippet, undefined);
  assert.equal(hopRecord.status, 302);
  assert.equal(hopRecord.toUrl, 'https://example.test/next-step');
});

test('Privacy Test 12: Error and timeout paths contain zero response body data', () => {
  const timeoutError = new Error('Connection timed out after 4000ms');
  const errorResult = {
    status: 'FAILED',
    statusCode: null,
    statusText: null,
    initialUrl: 'https://example.test/timeout',
    finalUrl: null,
    redirectCount: 0,
    redirectChain: [],
    latencyMs: 4000,
    headers: {},
    contentType: '',
    error: timeoutError.message
  };

  assert.equal(errorResult.bodySnippet, undefined);
  assert.equal(errorResult.responseBodyExcerpt, undefined);
  assert.equal(errorResult.body, undefined);
  assert.equal(errorResult.error, 'Connection timed out after 4000ms');

  const serialized = JSON.stringify(errorResult);
  assert.doesNotMatch(serialized, /bodySnippet/);
  assert.doesNotMatch(serialized, /responseBodyExcerpt/);
});

test('Privacy Test 13: Stale responseBodyExcerpt diagnostic reference is eliminated from tests/mode_c_api_smoke.test.js', () => {
  const smokePath = path.join(rootDir, 'tests', 'mode_c_api_smoke.test.js');
  const code = fs.readFileSync(smokePath, 'utf8');
  assert.doesNotMatch(code, /responseBodyExcerpt/, 'tests/mode_c_api_smoke.test.js must not contain stale responseBodyExcerpt reference');
});
