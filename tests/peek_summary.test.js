import assert from 'node:assert/strict';
import { test } from 'node:test';
import { peekSummary, panelStatus } from '../core/investigator/panel_status.js';

const caseOf = (over = {}) => ({ id: 'TL-1', target: 'https://site.example/', _followOnCaseIds: [], schema: { inspectionMode: 'URL_ONLY', completedAt: 1, status: 'COMPLETED', ...over } });

test('no isolated inspection means no Peek result', () => {
  assert.equal(peekSummary([caseOf()]), null);
});

test('a finished Peek reports screenshot, HTTP health and content findings as counts, never page content', () => {
  const c = caseOf({ inspectionMode: 'ISOLATED_LIVE', screenshotArtifactUrl: '/api/cases/TL-1/screenshot', screenshotStatus: 'CAPTURED', renderStatus: 'RENDERED',
    liveInspection: { finalUrl: 'https://site.example/home', httpStatus: 200, networkEvents: [{ url: 'https://site.example/a.js' }, { url: 'https://cdn.example/x.js' }, { url: 'https://cdn.example/y.js' }, { url: 'https://ads.example/p' }], blockedRequests: [{ method: 'POST' }] },
    pageContentAssessment: { riskLevel: 'MODERATE', outcome: 'SUSPICIOUS', signals: [{ code: 'FAKE_WARNING', description: 'Claims the device is infected.' }] }, assessment: { headline: 'Suspicious indicators observed' } });
  const p = peekSummary([c]);
  assert.equal(p.state, 'COMPLETED');
  assert.equal(p.screenshot.available, true);
  assert.deepEqual({ ...p.http }, { statusCode: 200, renderStatus: 'RENDERED', failureCategory: null, requests: 4, blocked: 1, externalHosts: 2 });
  assert.equal(p.content.signals[0].code, 'FAKE_WARNING');
  assert.equal(p.reconstruction.state, 'NOT_RUN');
  assert.match(p.reconstruction.note, /AI investigation, which you start in the Console/);
  assert.equal(JSON.stringify(p).includes('a.js'), false, 'no request address is carried, only counts');
});

test('an unfinished or failed inspection says so and offers no content verdict', () => {
  const running = peekSummary([caseOf({ inspectionMode: 'ISOLATED_LIVE', completedAt: null, status: 'NORMALIZING' })]);
  assert.equal(running.state, 'RUNNING'); assert.equal(running.content, null);
  const failed = peekSummary([caseOf({ inspectionMode: 'ISOLATED_LIVE', status: 'FAILED', liveInspection: { error: 'Container runtime unavailable.' }, pageContentAssessment: { riskLevel: 'LOW', signals: [] } })]);
  assert.equal(failed.state, 'FAILED'); assert.equal(failed.content, null);
});

test('the panel status carries the Peek block and the latest isolated case in the chain wins', () => {
  const origin = caseOf({ inspectionMode: 'URL_ONLY' }); origin._followOnCaseIds = ['TL-2'];
  const next = { ...caseOf({ inspectionMode: 'ISOLATED_LIVE', screenshotStatus: 'CAPTURED' }), id: 'TL-2' };
  const cases = new Map([['TL-1', origin], ['TL-2', next]]);
  const status = panelStatus(origin, cases);
  assert.equal(status.peek.caseId, 'TL-2');
});
