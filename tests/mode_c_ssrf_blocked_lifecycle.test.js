import assert from 'node:assert/strict';
import test from 'node:test';
import { InvestigationEngine, INSPECTION_MODE } from '../core/investigation_engine.js';
import { DNSReconInvestigator } from '../core/investigators/dns_recon.js';

test('SSRF block before worker creation finalizes interactive and screenshot states', async () => {
  const icase = InvestigationEngine.createCase('http://localhost/', 'URL', INSPECTION_MODE.ISOLATED_LIVE);
  icase.schema.interactiveSession = {
    enabled: true, status: 'STARTING', startedAt: Date.now(), events: [], actionCount: 0, screenshotCount: 0
  };
  icase.schema.screenshotCapture = {
    status: 'STARTING', captureDelayMs: 0, countdownStartedAt: null, countdownEndsAt: null, capturedAt: null
  };
  let blockedStageSchema = null;
  icase.on('stage', event => {
    if (event?.data?.stage === 'INTERACTIVE_SESSION_BLOCKED') blockedStageSchema = event.data.schema;
  });

  const originalResolve = DNSReconInvestigator.resolve;
  DNSReconInvestigator.resolve = async () => ({ status: 'FAILED', ipAddresses: [], dnsRecords: [], error: 'Not required for this blocked target.' });
  try {
    await InvestigationEngine.investigate(icase);
  } finally {
    DNSReconInvestigator.resolve = originalResolve;
  }

  const blockedReason = 'Hostname "localhost" is blocked (loopback)';
  assert.equal(icase.schema.liveInspection?.status, 'BLOCKED');
  assert.equal(icase.schema.status, 'BLOCKED');
  assert.equal(icase.schema.lifecycleState, 'blocked');
  assert.equal(icase.schema.interactiveSession.status, 'BLOCKED');
  assert.equal(icase.schema.interactiveSession.collectionStatus, 'blocked');
  assert.equal(icase.schema.interactiveSession.endedReason, 'POLICY_BLOCKED');
  assert.equal(icase.schema.interactiveSession.failureReason, blockedReason);
  assert.equal(icase.schema.screenshotCapture.status, 'BLOCKED');
  assert.equal(icase.schema.screenshotCapture.failureReason, blockedReason);
  assert.equal(icase.schema.screenshotStatus, 'NOT_CAPTURED');
  assert.ok(icase.schema.errors.includes(blockedReason));
  assert.match(icase.schema.httpAnalysis.error, /SSRF Guard blocked target: Hostname "localhost" is blocked/);
  assert.equal(icase.schema.initialScreenshotUrl, null);
  assert.equal(blockedStageSchema.status, 'BLOCKED');
  assert.equal(blockedStageSchema.interactiveSession.status, 'BLOCKED');
  assert.equal(blockedStageSchema.screenshotCapture.status, 'BLOCKED');
});
