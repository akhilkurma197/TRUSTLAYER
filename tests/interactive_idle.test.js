// An unused interactive session is closed; a watched, used or investigated one is not.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { createApp } from '../backend/server.js';
import { DEFAULT_INTERACTIVE_SESSION_MS, INTERACTIVE_IDLE_MS, isIdleSession } from '../core/interactive_action.js';

test('idle means running, unwatched past the limit, and not being investigated', () => {
  const now = 1_000_000_000, old = now - INTERACTIVE_IDLE_MS - 1;
  assert.equal(isIdleSession({ status: 'RUNNING', lastHeartbeatAt: old }, now), true);
  assert.equal(isIdleSession({ status: 'RUNNING', lastHeartbeatAt: now - 1000 }, now), false);
  assert.equal(isIdleSession({ status: 'RUNNING', lastHeartbeatAt: old, investigating: true }, now), false);
  assert.equal(isIdleSession({ status: 'STARTING', lastHeartbeatAt: old }, now), false);
});

test('the server states the real limits and closes an idle session with that reason', async () => {
  const apiToken = randomBytes(32).toString('base64url'), cases = new Map();
  const server = createApp({ apiToken, cases, investigateCase: async () => {}, interactiveIdleMs: 150, idleSweepMs: 50 }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  try {
    const created = await (await fetch(`http://127.0.0.1:${server.address().port}/api/cases`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiToken}` },
      body: JSON.stringify({ target: 'https://shop.example/', inspectionMode: 'ISOLATED_LIVE', consentConfirmed: true, interactive: true }) })).json();
    const icase = cases.get(created.caseId);
    assert.equal(icase.schema.interactiveSession.maxDurationMs, DEFAULT_INTERACTIVE_SESSION_MS);
    assert.equal(icase.schema.interactiveSession.idleTimeoutMs, 150);
    await new Promise(r => setTimeout(r, 300));
    assert.equal(icase.schema.interactiveSession.status, 'STARTING', 'a session still starting is not idle');
    icase.schema.interactiveSession.status = 'RUNNING';
    await new Promise(r => setTimeout(r, 400));
    assert.deepEqual([icase.schema.interactiveSession.status, icase.schema.interactiveSession.endedReason], ['CANCELLED', 'IDLE_TIMEOUT']);
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});
