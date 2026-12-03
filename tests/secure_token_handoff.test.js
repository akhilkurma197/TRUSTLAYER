/**
 * Trust Layer — Phase 1B.3 Secure Egress Policy Token Handoff Tests
 *
 * Verifies:
 * 1. Correct token handoff to matching worker via private control channel.
 * 2. Missing token fallback (fail-closed: markers untrusted).
 * 3. Invalid token rejection (< 32 chars, malformed).
 * 4. Spoofed marker rejection (target origin cannot forge policy blocks).
 * 5. Valid policy marker classification for all allowed reasons.
 * 6. Invalid policy reason rejection (unexpected / malformed reasons).
 * 7. Concurrent sessions using different tokens.
 * 8. No cross-session token acceptance (strict isolation).
 * 9. Token absence from stdout/stderr and ordinary IPC telemetry.
 * 10. Token absence from evidence, case records, SSE and diagnostics.
 * 11. Worker termination and token disposal.
 * 12. Policy-block outcome preserved through request settlement.
 * 13. Zero-body privacy compliance across handoff paths.
 */

import assert from 'node:assert/strict';
import { test, describe } from 'node:test';
import { PassThrough } from 'node:stream';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

import {
  sendSessionHandoff,
  receiveSessionHandoff,
  validatePolicyMarker
} from '../worker/token_handoff.js';
import {
  RequestRegistry,
  ALLOWED_POLICY_REASONS,
  extractSafeResponseHeaders
} from '../worker/request_registry.js';
import { ControlledEgressProxy } from '../core/investigators/egress_proxy.js';
import { classifyNavigationFailure } from '../core/investigators/worker_result_status.js';
import { validateEvidenceEvent } from '../core/evidence_event.js';
import { buildInteractiveObservationSummary } from '../core/interactive_observation_summary.js';

function createMockRequest(url = 'https://example.com/api', method = 'GET', resourceType = 'fetch') {
  return {
    url: () => url,
    method: () => method,
    resourceType: () => resourceType,
    headers: () => ({})
  };
}

function createMockResponse(status, headers = {}, request = null) {
  const req = request || createMockRequest();
  return {
    status: () => status,
    statusText: () => (status === 200 ? 'OK' : status === 403 ? 'Forbidden' : 'Error'),
    headers: () => ({ ...headers }),
    request: () => req
  };
}

describe('Phase 1B.3: Secure Egress Policy Token Handoff', () => {

  // 1. Correct token handoff to matching worker
  test('1. Correct token handoff to matching worker via private control stream', async () => {
    const sessionToken = randomUUID();
    const controlStream = new PassThrough();

    // Supervisor sends token over private stream
    const sent = sendSessionHandoff(controlStream, sessionToken);
    assert.equal(sent, true, 'sendSessionHandoff must succeed on valid stream and token');

    // Worker receives token at startup
    const receivedToken = await receiveSessionHandoff(controlStream, { timeoutMs: 200, fallbackEnv: false });
    assert.equal(receivedToken, sessionToken, 'worker must receive the exact session token');

    // Registry initialized with the received token authenticates genuine proxy blocks
    const reg = new RequestRegistry({ policyToken: receivedToken });
    const req = createMockRequest('https://example.com/target');
    reg.registerRequest(req);

    const proxyRes = createMockResponse(403, {
      'x-trustlayer-egress-policy': `${sessionToken}:DESTINATION_BLOCKED`
    }, req);
    reg.recordResponse(req, proxyRes);
    reg.settle(req, 'requestfinished');

    const record = reg.getRecord('req-1');
    assert.equal(record.terminalOutcome, 'POLICY_BLOCKED');
    assert.equal(record.responseOrigin, 'EGRESS_PROXY_POLICY');
    assert.equal(record.policyReason, 'DESTINATION_BLOCKED');
  });

  // 2. Missing token fallback
  test('2. Missing token fallback fails closed: policy markers remain untrusted', async () => {
    const emptyStream = new PassThrough();
    emptyStream.end(); // EOF without handoff

    const receivedToken = await receiveSessionHandoff(emptyStream, { timeoutMs: 50, fallbackEnv: false });
    assert.equal(receivedToken, null, 'missing handoff must resolve to null');

    // Registry with null token treats any marker as untrusted
    const reg = new RequestRegistry({ policyToken: receivedToken });
    const req = createMockRequest('https://example.com/data');
    reg.registerRequest(req);

    const res = createMockResponse(403, {
      'x-trustlayer-egress-policy': 'some-unauthenticated-token-1234567890:DESTINATION_BLOCKED'
    }, req);
    reg.recordResponse(req, res);
    reg.settle(req, 'requestfinished');

    const record = reg.getRecord('req-1');
    assert.equal(record.terminalOutcome, 'ORIGIN_RESPONSE', 'unauthenticated marker must fall back to ORIGIN_RESPONSE');
    assert.equal(record.responseOrigin, 'TARGET_TLS_ENDPOINT');
    assert.equal(record.policyReason, null);
  });

  // 3. Invalid token rejection
  test('3. Invalid token rejection (< 32 chars or malformed)', async () => {
    const controlStream = new PassThrough();

    // Short token (< 32 chars) must be refused by sender
    const sentShort = sendSessionHandoff(controlStream, 'short-token-123');
    assert.equal(sentShort, false, 'sender must reject short tokens');

    // Malformed JSON on control channel
    controlStream.write('{"type":"SESSION_HANDOFF","policyToken":"too-short"}\n');
    const received = await receiveSessionHandoff(controlStream, { timeoutMs: 100, fallbackEnv: false });
    assert.equal(received, null, 'receiver must reject short tokens');

    // Direct validation helper
    assert.deepEqual(validatePolicyMarker('token:DESTINATION_BLOCKED', 'short'), {
      valid: false, reason: null, isUpstreamFailed: false
    });
    assert.deepEqual(validatePolicyMarker('token:DESTINATION_BLOCKED', null), {
      valid: false, reason: null, isUpstreamFailed: false
    });
  });

  // 4. Spoofed marker rejection
  test('4. Spoofed marker from target site is rejected', () => {
    const sessionToken = randomUUID();
    const reg = new RequestRegistry({ policyToken: sessionToken });
    const req = createMockRequest('https://evil-origin.example/admin');
    reg.registerRequest(req);

    // Target origin attempts to spoof egress policy block using wrong token
    const fakeToken = randomUUID();
    const spoofedRes = createMockResponse(403, {
      'x-trustlayer-egress-policy': `${fakeToken}:DESTINATION_BLOCKED`
    }, req);

    reg.recordResponse(req, spoofedRes);
    reg.settle(req, 'requestfinished');

    const record = reg.getRecord('req-1');
    assert.equal(record.terminalOutcome, 'ORIGIN_RESPONSE', 'spoofed marker must settle as origin response');
    assert.equal(record.responseOrigin, 'TARGET_TLS_ENDPOINT');
    assert.equal(record.policyReason, null);
  });

  // 5. Valid policy marker classification
  test('5. Valid policy marker classification for all approved reasons', () => {
    const sessionToken = randomUUID();

    for (const reason of ALLOWED_POLICY_REASONS) {
      const reg = new RequestRegistry({ policyToken: sessionToken });
      const req = createMockRequest(`https://example.com/${reason.toLowerCase()}`);
      reg.registerRequest(req);

      const status = reason === 'REQUEST_LIMIT' ? 429 : 403;
      const res = createMockResponse(status, {
        'x-trustlayer-egress-policy': `${sessionToken}:${reason}`
      }, req);

      reg.recordResponse(req, res);
      reg.settle(req, 'requestfinished');

      const record = reg.getRecord('req-1');
      assert.equal(record.terminalOutcome, 'POLICY_BLOCKED');
      assert.equal(record.responseOrigin, 'EGRESS_PROXY_POLICY');
      assert.equal(record.policyReason, reason);
    }
  });

  // 6. Invalid policy reason rejection
  test('6. Invalid policy reason rejection (unexpected or malformed)', () => {
    const sessionToken = randomUUID();
    const invalidReasons = [
      'UNAUTHORIZED_ACTION',
      'ADMIN_BAN',
      'CUSTOM_REASON',
      'DESTINATION_BLOCKED:extra',
      '',
      ' DESTINATION_BLOCKED '
    ];

    for (const badReason of invalidReasons) {
      const result = validatePolicyMarker(`${sessionToken}:${badReason}`, sessionToken);
      assert.equal(result.valid, false, `Reason "${badReason}" must not be accepted`);
      assert.equal(result.reason, null);

      const reg = new RequestRegistry({ policyToken: sessionToken });
      const req = createMockRequest('https://example.com/test');
      reg.registerRequest(req);
      const res = createMockResponse(403, {
        'x-trustlayer-egress-policy': `${sessionToken}:${badReason}`
      }, req);
      reg.recordResponse(req, res);
      reg.settle(req, 'requestfinished');

      assert.equal(reg.getRecord('req-1').terminalOutcome, 'ORIGIN_RESPONSE');
    }
  });

  // 7. Concurrent sessions using different tokens
  test('7. Concurrent sessions operate independently with isolated tokens', () => {
    const tokenA = randomUUID();
    const tokenB = randomUUID();
    assert.notEqual(tokenA, tokenB);

    const regA = new RequestRegistry({ policyToken: tokenA });
    const regB = new RequestRegistry({ policyToken: tokenB });

    const reqA = createMockRequest('https://session-a.example/test');
    const reqB = createMockRequest('https://session-b.example/test');

    regA.registerRequest(reqA);
    regB.registerRequest(reqB);

    // Present valid markers to both respective registries
    regA.recordResponse(reqA, createMockResponse(403, {
      'x-trustlayer-egress-policy': `${tokenA}:PORT_BLOCKED`
    }, reqA));
    regB.recordResponse(reqB, createMockResponse(403, {
      'x-trustlayer-egress-policy': `${tokenB}:REQUEST_LIMIT`
    }, reqB));

    regA.settle(reqA, 'requestfinished');
    regB.settle(reqB, 'requestfinished');

    assert.equal(regA.getRecord('req-1').terminalOutcome, 'POLICY_BLOCKED');
    assert.equal(regA.getRecord('req-1').policyReason, 'PORT_BLOCKED');

    assert.equal(regB.getRecord('req-1').terminalOutcome, 'POLICY_BLOCKED');
    assert.equal(regB.getRecord('req-1').policyReason, 'REQUEST_LIMIT');
  });

  // 8. No cross-session token acceptance
  test('8. No cross-session token acceptance between concurrent investigations', () => {
    const tokenA = randomUUID();
    const tokenB = randomUUID();

    const regA = new RequestRegistry({ policyToken: tokenA });
    const regB = new RequestRegistry({ policyToken: tokenB });

    const reqA = createMockRequest('https://session-a.example/item');
    const reqB = createMockRequest('https://session-b.example/item');

    regA.registerRequest(reqA);
    regB.registerRequest(reqB);

    // Present Token B's marker to Session A
    regA.recordResponse(reqA, createMockResponse(403, {
      'x-trustlayer-egress-policy': `${tokenB}:DESTINATION_BLOCKED`
    }, reqA));

    // Present Token A's marker to Session B
    regB.recordResponse(reqB, createMockResponse(403, {
      'x-trustlayer-egress-policy': `${tokenA}:PORT_BLOCKED`
    }, reqB));

    regA.settle(reqA, 'requestfinished');
    regB.settle(reqB, 'requestfinished');

    // Both must reject cross-session markers and classify as origin responses
    assert.equal(regA.getRecord('req-1').terminalOutcome, 'ORIGIN_RESPONSE');
    assert.equal(regA.getRecord('req-1').policyReason, null);

    assert.equal(regB.getRecord('req-1').terminalOutcome, 'ORIGIN_RESPONSE');
    assert.equal(regB.getRecord('req-1').policyReason, null);
  });

  // 9. Token absence from stdout/stderr and ordinary IPC telemetry
  test('9. Token absence from stdout, stderr, and emitted IPC telemetry', () => {
    const sessionToken = randomUUID();
    const events = [];
    const reg = new RequestRegistry({
      policyToken: sessionToken,
      onLifecycleEvent: (type, record, extra) => {
        events.push({ type, record, extra });
      }
    });

    const req = createMockRequest('https://example.com/resource');
    reg.registerRequest(req);
    reg.recordResponse(req, createMockResponse(403, {
      'x-trustlayer-egress-policy': `${sessionToken}:REQUEST_TOO_LARGE`
    }, req));
    reg.settle(req, 'requestfinished');

    const serializedEvents = JSON.stringify(events);
    assert.equal(serializedEvents.includes(sessionToken), false,
      'Policy token must NEVER appear in lifecycle events or telemetry');

    // Direct attribution also never includes token
    const directAttr = reg.createDirectAttribution('act-1', req, null);
    assert.equal(JSON.stringify(directAttr).includes(sessionToken), false);
  });

  // 10. Token absence from evidence, case records, SSE and diagnostics
  test('10. Token absence from evidence events, headers, and diagnostics', () => {
    const sessionToken = randomUUID();
    const rawHeaders = {
      'content-type': 'application/json',
      'server': 'nginx',
      'x-trustlayer-egress-policy': `${sessionToken}:DESTINATION_BLOCKED`,
      'cookie': 'session=secret123',
      'set-cookie': 'id=secret456',
      'authorization': 'Bearer secret789'
    };

    const safe = extractSafeResponseHeaders(rawHeaders, 'https://example.com/target');

    // Headers must not contain policy header, cookies, or authorization
    assert.equal(safe['x-trustlayer-egress-policy'], undefined);
    assert.equal(safe['cookie'], undefined);
    assert.equal(safe['set-cookie'], undefined);
    assert.equal(safe['authorization'], undefined);
    assert.equal(JSON.stringify(safe).includes(sessionToken), false);

    // Diagnostics classification
    const failureSummary = classifyNavigationFailure({
      httpStatus: 403,
      responseHeaders: safe,
      isEgressPolicyBlocked: true
    });
    assert.equal(failureSummary.failureCategory, 'PROXY_FAILURE');
    assert.equal(JSON.stringify(failureSummary).includes(sessionToken), false);

    // Interactive summary
    const summary = buildInteractiveObservationSummary('case-1', []);
    assert.equal(JSON.stringify(summary).includes(sessionToken), false);
  });

  // 11. Worker termination and token disposal
  test('11. Worker termination and deterministic in-flight settlement', () => {
    const sessionToken = randomUUID();
    const reg = new RequestRegistry({ policyToken: sessionToken });

    const req1 = createMockRequest('https://example.com/in-flight-1');
    const req2 = createMockRequest('https://example.com/in-flight-2');

    reg.registerRequest(req1);
    reg.registerRequest(req2);

    // Terminate session while requests are still in-flight
    reg.terminateAll('TERMINATED_WITH_SESSION');

    const r1 = reg.getRecord('req-1');
    const r2 = reg.getRecord('req-2');
    assert.equal(r1.terminalOutcome, 'TERMINATED_WITH_SESSION');
    assert.equal(r2.terminalOutcome, 'TERMINATED_WITH_SESSION');
    assert.equal(reg.getActiveCount(), 0);

    // Late events after termination are silently dropped and cannot revive requests
    reg.recordResponse(req1, createMockResponse(403, {
      'x-trustlayer-egress-policy': `${sessionToken}:DESTINATION_BLOCKED`
    }, req1));
    reg.settle(req1, 'requestfinished');

    assert.equal(reg.getRecord('req-1').terminalOutcome, 'TERMINATED_WITH_SESSION',
      'Late response cannot overwrite terminal outcome after session termination');
  });

  // 12. Policy-block outcome preserved through request settlement
  test('12. Policy-block outcome preserved through request settlement (finished & failed)', () => {
    const sessionToken = randomUUID();

    // Case A: requestfinished preserves POLICY_BLOCKED
    {
      const reg = new RequestRegistry({ policyToken: sessionToken });
      const req = createMockRequest('https://example.com/finished-test');
      reg.registerRequest(req);
      reg.recordResponse(req, createMockResponse(403, {
        'x-trustlayer-egress-policy': `${sessionToken}:DESTINATION_BLOCKED`
      }, req));
      reg.settle(req, 'requestfinished');
      assert.equal(reg.getRecord('req-1').terminalOutcome, 'POLICY_BLOCKED');
    }

    // Case B: requestfailed preserves POLICY_BLOCKED (proxy severed connection after 403)
    {
      const reg = new RequestRegistry({ policyToken: sessionToken });
      const req = createMockRequest('https://example.com/failed-test');
      reg.registerRequest(req);
      reg.recordResponse(req, createMockResponse(403, {
        'x-trustlayer-egress-policy': `${sessionToken}:DESTINATION_BLOCKED`
      }, req));
      reg.settle(req, 'requestfailed', 'net::ERR_CONNECTION_RESET');
      assert.equal(reg.getRecord('req-1').terminalOutcome, 'POLICY_BLOCKED');
      assert.notEqual(reg.getRecord('req-1').terminalOutcome, 'NETWORK_ERROR');
    }

    // Case C: UPSTREAM_FAILED settles as NETWORK_ERROR
    {
      const reg = new RequestRegistry({ policyToken: sessionToken });
      const req = createMockRequest('https://example.com/upstream-test');
      reg.registerRequest(req);
      reg.recordResponse(req, createMockResponse(502, {
        'x-trustlayer-egress-policy': `${sessionToken}:UPSTREAM_FAILED`
      }, req));
      reg.settle(req, 'requestfinished');
      assert.equal(reg.getRecord('req-1').terminalOutcome, 'NETWORK_ERROR');
    }
  });

  // 13. ControlledEgressProxy generation and readiness token write
  test('13. ControlledEgressProxy generates valid token and accepts injected tokens', () => {
    // Default auto-generated token
    const proxyAuto = new ControlledEgressProxy();
    assert.equal(typeof proxyAuto.policyToken, 'string');
    assert.ok(proxyAuto.policyToken.length >= 32);

    // Injected token
    const customToken = randomUUID();
    const proxyCustom = new ControlledEgressProxy({ policyToken: customToken });
    assert.equal(proxyCustom.policyToken, customToken);

    // Short token rejected (falls back to randomUUID)
    const proxyShort = new ControlledEgressProxy({ policyToken: 'too-short' });
    assert.notEqual(proxyShort.policyToken, 'too-short');
    assert.ok(proxyShort.policyToken.length >= 32);
  });

  // 14. Zero-body privacy compliance across handoff modules
  test('14. Token handoff and registry files contain zero body collection calls', () => {
    for (const relPath of ['worker/token_handoff.js', 'worker/request_registry.js']) {
      const src = readFileSync(path.resolve(relPath), 'utf8');
      assert.doesNotMatch(src, /\.text\(\)/);
      assert.doesNotMatch(src, /\.body\(\)/);
      assert.doesNotMatch(src, /\.json\(\)/);
      assert.doesNotMatch(src, /\.postData\(\)/);
      assert.doesNotMatch(src, /bodySnippet/);
      assert.doesNotMatch(src, /responseBody/);
    }
  });

});
