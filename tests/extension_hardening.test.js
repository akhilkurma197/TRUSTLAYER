import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { createApp } from '../backend/server.js';
import { QRGuardian } from '../extension/core/qr_guardian.js';

function loadExtensionWorker({ fetchImpl, sessionInitial = {}, localInitial = {} } = {}) {
  const sessionStore = { ...sessionInitial };
  const localStore = {
    enabled: true,
    consoleUrl: 'http://127.0.0.1:3000',
    extensionToken: 'test-token',
    tokenExpiresAt: Date.now() + 60_000,
    ...localInitial
  };
  const badgeUpdates = [];
  const createdTabs = [];
  const listeners = { onCommitted: null, onHistoryStateUpdated: null, onRemoved: null, onMessage: null };

  const chromeMock = {
    runtime: {
      id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      getURL: p => `chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/${p}`,
      onMessage: { addListener: fn => { listeners.onMessage = fn; } }
    },
    storage: {
      local: {
        get: async defaults => ({ ...defaults, ...localStore }),
        set: async patch => { Object.assign(localStore, patch); }
      },
      session: {
        get: async defaults => ({ ...defaults, ...sessionStore }),
        set: async patch => { Object.assign(sessionStore, patch); }
      }
    },
    action: {
      setBadgeText: info => badgeUpdates.push(info),
      setBadgeBackgroundColor: () => {}
    },
    webNavigation: {
      onCommitted: { addListener: fn => { listeners.onCommitted = fn; } },
      onHistoryStateUpdated: { addListener: fn => { listeners.onHistoryStateUpdated = fn; } }
    },
    tabs: {
      onRemoved: { addListener: fn => { listeners.onRemoved = fn; } },
      create: async opts => { createdTabs.push(opts); return { id: 99, ...opts }; },
      sendMessage: async () => {}
    }
  };

  const sandbox = {
    chrome: chromeMock,
    fetch: fetchImpl || (async () => { throw new Error('offline'); }),
    URL,
    URLSearchParams,
    TextDecoder,
    AbortController,
    AbortSignal,
    setTimeout,
    clearTimeout,
    console,
    Date,
    Math,
    Map,
    Set,
    Array,
    Object,
    Number,
    String,
    Boolean,
    Promise,
    Error,
    TypeError,
    RegExp,
    JSON,
    Uint8Array
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync('extension/shared/url_intelligence_v2.js', 'utf8'), sandbox);
  vm.runInContext(fs.readFileSync('extension/shared/analysis.js', 'utf8'), sandbox);
  vm.runInContext(fs.readFileSync('extension/background/service_worker.js', 'utf8'), sandbox);

  return { sw: sandbox.__trustLayerSW, sessionStore, localStore, badgeUpdates, createdTabs, listeners };
}

test('service worker cancels stale navigation requests and rejects stale responses', async () => {
  let abortedFirst = false;
  let resolveSecond;
  let callCount = 0;

  const { sw } = loadExtensionWorker({
    fetchImpl: (_url, opts) => {
      callCount++;
      if (callCount === 1) {
        return new Promise((_resolve, reject) => {
          opts.signal.addEventListener('abort', () => {
            abortedFirst = true;
            const err = new Error('aborted');
            err.name = 'AbortError';
            reject(err);
          });
        });
      }
      return new Promise(resolve => { resolveSecond = resolve; });
    }
  });

  const nav1 = sw.startTabNavigation(10, 'https://first.example.com/a');
  assert.equal(nav1.epoch, 1);
  await new Promise(r => setTimeout(r, 10));
  const nav2 = sw.startTabNavigation(10, 'https://second.example.com/b');
  assert.equal(nav2.epoch, 2);
  await new Promise(r => setTimeout(r, 10));
  assert.equal(abortedFirst, true, 'first navigation in-flight fetch must be aborted immediately');

  resolveSecond({
    ok: true,
    status: 200,
    body: {
      getReader: () => {
        const bytes = new TextEncoder().encode(JSON.stringify({
          assessment: { state: 'CAUTION', riskLevel: 'SUSPICIOUS', confidence: 'MEDIUM', headline: 'Second site', summary: 'Checked', reasons: ['External check'] },
          evidence: []
        }));
        let done = false;
        return {
          read: async () => done ? { done: true } : (done = true, { done: false, value: bytes }),
          cancel: async () => {}
        };
      }
    }
  });

  await new Promise(r => setTimeout(r, 30));
  const current = sw.tabAssessments.get(10);
  assert.equal(current.url, 'https://second.example.com/b');
  assert.equal(current.epoch, 2);
  assert.equal(current.status, 'CAUTION');
});

test('service worker hydrates tab assessments from chrome.storage.session after restart', async () => {
  const { sw } = loadExtensionWorker({
    sessionInitial: {
      tlTabEpochs: { '42': 5 },
      tlTabAssessments: {
        '42': {
          url: 'https://persisted.example.com/',
          status: 'CAUTION',
          source: 'BACKEND',
          assessment: { state: 'CAUTION', headline: 'Persisted', summary: 'From session' },
          updatedAt: Date.now(),
          epoch: 5
        }
      }
    }
  });

  await sw.ensureHydrated();
  assert.equal(sw.tabEpochs.get(42), 5);
  assert.equal(sw.tabAssessments.get(42).url, 'https://persisted.example.com/');
  assert.equal(sw.tabAssessments.get(42).status, 'CAUTION');
});

test('degraded mode uses canonical URL Intelligence V2, never reports LOW_CONCERN when backend is unavailable, and recovers automatically', async () => {
  let backendUp = false;
  const { sw } = loadExtensionWorker({
    fetchImpl: async () => {
      if (!backendUp) throw new Error('ECONNREFUSED');
      const bytes = new TextEncoder().encode(JSON.stringify({
        assessment: { state: 'LOW_CONCERN', riskLevel: 'BENIGN', confidence: 'HIGH', headline: 'Clean', summary: 'Verified by backend', reasons: [] },
        evidence: []
      }));
      let done = false;
      return {
        ok: true,
        status: 200,
        body: {
          getReader: () => ({
            read: async () => done ? { done: true } : (done = true, { done: false, value: bytes }),
            cancel: async () => {}
          })
        }
      };
    }
  });

  // 1. High-risk phishing URL in degraded mode -> HIGH_RISK locally
  const phish = await sw.analyzeUrl('http://paypa1-login.xyz/auth');
  assert.equal(phish.ok, false);
  assert.equal(phish.unavailable, true);
  assert.equal(phish.localAnalysis.status, 'HIGH_RISK');
  assert.equal(phish.localAnalysis.source, 'LOCAL_DEGRADED');

  // 2. Benign URL in degraded mode -> NEVER LOW_CONCERN or SAFE
  const benignOffline = await sw.analyzeUrl('https://www.google.com/');
  assert.equal(benignOffline.ok, false);
  assert.notEqual(benignOffline.localAnalysis.status, 'LOW_CONCERN');
  assert.notEqual(benignOffline.localAnalysis.status, 'SAFE');
  assert.equal(benignOffline.localAnalysis.status, 'INSUFFICIENT_INFORMATION');

  // 3. Automatic recovery when backend comes back up (and backoff cleared)
  backendUp = true;
  sw.backendRetryState.clear();
  const recovered = await sw.analyzeUrl('https://www.google.com/');
  assert.equal(recovered.ok, true);
  assert.equal(recovered.analysis.assessment.state, 'LOW_CONCERN');
});

test('duplicate request prevention and caching deduplicate concurrent URL and handoff requests', async () => {
  let urlFetchCount = 0;
  let caseFetchCount = 0;

  const { sw, createdTabs } = loadExtensionWorker({
    fetchImpl: async url => {
      if (url.endsWith('/api/orchestrator/quick-protection')) {
        urlFetchCount++;
        await new Promise(r => setTimeout(r, 20));
        const bytes = new TextEncoder().encode(JSON.stringify({
          assessment: { state: 'CAUTION', riskLevel: 'SUSPICIOUS', confidence: 'MEDIUM', headline: 'Warn', summary: 'Check', reasons: ['Test'] },
          evidence: [{ id: 'ev1', type: 'URL', category: 'URL', title: 'Signal', detail: 'Detail', timestamp: Date.now(), epistemicTier: 'OBSERVED' }]
        }));
        let done = false;
        return {
          ok: true, status: 200,
          body: { getReader: () => ({ read: async () => done ? { done: true } : (done = true, { done: false, value: bytes }), cancel: async () => {} }) }
        };
      }
      if (url.endsWith('/api/extension/cases')) {
        caseFetchCount++;
        await new Promise(r => setTimeout(r, 20));
        const bytes = new TextEncoder().encode(JSON.stringify({
          caseId: 'TL-2026-0001-0001-ABCD',
          caseAccessToken: 'tok123',
          consolePath: '/investigation.html?caseId=TL-2026-0001-0001-ABCD'
        }));
        let done = false;
        return {
          ok: true, status: 201,
          body: { getReader: () => ({ read: async () => done ? { done: true } : (done = true, { done: false, value: bytes }), cancel: async () => {} }) }
        };
      }
      throw new Error(`Unexpected URL ${url}`);
    }
  });

  // Concurrent URL checks -> 1 fetch
  const [r1, r2] = await Promise.all([
    sw.analyzeUrl('https://dup.example.com/path?token=secret'),
    sw.analyzeUrl('https://dup.example.com/path?token=secret')
  ]);
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);
  assert.equal(urlFetchCount, 1);

  // Cached hit -> still 1 fetch
  const r3 = await sw.analyzeUrl('https://dup.example.com/path');
  assert.equal(r3.ok, true);
  assert.equal(r3.analysis.cache, 'EXTENSION');
  assert.equal(urlFetchCount, 1);

  // Concurrent handoff clicks -> 1 case creation fetch & 1 tab opened
  const [h1, h2] = await Promise.all([
    sw.openInvestigation({ url: 'https://dup.example.com/path' }),
    sw.openInvestigation({ url: 'https://dup.example.com/path' })
  ]);
  assert.equal(h1.ok, true);
  assert.equal(h2.ok, true);
  assert.equal(caseFetchCount, 1);
  assert.equal(createdTabs.length, 1);
});

test('backend handoff validates fresh compatible evidence and rejects expired adoption tokens', async () => {
  const apiToken = randomBytes(32).toString('base64url');
  const cases = new Map();
  const app = createApp({ apiToken, localDevelopmentAuth: true, cases });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const extOrigin = 'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

  try {
    const pairRes = await fetch(`${base}/api/extension/pair`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiToken}` },
      body: JSON.stringify({ extensionId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' })
    });
    const { code } = await pairRes.json();
    const exchRes = await fetch(`${base}/api/extension/exchange`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: extOrigin },
      body: JSON.stringify({ code })
    });
    const { token } = await exchRes.json();

    // Create case with fresh compatible handoff evidence
    const createRes = await fetch(`${base}/api/extension/cases`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: extOrigin, Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        url: 'https://handoff.example.invalid/login',
        quickProtectionHandoff: {
          version: 1,
          targetUrl: 'https://handoff.example.invalid/login',
          generatedAt: Date.now(),
          reusableEvidence: [{ id: 'qp-1', type: 'URL', category: 'URL', title: 'QP Signal', detail: 'Observed', epistemicTier: 'OBSERVED' }]
        }
      })
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();

    // Invalid handoff token is rejected with 404
    const badAdopt = await fetch(`${base}/api/extension/cases/${created.caseId}/adopt`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base },
      body: JSON.stringify({ caseAccessToken: 'invalid-expired-token' })
    });
    assert.equal(badAdopt.status, 404);

    // Valid handoff token succeeds
    const goodAdopt = await fetch(`${base}/api/extension/cases/${created.caseId}/adopt`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: base },
      body: JSON.stringify({ caseAccessToken: created.caseAccessToken })
    });
    assert.equal(goodAdopt.status, 204);
  } finally {
    server.closeAllConnections?.();
    await new Promise(resolve => server.close(resolve));
  }
});

test('QR Guardian regression: classifies URL and UPI payloads without asserting safety', async () => {
  const urlRes = await QRGuardian.scanAndAnalyzeQR('https://qr-target.example.com/verify');
  assert.equal(urlRes.success, true);
  assert.equal(urlRes.payloadType, 'URL');
  assert.equal(urlRes.urlTarget, 'https://qr-target.example.com/verify');
  assert.doesNotMatch(urlRes.explanation, /safe|benign/i);

  const upiRes = await QRGuardian.scanAndAnalyzeQR('upi://pay?pa=merchant@bank&pn=TestPay&am=500');
  assert.equal(upiRes.success, true);
  assert.equal(upiRes.payloadType, 'UPI_PAYMENT');
  assert.equal(upiRes.upiData.payeeVpa, 'merchant@bank');
});
