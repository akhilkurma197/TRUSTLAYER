import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { test } from 'node:test';

async function waitFor(predicate, timeoutMs = 5000) {
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) { if (predicate()) return; await new Promise(resolve => setTimeout(resolve, 25)); }
  throw new Error('Timed out waiting for the browser fixture.');
}

function portIsClosed(port) {
  return new Promise(resolve => {
    const socket = net.connect({ host: '127.0.0.1', port });
    socket.once('connect', () => { socket.destroy(); resolve(false); });
    socket.once('error', () => resolve(true));
    socket.setTimeout(1000, () => { socket.destroy(); resolve(false); });
  });
}

test('hover remains immediate and honest when the configured backend is stopped', {
  skip: process.env.RUN_EXTENSION_OFFLINE_BROWSER !== '1' ? 'Set RUN_EXTENSION_OFFLINE_BROWSER=1 to run the stopped-backend Chromium fixture.' : false,
  timeout: 45_000
}, async () => {
  const { chromium } = await import('playwright');
  const extensionDir = path.resolve(process.env.TRUST_LAYER_EXTENSION_DIR || 'dist/trust-layer-chrome-extension-v1');
  const port = Number(process.env.TRUST_LAYER_OFFLINE_PORT || 3000);
  assert.equal(await portIsClosed(port), true, `configured backend port ${port} must be stopped for this test`);
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'trust-layer-offline-'));
  const fixture = http.createServer((_req, res) => res.end(`<!doctype html><body>
    <p>Drag items here to upload documents.</p>
    <a id="offline-link" href="https://offline.example.invalid/account">Review destination</a>
    <button id="recents" type="button">Recents</button>
  </body>`));
  fixture.listen(0, '127.0.0.1'); await new Promise(resolve => fixture.once('listening', resolve));
  let context;
  const requests = [];
  try {
    context = await chromium.launchPersistentContext(profile, { headless: false, viewport: { width: 1100, height: 760 },
      args: [`--disable-extensions-except=${extensionDir}`, `--load-extension=${extensionDir}`, '--no-first-run'] });
    context.on('request', request => { if (request.url().includes(`127.0.0.1:${port}/api/extension/`)) requests.push(request.url()); });
    const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 15_000 });
    const extensionId = new URL(worker.url()).host;
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extensionId}/popup/popup.html`);
    await popup.evaluate(portNumber => chrome.storage.local.set({ enabled: true, hoverCards: true, consoleUrl: `http://127.0.0.1:${portNumber}`,
      extensionToken: 'offline-fixture-token-not-a-secret', tokenExpiresAt: Date.now() + 60_000 }), port);
    const page = await context.newPage(); await page.goto(`http://127.0.0.1:${fixture.address().port}`);
    await page.locator('#offline-link').hover();
    await page.waitForFunction(() => document.querySelector('#trust-layer-hover-root')?.dataset.trustLayerVisible === 'true');
    const immediate = await page.evaluate(() => { const root=document.querySelector('#trust-layer-hover-root'); return {
      latency:Number(root.dataset.trustLayerLocalLatencyMs), status:root.shadowRoot.querySelector('.status').textContent,
      body:root.shadowRoot.querySelector('.body').textContent
    }; });
    assert.ok(immediate.latency < 100, `local tooltip must render immediately (${immediate.latency}ms)`);
    assert.match(immediate.status, /ANALYSIS PENDING|LOCAL ONLY/);
    await page.waitForFunction(() => document.querySelector('#trust-layer-hover-root')?.shadowRoot?.querySelector('.status')?.textContent.includes('SERVER UNAVAILABLE'), null, { timeout: 5000 });
    assert.match(await page.locator('#trust-layer-hover-root').evaluate(el => el.shadowRoot.querySelector('.body').textContent), /offline\.example\.invalid|Destination reputation not yet verified/);
    await page.mouse.move(1000, 700); await page.waitForTimeout(300); await page.locator('#recents').hover();
    await page.waitForFunction(() => document.querySelector('#trust-layer-hover-root')?.shadowRoot?.querySelector('.title')?.textContent === 'Recents');
    await page.waitForFunction(() => document.querySelector('#trust-layer-hover-root')?.shadowRoot?.querySelector('.status')?.textContent.includes('SERVER UNAVAILABLE'), null, { timeout: 5000 });
    const view = await page.evaluate(() => { const root=document.querySelector('#trust-layer-hover-root'); return `${root.shadowRoot.querySelector('.status').textContent} ${root.shadowRoot.querySelector('.body').textContent} ${root.shadowRoot.querySelector('[data-part="evidence"]').textContent}`; });
    assert.match(view, /Purpose not established/);
    assert.doesNotMatch(view, /PHISHING|SAFE-looking|prediction|risk score|drag items|upload documents/i);
    assert.ok(requests.length <= 2, `one failed link hover may start one URL and one action request; repeated movement must be backed off (${requests.length} requests)`);
  } finally {
    await context?.close().catch(() => {});
    fixture.closeAllConnections(); await new Promise(resolve => fixture.close(resolve));
    fs.rmSync(profile, { recursive: true, force: true });
  }
});
