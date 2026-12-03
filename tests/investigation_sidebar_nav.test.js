import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { chromium } from 'playwright';
import { createApp } from '../backend/server.js';

const rootDir = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');

test('investigation.html sidebar DOM has unique nav items with matching view panes and declared Action Trace timers', () => {
  const html = fs.readFileSync(path.join(rootDir, 'investigation.html'), 'utf8');
  assert.match(html, /\blet actionTraceTimer\s*=/);
  assert.match(html, /\blet actionTraceActiveStep\s*=/);

  const navViews = [...html.matchAll(/class="nav-item[^"]*"[^>]*data-view="([^"]+)"/g)].map(m => m[1]);
  const paneViews = new Set([...html.matchAll(/class="view-pane[^"]*"[^>]*id="view-([^"]+)"/g)].map(m => m[1]));

  assert.equal(navViews.length, 24);
  assert.ok(navViews.includes('autonomous'), 'the Autonomous AI workspace must stay in the sidebar');
  assert.equal(new Set(navViews).size, 24, 'Sidebar nav items must not have duplicate data-view entries');
  for (const view of navViews) {
    assert.ok(paneViews.has(view), `Missing #view-${view} pane for sidebar nav item`);
  }
  assert.doesNotMatch(html, /Website Intelligen<div/, 'Sidebar HTML must not contain spliced nav-item tags');
});

test('all 24 Investigation Console sidebar navigation items switch views in a real browser without errors', async () => {
  const server = createApp({
    apiToken: randomBytes(32).toString('base64url'),
    localDevelopmentAuth: true,
    investigateCase: async () => {}
  }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;

  let browser;
  try {
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: 1280, height: 860 } });
    const errors = [];
    page.on('pageerror', err => errors.push(err.message));
    page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()); });

    await page.goto(`${base}/investigation.html`, { waitUntil: 'domcontentloaded' });
    await page.evaluate(() => {
      window.activeCase = { id: 'TL-NAV-REG-001', schema: { id: 'TL-NAV-REG-001', target: 'https://example.com' } };
    });

    const views = await page.evaluate(() =>
      [...document.querySelectorAll('.app-sidebar .nav-item[data-view]')].map(el => el.dataset.view)
    );
    assert.equal(views.length, 24);

    for (const view of views) {
      const item = page.locator(`.app-sidebar .nav-item[data-view="${view}"]`);
      await item.scrollIntoViewIfNeeded();
      await item.click();
      await page.waitForFunction(v =>
        document.querySelector(`.app-sidebar .nav-item[data-view="${v}"]`)?.classList.contains('active') &&
        document.querySelector(`#view-${v}`)?.classList.contains('active'),
      view, { timeout: 3_000 });
    }

    assert.equal(await page.evaluate(() => window.activeCase?.id), 'TL-NAV-REG-001');

    const toggle = page.locator('#sidebar-toggle');
    await toggle.click();
    assert.equal(await page.evaluate(() => document.querySelector('.app-container').classList.contains('sidebar-collapsed')), true);
    await toggle.click();
    assert.equal(await page.evaluate(() => document.querySelector('.app-container').classList.contains('sidebar-collapsed')), false);

    await page.setViewportSize({ width: 640, height: 860 });
    await page.waitForFunction(() => document.querySelector('#sidebar-toggle').getAttribute('aria-expanded') === 'false');
    await toggle.click();
    // The backdrop fades in with a CSS visibility transition.
    await page.locator('#sidebar-backdrop').waitFor({ state: 'visible', timeout: 2_000 }).catch(() => {});
    assert.equal(await page.locator('#sidebar-backdrop').isVisible(), true);
    await page.locator('.app-sidebar .nav-item[data-view="integrity"]').click();
    assert.equal(await page.evaluate(() => document.querySelector('#view-integrity').classList.contains('active')), true);

    assert.deepEqual(errors, []);
  } finally {
    if (browser) await browser.close();
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
});
