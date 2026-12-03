import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { chromium } from 'playwright';
import { createApp } from '../backend/server.js';

test('dashboard and Investigation Console load without external requests or browser console errors', async t => {
  const cases = new Map();
  const server = createApp({
    apiToken: randomBytes(32).toString('base64url'),
    localDevelopmentAuth: true,
    cases,
    investigateCase: async () => {}
  }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  let browser;
  try {
    try { browser = await chromium.launch({ headless: true }); }
    catch (error) { t.skip(`local Playwright browser unavailable: ${error.message}`); return; }

    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const externalRequests = [];
    const consoleErrors = [];
    page.on('request', request => {
      const url = new URL(request.url());
      if (url.origin !== base) externalRequests.push({ origin: url.origin, resourceType: request.resourceType() });
    });
    page.on('console', message => {
      if (message.type() === 'error') consoleErrors.push(message.text().slice(0, 240));
    });
    page.on('pageerror', error => consoleErrors.push(error.name));

    for (const route of ['/', '/investigation.html']) {
      const response = await page.goto(`${base}${route}`, { waitUntil: 'networkidle', timeout: 10_000 });
      assert.equal(response.status(), 200, `${route} should be served successfully`);
      assert.ok(await page.title());
    }

    await page.goto(`${base}/`, { waitUntil: 'networkidle', timeout: 10_000 });
    const matrixScreenshot = async name => {
      if (process.env.TRUSTLAYER_CAPTURE_MATRIX_SCREENSHOTS !== '1') return;
      const screenshotPath = path.resolve(`data/screenshots/matrix-global-${name}.png`);
      fs.mkdirSync(path.dirname(screenshotPath), { recursive: true });
      await page.screenshot({ path: screenshotPath });
    };
    const phase15Screenshot = async name => {
      if (process.env.TRUSTLAYER_CAPTURE_PHASE15_SCREENSHOTS !== '1') return;
      const screenshotPath = path.resolve(`data/screenshots/phase15-${name}.png`);
      fs.mkdirSync(path.dirname(screenshotPath), { recursive: true });
      await page.screenshot({ path: screenshotPath });
    };
    assert.equal(await page.evaluate(() => fetch('/api/auth/session', { method: 'POST',
      headers: { 'Content-Type': 'application/json' }, body: '{}' }).then(response => response.status)), 204,
    'local browser test should establish the existing loopback-only API session');
    assert.equal(await page.locator('#mod-url').isVisible(), true, 'URL Intelligence should be the starting view');
    await phase15Screenshot('landing');
    assert.equal(await page.locator('#matrix-bg').count(), 1, 'the dashboard should load one shared Matrix canvas');
    assert.equal(await page.locator('#matrix-bg').evaluate(element => getComputedStyle(element).pointerEvents), 'none',
      'the animated background must not intercept pointer input');
    assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector('.card.glass')).backgroundColor),
      'rgba(7, 14, 10, 0.68)', 'dashboard cards should remain translucent enough to reveal the rain');
    assert.equal(await page.evaluate(() => typeof window.trustLayerReplaceApiToken === 'function' &&
      typeof window.trustLayerClearApiSession === 'function'), true, 'existing API session controls should remain loaded');
    // The former "Auto Website Inspection" placeholder was replaced by the two working entry points.
    for (const [name, href] of [[/Autonomous AI Investigation/, 'investigation.html?view=autonomous'], [/Reverse Engineer/, 'investigation.html?view=website']]) {
      const card = page.locator('.entry-card a').filter({ hasText: name });
      assert.equal(await card.isVisible(), true, `the ${name.source} entry card should be shown`);
      assert.equal(await card.getAttribute('href'), href);
    }
    assert.equal(await page.getByText(/COMING SOON/i).count(), 0, 'no unavailable placeholder should remain on the landing page');

    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.waitForTimeout(150);
    const stillFrame = await page.locator('#matrix-bg').evaluate(element => element.toDataURL());
    await page.waitForTimeout(150);
    assert.equal(await page.locator('#matrix-bg').evaluate(element => element.toDataURL()), stillFrame,
      'reduced motion should leave the matrix as a static backdrop');
    await page.emulateMedia({ reducedMotion: 'no-preference' });
    await page.waitForTimeout(180);
    assert.notEqual(await page.locator('#matrix-bg').evaluate(element => element.toDataURL()), stillFrame,
      'the matrix should animate when reduced motion is not requested');

    if (process.env.TRUSTLAYER_CAPTURE_MATRIX_SCREENSHOTS === '1') {
      await matrixScreenshot('01-url-intelligence');
    }
    if (process.env.TRUSTLAYER_CAPTURE_LANDING_SCREENSHOT === '1') {
      const screenshotPath = path.resolve('data/screenshots/trust-layer-landing-phase1.png');
      fs.mkdirSync(path.dirname(screenshotPath), { recursive: true });
      await page.screenshot({ path: screenshotPath, fullPage: true });
    }

    await page.locator('.nav-item[data-target="mod-qr"]').click();
    assert.equal(await page.locator('#mod-qr').isVisible(), true, 'QR Guardian navigation should reveal its existing scanner');
    await page.waitForTimeout(300);
    await matrixScreenshot('02-qr-guardian');
    await page.locator('#dash-qr-bad').click();
    await page.getByText('URL decoded from QR code', { exact: true }).waitFor({ timeout: 3_000 });
    assert.match(await page.locator('#qr-results-content a').getAttribute('href'), /investigation\.html\?target=/,
      'decoded URL samples should still link into the Investigation Console');

    await page.locator('.nav-item[data-target="mod-url"]').click();
    await page.locator('#url-intelligence-input').fill('javascript:alert(1)');
    await page.locator('#url-intelligence-submit').click();
    assert.match(await page.locator('#url-intelligence-status').textContent(), /HTTP or HTTPS/,
      'unsupported URL schemes should show an inline validation state');

    await page.locator('#url-intelligence-input').fill('example.test/path?q=synthetic');
    // The landing page now shows the canonical URL assessment first ...
    const assessment = page.waitForResponse(response => new URL(response.url()).pathname === '/api/url-assessment' &&
      response.request().method() === 'POST' && response.status() === 200, { timeout: 8_000 });
    await page.locator('#url-intelligence-submit').click();
    await assessment;
    await page.locator('#url-assessment-result').waitFor({ state: 'visible', timeout: 5_000 });
    assert.ok((await page.locator('#ua-title').textContent()).trim().length > 1, 'the landing page must render the assessment decision');
    assert.equal(cases.size, 0, 'a landing-page assessment must not create a case until deeper investigation is requested');
    // ... and the existing Console case flow starts only on explicit request.
    const createResponse = page.waitForResponse(response => new URL(response.url()).pathname === '/api/cases' &&
      response.request().method() === 'POST' && response.status() === 201,
      { timeout: 8_000 });
    await page.locator('#ua-deeper').click();
    const response = await createResponse;
    const request = response.request();
    assert.equal(request.postDataJSON().target, 'https://example.test/path?q=synthetic',
      'URL Intelligence should use the existing Investigation Console case creation flow');
    await page.waitForURL(url => url.pathname === '/investigation.html' && url.searchParams.has('target'), { timeout: 8_000 });
    assert.equal(cases.size, 1, 'the existing API should create the investigation case');

    assert.deepEqual(externalRequests, [], 'frontend assets must not require third-party network access');
    await page.goto(`${base}/investigation.html`, { waitUntil: 'networkidle', timeout: 10_000 });
    assert.equal(await page.locator('#matrix-bg').count(), 1, 'the Investigation Console should load the same shared Matrix canvas');
    assert.equal(await page.locator('#matrix-bg').evaluate(element => getComputedStyle(element).pointerEvents), 'none');
    assert.match(await page.locator('.app-workspace').evaluate(element => getComputedStyle(element).backgroundColor),
      /0\.54\)/, 'the console workspace should reveal the background while retaining a dark tint');
    await page.waitForTimeout(180);
    const consoleFrame = await page.locator('#matrix-bg').evaluate(element => element.toDataURL());
    await page.waitForTimeout(180);
    assert.notEqual(await page.locator('#matrix-bg').evaluate(element => element.toDataURL()), consoleFrame,
      'the shared rain should animate in the Investigation Console');
    await page.waitForTimeout(300);
    assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--text-primary').trim()), '#E8F2EC');
    assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--text-secondary').trim()), '#A4B8AA');
    assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--text-muted').trim()), '#8A9C8F');
    assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--blue').trim()), '#39E879');
    assert.equal(await page.evaluate(() => {
      const luminance = hex => {
        const channels = hex.slice(1).match(/../g).map(value => parseInt(value, 16) / 255)
          .map(value => value <= .04045 ? value / 12.92 : ((value + .055) / 1.055) ** 2.4);
        return .2126 * channels[0] + .7152 * channels[1] + .0722 * channels[2];
      };
      return (luminance('#E8F2EC') + .05) / (luminance('#050907') + .05) >= 7;
    }), true, 'primary text should retain strong contrast against the dark Matrix base');
    assert.equal(await page.evaluate(() => {
      const readColor = severity => {
        const badge = document.createElement('span');
        badge.className = `badge ${severity}`;
        document.body.appendChild(badge);
        const color = getComputedStyle(badge).color;
        badge.remove();
        return color;
      };
      const critical = readColor('CRITICAL');
      const high = readColor('HIGH');
      return critical !== high && critical !== 'rgb(57, 232, 121)' && high !== 'rgb(57, 232, 121)';
    }), true, 'critical and warning status colours should remain distinct from the Matrix accent');
    const sidebarToggle = page.locator('#sidebar-toggle');
    const sidebar = page.locator('#app-sidebar');
    assert.equal(await sidebarToggle.getAttribute('aria-expanded'), 'true');
    assert.match(await sidebarToggle.getAttribute('aria-label'), /Collapse navigation/);
    assert.equal(await sidebar.isVisible(), true, 'the Console sidebar should begin expanded on desktop');
    await matrixScreenshot('03-console-overview');
    await page.waitForTimeout(300);
    await phase15Screenshot('console-expanded');
    await sidebarToggle.click();
    assert.equal(await sidebarToggle.getAttribute('aria-expanded'), 'false');
    assert.match(await sidebarToggle.getAttribute('aria-label'), /Expand navigation/);
    await page.waitForFunction(() => getComputedStyle(document.querySelector('#app-sidebar')).width === '0px');
    await page.waitForFunction(() => document.querySelector('#app-workspace').getBoundingClientRect().width > 1300);
    await page.waitForTimeout(300);
    await phase15Screenshot('console-collapsed');
    await sidebarToggle.click();
    await page.waitForFunction(() => getComputedStyle(document.querySelector('#app-sidebar')).width !== '0px');
    await page.locator('.nav-item[data-view="website"]').click();
    assert.equal(await page.locator('#view-website').getAttribute('class').then(value => value.includes('active')), true);
    await sidebarToggle.click();
    await page.waitForTimeout(300);
    assert.equal(await page.locator('#view-website').getAttribute('class').then(value => value.includes('active')), true,
      'collapsing the sidebar must preserve the selected tab');
    await phase15Screenshot('website-collapsed');
    await sidebarToggle.click();
    await page.waitForTimeout(300);
    assert.equal(await page.locator('#view-website').getAttribute('class').then(value => value.includes('active')), true,
      'reopening the sidebar must retain the selected investigation tab');
    await page.locator('.nav-item[data-view="intent"]').click();
    await sidebarToggle.click();
    await page.waitForTimeout(300);
    assert.equal(await page.locator('#view-intent').getAttribute('class').then(value => value.includes('active')), true);
    await phase15Screenshot('page-intent-collapsed');
    await sidebarToggle.click();
    await page.locator('.nav-item[data-view="identity"]').click();
    await sidebarToggle.click();
    await page.waitForTimeout(300);
    assert.equal(await page.locator('#view-identity').getAttribute('class').then(value => value.includes('active')), true);
    await phase15Screenshot('identity-collapsed');
    await sidebarToggle.focus();
    await page.keyboard.press('Space');
    assert.equal(await sidebarToggle.getAttribute('aria-expanded'), 'true', 'Space should reopen the collapsed desktop sidebar');
    for (const id of ['btn-hdr-mode-a', 'btn-hdr-mode-b', 'btn-hdr-mode-c', 'btn-new-case', 'btn-case-history', 'btn-export-report']) {
      assert.equal(await page.locator(`#${id}`).count(), 1, `existing Console control ${id} should remain available`);
    }

    await page.setViewportSize({ width: 720, height: 960 });
    await page.waitForFunction(() => document.querySelector('#sidebar-toggle').getAttribute('aria-expanded') === 'false');
    assert.equal(await sidebarToggle.getAttribute('aria-expanded'), 'false', 'mobile navigation should default to a closed drawer');
    assert.equal(await sidebar.getAttribute('aria-hidden'), 'true');
    await sidebarToggle.click();
    assert.equal(await sidebarToggle.getAttribute('aria-expanded'), 'true');
    // The backdrop fades in with a CSS visibility transition, so wait for it rather than sampling at the click.
    await page.locator('#sidebar-backdrop').waitFor({ state: 'visible', timeout: 2_000 }).catch(() => {});
    assert.equal(await page.locator('#sidebar-backdrop').isVisible(), true, 'the open mobile drawer should expose a dismissible backdrop');
    await page.keyboard.press('Escape');
    assert.equal(await sidebarToggle.getAttribute('aria-expanded'), 'false', 'Escape should close the mobile drawer');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'sidebar-toggle', 'closing the drawer should restore toggle focus');
    await sidebarToggle.click();
    await page.locator('#sidebar-backdrop').click();
    assert.equal(await sidebarToggle.getAttribute('aria-expanded'), 'false', 'the drawer backdrop should close mobile navigation');
    await sidebarToggle.click();
    await page.locator('.nav-item[data-view="network"]').click();
    assert.equal(await page.locator('#view-network').getAttribute('class').then(value => value.includes('active')), true,
      'mobile navigation should still switch investigation tabs');
    assert.equal(await sidebarToggle.getAttribute('aria-expanded'), 'false', 'choosing a mobile tab should close the drawer');
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.waitForFunction(() => document.querySelector('#sidebar-toggle').getAttribute('aria-expanded') === 'true');
    assert.equal(await sidebarToggle.getAttribute('aria-expanded'), 'true', 'desktop layout should restore the sidebar after resizing');
    for (const [view, screenshot] of [
      ['website', '04-website-intelligence'],
      ['intent', '05-page-intent'],
      ['identity', '06-identity-and-entity'],
      ['url', '07-url-investigation']
    ]) {
      await page.locator(`.nav-item[data-view="${view}"]`).click();
      await page.waitForFunction(viewName => {
        return document.querySelector(`#view-${viewName}`)?.classList.contains('active') &&
          document.querySelector(`.nav-item[data-view="${viewName}"]`)?.classList.contains('active');
      }, view, { timeout: 3_000 });
      assert.equal(await page.locator('#matrix-bg').count(), 1, `view ${view} should retain the single global canvas`);
      await page.waitForTimeout(300);
      await matrixScreenshot(screenshot);
    }
    assert.deepEqual(consoleErrors, [], 'both real frontend routes should load without console or page errors');
  } finally {
    if (browser) await browser.close();
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
});
