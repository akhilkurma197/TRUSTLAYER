import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { chromium } from 'playwright';
import { createApp } from '../backend/server.js';

// The copy control beside the active case's target address, in a real Chrome, with the real clipboard.
test('the header copies the exact target of the active case, in full, with confirmation and without breaking the layout', async () => {
  const server = createApp({ apiToken: randomBytes(32).toString('base64url'), localDevelopmentAuth: true, cases: new Map(), investigateCase: async () => {} }).listen(0, '127.0.0.1');
  await new Promise(r => server.once('listening', r));
  let browser;
  try {
    browser = await chromium.launch({ channel: 'chrome', headless: true });
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, permissions: ['clipboard-read', 'clipboard-write'] });
    const page = await context.newPage();
    await page.goto(`http://127.0.0.1:${server.address().port}/investigation.html`);
    await page.waitForSelector('#hdr-copy-target');
    const read = () => page.evaluate(() => navigator.clipboard.readText());

    assert.equal(await page.locator('#hdr-copy-target').isDisabled(), true, 'nothing to copy before a case is shown');

    const long = `https://example.test/${'path-segment/'.repeat(40)}file.html?ref=${'a'.repeat(300)}&b=2#section-three`;
    const headerHeight = await page.evaluate(() => document.querySelector('#hdr-target-display').closest('header, div')?.getBoundingClientRect().height);
    await page.evaluate(url => { document.getElementById('hdr-target-display').textContent = url; window.setHeaderTarget(url); }, long);
    assert.equal(await page.locator('#hdr-copy-target').isDisabled(), false);
    assert.equal(await page.locator('#hdr-target-display').getAttribute('title'), long, 'the full address is available on hover');

    await page.locator('#hdr-copy-target').click();
    assert.equal(await read(), long, 'the exact address is copied, never the shortened display text');
    await page.waitForFunction(() => document.getElementById('hdr-copy-status').textContent === 'Copied');
    await page.waitForFunction(() => document.getElementById('hdr-copy-status').textContent === '', null, { timeout: 4000 });

    // The layout holds with a very long address.
    const layout = await page.evaluate(() => { const b = document.getElementById('hdr-copy-target').getBoundingClientRect(); return { right: b.right, width: innerWidth, scroll: document.documentElement.scrollWidth, visible: b.width > 0 && b.height > 0 }; });
    assert.ok(layout.visible && layout.right <= layout.width, 'the copy control stays inside the window');
    assert.ok(layout.scroll <= layout.width + 1, 'a long address does not widen the page');
    const after = await page.evaluate(() => document.querySelector('#hdr-target-display').closest('header, div')?.getBoundingClientRect().height);
    assert.ok(Math.abs(after - headerHeight) < 40, 'the header keeps its height');

    // After switching case the control copies the new case's target.
    await page.evaluate(() => { document.getElementById('hdr-target-display').textContent = 'https://second.test/'; window.setHeaderTarget('https://second.test/'); });
    await page.locator('#hdr-copy-target').click();
    assert.equal(await read(), 'https://second.test/');

    // Keyboard: focus and press Enter, and the control has an accessible name.
    await page.evaluate(() => navigator.clipboard.writeText('stale'));
    await page.locator('#hdr-copy-target').focus();
    await page.keyboard.press('Enter');
    assert.equal(await read(), 'https://second.test/');
    assert.match(await page.locator('#hdr-copy-target').getAttribute('aria-label'), /copy/i);
    assert.equal(await page.locator('#hdr-copy-status').getAttribute('aria-live'), 'polite');

    // An empty header disables it again.
    await page.evaluate(() => window.setHeaderTarget(''));
    assert.equal(await page.locator('#hdr-copy-target').isDisabled(), true);
  } finally { await browser?.close(); server.close(); }
});
