import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';

test('hover assistant is a singleton and remains interactive through pointer travel, scrolling, focus and async updates', {
  skip: process.env.RUN_EXTENSION_HOVER_BROWSER !== '1' ? 'Set RUN_EXTENSION_HOVER_BROWSER=1 to run the pointer-driven hover fixture.' : false,
  timeout: 45_000
}, async () => {
  const { chromium } = await import('playwright');
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage({ viewport: { width: 1000, height: 760 } });
    const installMocks = () => {
      Object.defineProperty(window, 'TrustLayerAnalysis', { configurable: true, value: { analyze: data => ({ ...data, status: 'UNKNOWN', concern: `Observed ${data.accessibleName}. No action was performed.`, elementType: data.buttonType, handoffUrl: data.pageUrl }) } });
      const changes = new Set();
      const messageListeners = new Set();
      Object.defineProperty(window, 'chrome', { configurable: true, value: { runtime: { lastError: null, sendMessage(message, callback) {
        if (message.type === 'TRUST_LAYER_GET_PREFERENCES') return callback({ enabled: true });
        if (message.type === 'TRUST_LAYER_ANALYZE_URL') {
          const slow = message.url.includes('slow.example');
          setTimeout(() => callback({ ok: true, analysis: {
            classification: 'UNDER_REVIEW', confidence: 'LOW', reasons: Array.from({ length: 16 }, (_, i) => `Evidence item ${i + 1}: observed destination checks remain inconclusive.`),
            limitations: Array.from({ length: 16 }, (_, i) => `Limitation ${i + 1}: destination behavior was not activated.`), model: { prediction: 'UNKNOWN', abstained: true }, rules: { classification: 'UNDER_REVIEW' }, agreement: 'UNKNOWN'
          } }), slow ? 700 : 50);
          return;
        }
        callback({ ok: true });
      },
      // Real Chrome always provides runtime.onMessage; the content script registers an
      // SPA-navigation reset listener on it and removes it on re-injection/dispose.
      onMessage: { addListener: fn => messageListeners.add(fn), removeListener: fn => messageListeners.delete(fn) } },
      storage: { onChanged: { addListener: fn => changes.add(fn), removeListener: fn => changes.delete(fn) } } } });
    };
    await page.setContent(`<!doctype html><style>.edge{position:fixed;z-index:1}.tl{left:2px;top:2px}.tr{right:2px;top:2px}.bl{left:2px;bottom:2px}.br{right:2px;bottom:2px}</style><body style="margin:40px"><a id="a" href="https://a.example/">Target A</a><a id="b" href="https://b.example/">Target B <svg width="14" height="14"><circle cx="7" cy="7" r="6"/></svg></a><a id="slow" href="https://slow.example/">Slow target</a><button id="button">Nested <span>button</span></button><button class="edge tl" id="edge-tl">top left</button><button class="edge tr" id="edge-tr">top right</button><button class="edge bl" id="edge-bl">bottom left</button><button class="edge br" id="edge-br">bottom right</button><div style="height:1200px"></div>`);
    await page.evaluate(installMocks);
    await page.evaluate(() => { window.pointerDebug = []; document.addEventListener('pointerout', e => window.pointerDebug.push({ type:'out', target:e.target.id || e.target.tagName, related:e.relatedTarget?.id || e.relatedTarget?.tagName || null }), true); document.addEventListener('pointerover', e => window.pointerDebug.push({ type:'over', target:e.target.id || e.target.tagName }), true); });
    page.on('pageerror', error => console.error('FIXTURE PAGE ERROR:', error));
    await page.addScriptTag({ path: path.resolve('extension/content/content.js') });
    const root = page.locator('#trust-layer-hover-root');
    const waitVisible = async name => {
      await page.waitForFunction(expected => {
        const host = document.querySelector('#trust-layer-hover-root');
        return host?.dataset.trustLayerVisible === 'true' && host.shadowRoot?.querySelector('.title')?.textContent === expected;
      }, name, { timeout: 3000 }).catch(async error => { throw new Error(`${error.message} state=${JSON.stringify(await page.evaluate(() => { const h=document.querySelector('#trust-layer-hover-root'); return { exists:!!h, visible:h?.dataset.trustLayerVisible, title:h?.shadowRoot?.querySelector('.title')?.textContent, hidden:h?.shadowRoot?.querySelector('.card')?.hidden }; }))}`); });
    };
    await page.locator('#a').hover(); await waitVisible('Target A');
    const nearTarget = await page.evaluate(() => { const target=document.querySelector('#a').getBoundingClientRect(), card=document.querySelector('#trust-layer-hover-root').shadowRoot.querySelector('.card').getBoundingClientRect(); return Math.min(Math.abs(card.left-(target.left+target.width/2+14)),Math.abs(card.right-(target.left+target.width/2-14)),Math.abs(card.top-(target.top+target.height/2+14)),Math.abs(card.bottom-(target.top+target.height/2-14))); });
    assert.ok(nearTarget < 80, `popup follows the pointer near the active target (${nearTarget}px placement deviation)`);
    const originalIdentity = await root.evaluate(el => { el.dataset.testIdentity = 'singleton-root'; return el.dataset.testIdentity; });
    assert.equal(await page.locator('#trust-layer-hover-root').count(), 1, 'first hover creates one popup root');
    await page.locator('#b circle').hover(); await waitVisible('Target B');
    await page.waitForFunction(() => document.querySelector('#trust-layer-hover-root')?.shadowRoot?.querySelector('.status')?.textContent.includes('SERVER ANALYSIS · UNDER_REVIEW'));
    assert.equal(await page.locator('#trust-layer-hover-root').count(), 1, 'new target updates the singleton popup');
    assert.equal(await root.evaluate(el => el.dataset.testIdentity), originalIdentity, 'hovering target B reuses the original popup DOM element');
    const popupBox = async () => root.evaluate(el => { const r = el.shadowRoot.querySelector('.card').getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; });

    // Move the real pointer from the target into the panel, expand and scroll its evidence.
    let box = await popupBox(); await page.mouse.move(box.x, box.y); await page.waitForTimeout(320);
    await waitVisible('Target B');
    await root.evaluate(el => el.shadowRoot.querySelector('summary').click());
    await page.waitForTimeout(80); await waitVisible('Target B');
    const scroll = root.locator('.details-scroll');
    const before = await scroll.evaluate(el => el.scrollTop);
    const sr = await scroll.boundingBox();
    const pageScrollBefore = await page.evaluate(() => window.scrollY);
    await page.mouse.move(sr.x + 30, sr.y + 25); await page.mouse.wheel(0, 320); await page.waitForTimeout(120);
    assert.ok(await scroll.evaluate(el => el.scrollTop) > before, 'wheel scroll moves the internal evidence area');
    assert.equal(await page.evaluate(() => window.scrollY), pageScrollBefore, 'evidence scrolling does not scroll the underlying page');
    assert.equal(await root.evaluate(el => el.dataset.trustLayerVisible), 'true', 'scrolling does not dismiss the panel');

    // Move from panel back to original target and verify pointer continuity.
    const targetBox = await page.locator('#b').boundingBox();
    await page.mouse.move(targetBox.x + 15, targetBox.y + 10); await page.waitForTimeout(100);
    assert.equal(await root.evaluate(el => el.dataset.trustLayerVisible), 'true');
    // Re-enter the panel, move away, then re-enter before dismissal expires.
    box = await popupBox(); await page.mouse.move(box.x, box.y); await page.mouse.move(900, 700); await page.waitForTimeout(100);
    await page.mouse.move(targetBox.x + 15, targetBox.y + 10); await page.waitForTimeout(320);
    assert.equal(await root.evaluate(el => el.dataset.trustLayerVisible), 'true', 're-entry cancels a pending dismissal');

    // Keyboard focus inside the panel owns it even after the pointer leaves both regions.
    box = await popupBox(); await page.mouse.move(box.x, box.y);
    await root.locator('.dismiss').focus(); await page.mouse.move(900, 700); await page.waitForTimeout(340);
    assert.equal(await root.evaluate(el => el.dataset.trustLayerVisible), 'true', 'focus prevents mouse-leave dismissal');
    await root.locator('.dismiss').click();
    assert.equal(await root.evaluate(el => el.dataset.trustLayerVisible), 'false', 'explicit Close dismisses immediately');

    // Several rapid targets and a deliberately delayed first response: only latest content may win.
    await page.locator('#slow').hover(); await page.locator('#a').hover(); await waitVisible('Target A');
    await page.waitForTimeout(850); await waitVisible('Target A');
    assert.equal(await root.evaluate(el => el.shadowRoot.querySelector('.title').textContent), 'Target A', 'stale slow response cannot overwrite the latest target');
    await page.locator('#button span').hover(); await waitVisible('Nested button');
    assert.equal(await page.locator('#trust-layer-hover-root').count(), 1, 'nested elements reuse the same popup');
    await page.mouse.move(900, 700); await page.waitForTimeout(700);
    assert.equal(await root.evaluate(el => el.dataset.trustLayerVisible), 'false', `leaving target and panel dismisses after the delay; pointer events=${JSON.stringify(await page.evaluate(() => window.pointerDebug.slice(-12)))}`);

    for (const [id, name] of [['edge-tl','top left'],['edge-tr','top right'],['edge-bl','bottom left'],['edge-br','bottom right']]) {
      await page.mouse.move(500, 380); await page.waitForTimeout(300);
      await page.locator(`#${id}`).hover(); await waitVisible(name);
      const bounds = await root.evaluate(el => { const r=el.shadowRoot.querySelector('.card').getBoundingClientRect(); return { left:r.left,top:r.top,right:r.right,bottom:r.bottom,width:innerWidth,height:innerHeight }; });
      assert.ok(bounds.left >= 0 && bounds.top >= 0 && bounds.right <= bounds.width && bounds.bottom <= bounds.height, `${id} placement stays in viewport: ${JSON.stringify(bounds)}`);
    }
    await page.setViewportSize({ width: 360, height: 640 }); await page.waitForTimeout(100);
    const narrowBounds = await root.evaluate(el => { const r=el.shadowRoot.querySelector('.card').getBoundingClientRect(); return { left:r.left,top:r.top,right:r.right,bottom:r.bottom,width:innerWidth,height:innerHeight }; });
    assert.ok(narrowBounds.left >= 0 && narrowBounds.top >= 0 && narrowBounds.right <= 360 && narrowBounds.bottom <= 640, `resizing clamps the popup to a narrow viewport: ${JSON.stringify(narrowBounds)}`);
    await page.setViewportSize({ width: 1000, height: 760 });

    // A second execution in the same page replaces the prior owner and cleans duplicate roots.
    // Make the popup idle first: with the pointer resting on a target, Chromium's synthetic
    // pointer events after the viewport resize let the NEW instance legitimately open a fresh
    // popup for that target, which made this assertion intermittent.
    await page.mouse.move(500, 380);
    await page.waitForFunction(() => document.getElementById('trust-layer-hover-root')?.dataset.trustLayerVisible !== 'true', null, { timeout: 3000 });
    await page.addScriptTag({ path: path.resolve('extension/content/content.js') });
    assert.equal(await page.locator('#trust-layer-hover-root').count(), 0, 're-injection removes the prior idle popup root');
    await page.locator('#a').hover(); await waitVisible('Target A');
    assert.equal(await page.locator('#trust-layer-hover-root').count(), 1, 're-injection creates one root when a target is entered');
  } finally { await browser.close(); }
});
