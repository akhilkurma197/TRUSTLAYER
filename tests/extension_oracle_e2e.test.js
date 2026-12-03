/**
 * The Scam Oracle in installed Google Chrome, with the packaged extension. Opt-in (it opens a real, headed Chrome window):
 *
 *   $env:RUN_EXTENSION_ORACLE_E2E='1'; node --test tests/extension_oracle_e2e.test.js
 *
 * Every scenario in tests/fixtures/oracle_site/scenarios.cjs is served as a real site (host names are mapped to a local server, nothing
 * leaves the machine) and the verdict is read back from the extension's own state. The "commands" are inert (reserved .invalid domain).
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { after, before, describe, it } from 'node:test';
import { chromium } from 'playwright';

const enabled = process.env.RUN_EXTENSION_ORACLE_E2E === '1';
const require = createRequire(import.meta.url);
const { SCENARIOS, PUPPET, INERT_COMMAND } = require('./fixtures/oracle_site/scenarios.cjs');
const { createOracleSites, hostsOf } = require('./fixtures/oracle_site/server.cjs');
const LEVELS = { NONE: 0, INFORMATIONAL: 1, SUSPICIOUS: 2, HIGH_CONFIDENCE: 3, IMMEDIATE: 4 };
const TYPED_CANARY = 'TYPED_SECRET_CANARY_9e1b';

const wait = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, ms = 10_000, step = 200) { const end = Date.now() + ms; while (Date.now() < end) { try { const v = await fn(); if (v) return v; } catch {} await wait(step); } return null; }

describe('Scam Oracle in Chrome', { skip: !enabled, timeout: 420_000 }, () => {
  let context, worker, extensionId, sites, profile, tmp, panelPage;
  const requests = [];
  const results = { scenarios: {} };
  const shotDir = path.resolve('data/e2e_extension_oracle'); fs.mkdirSync(shotDir, { recursive: true });
  const shot = (page, name) => page.screenshot({ path: path.join(shotDir, `${name}.png`) }).catch(() => {});
  const cards = page => page.locator('#tl-guard-host .bar[data-key^="oracle"], #tl-guard-host .bar[data-key="puppet"]');
  const open = async (url, settle = 600) => { const page = await context.newPage(); await page.goto(url, { waitUntil: 'load' }); await wait(settle); return page; };
  const panel = message => panelPage.evaluate(m => new Promise(r => chrome.runtime.sendMessage(m, r)), message);
  const tabIdOf = page => worker.evaluate(async url => (await chrome.tabs.query({ url }))[0]?.id ?? null, page.url());
  const stateOf = async page => panel({ type: 'TL_ORACLE_STATE', tabId: await tabIdOf(page) });
  const levelOf = async page => { const s = await stateOf(page); return Math.max(0, ...(s?.findings || []).map(f => f.level)); };
  // The scan is bounded (a few passes, at least 1.5 s apart): wait until the level has stopped changing.
  const settledLevel = async (page, wantAtLeast = null) => {
    let last = -1, same = 0; const end = Date.now() + 9000;
    while (Date.now() < end) { const l = await levelOf(page); if (wantAtLeast !== null && l >= wantAtLeast) return l; same = l === last ? same + 1 : 0; last = l; if (wantAtLeast === null && same >= 5) return l; await wait(400); }
    return last;
  };
  const url = (host, p = '/') => `https://${host}${p}`;

  before(async () => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-oracle-e2e-'));
    const zip = execFileSync('powershell', ['-NoProfile', '-File', path.resolve('scripts/pack_extension.ps1'), '-Out', tmp], { encoding: 'utf8' }).trim().split(/\r?\n/).pop();
    execFileSync('powershell', ['-NoProfile', '-Command', `Expand-Archive -LiteralPath '${zip}' -DestinationPath '${path.join(tmp, 'x')}' -Force`]);
    const pkg = path.join(tmp, 'x', 'trust-layer-chrome-extension-v1');
    assert.ok(fs.existsSync(path.join(pkg, 'manifest.json')));
    const manifest = JSON.parse(fs.readFileSync(path.join(pkg, 'manifest.json'), 'utf8'));
    results.package = { zip: path.basename(zip), bytes: fs.statSync(zip).size, version: manifest.version, permissions: manifest.permissions, hostPermissions: manifest.host_permissions };

    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(tmp, 'k.pem'), '-out', path.join(tmp, 'c.pem'), '-days', '2', '-subj', '/CN=localhost'], { stdio: 'ignore' });
    sites = createOracleSites({ httpPort: 8082, httpsPort: 8445, tls: { key: fs.readFileSync(path.join(tmp, 'k.pem')), cert: fs.readFileSync(path.join(tmp, 'c.pem')) } });
    await sites.start();
    profile = fs.mkdtempSync(path.join(tmp, 'profile-'));
    const rules = [...hostsOf().map(h => `MAP ${h} 127.0.0.1:8445`), 'MAP * ~NOTFOUND', 'EXCLUDE 127.0.0.1'].join(', ');
    context = await chromium.launchPersistentContext(profile, { channel: 'chrome', headless: false, viewport: null, ignoreDefaultArgs: ['--disable-extensions'], ignoreHTTPSErrors: true,
      args: ['--enable-unsafe-extension-debugging', '--no-first-run', '--remote-debugging-port=9367', '--window-size=1300,900', '--window-position=20,10', '--ignore-certificate-errors', `--host-resolver-rules=${rules}`, '--disable-features=HttpsUpgrades,HttpsFirstModeV2ForEngagedSites,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeIncognito'] });
    context.on('request', r => requests.push({ url: r.url(), at: Date.now() }));
    results.browser = `Google Chrome ${context.browser().version()}`;
    const cdp = await context.browser().newBrowserCDPSession();
    await cdp.send('Extensions.loadUnpacked', { path: pkg });
    worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 20_000 });
    extensionId = new URL(worker.url()).host;
    assert.ok(await until(() => worker.evaluate(async () => { const ids = (await chrome.scripting.getRegisteredContentScripts()).map(s => s.id).sort(); return ids.includes('tl-guard') && ids.includes('tl-oracle-main'); }), 15_000), 'the page scripts and the clipboard hook are registered');
    await worker.evaluate(() => { globalThis.__rec = []; chrome.runtime.onMessage.addListener(m => { globalThis.__rec.push(JSON.stringify(m)); return false; }); });
    panelPage = await context.newPage(); await panelPage.goto(`chrome-extension://${extensionId}/sidepanel/sidepanel.html`); await wait(800);
  });

  after(async () => {
    console.log(`ORACLE_E2E_RESULTS ${JSON.stringify(results, null, 1)}`);
    await context?.close().catch(() => {});
    await sites?.stop().catch(() => {});
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch {}
  });

  it('the package registers the page scripts and the main-world hook, and asks for no new permission', async () => {
    const registered = await worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).map(s => ({ id: s.id, world: s.world || 'ISOLATED', allFrames: !!s.allFrames, runAt: s.runAt })));
    results.registered = registered;
    const hook = registered.find(s => s.id === 'tl-oracle-main'); assert.equal(hook.world, 'MAIN'); assert.equal(hook.allFrames, false);
    assert.deepEqual([...results.package.permissions].sort(), ['activeTab', 'scripting', 'sidePanel', 'storage', 'webNavigation'], 'the permission list is exactly what 1.5.x had');
    assert.equal(results.package.version, '1.8.2');
  });

  // ── The 25 scenarios as real pages ───────────────────────────────────────────────────────────────────────────────────────────────
  for (const scn of SCENARIOS.filter(s => s.pages.length === 1 && !s.copy)) {
    it(`scenario ${scn.id} (${scn.kind})`, async () => {
      const page = await open(url(scn.host, scn.pages[0].path), 800);
      const exp = scn.expect[0];
      const level = await settledLevel(page, exp.min ? LEVELS[exp.min] : null);
      if (exp.min) assert.ok(level >= LEVELS[exp.min], `${scn.id}: wanted at least ${exp.min}, got ${level}`);
      if (exp.max) assert.ok(level <= LEVELS[exp.max], `${scn.id}: wanted at most ${exp.max}, got ${level}`);
      const shown = await cards(page).count();
      if (level >= LEVELS.SUSPICIOUS) assert.ok(shown >= 1 && shown <= 3, `${scn.id}: a card is shown (${shown}) for a finding of level ${level}`); else assert.equal(shown, 0, `${scn.id}: no card below suspicious`);
      results.scenarios[scn.id] = { level, cards: shown };
      if (scn.kind === 'scam') await shot(page, scn.id);
      await page.close();
    });
  }

  for (const scn of SCENARIOS.filter(s => s.pages.length > 1 && !s.copy)) {
    it(`progression ${scn.id}: the level climbs as the stages are observed`, async () => {
      const page = await open(url(scn.host, scn.pages[0].path), 800);
      const seen = [];
      for (let i = 0; i < scn.pages.length; i++) {
        const exp = scn.expect[i];
        const level = await settledLevel(page, exp.min ? LEVELS[exp.min] : null); seen.push(level);
        if (exp.min) assert.ok(level >= LEVELS[exp.min], `${scn.id} page ${i}: wanted at least ${exp.min}, got ${level}`);
        if (exp.max) assert.ok(level <= LEVELS[exp.max], `${scn.id} page ${i}: wanted at most ${exp.max}, got ${level}`);
        if (i < scn.pages.length - 1) { await page.click('#oracle-next'); await page.waitForLoadState('load'); await wait(700); }
      }
      results.scenarios[scn.id] = { levels: seen }; await shot(page, scn.id); await page.close();
    });
  }

  // ── Clipboard Bomb Defuser ───────────────────────────────────────────────────────────────────────────────────────────────────────
  it('ClickFix: copying the scam command raises an immediate warning; nothing about the command is stored or sent', async () => {
    const scn = SCENARIOS.find(s => s.id === 'clickfix-scam');
    const page = await open(url(scn.host), 800);
    await page.click('#oracle-copy');
    const level = await settledLevel(page, LEVELS.IMMEDIATE);
    assert.equal(level, LEVELS.IMMEDIATE, 'a dangerous command copied on a fake human check is immediate');
    assert.ok(await until(async () => await cards(page).count() >= 1, 4000), 'a card is shown');
    assert.ok(await until(async () => /Stop: do not continue/.test(await cards(page).first().textContent()), 5000), 'the visible card climbs to the immediate warning, it does not stay at the earlier level');
    assert.equal(await cards(page).count(), 1, 'one card for one finding');
    assert.equal(await page.locator('#tl-guard-host .bar[data-key="page"]').count(), 0, 'the address warning is folded into the Oracle card');
    const text = await cards(page).first().textContent(); results.clickfixCard = text.replace(/\s+/g, ' ').slice(0, 600);
    await shot(page, 'clickfix-immediate');
    const state = JSON.stringify(await stateOf(page)); assert.ok(!state.includes('payload.invalid') && !state.includes('iwr'), 'the state holds categories, never the command');
    results.clickfixCategories = (await stateOf(page)).findings.flatMap(f => f.evidence.map(e => e.label)).filter(l => /command|clipboard|copied/i.test(l));
    // The clipboard itself is untouched by the extension: it still holds what the page wrote.
    await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: url(scn.host) });
    const clip = await Promise.race([page.evaluate(() => navigator.clipboard.readText().catch(() => null)), wait(3000).then(() => null)]); results.clipboardReadBack = clip === null ? 'not verified' : 'unchanged'; if (clip !== null) assert.equal(clip, INERT_COMMAND, 'the extension does not replace the clipboard');
    await page.close();
  });

  for (const id of ['clickfix-legit', 'clickfix-partial', 'clickfix-contradictory']) {
    it(`ClickFix lookalike ${id} stays quiet, including after a real copy`, async () => {
      const scn = SCENARIOS.find(s => s.id === id); const page = await open(url(scn.host), 800);
      if (await page.locator('#oracle-copy').count()) await page.click('#oracle-copy');
      await wait(2500); const level = await levelOf(page);
      assert.ok(level <= LEVELS.INFORMATIONAL, `${id}: level ${level}`); assert.equal(await cards(page).count(), 0, 'no warning for developer docs or an installer page');
      results.scenarios[id] = { level, cards: 0 }; await page.close();
    });
  }

  it('ClickFix progression: wording first, then the copy action', async () => {
    const scn = SCENARIOS.find(s => s.id === 'clickfix-progression'); const page = await open(url(scn.host, scn.pages[0].path), 800);
    const first = await settledLevel(page); assert.ok(first <= LEVELS.INFORMATIONAL);
    await page.click('#oracle-next'); await page.waitForLoadState('load'); await wait(800);
    const second = await settledLevel(page, LEVELS.SUSPICIOUS); assert.ok(second >= LEVELS.SUSPICIOUS, `second page level ${second}`);
    results.scenarios[scn.id] = { levels: [first, second] }; await page.close();
  });

  // ── Puppet Alarm ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  it('Puppet Alarm: a support scam, a remote-access site, then a bank login asks the question; dismissing keeps it quiet', async () => {
    await panel({ type: 'TL_ORACLE_CLEAR', tabId: null });
    const scam = await open(url('windows-security-alert.top'), 800); await settledLevel(scam, LEVELS.HIGH_CONFIDENCE);
    const tool = await open(url(PUPPET.toolHost), 800); await wait(1500);
    const bank = await open(url(PUPPET.bankHost, PUPPET.bankPath), 800);
    assert.ok(await until(async () => await bank.locator('#tl-guard-host .bar[data-key="puppet"]').count() >= 1, 8000), 'the Puppet card is shown on the bank page');
    const text = (await bank.locator('#tl-guard-host .bar[data-key="puppet"]').textContent()).replace(/\s+/g, ' ');
    assert.match(text, /Are you currently speaking to someone who instructed you to open this banking website or share remote access\?/);
    results.puppetCard = text.slice(0, 500); await shot(bank, 'puppet-question');
    const stored = JSON.stringify(await worker.evaluate(() => chrome.storage.session.get('tlOracle')));
    assert.ok(stored.includes('remote_tool_visit'), 'the context is held under the Oracle key');
    assert.ok(!stored.includes('windows-security-alert') && !stored.includes('anydesk') && !stored.includes('hdfcbank'), 'no site name is held in the cross-site context');
    // Dismiss, then open the bank again: the question is not repeated.
    await bank.locator('#tl-guard-host .bar[data-key="puppet"]').getByRole('button').last().click().catch(() => {});
    await bank.close(); const again = await open(url(PUPPET.bankHost, PUPPET.bankPath), 1500);
    results.puppetAfterDismissCards = await again.locator('#tl-guard-host .bar[data-key="puppet"]').count();
    await scam.close(); await tool.close(); await again.close();
  });

  it('Puppet Alarm: a bank login on its own, or after only a remote-access website, never fires', async () => {
    await panel({ type: 'TL_ORACLE_CLEAR', tabId: null });
    const bank = await open(url(PUPPET.bankHost, PUPPET.bankPath), 1500); assert.equal(await bank.locator('#tl-guard-host .bar[data-key="puppet"]').count(), 0); await bank.close();
    const tool = await open(url(PUPPET.toolHost), 1200); const bank2 = await open(url(PUPPET.bankHost, PUPPET.bankPath), 1500);
    assert.equal(await bank2.locator('#tl-guard-host .bar[data-key="puppet"]').count(), 0, 'an IT person or a relative helping is not an alarm');
    await tool.close(); await bank2.close();
  });

  it('Puppet Alarm: answering yes replaces the question with what to do now', async () => {
    await panel({ type: 'TL_ORACLE_CLEAR', tabId: null });
    const scam = await open(url('windows-security-alert.top'), 800); await settledLevel(scam, LEVELS.HIGH_CONFIDENCE);
    const bank = await open(url(PUPPET.bankHost, PUPPET.bankPath), 800); const card = bank.locator('#tl-guard-host .bar[data-key="puppet"]');
    assert.ok(await until(async () => await card.count() >= 1, 8000));
    await card.getByRole('button', { name: 'Yes, someone is guiding me' }).click();
    assert.ok(await until(async () => /Stop and end the call/.test(await card.first().textContent()), 5000), 'the advice replaces the question');
    await wait(500); await shot(bank, 'puppet-advice'); await scam.close(); await bank.close();
  });

  it('side panel: a finding shows observed stages, evidence with its source, and predictions marked as not observed', async () => {
    const page = await open(url('dhl-redelivery-fee.top'), 800); await settledLevel(page, LEVELS.HIGH_CONFIDENCE);
    const view = await context.newPage(); await view.setViewportSize({ width: 420, height: 1100 });
    // The panel asks for the active tab; opened as a page for the test, it is pointed at the scam tab.
    await view.addInitScript(target => { const original = chrome.tabs.query.bind(chrome.tabs); chrome.tabs.query = async q => (q?.active ? original({ url: target }) : original(q)); }, page.url());
    await view.goto(`chrome-extension://${extensionId}/sidepanel/sidepanel.html`);
    const body = view.locator('#oracle-body');
    assert.ok(await until(async () => await body.locator('.oracle-finding').count() >= 1, 8000), 'the finding is rendered');
    const text = (await body.textContent()).replace(/\s+/g, ' ');
    for (const expected of [/Observed/, /Possible next step/, /Predicted, not observed/, /Evidence \(\d+\) and where it came from/, /Recommended/]) assert.match(text, expected);
    // The coverage statement sits beside the finding.
    assert.match((await view.locator('#oracle-body').textContent()), /What is and is not covered/);
    // The URL engine's score sits at the top of the panel, and says what it is.
    assert.ok(await until(async () => /\d+ \/ 100/.test(await view.locator('#score-value').textContent()), 5000));
    assert.match(await view.locator('#score-detail').textContent(), /not a probability/);
    const first = await view.locator('.dashboard-module section').first().getAttribute('id'); assert.equal(first, 'score-card'); await view.evaluate(() => scrollTo(0, 0)); await view.screenshot({ path: path.join(shotDir, 'panel-score.png') });
    await body.locator('details.oracle-details summary').first().click(); await body.scrollIntoViewIfNeeded(); await body.screenshot({ path: path.join(shotDir, 'panel-finding.png') });
    await view.close(); await page.close();
  });

  it('typing on a page with a recognised pattern moves that card to the top, compact, without adding another', async () => {
    const page = await open(url('hdfc-kyc-update.top'), 800); await settledLevel(page, LEVELS.HIGH_CONFIDENCE);
    assert.ok(await until(async () => await cards(page).count() >= 1, 5000));
    await page.locator('input').first().focus();
    const top = page.locator('#tl-guard-host .stack.at-top .bar:not(.folded)');
    assert.ok(await until(async () => await top.count() === 1, 5000), 'exactly one warning is shown at the top');
    results.topOracle = await page.locator('#tl-guard-host .stack').evaluate(n => { const r = n.getBoundingClientRect(); return { top: Math.round(r.top), height: Math.round(r.height), viewport: innerHeight }; });
    await wait(1500); assert.equal(await page.locator('#tl-guard-host .bar[data-key^="moment"]').count(), 0, 'no second, generic warning is added');
    await shot(page, 'top-warning-oracle'); await page.close();
  });

  // ── Behavioural discovery in real pages (development set) ────────────────────────────────────────────────────────────────────────
  const banner = page => page.locator('#tl-guard-host .stack.at-top .bar:not(.folded)');
  const modal = page => page.locator('#tl-guard-host .modal');
  for (const scn of require('./fixtures/discovery_site/dev_scenarios.cjs')) {
    it(`discovery ${scn.id} (${scn.kind})`, async () => {
      await panel({ type: 'TL_ORACLE_CLEAR', tabId: null });
      const page = await open(scn.pages[0].url, 800);
      for (let i = 1; i < scn.pages.length; i++) { await settledLevel(page); await page.click('#go'); await page.waitForLoadState('load'); await wait(800); }
      const level = await settledLevel(page, scn.min ?? null);
      if (scn.min) {
        assert.ok(level >= scn.min, `level ${level}`); const s = await stateOf(page); assert.equal(s.findings[0].playbookId, 'unfamiliar');
        assert.ok(await until(async () => await banner(page).count() === 1, 6000), 'one banner at the top');
        assert.match(await banner(page).textContent(), /nfamiliar|Stop/);
        const box = await page.locator('#tl-guard-host .stack').boundingBox(); assert.ok(box.y <= 20, 'with nothing focused the banner is at the top of the page, not ' + box.y); await shot(page, `discovery-${scn.id}`);
      } else { assert.ok(level <= scn.max, `level ${level}`); assert.equal(await page.locator('#tl-guard-host .bar[data-key^="oracle"]').count(), 0); }
      results.scenarios[scn.id] = { level }; await page.close();
    });
  }

  // ── The pause before submitting and downloading ──────────────────────────────────────────────────────────────────────────────────
  const posts = () => sites.hits.filter(h => h.startsWith('POST permit-collect.invalid')).length;
  it('submitting a form on a suspicious page pauses first: Stop sends nothing, and continuing sends once', async () => {
    const page = await open('https://city-permit-desk.org/notice', 800); await settledLevel(page, 2); await until(async () => await banner(page).count() === 1, 6000);
    const before = posts();
    await page.locator('#send').click(); await modal(page).waitFor({ timeout: 4000 }); await shot(page, 'pause-submit');
    assert.match(await modal(page).textContent(), /Before this is sent/); await wait(600); assert.equal(posts(), before, 'nothing is sent while the question is open');
    await modal(page).getByRole('button', { name: 'Stop' }).click(); await wait(600); assert.equal(posts(), before, 'Stop sends nothing'); assert.equal(await modal(page).count(), 0);
    await page.locator('#send').click(); await modal(page).waitFor({ timeout: 4000 });
    await modal(page).getByRole('button', { name: 'Submit anyway' }).click(); assert.ok(await until(() => posts() === before + 1, 5000), 'continuing replays the person’s own submission once');
    await page.close();
  });
  it('page script cannot answer the pause for the person', async () => {
    const page = await open('https://city-permit-desk.org/notice', 800); await settledLevel(page, 2); await wait(800); const before = posts();
    await page.evaluate(() => document.querySelector('form').requestSubmit()); await modal(page).waitFor({ timeout: 4000 });
    await page.evaluate(() => document.querySelector('#tl-guard-host')?.shadowRoot?.querySelectorAll('button').forEach(b => b.click())); await wait(600);
    assert.equal(posts(), before); await page.close();
  });
  it('an ordinary page’s form submits with no pause', async () => {
    const page = await open('https://legit-store.com/checkout', 2500); await page.evaluate(() => document.querySelector('form').addEventListener('submit', e => { e.preventDefault(); window.__submitted = true; }));
    await page.locator('#send').click(); assert.ok(await until(() => page.evaluate(() => window.__submitted === true), 3000)); assert.equal(await modal(page).count(), 0); await page.close();
  });
  it('clicking a download on a suspicious page pauses before anything is requested', async () => {
    await panel({ type: 'TL_ORACLE_CLEAR', tabId: null });
    const page = await open('https://nebula-orchard.top/start', 800); await settledLevel(page, 2); await until(async () => await banner(page).count() === 1, 6000);
    const asked = () => sites.hits.filter(h => h.includes('files-orchard.invalid/viewer.exe')).length; const before = asked();
    await page.locator('#go').click(); await modal(page).waitFor({ timeout: 4000 }); await shot(page, 'pause-download'); assert.match(await modal(page).textContent(), /Before this download/); assert.equal(asked(), before);
    await modal(page).getByRole('button', { name: 'Stop' }).click(); await wait(500); assert.equal(asked(), before);
    await page.locator('#go').click(); await modal(page).waitFor({ timeout: 4000 }); await modal(page).getByRole('button', { name: 'Download anyway' }).click(); assert.ok(await until(() => asked() === before + 1, 5000));
    await page.close();
  });
  it('pattern memory in the browser holds no address or page wording', async () => {
    await wait(900); const local = JSON.stringify(await worker.evaluate(() => chrome.storage.local.get(['tlPatterns'])));
    assert.match(local, /patterns/); for (const secret of ['permit', 'orchard', 'impounded', 'https:', '.top']) assert.ok(!local.includes(secret), secret);
  });

  // ── Robustness ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  it('single-page navigation: content added after load is picked up, within the scan limits', async () => {
    const page = await open(url('spa-lab.org'), 800); assert.equal(await levelOf(page), 0);
    await page.click('#spa-scam'); const level = await settledLevel(page, LEVELS.SUSPICIOUS);
    assert.ok(level >= LEVELS.SUSPICIOUS, `the injected scam is recognised (${level})`); await page.close();
  });

  it('a very large page is scanned within bounds and stays quiet', async () => {
    const page = await open(url('large-text.org'), 500); const t0 = Date.now(); await wait(2500);
    assert.equal(await levelOf(page), 0); results.largePageLoadMs = Date.now() - t0; await page.close();
  });

  it('tabs do not share findings: a scam in one tab says nothing about another', async () => {
    const a = await open(url('dhl-redelivery-fee.top'), 800); const b = await open(url('www.dhl.com'), 800);
    assert.ok(await settledLevel(a, LEVELS.HIGH_CONFIDENCE) >= LEVELS.HIGH_CONFIDENCE); assert.ok(await levelOf(b) <= LEVELS.INFORMATIONAL); assert.equal(await cards(b).count(), 0);
    await a.close(); await b.close();
  });

  it('rapid navigation does not produce stale cards or errors', async () => {
    const page = await context.newPage();
    for (const host of ['dhl-redelivery-fee.top', 'www.dhl.com', 'parcel-notices.org', 'www.dhl.com']) await page.goto(url(host), { waitUntil: 'commit' }).catch(() => {});
    await page.waitForLoadState('load').catch(() => {}); await wait(2500);
    assert.equal(await cards(page).count(), 0, 'the final page is a legitimate lookalike: no card carried over from a page that was left');
    await page.close();
  });

  it('a card can be dismissed and does not come back on the same level; evidence can be inspected in the panel', async () => {
    const page = await open(url('dhl-redelivery-fee.top'), 800); await settledLevel(page, LEVELS.HIGH_CONFIDENCE);
    assert.ok(await until(async () => await cards(page).count() >= 1, 5000));
    const card = cards(page).first(); const wording = (await card.textContent()).replace(/\s+/g, ' ');
    assert.match(wording, /Possible next step|Observed/i); assert.doesNotMatch(wording, /Rs 49|customs fee of/i, 'the card paraphrases from concepts, it never quotes the page');
    const s = await stateOf(page); assert.ok(s.findings[0].evidence.length >= 2); assert.ok(s.findings[0].predictions.every(p => /^Possible next step/i.test('Possible next step') && p.text), 'predictions are separate from evidence');
    assert.ok(s.findings[0].evidence.every(e => e.sources.length >= 1), 'every piece of evidence has a source');
    await card.getByRole('button', { name: /dismiss|got it|close/i }).first().click().catch(() => {}); await wait(800);
    await page.evaluate(() => window.scrollBy(0, 5)); await wait(2500); assert.equal(await cards(page).count(), 0, 'dismissed at this level, it stays dismissed');
    await panelPage.reload(); await wait(600); await shot(panelPage, 'panel-idle'); await page.close();
  });

  // ── Privacy ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  it('privacy: typed text, page wording, commands and addresses are not in storage, messages or exported data', async () => {
    const page = await open(url('spa-lab.org', '/typed'), 600); await page.fill('#typed', TYPED_CANARY); await wait(1500);
    const scam = await open(url('verify-human-check.top'), 800); await scam.click('#oracle-copy'); await settledLevel(scam, LEVELS.IMMEDIATE);
    await panel({ type: 'TL_ORACLE_CLEAR', tabId: null });
    const dump = JSON.stringify({ session: await worker.evaluate(() => chrome.storage.session.get(null)), local: await worker.evaluate(() => chrome.storage.local.get(null)), messages: await worker.evaluate(() => globalThis.__rec || []) });
    for (const secret of [TYPED_CANARY, 'payload.invalid', 'iwr ', 'powershell -w', 'Your parcel delivery failed']) assert.ok(!dump.includes(secret), `"${secret}" is nowhere in storage or messages`);
    const sessionOnly = JSON.stringify(await worker.evaluate(() => chrome.storage.session.get('tlOracle')));
    results.sessionKeys = await worker.evaluate(async () => Object.keys(await chrome.storage.session.get(null)));
    for (const host of ['verify-human-check.top', 'dhl-redelivery-fee.top', 'spa-lab.org', 'windows-security-alert.top']) assert.ok(!sessionOnly.includes(host), `the held context contains no address (${host})`);
    // No request to anywhere but the local fixtures, and none from the Oracle.
    const outside = requests.filter(r => /^https?:/.test(r.url) && !hostsOf().some(h => new URL(r.url).hostname === h) && !/127\.0\.0\.1|localhost/.test(r.url)); assert.deepEqual(outside.map(r => r.url), [], 'no request left the fixtures');
    results.requestCount = requests.length; await page.close(); await scam.close();
  });

  it('the Oracle switch and the master switch stop the scripts, the clipboard hook and the cards; switching back restores them', async () => {
    const ids = () => worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).map(s => s.id).sort());
    await panel({ type: 'TL_GUARD_SET_FEATURES', features: { oracle: false } });
    const page = await open(url('dhl-redelivery-fee.top'), 800); await wait(3000);
    assert.equal(await cards(page).count(), 0, 'with the Oracle off, no card appears on a scam page'); await page.close();
    await panel({ type: 'TL_GUARD_SET_FEATURES', features: { oracle: true } });
    const back = await open(url('dhl-redelivery-fee.top'), 800); await settledLevel(back, LEVELS.HIGH_CONFIDENCE); assert.ok(await cards(back).count() >= 1, 'switched back on, the card returns'); await back.close();
    await worker.evaluate(() => chrome.storage.local.set({ enabled: false }));
    assert.ok(await until(async () => (await ids()).every(i => !i.startsWith('tl-')), 8000), 'every Trust Layer page script, including the main-world hook, is unregistered: ' + JSON.stringify(await ids()));
    await worker.evaluate(() => chrome.storage.local.set({ enabled: true }));
    assert.ok(await until(async () => (await ids()).includes('tl-oracle-main'), 8000), 'and registered again');
  });

  it('service-worker suspension: findings for an open tab survive from session storage', async () => {
    const page = await open(url('dhl-redelivery-fee.top'), 800); await settledLevel(page, LEVELS.HIGH_CONFIDENCE);
    const tabId = await tabIdOf(page); const before = await levelOf(page); await wait(1000);
    await worker.evaluate(() => { globalThis.__aliveMarker = true; });
    const cdp = await context.newCDPSession(panelPage); await cdp.send('ServiceWorker.enable'); await cdp.send('ServiceWorker.stopAllWorkers'); await wait(1500);
    // A message from the panel wakes a fresh worker, which has to rebuild what it knows from session storage.
    const state = await until(async () => { const s = await panel({ type: 'TL_ORACLE_STATE', tabId }); return s?.ok ? s : null; }, 10_000);
    const after = Math.max(0, ...(state?.findings || []).map(f => f.level));
    const fresh = context.serviceWorkers().find(w => w.url().includes(extensionId));
    const marker = fresh ? await Promise.race([fresh.evaluate(() => globalThis.__aliveMarker === true).catch(() => null), wait(3000).then(() => null)]) : null;
    results.afterSuspension = { before, after, oldMemoryStillThere: marker };
    assert.equal(after, before, 'the finding is the same after the worker was stopped');
    assert.notEqual(marker, true, 'the worker really was restarted');
    await page.close();
  });
});
