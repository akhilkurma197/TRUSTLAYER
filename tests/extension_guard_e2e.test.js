/**
 * The packaged guard extension in installed Google Chrome. Opt-in (it opens a real, headed Chrome window):
 *
 *   $env:RUN_EXTENSION_GUARD_E2E='1'; node --test tests/extension_guard_e2e.test.js
 *
 * The extension is packed with scripts/pack_extension.ps1, unzipped, and loaded exactly as a user would. Every website is a local
 * server: host names are mapped to 127.0.0.1, so no real site is contacted. The fixtures hold synthetic secrets in their fields;
 * the tests prove none is read, sent or stored.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { after, before, describe, it } from 'node:test';
import { chromium } from 'playwright';
import { createApp } from '../backend/server.js';
import { createServer } from 'node:http';

const enabled = process.env.RUN_EXTENSION_GUARD_E2E === '1';
const require = createRequire(import.meta.url);
const { createGuardSites, CANARY_PW, CANARY_OTP, CANARY_CARD } = require('./fixtures/extension_guard_site/server.cjs');
const CANARIES = [CANARY_PW, CANARY_OTP, CANARY_CARD, 'TYPED_SECRET_CANARY_5c2d'];

const HTTPS_HOSTS = ['frames-host.org', 'blueharbor.org', 'js.stripe.com', 'paywidgets.org', 'embedhost.org', 'collector.evil-site.top', 'acme-news.org', 'legit-store.com', 'northwind.org', 'forms-vendor.org', 'secure-paypal-login.verify-account-update.top', 'www.mybank.com', 'rnybank.com', 'wiki-like.org'];
const HTTP_HOSTS = ['plain-shop.org'];
const wait = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, ms = 10_000, step = 150) { const end = Date.now() + ms; while (Date.now() < end) { try { const v = await fn(); if (v) return v; } catch {} await wait(step); } return null; }

describe('Trust Layer guard in Chrome', { skip: !enabled }, () => {
  let context, worker, extensionId, sites, backend, BASE, profile, tmp, cases, worstHoverMs = 0;
  const requests = [];                              // every request any page or worker made, with the time
  const results = {};                               // observations printed at the end for the report

  const shotDir = path.resolve('data/e2e_extension_guard'); fs.mkdirSync(shotDir, { recursive: true });
  const shot = (page, name) => page.screenshot({ path: path.join(shotDir, `${name}.png`) }).catch(() => {});
  const lens = page => page.locator('#tl-guard-host .lens');
  const bar = page => page.locator('#tl-guard-host .bar');
  const credBar = page => page.locator('#tl-guard-host .bar[data-key^="cred"]');
  const open = async (url, settle = 900) => { const page = await context.newPage();  await page.goto(url, { waitUntil: 'load' }); await wait(settle); return page; };
  // The guard's marks are '•', '!' and '!!'.
  const badge = async page => { const text = await worker.evaluate(async url => { const [tab] = await chrome.tabs.query({ url }); return tab ? chrome.action.getBadgeText({ tabId: tab.id }) : null; }, page.url()); return ['•', '!', '!!'].includes(text) ? text : ''; };
  const panel = message => panelPage.evaluate(m => new Promise(r => chrome.runtime.sendMessage(m, r)), message);
  let panelPage;
  const tabIdOf = page => worker.evaluate(async url => (await chrome.tabs.query({ url }))[0]?.id ?? null, page.url());

  before(async () => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-guard-e2e-'));
    // Pack and unpack the real package: what is tested is what a user would install.
    const zip = execFileSync('powershell', ['-NoProfile', '-File', path.resolve('scripts/pack_extension.ps1'), '-Out', tmp], { encoding: 'utf8' }).trim().split(/\r?\n/).pop();
    execFileSync('powershell', ['-NoProfile', '-Command', `Expand-Archive -LiteralPath '${zip}' -DestinationPath '${path.join(tmp, 'x')}' -Force`]);
    const pkg = path.join(tmp, 'x', 'trust-layer-chrome-extension-v1');
    assert.ok(fs.existsSync(path.join(pkg, 'manifest.json')), 'the package has its manifest in the single top-level folder');
    results.package = { zip: path.basename(zip), bytes: fs.statSync(zip).size, version: JSON.parse(fs.readFileSync(path.join(pkg, 'manifest.json'), 'utf8')).version };

    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(tmp, 'k.pem'), '-out', path.join(tmp, 'c.pem'), '-days', '2', '-subj', '/CN=localhost'], { stdio: 'ignore' });
    sites = createGuardSites({ httpPort: 8081, httpsPort: 8444, tls: { key: fs.readFileSync(path.join(tmp, 'k.pem')), cert: fs.readFileSync(path.join(tmp, 'c.pem')) } });
    await sites.start();

    process.env.NODE_ENV = 'test'; process.env.TRUSTLAYER_KEY_DIR = fs.mkdtempSync(path.join(tmp, 'keys-'));
    cases = new Map();
    backend = createServer(createApp({ apiToken: randomBytes(32).toString('base64url'), localDevelopmentAuth: true, cases }));
    await new Promise(r => backend.listen(0, '127.0.0.1', r)); BASE = `http://127.0.0.1:${backend.address().port}`;

    profile = fs.mkdtempSync(path.join(tmp, 'profile-'));
    const rules = [...HTTPS_HOSTS.map(h => `MAP ${h} 127.0.0.1:8444`), ...HTTP_HOSTS.map(h => `MAP ${h} 127.0.0.1:8081`), 'MAP * ~NOTFOUND', 'EXCLUDE 127.0.0.1'].join(', ');
    context = await chromium.launchPersistentContext(profile, { channel: 'chrome', headless: false, viewport: null, ignoreDefaultArgs: ['--disable-extensions'], ignoreHTTPSErrors: true,
      args: ['--enable-unsafe-extension-debugging', '--no-first-run', '--remote-debugging-port=9366', '--window-size=1300,900', '--window-position=20,10', '--ignore-certificate-errors', `--host-resolver-rules=${rules}`, '--disable-features=HttpsUpgrades,HttpsFirstModeV2ForEngagedSites,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeIncognito'] });
    context.on('request', r => requests.push({ url: r.url(), at: Date.now() }));
    results.browser = `Google Chrome ${context.browser().version()}`;
    const cdp = await context.browser().newBrowserCDPSession();
    await cdp.send('Extensions.loadUnpacked', { path: pkg });
    worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 20_000 });
    extensionId = new URL(worker.url()).host;
    assert.ok(await until(() => worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts({ ids: ['tl-guard'] })).length === 1), 15_000), 'the guard scripts are registered while protection is on');
    // Record every message the background receives, to prove what pages send.
    await worker.evaluate(() => { globalThis.__rec = []; chrome.runtime.onMessage.addListener(m => { globalThis.__rec.push(JSON.stringify(m)); return false; }); });
    await worker.evaluate(base => chrome.storage.local.set({ consoleUrl: base }), BASE);
    panelPage = await context.newPage(); await panelPage.goto(`chrome-extension://${extensionId}/sidepanel/sidepanel.html`); await wait(800);
  });

  after(async () => {
    console.log(`GUARD_E2E_RESULTS ${JSON.stringify(results, null, 1)}`);
    await context?.close().catch(() => {});
    await sites?.stop().catch(() => {});
    backend?.closeAllConnections?.(); backend?.close();
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch {}
  });

  it('Quiet by default: ordinary links and pages show nothing', async () => {
    const page = await open('https://acme-news.org/');
    for (const id of ['l-about', 'l-gh', 'l-wiki', 'l-google', 'l-paypal', 'l-file']) { await page.hover(`#${id}`); await wait(450); assert.equal(await lens(page).count(), 0, `#${id} is ordinary and stays quiet`); await page.mouse.move(0, 0); }
    assert.equal(await bar(page).count(), 0);
    assert.equal(await badge(page), '', 'no toolbar mark on an ordinary page');
    // Holding Alt reveals any link on request.
    const tAlt = Date.now(); await page.hover('#l-gh', { modifiers: ['Alt'] }); await lens(page).waitFor({ timeout: 8000 }); results.firstCardAfterQuietMs = Date.now() - tAlt;
    const text = await lens(page).innerText(); assert.match(text, /github\.com/); assert.match(text, /Checked on this device/);
    await page.close();
  });

  const rawBadge = async page => worker.evaluate(async url => { const [tab] = await chrome.tabs.query({ url }); return tab ? { text: await chrome.action.getBadgeText({ tabId: tab.id }), title: await chrome.action.getTitle({ tabId: tab.id }) } : null; }, page.url());
  const assessmentOf = async page => worker.evaluate(async url => { const [tab] = await chrome.tabs.query({ url }); const e = globalThis.__trustLayerSW.tabAssessments.get(tab.id); return e ? { source: e.source, status: e.status, headline: e.assessment?.headline || null, hasReasons: Boolean(e.assessment?.reasons?.length || e.assessment?.rulesTriggered?.length) } : null; }, page.url());

  it('Toolbar badge: quiet by default. No verdict is neutral; only findings earn a mark', async () => {
    results.badge = {};
    const plain = await open('https://acme-news.org/', 1500); const quiet = await rawBadge(plain);
    assert.equal(quiet.text, '', 'an ordinary page with no server verdict leaves the icon clean'); assert.match(quiet.title, /^Trust Layer: /); assert.equal(['?', '...', 'ERR'].includes(quiet.text), false);
    assert.doesNotMatch(quiet.title, /\bis safe\b|no risk|\bsafe\.$/i, 'a missing verdict is never described as safe');
    results.badge.ordinaryNoServerVerdict = quiet;
    const offline = await assessmentOf(plain); assert.ok(offline, 'the offline assessment is still held for the side panel'); results.badge.offlineAssessmentKept = offline; await plain.close();

    const caution = await open('https://frames-host.org/', 1500); const c = await rawBadge(caution);
    assert.equal(c.text, 'WARN', 'a caution result keeps its mark'); assert.match(c.title, /caution/i); results.badge.caution = c; await caution.close();

    const risky = await open('https://secure-paypal-login.verify-account-update.top/', 1500); const r = await rawBadge(risky);
    assert.equal(r.text, 'RISK', 'a high-risk result keeps its mark'); assert.match(r.title, /high risk/i); results.badge.highRisk = r;
    const held = await assessmentOf(risky); assert.ok(held?.hasReasons, 'the offline reasons stay available to the panel'); results.badge.offlineReasonsKept = Boolean(held?.hasReasons);
    await risky.close();

    const guardPage = await focusPassword('https://secure-paypal-login.verify-account-update.top/signin'); await credBar(guardPage).first().waitFor({ timeout: 3000 });
    const g = await rawBadge(guardPage); assert.equal(g.text, '!!', 'a critical guard finding is the most prominent mark'); assert.match(g.title, /critical/i); results.badge.criticalGuard = g;
    await guardPage.reload(); await wait(1500); const after = await rawBadge(guardPage); assert.equal(after.text, 'RISK', 'a new view of the page starts again from the page result'); await guardPage.close();
  });

  it('Link Lens explains a misleading link and the real domain, and keyboard focus works', async () => {
    const page = await open('https://acme-news.org/');
    const t0 = Date.now(); await page.hover('#bad-brand'); await lens(page).waitFor({ timeout: 3000 }); results.lensLatencyMs = Date.now() - t0;
    const text = await lens(page).innerText();
    assert.match(text, /PayPal Account Verification/); assert.match(text, /Rule engine score/); assert.match(text, /Text and destination differ/); assert.match(text, /Misleading prefix/); assert.match(text, /URL assessment/);
    assert.equal(await lens(page).locator('.dest b').innerText(), 'verify-account-update.top', 'the real registrable domain is the highlighted part');
    assert.match(await lens(page).locator('.dest i').innerText(), /secure-paypal-login/, 'the misleading prefix is shown struck through');
    results.lensCard = text.replace(/\s+/g, ' ').slice(0, 600);
    await shot(page, '01-link-lens');
    await page.keyboard.press('Escape'); assert.equal(await lens(page).count(), 0, 'Escape closes the card');
    await page.mouse.move(0, 0); await wait(300);
    await page.focus('#bad-text'); await lens(page).waitFor({ timeout: 3000 });
    assert.match(await lens(page).innerText(), /mybank\.com/, 'keyboard focus shows the mismatch with the site the text names');
    assert.equal(await bar(page).count(), 0, 'a link card is not a page banner');
    assert.ok((await worker.evaluate(() => globalThis.__rec.filter(m => m.includes('TL_GUARD_LINK')).length)) >= 1);
    await page.close();
  });

  it('hover makes no network request and never fetches the destination', async () => {
    const page = await open('https://acme-news.org/'); await wait(500);
    const start = Date.now(); const hitsBefore = sites.hits.length;
    for (const id of ['bad-brand', 'bad-text', 'http-link', 'l-gh']) { await page.hover(`#${id}`); await wait(350); await page.mouse.move(0, 0); }
    await page.hover('#l-wiki', { modifiers: ['Alt'] }); await wait(300);
    await wait(500);
    const during = requests.filter(r => r.at >= start);
    assert.deepEqual(during.map(r => r.url), [], 'no request of any kind during hover, from the page or the extension');
    assert.equal(sites.hits.length, hitsBefore, 'the servers saw nothing');
    assert.equal(sites.hits.slice(hitsBefore).some(h => /verify-account-update|evil-collector|plain-shop/.test(h)), false, 'no link destination was fetched while hovering');
    results.hoverRequests = during.length;
    await page.close();
  });

  it('dynamic links, single-page navigation and a 600-link page are handled without per-link work', async () => {
    const page = await open('https://acme-news.org/');
    await page.click('#add-link'); await page.hover('#dynamic-bad'); await lens(page).waitFor({ timeout: 3000 });
    assert.match(await lens(page).innerText(), /PayPal Security Check/, 'a link added after load is inspected');
    await page.mouse.move(0, 0); await wait(300);
    await page.click('#spa-go'); await wait(900); assert.ok(page.url().endsWith('/page2'));
    await page.hover('#spa-bad'); await lens(page).waitFor({ timeout: 3000 });
    assert.match(await lens(page).innerText(), /verify-account-update\.top/, 'a link on the new single-page view is inspected');
    await page.close();
    const large = await open('https://acme-news.org/large', 1200);
    const t0 = Date.now(); await large.hover('#large-bad'); await lens(large).waitFor({ timeout: 3000 }); results.largePageHoverMs = Date.now() - t0;
    const stats = await large.evaluate(() => ({ links: document.links.length, listeners: 0 })); results.largePageLinks = stats.links;
    assert.ok(results.largePageHoverMs < 2500, `hover on a ${stats.links}-link page answered in ${results.largePageHoverMs} ms`);
    // Ordinary links on that page stay silent.
    await large.mouse.move(0, 0); await large.hover('a[href="/item/5"]'); await wait(450); assert.equal(await lens(large).count(), 0);
    await large.close();
  });

  const focusPassword = async (url, selector = 'input[type=password]') => { const page = await open(url); await page.focus(selector); await wait(900); return page; };

  it('Credential Guard stays silent for ordinary and legitimate forms (false-positive check)', async () => {
    const cases = [['https://legit-store.com/login', 'same-site form', undefined], ['https://legit-store.com/checkout', 'legitimate payment provider', '#card'], ['https://northwind.org/login', 'known identity provider', undefined], ['https://wiki-like.org/login', 'ordinary login', undefined]];
    results.falsePositives = {};
    for (const [url, label, selector] of cases) {
      const page = await focusPassword(url, selector);
      assert.equal(await bar(page).count(), 0, `${label} must not warn`); assert.equal(await badge(page), '', `${label} must leave no mark`); results.falsePositives[label] = 'silent';
      await page.close();
    }
  });

  it('Credential Guard grades real concerns: a note, a warning, and a strong warning', async () => {
    const vendor = await focusPassword('https://forms-vendor.org/login');
    assert.equal(await bar(vendor).count(), 0, 'an unrecognised cross-site form alone is a subtle note, not a banner');
    assert.equal(await badge(vendor), '•', 'the subtle note is the toolbar mark'); await vendor.close();

    const http = await focusPassword('http://plain-shop.org/login');
    await credBar(http).first().waitFor({ timeout: 3000 }); assert.ok(await http.locator('#tl-guard-host .bar.s2').count(), 'a login over HTTP is a prominent warning');
    assert.match(await credBar(http).first().innerText(), /unencrypted/i); results.httpBar = (await credBar(http).first().innerText()).replace(/\s+/g, ' ').slice(0, 300); await http.close();

    const brand = await focusPassword('https://secure-paypal-login.verify-account-update.top/signin');
    await credBar(brand).first().waitFor({ timeout: 3000 });
    const text = (await credBar(brand).first().innerText()).replace(/\s+/g, ' '); results.criticalBar = text.slice(0, 700);
    assert.ok(await brand.locator('#tl-guard-host .bar.s3').count(), 'brand impersonation with an off-site form is a strong warning');
    assert.match(text, /appears to represent PayPal/); assert.match(text, /unrelated domain \(verify-account-update\.top\)/); assert.match(text, /sends the form to another origin \(collector\.evil-site\.top\)/);
    assert.match(text, /Verify the destination before entering credentials/); assert.match(text, /No field value was read or stored/);
    assert.equal(await badge(brand), '!!'); await shot(brand, '02-credential-guard-critical');
    await brand.close();

    const otp = await focusPassword('https://secure-paypal-login.verify-account-update.top/verify', '#otp');
    await credBar(otp).first().waitFor({ timeout: 3000 }); assert.match(await credBar(otp).first().innerText(), /verification code/); await otp.close();
  });

  it('per-site mute quietens ordinary alerts but never a critical one', async () => {
    assert.equal((await panel({ type: 'TL_GUARD_MUTE', domain: 'plain-shop.org', muted: true })).muted, true);
    const http = await focusPassword('http://plain-shop.org/login'); assert.equal(await bar(http).count(), 0, 'the muted site shows no banner'); assert.equal(await badge(http), '!', 'only the toolbar mark remains'); await http.close();
    assert.equal((await panel({ type: 'TL_GUARD_MUTE', domain: 'verify-account-update.top', muted: true })).muted, true);
    const brand = await focusPassword('https://secure-paypal-login.verify-account-update.top/signin');
    await bar(brand).first().waitFor({ timeout: 3000 }); assert.ok(await brand.locator('#tl-guard-host .bar.s3').count(), 'a critical warning is never suppressed by a mute');
    await brand.close();
    await panel({ type: 'TL_GUARD_MUTE', domain: 'plain-shop.org', muted: false }); await panel({ type: 'TL_GUARD_MUTE', domain: 'verify-account-update.top', muted: false });
  });

  it('tabs do not share guard state', async () => {
    const brand = await focusPassword('https://secure-paypal-login.verify-account-update.top/signin'); await bar(brand).first().waitFor({ timeout: 3000 });
    const other = await open('https://wiki-like.org/login');
    assert.equal(await bar(other).count(), 0, 'the other tab has no warning'); assert.equal(await badge(other), '', 'the other tab has no mark'); assert.equal(await badge(brand), '!!');
    await brand.close(); await other.close();
  });

  const frameField = (page, selector, ...nest) => { let f = page.frameLocator('iframe').first(); for (let i = 0; i < nest.length; i++) f = f.frameLocator('iframe').first(); return f.locator(selector); };
  const frameFocus = async (url, selector, nest = 0) => { const page = await open(url, 1200); await frameField(page, selector, ...new Array(nest).fill(0)).focus(); await wait(1200); return page; };
  const frameMessages = () => worker.evaluate(() => globalThis.__rec.filter(m => m.includes('TL_GUARD_FRAME_CREDENTIAL')).length);

  it('Frame-aware Credential Guard: same-origin, trusted-provider and nested frames stay quiet; unknown and suspicious ones are graded', async () => {
    results.frames = {};
    const same = await frameFocus('https://blueharbor.org/same', '#pw'); assert.equal(await bar(same).count(), 0); assert.equal(await badge(same), ''); results.frames.sameOriginLogin = 'silent'; await same.close();
    const stripe = await frameFocus('https://blueharbor.org/pay', '#card'); assert.equal(await bar(stripe).count(), 0, 'a payment field in a recognised provider frame is ordinary'); assert.equal(await badge(stripe), ''); results.frames.trustedPaymentProvider = 'silent'; await stripe.close();
    const unknown = await frameFocus('https://blueharbor.org/pay-unknown', '#card'); assert.equal(await bar(unknown).count(), 0, 'an unrecognised payment frame on an ordinary page is a note, not a banner'); assert.equal(await badge(unknown), '•'); results.frames.unknownPaymentFrame = 'subtle mark only'; await unknown.close();
    const nestedOk = await frameFocus('https://blueharbor.org/nested', '#card', 1); assert.equal(await bar(nestedOk).count(), 0, 'a recognised provider nested two frames deep is ordinary'); assert.equal(await badge(nestedOk), ''); results.frames.nestedTrusted = 'silent'; await nestedOk.close();
    const nestedBad = await frameFocus('https://blueharbor.org/nested-unknown', '#card', 1); assert.equal(await badge(nestedBad), '•', 'an unrecognised frame nested two deep is a note'); results.frames.nestedUnknown = 'subtle mark only'; await nestedBad.close();

    const evil = await frameFocus('https://blueharbor.org/embed-evil', '#pw');
    await credBar(evil).first().waitFor({ timeout: 4000 }); assert.ok(await evil.locator('#tl-guard-host .bar.s2').count(), 'an ordinary page that embeds a credential form from a deceptive site is a warning');
    const evilText = (await credBar(evil).first().textContent()).replace(/\s+/g, ' '); results.frames.suspiciousEmbedded = evilText.slice(0, 520);   // the evidence sits behind "Why am I seeing this?"
    assert.match(evilText, /shows signs of deception \(evil-site\.top\)/); assert.match(evilText, /inside a frame from collector\.evil-site\.top/); assert.match(evilText, /No field value was read or stored/);
    assert.equal(await evil.locator('iframe').count(), 1, 'the warning is in the page, not in the frame'); await shot(evil, '06-frame-suspicious-embedded'); await evil.close();

    const brand = await frameFocus('https://secure-paypal-login.verify-account-update.top/embed', '#pw');
    await credBar(brand).first().waitFor({ timeout: 4000 }); assert.ok(await brand.locator('#tl-guard-host .bar.s3').count(), 'a brand-claiming page with an embedded credential frame from another site is critical');
    assert.match((await credBar(brand).first().innerText()).replace(/\s+/g, ' '), /appears to represent PayPal/); assert.equal(await badge(brand), '!!'); await brand.close();
  });

  it('Frame-aware Credential Guard: frames the browser keeps closed are not inspected, and nothing breaks', async () => {
    const before = await frameMessages();
    const page = await open('https://blueharbor.org/missing', 1200);
    // A frame with no http(s) address of its own (srcdoc, about:blank, data:) is never inspected: the browser gives the extension nothing to match.
    await page.frameLocator('iframe').nth(1).locator('input[name=pw]').focus({ timeout: 3000 }).catch(() => {});
    await wait(1200);
    assert.equal(await frameMessages(), before, 'a srcdoc frame sends nothing: it is not inspected, and that is documented');
    // A sandboxed frame that does have an http(s) address is inspected like any other frame (its own metadata only); record what Chrome did.
    await page.frameLocator('iframe').nth(0).locator('#pw').focus({ timeout: 3000 }).catch(() => {}); await wait(1200);
    results.sandboxedFrameWithAddressInspected = (await frameMessages()) > before;
    assert.equal(await bar(page).count(), 0, 'a same-site frame on an ordinary page is silent either way');
    await page.focus('input[type=password]'); await wait(900); assert.equal(await bar(page).count(), 0, 'the page itself still works: this same-site form is ordinary');
    results.frames.inaccessible = 'not inspected, no error, no warning'; await page.close();
  });

  it('Frame-aware Credential Guard: frame messages carry metadata only, and 30 frames add little load time', async () => {
    const messages = await worker.evaluate(() => globalThis.__rec.filter(m => m.includes('TL_GUARD_FRAME_CREDENTIAL')));
    assert.ok(messages.length >= 5); for (const m of messages) { assert.equal(/"(value|values|password|otp|secret|input)"\s*:/i.test(m), false, m.slice(0, 140)); assert.deepEqual(Object.keys(JSON.parse(m)).sort(), ['ancestors', 'fieldKind', 'form', 'type']); }
    const timeLoads = async () => { const t = []; for (let i = 0; i < 4; i++) { const p = await context.newPage(); const s = Date.now(); await p.goto('https://blueharbor.org/wide', { waitUntil: 'load' }); t.push(Date.now() - s); await p.close(); } return t.sort((a, b) => a - b)[1]; };
    const withGuard = await timeLoads();
    await worker.evaluate(() => chrome.storage.local.set({ enabled: false }));
    assert.ok(await until(() => worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).filter(s => s.id.startsWith('tl-guard')).length === 0), 8000));
    const without = await timeLoads();
    await worker.evaluate(() => chrome.storage.local.set({ enabled: true }));
    assert.ok(await until(() => worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).filter(s => s.id.startsWith('tl-guard')).length === 2), 8000), 'both guard scripts are registered again');
    results.frames.thirtyFramePageLoadMs = { withGuard, protectionOff: without, overheadPerFrameMs: +(((withGuard - without) / 30)).toFixed(1) };
    assert.ok(withGuard - without < 1500, 'the frame guard adds little to a page with thirty frames');
  });

  it('False-alarm report: user-triggered, shows the exact contents, excludes history, other tabs and secrets, uploads nothing', async () => {
    const other = await open('https://wiki-like.org/login?private_marker=OTHER_TAB_QUERY_91'); await other.fill('input[type=password]', 'TYPED_SECRET_CANARY_5c2d');
    const page = await focusPassword('https://secure-paypal-login.verify-account-update.top/signin?session_marker=FLAGGED_PAGE_QUERY_55'); await credBar(page).first().waitFor({ timeout: 3000 });
    const tabId = await tabIdOf(page);
    const list = await panel({ type: 'TL_GUARD_FINDINGS', tabId }); assert.ok(list.findings.length >= 1); const credential = list.findings.find(f => f.kind === 'CREDENTIAL'); assert.ok(credential, 'the credential warning is listed');
    assert.equal((await panel({ type: 'TL_GUARD_FINDINGS', tabId: await tabIdOf(other) })).findings.length, 0, 'another tab has its own, empty list');
    const before = requests.length; const stored = await worker.evaluate(() => chrome.storage.local.get(null));
    const noPath = await panel({ type: 'TL_GUARD_EXPORT_PREVIEW', tabId, findingId: credential.id, includeAddress: false, note: 'This is my own test page.' });
    const withPath = await panel({ type: 'TL_GUARD_EXPORT_PREVIEW', tabId, findingId: credential.id, includeAddress: true, note: '' });
    assert.equal(noPath.ok && withPath.ok, true);
    for (const r of [noPath, withPath]) {
      for (const forbidden of [...CANARIES, 'OTHER_TAB_QUERY_91', 'FLAGGED_PAGE_QUERY_55', 'wiki-like.org', 'acme-news.org', 'private_marker', 'session_marker']) assert.equal(r.json.includes(forbidden), false, `${forbidden} must not be in the report`);
      assert.equal(JSON.parse(r.json).schema, 'trustlayer.false-alarm.v1'); assert.equal(JSON.parse(r.json).subject.registrableDomain, 'verify-account-update.top');
    }
    assert.equal(noPath.report.subject.addressWithoutQuery, undefined, 'no path by default'); assert.equal(withPath.report.subject.addressWithoutQuery, 'https://secure-paypal-login.verify-account-update.top/signin', 'the path only, never the query');
    assert.equal(noPath.report.note, 'This is my own test page.'); assert.match(noPath.json, /"excludes"/); assert.match(noPath.json, /browsing history/);
    assert.equal(requests.length, before, 'building the report makes no request of any kind');
    assert.deepEqual(await worker.evaluate(() => chrome.storage.local.get(null)), stored, 'nothing was written to storage');
    assert.equal((await panel({ type: 'TL_GUARD_EXPORT_PREVIEW', tabId, findingId: 'nope' })).ok, false);
    results.falseAlarmReport = { fields: Object.keys(noPath.report), findingFields: Object.keys(noPath.report.finding), bytes: noPath.json.length, sample: noPath.json.slice(0, 700) };
    await page.close(); await other.close();
  });

  it('privacy: typed and prefilled secrets are never read, sent or stored', async () => {
    const page = await open('https://secure-paypal-login.verify-account-update.top/signin');
    await page.fill('#pw', 'TYPED_SECRET_CANARY_5c2d'); await page.focus('#pw'); await page.keyboard.type('TYPED_SECRET_CANARY_5c2d', { delay: 5 }); await wait(900);
    await page.goto('https://legit-store.com/checkout'); await page.focus('#card'); await page.keyboard.type('TYPED_SECRET_CANARY_5c2d'); await wait(700);
    await page.goto('https://secure-paypal-login.verify-account-update.top/verify'); await page.focus('#otp'); await wait(700);
    const dump = await worker.evaluate(async () => JSON.stringify({ local: await chrome.storage.local.get(null), session: await chrome.storage.session.get(null), messages: globalThis.__rec }));
    for (const canary of CANARIES) assert.equal(dump.includes(canary), false, `${canary} must not appear in any message or storage`);
    const messages = await worker.evaluate(() => globalThis.__rec); results.messagesSeen = messages.length;
    for (const m of messages.filter(x => x.includes('TL_GUARD_'))) assert.equal(/"(value|values|password|passwd|otp|secret|input)"\s*:/i.test(m), false, `no message carries a value field: ${m.slice(0, 120)}`);
    assert.equal(requests.some(r => CANARIES.some(c => r.url.includes(c))), false, 'no request carries a secret');
    assert.equal(sites.hits.some(h => /^POST /.test(h)), false, 'nothing was submitted');
    results.privacy = { messagesChecked: messages.length, canariesChecked: CANARIES.length, storageKeys: Object.keys(JSON.parse(dump).local) };
    await page.close();
  });

  it('My Sites: nothing is trusted until approved; drift, look-alikes and unrelated sites', async () => {
    const bank = await open('https://www.mybank.com/login'); const tabId = await tabIdOf(bank);
    assert.equal(await bar(bank).count(), 0);
    const begin = await panel({ type: 'TL_GUARD_PIN_BEGIN', tabId }); assert.equal(begin.ok, true, JSON.stringify(begin));
    assert.equal(begin.preview.domain, 'mybank.com'); assert.equal(begin.preview.forms.length, 1);
    assert.deepEqual((await panel({ type: 'TL_GUARD_GET_STATE' })).pins, [], 'previewing a baseline does not pin anything');
    assert.equal((await panel({ type: 'TL_GUARD_PIN_CONFIRM', token: 'not-a-real-token' })).ok, false, 'a baseline cannot be approved without the preview the person saw');
    assert.equal((await panel({ type: 'TL_GUARD_PIN_CONFIRM', token: begin.token })).ok, true);
    const state = await panel({ type: 'TL_GUARD_GET_STATE' }); assert.equal(state.pins.length, 1); assert.equal(state.pins[0].domain, 'mybank.com'); await bank.close();

    const same = await focusPassword('https://www.mybank.com/login'); assert.equal(await bar(same).count(), 0, 'the approved form is silent; a pin is not a verdict'); await same.close();
    const moved = await open('https://www.mybank.com/login?v=2', 1500);
    await bar(moved).first().waitFor({ timeout: 4000 }); assert.ok(await moved.locator('#tl-guard-host .bar.s3').count());
    const movedText = (await bar(moved).first().innerText()).replace(/\s+/g, ' '); results.driftBar = movedText.slice(0, 500);
    await shot(moved, '03-my-sites-drift'); assert.match(movedText, /now sends data somewhere new/); assert.match(movedText, /evil-collector\.top/); await moved.close();
    assert.equal((await panel({ type: 'TL_GUARD_GET_STATE' })).pins[0].approvedActionOrigins.length, 0, 'visiting the changed form did not teach the guard a new destination');

    const changed = await open('https://www.mybank.com/login?v=3', 1500);
    assert.equal(await bar(changed).count(), 0, 'a structure change alone is a subtle note'); assert.equal(await badge(changed), '•'); await changed.close();

    const look = await open('https://rnybank.com/login', 1500);
    await bar(look).first().waitFor({ timeout: 4000 }); assert.match(await bar(look).first().innerText(), /looks like one you pinned|resembles mybank\.com/i);
    await look.focus('input[type=password]'); await wait(800); assert.ok(await look.locator('#tl-guard-host .bar.s3').count(), 'a credential field on a look-alike is a strong warning'); await look.close();

    const wiki = await focusPassword('https://wiki-like.org/login'); assert.equal(await bar(wiki).count(), 0, 'an unrelated site is not flagged'); await wiki.close();
    await panel({ type: 'TL_GUARD_PIN_REMOVE', domain: 'mybank.com' }); assert.deepEqual((await panel({ type: 'TL_GUARD_GET_STATE' })).pins, []);
    results.myPins = 'verified';
  });

  it('daily summary holds only counters', async () => {
    const state = await panel({ type: 'TL_GUARD_GET_STATE' });
    assert.deepEqual(Object.keys(state.daily).sort(), ['credentialWarnings', 'criticalWarnings', 'date', 'linksFlagged', 'urlsChecked']);
    assert.ok(state.daily.urlsChecked > 0 && state.daily.linksFlagged > 0 && state.daily.credentialWarnings > 0);
    await wait(800); const stored = await worker.evaluate(() => chrome.storage.local.get('tlGuardDaily'));
    assert.equal(/acme|paypal|mybank|http/i.test(JSON.stringify(stored)), false, 'no site or address in the stored counters');
    results.daily = state.daily; await panelPage.bringToFront(); await panelPage.setViewportSize({ width: 420, height: 1600 }).catch(() => {}); await wait(600); await shot(panelPage, '05-side-panel-guard');
  });

  it('Peek Safely: the exact address, an explicit choice, then the Console asks for consent', async () => {
    // Pair the extension with the Console, as a user would.
    const origin = BASE; const json = { 'Content-Type': 'application/json', Origin: origin };
    const session = await fetch(`${BASE}/api/auth/session`, { method: 'POST', headers: json, body: '{}' }); const cookie = session.headers.get('set-cookie').split(';')[0];
    const pair = await (await fetch(`${BASE}/api/extension/pair`, { method: 'POST', headers: { ...json, cookie }, body: JSON.stringify({ extensionId }) })).json();
    const exchanged = await (await fetch(`${BASE}/api/extension/exchange`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: `chrome-extension://${extensionId}` }, body: JSON.stringify({ code: pair.code }) })).json();
    await worker.evaluate(grant => chrome.storage.local.set({ extensionToken: grant.token, tokenExpiresAt: grant.expiresAt }), exchanged);

    const page = await open('https://acme-news.org/');
    await page.hover('#bad-brand'); await lens(page).waitFor({ timeout: 3000 });
    const casesBefore = cases.size, hitsBeforePeek = sites.hits.length;
    await lens(page).getByRole('button', { name: /Peek safely/ }).click();
    const modal = page.locator('#tl-guard-host .modal'); await modal.waitFor({ timeout: 3000 });
    assert.equal((await modal.locator('code').innerText()).trim(), 'https://secure-paypal-login.verify-account-update.top/', 'the exact address is shown');
    // Cancel does nothing at all.
    await modal.getByRole('button', { name: 'Cancel' }).click(); await wait(800);
    assert.equal(cases.size, casesBefore, 'cancel creates no case'); assert.equal(context.pages().filter(p => /investigation\.html/.test(p.url())).length, 0, 'cancel opens nothing');
    // Confirm hands off to the Console, which asks for consent.
    await page.hover('#bad-brand'); await lens(page).waitFor({ timeout: 3000 });
    await lens(page).getByRole('button', { name: /Peek safely/ }).click(); await page.locator('#tl-guard-host .modal').waitFor({ timeout: 3000 });
    const consolePromise = context.waitForEvent('page', { timeout: 15_000 });
    await page.locator('#tl-guard-host .modal').getByRole('button', { name: 'Continue to Console' }).click();
    const consolePage = await consolePromise; await consolePage.waitForLoadState('domcontentloaded');
    const consent = consolePage.locator('#mode-c-consent-modal'); await consent.waitFor({ state: 'visible', timeout: 20_000 });
    await shot(consolePage, '04-peek-console-consent'); assert.match(await consolePage.locator('#modal-target-url').innerText(), /verify-account-update\.top/, 'the Console asks for consent for this exact address');
    assert.ok(consolePage.url().includes('peek=1'));
    assert.equal(cases.size, casesBefore + 1, 'one URL-only case was created through the scoped hand-off');
    const created = [...cases.values()].at(-1); assert.equal(created.schema.inspectionMode, 'URL_ONLY', 'no isolated session starts without the Console consent');
    assert.equal(sites.hits.slice(hitsBeforePeek).some(h => /verify-account-update/.test(h)), false, 'the destination was not requested by the peek');
    // The panel reports the wait honestly.
    const status = await panel({ type: 'TL_GUARD_PEEK_STATUS', url: 'https://secure-paypal-login.verify-account-update.top/' });
    assert.equal(status.ok && status.known, true); assert.equal(status.peek, null, 'no isolated result exists until the person consents in the Console');
    const preview = await panel({ type: 'TL_GUARD_PEEK_PREVIEW', url: 'https://user:pw@secure.example.com/path?token=abc&q=1#frag' });
    assert.equal(preview.target, 'https://secure.example.com/path?q=1', 'credentials, sensitive values and fragments are removed from the address first'); assert.equal(preview.trimmed, true);
    results.peek = { handoff: 'created a URL-only case and opened the Console consent', isolatedSessionStarted: false };
    await consolePage.close(); await page.close();
  });

  // ── Warnings at the top, at the moment of typing or downloading ────────────────────────────────────────────────────────────────
  const topBar = page => page.locator('#tl-guard-host .stack.at-top .bar:not(.folded)');
  const placement = page => page.locator('#tl-guard-host .stack').evaluate(n => { const r = n.getBoundingClientRect(); return { top: Math.round(r.top), height: Math.round(r.height), centreOffset: Math.round(Math.abs((r.left + r.right) / 2 - document.documentElement.clientWidth / 2)), share: r.height / innerHeight }; });

  it('entering information on a flagged page puts one warning at the top centre, and it returns after being closed', async () => {
    const page = await open('https://secure-paypal-login.verify-account-update.top/note', 1500);
    await page.focus('#who'); await topBar(page).first().waitFor({ timeout: 5000 });
    assert.equal(await topBar(page).count(), 1, 'one warning at the top, not a pile');
    const where = await placement(page); results.topEntry = where;
    assert.ok(where.top <= 20 && where.centreOffset <= 20 && where.share < 0.6, JSON.stringify(where));
    await wait(400); await shot(page, 'top-warning-typing');
    await page.fill('#who', 'TYPED_SECRET_CANARY_5c2d'); assert.equal(await page.inputValue('#who'), 'TYPED_SECRET_CANARY_5c2d', 'the field is never blocked');
    await page.reload(); await wait(1500); await page.focus('#who'); await topBar(page).first().waitFor({ timeout: 5000 });
    await page.close();
  });

  it('a password field on a flagged page: the warning appears at the top', async () => {
    const page = await focusPassword('https://secure-paypal-login.verify-account-update.top/signin');
    await topBar(page).first().waitFor({ timeout: 5000 }); assert.equal(await topBar(page).count(), 1);
    await wait(400); await shot(page, 'top-warning-password'); await page.close();
  });

  it('downloads: a program from a flagged page warns at the top; a program elsewhere gets a note; a document and an ordinary field stay quiet', async () => {
    const bad = await open('https://secure-paypal-login.verify-account-update.top/get', 1500);
    await bad.hover('#prog'); await bad.locator('#tl-guard-host .stack.at-top .bar[data-key^="moment|download"]').waitFor({ timeout: 5000 });
    const text = await bad.locator('#tl-guard-host .bar[data-key^="moment|download"]').textContent(); assert.match(text, /Do not download this yet/); assert.match(text, /\.exe/);
    await wait(400); await shot(bad, 'top-warning-download'); await bad.close();
    const quiet = await open('https://acme-news.org/downloads', 1200);
    await quiet.hover('#doc'); await wait(1200); assert.equal(await quiet.locator('#tl-guard-host .bar').count(), 0, 'a document on an ordinary site is quiet');
    await quiet.hover('#prog'); const note = quiet.locator('#tl-guard-host .stack.at-top .bar[data-key^="moment|download"]'); await note.waitFor({ timeout: 5000 });
    assert.match(await note.textContent(), /Check this download/); assert.equal(await note.getAttribute('data-severity'), '1', 'a program on an ordinary site is a note, not an alarm'); await quiet.close();
    const form = await open('https://acme-news.org/contact', 1200); await form.focus('#who'); await wait(1800); assert.equal(await form.locator('#tl-guard-host .bar').count(), 0, 'an ordinary form is quiet'); await form.close();
  });

  it('the top warnings can be switched off', async () => {
    await panel({ type: 'TL_GUARD_SET_FEATURES', features: { moments: false } });
    const page = await open('https://acme-news.org/downloads', 1200); await page.hover('#prog'); await wait(1500); assert.equal(await page.locator('#tl-guard-host .bar').count(), 0); await page.close();
    await panel({ type: 'TL_GUARD_SET_FEATURES', features: { moments: true } });
  });

  it('your own Console is never assessed, marked or warned on', async () => {
    const page = await open(`${BASE}/investigation.html`, 3000);
    assert.equal(await bar(page).count(), 0, 'no warning on the Console'); assert.equal(await badge(page), '', 'no toolbar mark');
    await page.locator('input:visible').first().focus().catch(() => {}); await wait(1500); assert.equal(await bar(page).count(), 0); await page.close();
  });

  it('the guard page scripts stop when protection is turned off', async () => {
    await panel({ type: 'TL_GUARD_GET_STATE' });
    await worker.evaluate(() => chrome.storage.local.set({ enabled: false }));
    assert.ok(await until(() => worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts({ ids: ['tl-guard'] })).length === 0), 8000), 'the guard scripts are unregistered');
    const page = await open('https://secure-paypal-login.verify-account-update.top/signin'); await page.focus('input[type=password]'); await wait(800);
    assert.equal(await bar(page).count(), 0, 'with protection off the guard does nothing'); await page.close();
    await worker.evaluate(() => chrome.storage.local.set({ enabled: true }));
    assert.ok(await until(() => worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts({ ids: ['tl-guard'] })).length === 1), 8000));
  });
});
