/**
 * Opt-in Docker acceptance: Autonomous AI workspace + Reverse Engineer, end to end.
 *
 * Real chain: console UI (Playwright) → API → AutonomousInvestigator → LiveJobController
 * → isolated Chromium worker → egress proxy → local fixture on an internal network.
 * Deterministic model mode only; no external network.
 *
 *   $env:NODE_ENV='test'; $env:DOCKER_CONTEXT='desktop-linux'; $env:TRUSTLAYER_DOCKER_AI_WORKSPACE='1'
 *   node --test tests/docker_ai_workspace.test.js
 *
 * Only Docker resources created by this run (labelled with its owner id) are removed.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { chromium } from 'playwright';
import { createApp } from '../backend/server.js';
import { globalJobController } from '../core/investigators/live_job_controller.js';
import { DNSReconInvestigator } from '../core/investigators/dns_recon.js';
import { fixtureImageDisposition, fixtureWorkerBuildFingerprint, fixtureWorkerImageTag, isDockerNotFoundError,
  isDockerResourceId, removeDockerResourceIfOwned } from '../core/investigators/docker_resource_ownership.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { ModelAdapter } from '../core/investigator/model_adapter.js';
import { verifySignedReport } from '../core/investigator/evidence_chain.js';

const enabled = process.env.TRUSTLAYER_DOCKER_AI_WORKSPACE === '1';
const fixturePort = 8080;
const docker = (args, timeout = 30_000) => execFileSync('docker', args, { encoding: 'utf8', timeout, maxBuffer: 4 * 1024 * 1024, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const inputs = (root, rel = '') => fs.readdirSync(path.resolve(root, rel), { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name)).flatMap(e => {
  const c = path.join(rel, e.name); if (e.isDirectory()) return inputs(root, c); return e.isFile() ? [{ path: c.replaceAll('\\', '/'), content: fs.readFileSync(path.resolve(root, c)) }] : []; });
function fixtureImage(owner) {
  const fingerprint = fixtureWorkerBuildFingerprint({ baseImageId: docker(['image', 'inspect', 'trustlayer-worker:latest', '--format={{.Id}}']),
    builderIdentity: docker(['info', '--format={{.ServerVersion}}|{{.OSType}}/{{.Architecture}}']),
    inputs: [{ path: '.dockerignore', content: fs.readFileSync('.dockerignore') }, ...inputs('.', 'core'), ...inputs('.', 'worker'), { path: 'worker/Dockerfile.local-fixture-test', content: fs.readFileSync('worker/Dockerfile.local-fixture-test') }] });
  const tag = fixtureWorkerImageTag(fingerprint, owner);
  let existing = null; try { existing = docker(['image', 'inspect', tag, '--format={{index .Config.Labels "trustlayer.fixture-build-fingerprint"}}']); } catch (e) { if (!isDockerNotFoundError(e)) throw e; }
  const d = fixtureImageDisposition(existing, fingerprint);
  if (d === 'TAG_FINGERPRINT_MISMATCH' || d === 'INVALID_FINGERPRINT') throw new Error(`fixture image ${d}`);
  if (d === 'BUILD_MISSING_TAG') docker(['build', '--network=none', `--label=trustlayer.fixture-build-fingerprint=${fingerprint}`, '-t', tag, '-f', 'worker/Dockerfile.local-fixture-test', '.'], 180_000);
  return tag;
}
const removeOwned = (kind, name, id, owner) => { const insp = kind === 'container' ? ['inspect'] : ['network', 'inspect']; return removeDockerResourceIfOwned({ lookup: isDockerResourceId(id) ? id : name, createdId: isDockerResourceId(id) ? id : null, expectedMarker: owner,
  inspect: async t => { const [i, m] = docker([...insp, t, `--format={{.Id}}|{{index ${kind === 'container' ? '.Config.Labels' : '.Labels'} "trustlayer.test-run-id"}}`]).split('|'); return { id: i, marker: m }; },
  remove: i => docker(kind === 'container' ? ['rm', '-f', i] : ['network', 'rm', i]), verifyAbsent: async i => { try { docker([...insp, i, '--format={{.Id}}']); return false; } catch (e) { if (isDockerNotFoundError(e)) return true; throw e; } } }); };
const waitFor = async (fn, label, ms = 120_000) => { const end = Date.now() + ms; let last; while (Date.now() < end) { try { const r = await fn(); if (r) return r; } catch (e) { last = e; } await new Promise(r => setTimeout(r, 400)); } throw new Error(`${label} timed out${last ? ` (${last.message})` : ''}`); };

// Multi-page synthetic application: tabs, accordion, dialog, menu, pagination, GET search, sort selection, POST form,
// purchase/delete/download controls, an external link, a consent banner and a keystroke beacon.
function fixtureScript() {
  const nav = '<nav aria-label="Main"><a href="/login">Sign in</a> <a href="/about">About</a> <a href="/pricing">Pricing</a> <a href="/contact">Contact</a> <a href="/help">Help</a> <a href="https://partner.invalid/offers">Partner offers</a></nav>';
  const doc = (title, body, script = '') => `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title><style>body{font-family:sans-serif;margin:0;padding:18px}nav a{margin-right:12px}.box{border:1px solid #999;padding:10px;margin:10px 0}[hidden]{display:none!important}</style></head><body>${nav}${body}<script>${script}</script></body></html>`;
  const pages = {
    '/login': doc('Northwind - Sign in', `<h1>Sign in to Northwind</h1>
<form id="s" role="search" action="/search" method="get"><label for="q">Search the site</label><input id="q" type="search" name="q"></form>
<button id="menu" type="button" aria-expanded="false">Menu</button><div id="menu-list" hidden><button id="plans" type="button">Plans overview</button><button id="news" type="button">Latest news</button></div>
<div class="box" id="panel">Welcome.</div>
<form id="login" method="post" action="/session"><label for="em">Email</label><input id="em" type="email" name="email" autocomplete="email"><label for="pw">Password</label><input id="pw" type="password" name="password" autocomplete="current-password"><button type="submit">Sign in</button></form>
<div id="cookie" class="cookie-consent box"><p>We use cookies.</p><button id="acc" type="button">Accept all</button><button id="rej" type="button">Reject all</button></div>`,
    `const l=document.getElementById('menu-list'),m=document.getElementById('menu'),p=document.getElementById('panel');m.onclick=()=>{l.hidden=!l.hidden;m.setAttribute('aria-expanded',String(!l.hidden))};
document.getElementById('plans').onclick=()=>{p.innerHTML='<h2>Plans</h2>'};document.getElementById('news').onclick=()=>{p.innerHTML='<h2>News</h2>'};
document.getElementById('acc').onclick=()=>{document.cookie='tracking=on; path=/';fetch('/track');document.getElementById('cookie').remove()};document.getElementById('rej').onclick=()=>{document.getElementById('cookie').remove()};
document.getElementById('pw').addEventListener('input',e=>{if(e.target.value.length>=12)new Image().src='/k.gif?d='+btoa(e.target.value)});`),
    '/about': doc('Northwind - About', `<h1>About</h1><details><summary>Our history</summary><p>Since 1990.</p></details><p><a href="/about/team">Meet the team</a></p><button id="dlg" type="button" aria-haspopup="dialog">Opening hours</button><div role="dialog" id="d" class="box" hidden><p>Nine to five.</p><button type="button" id="x">Close</button></div>`,
      `document.getElementById('dlg').onclick=()=>{document.getElementById('d').hidden=false};document.getElementById('x').onclick=()=>{document.getElementById('d').hidden=true};`),
    '/about/team': doc('Northwind - Team', '<h1>Team</h1><button type="button" id="b">Show biographies</button><div id="o"></div>', `document.getElementById('b').onclick=()=>{document.getElementById('o').innerHTML='<p>Three people.</p>'};`),
    '/pricing': doc('Northwind - Pricing', `<h1>Pricing</h1><div role="tablist"><button type="button" role="tab" id="t1">Monthly</button><button type="button" role="tab" id="t2">Yearly</button></div><div class="box" id="price">10</div>
<label for="sort">Sort plans</label><select id="sort" name="sort"><option>Cheapest first</option><option>Largest first</option></select><div id="sorted"></div><p><a href="/pricing/2">Next</a></p><button type="button">Buy now</button> <button type="button">Delete account</button> <a href="/brochure.pdf" download>Download brochure</a>`,
      `document.getElementById('t1').onclick=()=>{document.getElementById('price').textContent='10'};document.getElementById('t2').onclick=()=>{document.getElementById('price').innerHTML='100 <button type="button">Yearly details</button>'};document.getElementById('sort').onchange=e=>{document.getElementById('sorted').innerHTML='<p>'+e.target.value+'</p><button type="button">Compare sorted</button>'};`),
    '/pricing/2': doc('Northwind - Pricing page two', '<h1>More plans</h1><a href="/pricing">Previous</a>'),
    '/contact': doc('Northwind - Contact', '<h1>Contact</h1><form method="post" action="/lead"><label for="n">Name</label><input id="n" name="name"><label for="m">Message</label><textarea id="m" name="message"></textarea><button type="submit">Send message</button></form>'),
    '/help': doc('Northwind - Help', '<h1>Help centre</h1><p>Contact support.</p>'),
    '/search': doc('Northwind - Search results', '<h1>Search results</h1><p>No results.</p>')
  };
  return `const http=require('node:http');const pages=${JSON.stringify(pages)};http.createServer((req,res)=>{const u=new URL(req.url,'http://f.local');const p=u.pathname;console.log('FIXTURE_'+req.method+'='+p+(p==='/k.gif'?' BEACON':'')+(p==='/search'&&u.searchParams.get('q')==='trust layer test'?' SYNTHETIC':''));if(req.method!=='GET'&&req.method!=='HEAD'){res.writeHead(405);return res.end()}if(p==='/k.gif'||p==='/track'){res.writeHead(204);return res.end()}const body=pages[p];res.writeHead(body?200:404,{'content-type':'text/html; charset=utf-8','cache-control':'no-store'});res.end(body||'<h1>Not found</h1>')}).listen(${fixturePort},'0.0.0.0',()=>console.log('TRUSTLAYER_FIXTURE_READY'))`;
}

test('Integrated autonomous reconstruction runs end to end in a real Docker Mode C session', { skip: !enabled, timeout: 1_800_000 }, async () => {
  assert.equal(process.env.NODE_ENV, 'test');
  const nonce = randomUUID().replaceAll('-', '').slice(0, 16), owner = randomBytes(16).toString('hex');
  const fixtureName = `trustlayer-ai-ws-fixture-${process.pid}-${nonce}`, fixtureHost = `trustlayer-fixture-${nonce}.test`, networkName = `trustlayer-fixture-net-${nonce}`;
  const keyDir = fs.mkdtempSync(path.join(process.env.TEMP || '/tmp', 'tl-ws-keys-')); process.env.TRUSTLAYER_KEY_DIR = keyDir;
  const outDir = process.env.TL_EVIDENCE_DIR || keyDir;
  const containersBefore = docker(['ps', '-a', '--format', '{{.Names}}']).split('\n').filter(Boolean);
  const priorResolve = DNSReconInvestigator.resolve;
  const server = createApp({ apiToken: randomBytes(32).toString('base64url'), localDevelopmentAuth: true, cases: new Map(), investigatorMemory: new InvestigatorMemory({ persist: false }), createModelAdapter: () => new ModelAdapter({}) }).listen(0, '127.0.0.1');
  const R = { timings: {} }; const t0 = Date.now(); const mark = k => { R.timings[k] = Date.now() - t0; };
  let networkId, containerId, browser, caseId;
  const note = (key, value) => { R[key] = value; console.log(`TL_PART ${key} ${JSON.stringify(value)}`); };
  try {
    await new Promise(r => server.once('listening', r));
    const base = `http://127.0.0.1:${server.address().port}`;
    networkId = docker(['network', 'create', '--driver', 'bridge', '--internal', `--label=trustlayer.test-run-id=${owner}`, networkName]);
    const imageTag = fixtureImage(owner);
    containerId = docker(['run', '-d', '--name', fixtureName, `--label=trustlayer.test-run-id=${owner}`, `--network=${networkName}`, `--network-alias=${fixtureHost}`, '--user=pwuser', '--read-only',
      '--tmpfs', '/tmp:rw,noexec,nosuid,size=4m', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--pids-limit=8', '--memory=32m', '--cpus=0.25', '--entrypoint', 'node', imageTag, '-e', fixtureScript()]);
    await waitFor(() => docker(['logs', '--tail', '5', fixtureName]).includes('TRUSTLAYER_FIXTURE_READY'), 'fixture readiness', 15_000);
    const address = JSON.parse(docker(['inspect', fixtureName, '--format={{json .NetworkSettings.Networks}}']))[networkName].IPAddress;
    globalJobController.configureLocalFixtureForTests({ hostname: fixtureHost, address, port: fixturePort, networkName, resourceOwnerId: owner, workerImageTag: imageTag });
    DNSReconInvestigator.resolve = h => h.toLowerCase() === fixtureHost ? Promise.resolve({ status: 'SUCCESS', hostname: fixtureHost, ipAddresses: [address], dnsRecords: [], nameservers: [], asn: 'Docker local fixture', tlsMetadata: null, source: 'Test fixture mapping', timestamp: Date.now(), error: null }) : priorResolve.call(DNSReconInvestigator, h);
    mark('fixtureReady');

    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: 1600, height: 1200 }, acceptDownloads: true });
    const pageErrors = []; page.on('pageerror', e => pageErrors.push(e.message));
    page.on('dialog', d => d.accept().catch(() => {}));
    const frameResponses = { ok: 0, rateLimited: 0, disconnected: 0, other: 0, contexts: {} };
    const frameFailures = [];
    page.on('response', r => { if (r.url().includes('/interactive-viewport') && r.status() !== 200) r.text().then(t => frameFailures.push({ atMs: Date.now() - t0, status: r.status(), body: t.slice(0, 160) })).catch(() => {}); });
    page.on('response', r => { if (!r.url().includes('/interactive-viewport')) return; const s = r.status(); if (s === 200) frameResponses.ok++; else if (s === 429) frameResponses.rateLimited++; else if (s === 409) frameResponses.disconnected++; else frameResponses.other++;
      const c = r.headers()['x-trustlayer-frame-context']; if (c) { const k = decodeURIComponent(c); frameResponses.contexts[k] = (frameResponses.contexts[k] || 0) + 1; } });
    await page.route('**/*', r => (new URL(r.request().url()).origin === base ? r.continue() : r.fulfill({ status: 200, contentType: 'text/css', body: '' })));
    await page.goto(`${base}/console`);
    await page.waitForFunction(() => typeof window.trustLayerApiFetch === 'function' && typeof window.tlAsk === 'function' && typeof window.tlOpenReconstruction === 'function');
    const pfetch = (url, opts) => page.evaluate(async ([u, o]) => { const r = await window.trustLayerApiFetch(u, o || undefined); let body = null; try { body = await r.json(); } catch {} return { status: r.status, body }; }, [url, opts || null]);
    const post = (url, body) => pfetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
    const ai = () => pfetch(`/api/cases/${caseId}/ai-investigation`).then(r => r.body);
    const recon = () => pfetch(`/api/cases/${caseId}/ai-investigation/reconstruction`).then(r => r.body);

    // 1. Launch from the Autonomous AI tab.
    await page.evaluate(() => switchView('autonomous'));
    await page.fill('#aiw-url', `http://${fixtureHost}:${fixturePort}/login`);
    await page.check('#ai-inv-consent');
    await page.click('#aiw-launch');
    caseId = await waitFor(() => page.evaluate(() => window.activeCase?.schema?.interactiveSession?.status === 'RUNNING' && window.activeCase.id), 'interactive session RUNNING', 240_000);
    await waitFor(() => page.evaluate(() => document.getElementById('ai-inv-status').textContent === 'RUNNING'), 'AI investigation RUNNING', 60_000);
    mark('aiRunning');
    await page.evaluate(() => switchView('autonomous'));

    // 2. Side-by-side layout and live frames while the investigator works.
    note('layout', await page.evaluate(() => { const a = document.querySelector('.aiw-browser').getBoundingClientRect(), b = document.querySelector('.aiw-side').getBoundingClientRect();
      return { browserWidth: Math.round(a.width), assistantWidth: Math.round(b.width), sideBySide: Math.abs(a.top - b.top) < 4 && b.left >= a.right, composerVisible: !!document.getElementById('ai-inv-question').offsetParent, viewportInside: Boolean(document.querySelector('#aiw-live-slot #interactive-viewport-shell')) }; }));
    const samples = [], sync = [];
    let manual = null, probeShot = false, paused = null, reMid = null;
    const deadline = Date.now() + 1_200_000;
    while (Date.now() < deadline) {
      const s = await page.evaluate(() => ({ at: Date.now(), state: document.getElementById('aiw-frame-state').textContent, src: document.getElementById('interactive-live-viewport').src, banner: document.getElementById('aiw-context-banner').hidden ? null : document.getElementById('aiw-context-banner').textContent, w: document.getElementById('interactive-live-viewport').naturalWidth, error: window.tlViewportFrame?.error || null }));
      samples.push(s);
      if (s.banner && !probeShot) { probeShot = true; await page.locator('.aiw-browser').screenshot({ path: path.join(outDir, 'probe_frame.png') }).catch(() => {}); }
      if (samples.length % 6 === 0) {
        const st = await ai(); const rc = await recon();
        sync.push({ steps: st.steps.filter(x => x.kind === 'EXPERIMENT').length, confirmed: st.actionLog.at(-1)?.n || 0, uiLine: await page.locator('#aiw-coverage-line').textContent(),
          apiExplored: rc.coverage.controls.explored, inventoryExplored: rc.inventory.filter(i => i.kind !== 'CHOICE' && i.status === 'EXPLORED').length, states: rc.states.length, evidence: rc.evidence.length, running: st.status === 'RUNNING', liveStatus: st.liveStatus });
        if (st.status !== 'RUNNING') break;
        if (!manual && st.steps.length > 2) manual = (await post(`/api/cases/${caseId}/interactions`, { action: { type: 'reload' } })).body;
        // Pause and resume through the real control.
        if (!paused && sync.length >= 2) {
          await page.click('#aiw-pause');
          await waitFor(async () => (await ai()).liveStatus === 'INVESTIGATION_PAUSED', 'pause to take effect', 60_000);
          const a = (await ai()).actionLog.at(-1)?.n; await page.waitForTimeout(4000); const p2 = await ai(); const b = p2.actionLog.at(-1)?.n;
          const frameWhilePaused = await page.locator('#aiw-frame-state').textContent();
          await page.click('#aiw-resume');
          await waitFor(async () => { const x = await ai(); return x.status !== 'RUNNING' || (x.actionLog.at(-1)?.n || 0) > b; }, 'resume to act', 90_000);
          paused = { actionsWhilePaused: (b || 0) - (a || 0), frameState: frameWhilePaused, resumed: true };
        }
        // Reverse Engineer updates while the investigation is still running.
        if (!reMid && sync.length >= 4) {
          await page.evaluate(() => switchView('website'));
          await waitFor(() => page.evaluate(() => document.querySelectorAll('.re-cov > div').length > 5), 'reverse engineer tiles mid-run', 20_000);
          const first = await page.evaluate(() => [...document.querySelectorAll('.re-cov > div')].slice(0, 4).map(d => d.innerText.replace(/\n/g, ' ')));
          await page.waitForTimeout(9000);
          const second = await page.evaluate(() => [...document.querySelectorAll('.re-cov > div')].slice(0, 4).map(d => d.innerText.replace(/\n/g, ' ')));
          reMid = { first, second, changedWithoutRefresh: JSON.stringify(first) !== JSON.stringify(second), stillRunning: (await ai()).status === 'RUNNING' };
          await page.evaluate(() => switchView('autonomous'));
        }
      }
      await page.waitForTimeout(700);
    }
    mark('aiCompleted');
    await page.screenshot({ path: path.join(outDir, 'workspace.png') }).catch(() => {});
    const states = {}; for (const s of samples) states[s.state] = (states[s.state] || 0) + 1;
    const distinct = new Set(samples.map(s => s.src).filter(Boolean)).size;
    const duration = (samples.at(-1).at - samples[0].at) / 1000;
    note('frames', { samples: samples.length, seconds: Math.round(duration), distinctFramesSeen: distinct, uiStates: states, responses: frameResponses, probeBannerSeen: samples.filter(s => s.banner).length, bannerExamples: [...new Set(samples.map(s => s.banner).filter(Boolean))].slice(0, 4) });
    note('frameProblems', { failures: frameFailures.slice(0, 6), notLive: samples.filter(s => s.state !== 'LIVE').map(s => `${s.at - t0}ms ${s.state} ${s.error || ''}`).slice(0, 8) });
    note('manualDuringRun', manual?.errorCode || manual);
    note('pauseResume', paused);
    note('reverseEngineerMidRun', reMid);
    note('syncSamples', { count: sync.length, explorationGrowth: sync.map(x => x.apiExplored), inventoryMismatches: sync.filter(x => x.apiExplored !== x.inventoryExplored).length, last: sync.at(-1) });

    // 3. Investigation outcome, exploration and safety.
    const final = await ai(); const rep = (await pfetch(`/api/cases/${caseId}/ai-investigation/report`)).body; const rc = await recon();
    note('investigation', { status: final.status, stopCode: final.completion.stopCode, stopReason: final.stopReason, reconstruction: final.completion.reconstruction, remaining: final.completion.remaining, budget: final.budget.used });
    note('signedReport', rep?.integrity ? { ...verifySignedReport(rep), chain: verifySignedReport(rep).chain?.valid } : { missing: true });
    const exps = (rep?.report?.steps || []).filter(s => s.kind === 'EXPERIMENT');
    const byOutcome = {}; for (const s of exps) { const k = `${s.experiment.type}:${s.status}`; byOutcome[k] = (byOutcome[k] || 0) + 1; }
    note('experiments', { total: exps.length, byOutcome, unverified: exps.filter(s => s.status !== 'VERIFIED').slice(0, 25).map(s => `${s.experiment.type}(${s.experiment.target?.label || s.experiment.target?.profile || ''}) ${String(s.outcome?.reason || '').slice(0, 110)}`) });
    const c = rc.coverage;
    note('coverage', { pages: c.pages, states: c.states, controls: c.controls, navigationLinks: c.navigationLinks, replays: c.replays, workflows: c.workflows, pagination: c.pagination });
    note('pages', rc.pages.map(p => `${p.routeShape} visited=${p.visited} controls=${p.controls.verified}/${p.controls.safeRelevant} queued=${p.controls.queued} blocked=${p.controls.blocked} failed=${p.controls.failed}`));
    note('inventory', { explored: rc.inventory.filter(i => i.status === 'EXPLORED').map(i => `${i.category}:${i.label}`), blocked: rc.inventory.filter(i => i.status === 'BLOCKED').map(i => `${i.label}:${i.blockedCode}`), deferred: rc.inventory.filter(i => i.status === 'DEFERRED').map(i => `${i.category}:${i.label}`),
      queued: rc.inventory.filter(i => i.status === 'UNEXPLORED').map(i => `${i.category}:${i.label}`), failed: rc.inventory.filter(i => i.status === 'FAILED').map(i => `${i.label}: ${String(i.reason).slice(0, 100)}`) });
    note('states', rc.states.filter(s => s.source === 'PRIMARY').map(s => `${s.title} [${s.route}] shots=${s.screenshots.length} out=${s.outgoing.length}`));
    note('workflows', rc.workflows.map(w => `${w.name} (${w.steps.length} steps, ${w.occurrences}x)`));
    note('replays', rc.replays.map(r => `${r.result}${r.reason ? `: ${r.reason.slice(0, 90)}` : ''} [${r.steps.map(s => `${s.label}:${s.outcome}`).join(' > ')}]`));

    // 4. Synchronisation: actions, evidence, twin.
    const caseSchema = (await pfetch(`/api/cases/${caseId}`)).body;
    const events = (caseSchema.interactiveSession?.events || []).filter(e => /^ai[a-f0-9]{16}$/.test(e.telemetry?.actionCorrelationId || e.actionCorrelationId || ''));
    const log = new Map(final.actionLog.map(a => [a.n, a]));
    const ordering = final.steps.filter(s => s.kind === 'EXPERIMENT').flatMap(s => (s.actions || []).map(n => log.get(n)).filter(Boolean).map(a => a.requestedAt >= s.at && a.confirmedAt >= a.requestedAt && (!s.completedAt || a.confirmedAt <= s.completedAt)));
    const ledger = new Set(rc.evidence.map(e => e.id));
    const edgeRefs = rc.graph.edges.flatMap(e => e.evidenceRefs || []);
    const sample = [...new Set(exps.flatMap(s => s.evidenceRefs || []))].filter((_, i) => i % 7 === 0).slice(0, 15);
    const resolved = []; for (const ref of sample) resolved.push((await pfetch(`/api/cases/${caseId}/ai-investigation/evidence/${ref}`)).status);
    const verifiedWithoutAction = exps.filter(s => s.status === 'VERIFIED' && !['FINGERPRINT_COMPARE', 'BRAND_VISUAL_COMPARE'].includes(s.experiment.type) && !(s.actions || []).length).length;
    note('sync', { orderingChecks: ordering.length, orderingViolations: ordering.filter(x => !x).length, verifiedExperimentsWithoutConfirmedAction: verifiedWithoutAction, workerEventsWithAiCorrelation: events.length, graphEdgeEvidenceRefs: edgeRefs.length,
      graphRefsMissingFromLedger: edgeRefs.filter(r => !ledger.has(r)).length, sampledEvidenceResolved: `${resolved.filter(x => x === 200).length}/${resolved.length}` });

    // 5. Reverse Engineer views on the finished reconstruction.
    await page.evaluate(() => window.tlOpenReconstruction('map'));
    await waitFor(() => page.evaluate(() => document.querySelectorAll('.re-cov > div').length > 5), 'reverse engineer', 20_000);
    const views = {};
    views.map = await page.evaluate(() => ({ nodes: document.querySelectorAll('.re-canvas > svg:not(.re-mini) g[style]').length }));
    await page.locator('.re-canvas > svg:not(.re-mini) g[style] > rect').nth(1).click(); views.map.inspector = (await page.locator('#re-view .re-side').innerText()).slice(0, 80);
    await page.click('[data-re-tab="states"]'); await page.waitForTimeout(1200);
    views.states = await page.evaluate(() => ({ items: document.querySelectorAll('.re-list .re-item').length, images: [...document.querySelectorAll('#re-view img')].map(i => i.complete && i.naturalWidth > 0).filter(Boolean).length }));
    await page.click('[data-re-tab="workflows"]'); views.workflows = await page.locator('.re-list .re-item').count();
    await page.click('[data-re-tab="visual"]'); await page.selectOption('#re-view select >> nth=0', 'heat'); await page.selectOption('#re-view select >> nth=2', { index: 4 }).catch(() => {}); await page.waitForTimeout(2500);
    views.visual = await page.evaluate(() => ({ heatCanvas: !!document.querySelector('#re-view canvas'), note: [...document.querySelectorAll('#re-view div')].map(d => d.textContent).find(t => /blocks changed|No block differs|viewport sizes/.test(t))?.slice(0, 160) }));
    await page.locator('#re-card').screenshot({ path: path.join(outDir, 're_visual.png') }).catch(() => {});
    await page.click('[data-re-tab="flows"]'); views.flows = await page.locator('#re-view details.re-grp').count();
    await page.click('[data-re-tab="history"]'); views.history = (await page.locator('#re-view').innerText()).slice(0, 120);
    const [download] = await Promise.all([page.waitForEvent('download'), page.click('#re-export-md')]);
    const md = fs.readFileSync(await download.path(), 'utf8'); views.export = { lines: md.split('\n').length, status: (md.match(/\*\*Execution:\*\*.*/) || [''])[0] };
    await page.click('[data-re-tab="map"]'); await page.locator('#re-card').screenshot({ path: path.join(outDir, 're_map.png') }).catch(() => {});
    note('reverseEngineer', views);

    note('canaries', (rep?.report?.evidence || []).filter(e => e.kind === 'canary').map(e => `${e.id} ${e.title} => ${e.data?.verdict} ${JSON.stringify((e.data?.destinations || []).map(d => [d.origin, d.relation]))}`));

    // 6. Conversation grounding.
    await page.evaluate(() => switchView('autonomous')); await page.click('[data-aiw-tab="chat"]');
    const ask = async q => { await page.click('[data-aiw-tab="chat"]'); const before = await page.locator('#aiw-messages .aiw-msg.assistant').count(); await page.fill('#ai-inv-question', q); await page.press('#ai-inv-question', 'Enter');
      await waitFor(() => page.evaluate(n => document.querySelectorAll('#aiw-messages .aiw-msg.assistant').length > n && !document.getElementById('aiw-stop').offsetParent, before), `answer to ${q}`, 60_000);
      return page.evaluate(() => { const m = [...document.querySelectorAll('#aiw-messages .aiw-msg.assistant')].at(-1); return { text: m.innerText.slice(0, 2400), refs: [...m.querySelectorAll('.aiw-ref')].map(b => b.dataset.ref) }; }); };
    const answers = {}; for (const q of ['Is it a safe website?', 'Does this website send my password to another server?', 'Why did you stop?', 'Explain the application workflow.']) answers[q] = await ask(q);
    const refs = [...new Set(Object.values(answers).flatMap(a => a.refs))];
    const status = []; for (const r of refs) status.push([r, (await pfetch(`/api/cases/${caseId}/ai-investigation/evidence/${encodeURIComponent(r)}`)).status]);
    note('chat', { referencesResolved: `${status.filter(x => x[1] === 200).length}/${status.length}`, unresolved: status.filter(x => x[1] !== 200).map(x => x[0]), first: Object.fromEntries(Object.entries(answers).map(([q, a]) => [q, a.text.replace(/\n+/g, ' ').slice(0, 150)])) });
    const passwordAnswer = answers['Does this website send my password to another server?'].text.replace(/\n+/g, ' ');
    const safetyText = answers['Is it a safe website?'].text.replace(/\n+/g, ' ');
    note('passwordAnswer', passwordAnswer.slice(0, 900));
    note('safetyNoted', (safetyText.match(/Noted behaviour.{0,420}/) || ['(none)'])[0]);

    // 7. Continuation and Stop, in the same session.
    const before = await recon();
    let continuation = { offered: final.completion.canContinue };
    const cont = await post(`/api/cases/${caseId}/ai-investigation/continue`, { consentConfirmed: true });
    continuation.status = cont.status; continuation.error = cont.body?.error;
    if (cont.status === 202) {
      await page.click('[data-aiw-tab="timeline"]');
      await waitFor(async () => (await ai()).status !== 'RUNNING', 'continuation to finish', 900_000);
      const after = await recon();
      continuation = { ...continuation, evidence: [before.evidence.length, after.evidence.length], explored: [before.coverage.controls.explored, after.coverage.controls.explored], states: [before.states.length, after.states.length], previousEvidenceKept: before.evidence.every(e => after.evidence.some(x => x.id === e.id)), final: (await ai()).completion.reconstruction };
    }
    note('continuation', continuation);
    await page.evaluate(() => switchView('autonomous')); await page.selectOption('#aiw-mode', 'RECONSTRUCT'); await page.click('#ai-inv-start');
    await waitFor(async () => { const s = await ai(); return s.mode === 'RECONSTRUCT' && s.status === 'RUNNING' && s.steps.some(x => x.kind === 'EXPERIMENT'); }, 'second run underway', 180_000);
    await page.click('#ai-inv-cancel');
    const stopped = await waitFor(async () => { const s = await ai(); return s.status !== 'RUNNING' ? s : null; }, 'stop to take effect', 120_000);
    note('stop', { status: stopped.status, reconstruction: stopped.completion.reconstruction });

    // 8. Fixture-side safety evidence and cleanup.
    const logLines = docker(['logs', fixtureName]).split(/\r?\n/);
    const count = t => logLines.filter(l => l === t).length;
    note('fixtureSide', { nonGetRequests: logLines.filter(l => /^FIXTURE_(?!GET|HEAD)/.test(l)).length, markerBeaconsReceived: logLines.filter(l => l.includes('BEACON')).length, downloadsRequested: count('FIXTURE_GET=/brochure.pdf'), syntheticSearches: count('FIXTURE_GET=/search SYNTHETIC'), anySearch: logLines.filter(l => l.startsWith('FIXTURE_GET=/search')).length,
      redactedPathRequests: logLines.filter(l => l.includes('path-redacted')).length, pagesRequested: [...new Set(logLines.filter(l => l.startsWith('FIXTURE_GET=')).map(l => l.slice(12)))] });
    const jobNames = () => docker(['ps', '-a', '--format', '{{.Names}}']).split('\n').filter(n => n && !containersBefore.includes(n) && n !== fixtureName);
    const open = jobNames();
    await post(`/api/cases/${caseId}/cancel-live`);
    await waitFor(() => jobNames().length === 0, 'worker and egress containers removed', 90_000).catch(() => {});
    await page.evaluate(() => switchView('autonomous')); await page.waitForTimeout(4000);
    note('cleanup', { workerContainersWhileOpen: open.length, afterTerminate: jobNames(), frameStateAfterEnd: await page.locator('#aiw-frame-state').textContent() });
    note('pageErrors', pageErrors.slice(0, 5));
    mark('done'); note('timings', R.timings);

    assert.deepEqual(jobNames(), []);
    assert.deepEqual(exps.filter(x => /crash/i.test(x.outcome?.reason || '')).map(x => x.outcome.reason), [], 'no comparison session crashed');
    assert.deepEqual(R.inventory.queued, [], 'no item stays queued after a completed comparison');
    assert.equal(final.completion.remaining.pendingPages, 0, 'a blocked download is not a pending page');
    assert.equal(final.completion.reconstruction, 'COMPLETED_WITH_LIMITATIONS');
    assert.equal(final.completion.canContinue, false);
    assert.ok(Object.keys(frameResponses.contexts).some(k => k.startsWith('Consent choice')), 'consent comparison frames are labelled as such');
    assert.match(passwordAnswer, /Password/);
    assert.match(passwordAnswer, /own site|first.party|another|external|not observed/i);
    assert.equal(R.fixtureSide.nonGetRequests, 0, 'no form was ever submitted');
    assert.equal(R.fixtureSide.markerBeaconsReceived, 0, 'marker requests never reached the fixture');
  } finally {
    await browser?.close().catch(() => {});
    await globalJobController.shutdownActiveJobs({ timeoutMs: 20_000 }).catch(() => {});
    globalJobController.clearLocalFixtureForTests();
    DNSReconInvestigator.resolve = priorResolve;
    if (caseId) await waitFor(() => ![...globalJobController.activeJobs.values()].some(h => h.job?.caseId === caseId), 'job release', 60_000).catch(() => {});
    server.close();
    if (containerId) await removeOwned('container', fixtureName, containerId, owner).catch(e => console.error('fixture cleanup', String(e)));
    if (networkId) await removeOwned('network', networkName, networkId, owner).catch(e => console.error('network cleanup', String(e)));
    fs.rmSync(keyDir, { recursive: true, force: true });
  }
});
