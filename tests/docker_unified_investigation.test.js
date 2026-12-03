/**
 * Opt-in Docker acceptance for the unified investigation: content intelligence and HTTP forensics through the real isolated
 * stack (API → autonomous investigator → policy gateway → Chromium worker → egress proxy → local fixture container on an
 * internal network). No external network, no model, no public site.
 *
 *   $env:NODE_ENV='test'; $env:DOCKER_CONTEXT='desktop-linux'; $env:TRUSTLAYER_DOCKER_UNIFIED='1'
 *   node --test tests/docker_unified_investigation.test.js
 *
 * Only resources created by this run (labelled with its owner id) are removed.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { createApp } from '../backend/server.js';
import { globalJobController } from '../core/investigators/live_job_controller.js';
import { DNSReconInvestigator } from '../core/investigators/dns_recon.js';
import { fixtureImageDisposition, fixtureWorkerBuildFingerprint, fixtureWorkerImageTag, isDockerNotFoundError, isDockerResourceId, removeDockerResourceIfOwned } from '../core/investigators/docker_resource_ownership.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { ModelAdapter } from '../core/investigator/model_adapter.js';
import { verifySignedReport } from '../core/investigator/evidence_chain.js';

const enabled = process.env.TRUSTLAYER_DOCKER_UNIFIED === '1';
const fixturePort = 8080;
const SITE_SOURCE = fs.readFileSync(path.resolve('tests/fixtures/forensics_site/server.cjs'), 'utf8') + `\ncreateForensicsServer({ port: ${fixturePort} });\n`;

function docker(args, timeout = 30_000) { return execFileSync('docker', args, { encoding: 'utf8', timeout, maxBuffer: 4 * 1024 * 1024, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }).trim(); }
function inputsOf(root, rel = '') {
  return fs.readdirSync(path.resolve(root, rel), { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name)).flatMap(e => { const c = path.join(rel, e.name); return e.isDirectory() ? inputsOf(root, c) : e.isFile() ? [{ path: c.replaceAll('\\', '/'), content: fs.readFileSync(path.resolve(root, c)) }] : []; });
}
function ensureImage(owner) {
  const fingerprint = fixtureWorkerBuildFingerprint({ baseImageId: docker(['image', 'inspect', 'trustlayer-worker:latest', '--format={{.Id}}']), builderIdentity: docker(['info', '--format={{.ServerVersion}}|{{.OSType}}/{{.Architecture}}']),
    inputs: [{ path: '.dockerignore', content: fs.readFileSync('.dockerignore') }, ...inputsOf('.', 'core'), ...inputsOf('.', 'worker'), { path: 'worker/Dockerfile.local-fixture-test', content: fs.readFileSync('worker/Dockerfile.local-fixture-test') }] });
  const tag = fixtureWorkerImageTag(fingerprint, owner);
  let existing = null;
  try { existing = docker(['image', 'inspect', tag, '--format={{index .Config.Labels "trustlayer.fixture-build-fingerprint"}}']); } catch (e) { if (!isDockerNotFoundError(e)) throw e; }
  const disposition = fixtureImageDisposition(existing, fingerprint);
  if (disposition === 'TAG_FINGERPRINT_MISMATCH' || disposition === 'INVALID_FINGERPRINT') throw new Error(`Fixture image ${disposition}; left untouched.`);
  if (disposition === 'BUILD_MISSING_TAG') docker(['build', '--network=none', `--label=trustlayer.fixture-build-fingerprint=${fingerprint}`, '-t', tag, '-f', 'worker/Dockerfile.local-fixture-test', '.'], 240_000);
  return tag;
}
function removeOwned(kind, name, createdId, owner) {
  const inspectArgs = kind === 'container' ? ['inspect'] : ['network', 'inspect'];
  return removeDockerResourceIfOwned({ lookup: isDockerResourceId(createdId) ? createdId : name, createdId: isDockerResourceId(createdId) ? createdId : null, expectedMarker: owner,
    inspect: async target => { const [id, marker] = docker([...inspectArgs, target, `--format={{.Id}}|{{index ${kind === 'container' ? '.Config.Labels' : '.Labels'} "trustlayer.test-run-id"}}`]).split('|'); return { id, marker }; },
    remove: id => docker(kind === 'container' ? ['rm', '-f', id] : ['network', 'rm', id]),
    verifyAbsent: async id => { try { docker([...inspectArgs, id, '--format={{.Id}}']); return false; } catch (e) { if (isDockerNotFoundError(e)) return true; throw e; } } });
}
async function waitFor(predicate, label, timeoutMs = 120_000) {
  const deadline = Date.now() + timeoutMs; let last;
  while (Date.now() < deadline) { try { const r = await predicate(); if (r) return r; } catch (e) { last = e; } await new Promise(r => setTimeout(r, 300)); }
  throw new Error(`${label} timed out${last ? ` (${last.message})` : ''}`);
}

test('content intelligence and HTTP forensics through the real isolated stack', { skip: !enabled, timeout: 1_200_000 }, async () => {
  assert.equal(process.env.NODE_ENV, 'test');
  const nonce = randomUUID().replaceAll('-', '').slice(0, 16).toLowerCase();
  const owner = randomBytes(16).toString('hex');
  const fixtureName = `trustlayer-forensics-${process.pid}-${nonce}`, fixtureHost = `trustlayer-fixture-${nonce}.test`, networkName = `trustlayer-fixture-net-${nonce}`;
  const apiToken = randomBytes(32).toString('base64url');
  const keyDir = fs.mkdtempSync(path.join(process.env.TEMP || '/tmp', 'tl-uni-keys-'));
  process.env.TRUSTLAYER_KEY_DIR = keyDir;
  const priorResolve = DNSReconInvestigator.resolve;
  const cases = new Map();
  const server = createApp({ apiToken, cases, investigatorMemory: new InvestigatorMemory({ persist: false }), createModelAdapter: () => new ModelAdapter({}) }).listen(0, '127.0.0.1');
  let networkId, containerId, current, base;
  try {
    await new Promise(r => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
    const api = (p, o = {}) => fetch(base + p, { ...o, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiToken}`, ...(current ? { 'X-TrustLayer-Case-Access': current.caseAccessToken } : {}), ...o.headers } });
    networkId = docker(['network', 'create', '--driver', 'bridge', '--internal', `--label=trustlayer.test-run-id=${owner}`, networkName]);
    const imageTag = ensureImage(owner);
    containerId = docker(['run', '-d', '--name', fixtureName, `--label=trustlayer.test-run-id=${owner}`, `--network=${networkName}`, `--network-alias=${fixtureHost}`, '--user=pwuser', '--read-only', '--tmpfs', '/tmp:rw,noexec,nosuid,size=4m',
      '--cap-drop=ALL', '--security-opt=no-new-privileges', '--pids-limit=16', '--memory=48m', '--cpus=0.25', '--entrypoint', 'node', imageTag, '-e', SITE_SOURCE]);
    await waitFor(() => docker(['logs', '--tail', '5', fixtureName]).includes('TRUSTLAYER_FIXTURE_READY'), 'fixture readiness', 20_000);
    const address = JSON.parse(docker(['inspect', fixtureName, '--format={{json .NetworkSettings.Networks}}']))[networkName].IPAddress;
    globalJobController.configureLocalFixtureForTests({ hostname: fixtureHost, address, port: fixturePort, networkName, resourceOwnerId: owner, workerImageTag: imageTag });
    DNSReconInvestigator.resolve = h => h.toLowerCase() === fixtureHost
      ? Promise.resolve({ status: 'SUCCESS', hostname: fixtureHost, ipAddresses: [address], dnsRecords: [], nameservers: [], asn: 'Docker local fixture', tlsMetadata: null, source: 'Test fixture mapping', timestamp: Date.now(), error: null })
      : priorResolve.call(DNSReconInvestigator, h);

    async function investigate(targetPath) {
      const res = await api('/api/cases', { method: 'POST', body: JSON.stringify({ target: `http://${fixtureHost}:${fixturePort}${targetPath}`, targetType: 'URL', inspectionMode: 'ISOLATED_LIVE', consentConfirmed: true, captureDelayMs: 0, interactive: true, executionMode: 'AUTONOMOUS', aiConsentConfirmed: true }) });
      assert.equal(res.status, 201);
      current = await res.json();
      await waitFor(async () => { const s = await (await api(`/api/cases/${current.caseId}`)).json(); if (s.interactiveSession?.status === 'FAILED') throw new Error('interactive session failed'); return s.interactiveSession?.status === 'RUNNING' && s.liveInspection?.runtimeSessionActive === true; }, 'session readiness', 180_000);
      const start = await api(`/api/cases/${current.caseId}/ai-investigation`, { method: 'POST', body: JSON.stringify({ consentConfirmed: true, budget: { maxSteps: 24, maxDurationMs: 120_000 } }) });
      assert.equal(start.status, 202, JSON.stringify(await start.clone().json()));
      const manual = await api(`/api/cases/${current.caseId}/interactions`, { method: 'POST', body: JSON.stringify({ action: { type: 'reload' } }) });
      assert.equal((await manual.json()).errorCode, 'NOT_IN_CONTROL', 'the browser is read-only for the person while the investigator runs');
      await waitFor(async () => { const s = await (await api(`/api/cases/${current.caseId}/ai-investigation`)).json(); return s.status !== 'RUNNING' ? s : null; }, 'investigation completion', 600_000);
      const signed = await (await api(`/api/cases/${current.caseId}/ai-investigation/report`)).json();
      const state = await (await api(`/api/cases/${current.caseId}/ai-investigation`)).json();
      const finished = current;
      await fetch(`${base}/api/cases/${finished.caseId}/cancel-live`, { method: 'POST', headers: { Authorization: `Bearer ${apiToken}`, 'X-TrustLayer-Case-Access': finished.caseAccessToken } }).catch(() => {});
      await waitFor(() => ![...globalJobController.activeJobs.values()].some(h => h.job?.caseId === finished.caseId), 'job cleanup', 60_000).catch(() => {});
      return { signed, report: signed.report, state };
    }

    // ── The deceptive-looking page ────────────────────────────────────────────────────────────────────────────────────────
    const bad = await investigate('/');
    const http = bad.report.httpIntelligence, content = bad.report.contentIntelligence, assessment = bad.report.investigationAssessment;
    console.log(`UNIFIED_DECEPTIVE ${JSON.stringify({ totals: http.totals, failures: http.failures.map(f => `${f.request}:${f.category}:${f.statuses}`), privacyLevels: http.privacyLevels, modeB: http.modeB, content: content.signals.map(s => `${s.id}:${s.status}`), level: content.level, combined: assessment.combined.level, pages: http.pages.map(p => p.route), workflowImpacts: http.workflowImpacts?.length }, null, 1)}`);
    const category = request => http.failures.find(f => f.request === request)?.category;
    assert.equal(category('GET /missing.js'), 'NOT_FOUND');
    assert.equal(category('GET /gone.png'), 'GONE');
    assert.equal(category('GET /api/session'), 'SERVER_ERROR');
    assert.equal(category('GET /api/profile'), 'SERVER_ERROR');
    assert.equal(category('GET /api/gateway'), 'SERVER_ERROR');
    assert.ok(['REDIRECT_LOOP', 'NETWORK_ERROR'].includes(category('GET /api/loop')), `redirect loop recorded as ${category('GET /api/loop')}`);
    assert.ok(http.apis.some(a => a.request === 'GET /api/items' && a.category === 'SUCCESS'), 'a working API call is listed beside the broken ones');
    assert.ok(http.pages[0].resources.some(r => r.request === 'GET /api/session' && r.initiators.some(i => i.type === 'script')), 'the request is attributed to the script that made it');
    const tracker = http.pages[0].resources.find(r => r.origin?.includes('tracker.example.invalid'));
    assert.ok(tracker, 'the request to another site was recorded');
    assert.ok(['POLICY_BLOCKED', 'DNS_FAILURE', 'NETWORK_ERROR'].includes(tracker.category), `the other-site request is ${tracker.category}, not a server error`);
    assert.ok(tracker.sensitiveParams.includes('email'), 'only the parameter NAME is kept');
    assert.doesNotMatch(JSON.stringify(bad.signed), /email=synthetic|synthetic"/, 'no parameter value is kept anywhere in the signed report');
    assert.equal(http.privacyLevels[5], 0);
    assert.ok(http.modeB && typeof http.modeB.available === 'boolean', 'Mode B is part of the same record, available or explained');
    for (const id of ['FAKE_SYSTEM_WARNING', 'SAFETY_CLAIM', 'DOWNLOAD_DESTINATION_MISMATCH', 'DECEPTIVE_CONTROL']) assert.ok(content.signals.some(s => s.id === id), `${id} observed`);
    assert.equal(content.signals.find(s => s.id === 'SAFETY_CLAIM').status, 'UNVERIFIED_CLAIM');
    assert.ok(['ELEVATED', 'HIGH'].includes(content.level), `combined content level ${content.level}`);
    assert.ok(content.deception.some(d => /Download cleaner/.test(d.promise)), 'promise against action is recorded');
    assert.ok(content.signals.every(s => s.status !== 'CONFIRMED'));
    assert.ok(assessment.combined.explanation.length >= 2 && !assessment.combined.explanation.includes('Suspicious indicators observed'));
    assert.ok(verifySignedReport(bad.signed).signatureValid);
    assert.ok(bad.state.insights?.assessment, 'the same assessment is what the console state carries');

    // ── The honest page ───────────────────────────────────────────────────────────────────────────────────────────────────
    const good = await investigate('/legit');
    console.log(`UNIFIED_LEGIT ${JSON.stringify({ level: good.report.contentIntelligence.level, signals: good.report.contentIntelligence.signals.map(s => s.id), benign: good.report.contentIntelligence.benign.map(b => b.id), combined: good.report.investigationAssessment.combined.level })}`);
    assert.ok(['NONE', 'NOTES_ONLY'].includes(good.report.contentIntelligence.level), `an honest free download stays unconcerning (${good.report.contentIntelligence.level})`);
    assert.ok(!good.report.contentIntelligence.signals.some(s => ['DOWNLOAD_DESTINATION_MISMATCH', 'FAKE_SYSTEM_WARNING', 'DECEPTIVE_CONTROL'].includes(s.id)));
    assert.ok(good.report.contentIntelligence.benign.some(b => b.id === 'ORDINARY_DOWNLOAD'));

    // ── What reached the fixture ─────────────────────────────────────────────────────────────────────────────────────────
    const log = docker(['logs', fixtureName]);
    assert.equal(/FIXTURE_(POST|PUT|DELETE|PATCH)=/.test(log), false, 'nothing was submitted or changed');
    assert.equal(log.includes('FIXTURE_GET=/files/acme-setup.exe'), false, 'no download was started');
    assert.equal(/example\.invalid/.test(log), false, 'no discovered address was fetched');
  } finally {
    globalJobController.clearLocalFixtureForTests();
    DNSReconInvestigator.resolve = priorResolve;
    server.close();
    if (containerId) await removeOwned('container', fixtureName, containerId, owner).catch(e => console.error('fixture cleanup', String(e)));
    if (networkId) await removeOwned('network', networkName, networkId, owner).catch(e => console.error('network cleanup', String(e)));
    fs.rmSync(keyDir, { recursive: true, force: true });
  }
});
