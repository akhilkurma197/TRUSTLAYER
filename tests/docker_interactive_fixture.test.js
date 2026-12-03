import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { chromium } from 'playwright';
import { createApp } from '../backend/server.js';
import { validateEvidenceEvent } from '../core/evidence_event.js';
import { globalJobController, interactiveLifecycleEvidence } from '../core/investigators/live_job_controller.js';
import { classifyInteractiveUiReadiness, isInteractiveUiReady } from './helpers/interactive_startup_diagnostics.js';
import { closeBrowserBounded } from './helpers/bounded_browser_shutdown.js';
import { buildTypingControlFailureDiagnostic, logDiagnosticSafely, safeUiPath,
  withPlaywrightStepDeadline } from './helpers/typing_control_failure_diagnostic.js';
import { installInteractiveCardObserver } from './helpers/interactive_card_observer.js';
import { summarizeInteractionFailure } from './helpers/interactive_failure_summary.js';
import { prepareTypingActionInputs } from './helpers/typing_action_inputs.js';
import { viewportFixtureCssPosition } from './helpers/viewport_fixture_target.js';
import { readDisplayedViewportFrame } from './helpers/displayed_viewport_frame.js';
import { hasVisibleTextChangeAfter, latestVisibleTextState } from './helpers/fixture_dom_change.js';
import { fixtureCredentialMarker, summarizeFixtureCredentialObservations } from './helpers/fixture_credential_marker.js';
import { isExpectedCancelledEventStreamAbort } from './helpers/expected_sse_abort.js';
import { classifyConsoleError, isExpectedCaseCreationAuthChallenge, isExpectedUnsafeInteractiveRejection } from './helpers/console_error_classification.js';
import { fixtureImageDisposition, fixtureWorkerBuildFingerprint,
  fixtureWorkerImageTag, isDockerNotFoundError, isDockerResourceId, removeDockerResourceIfOwned } from '../core/investigators/docker_resource_ownership.js';
import { DNSReconInvestigator } from '../core/investigators/dns_recon.js';

const enabled = process.env.TRUSTLAYER_DOCKER_INTERACTIVE_FIXTURE === '1';
const testTimeoutMs = 600_000;
const fixturePort = 8080;
const screenshotRoot = path.resolve('data', 'screenshots');

function docker(args, timeout = 30_000) {
  return execFileSync('docker', args, { encoding: 'utf8', timeout, maxBuffer: 4 * 1024 * 1024,
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function directoryBuildInputs(root, relative = '') {
  const absolute = path.resolve(root, relative);
  return fs.readdirSync(absolute, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name)).flatMap(entry => {
    const child = path.join(relative, entry.name);
    if (entry.isDirectory()) return directoryBuildInputs(root, child);
    if (!entry.isFile()) return [];
    return [{ path: child.replaceAll('\\', '/'), content: fs.readFileSync(path.resolve(root, child)) }];
  });
}

function ensureFixtureWorkerImage(runOwnerId) {
  const baseImageId = docker(['image', 'inspect', 'trustlayer-worker:latest', '--format={{.Id}}']);
  const builderIdentity = docker(['info', '--format={{.ServerVersion}}|{{.OSType}}/{{.Architecture}}']);
  const inputs = [
    { path: '.dockerignore', content: fs.readFileSync('.dockerignore') },
    ...directoryBuildInputs('.', 'core'),
    ...directoryBuildInputs('.', 'worker'),
    { path: 'worker/Dockerfile.local-fixture-test', content: fs.readFileSync('worker/Dockerfile.local-fixture-test') }
  ];
  const fingerprint = fixtureWorkerBuildFingerprint({ baseImageId, builderIdentity, inputs });
  const imageTag = fixtureWorkerImageTag(fingerprint, runOwnerId);
  let existingFingerprint = null;
  try {
    existingFingerprint = docker(['image', 'inspect', imageTag,
      '--format={{index .Config.Labels "trustlayer.fixture-build-fingerprint"}}']);
  } catch (error) {
    if (!isDockerNotFoundError(error)) throw new Error('Could not safely inspect the uniquely tagged fixture worker image.');
  }
  const disposition = fixtureImageDisposition(existingFingerprint, fingerprint);
  if (disposition === 'TAG_FINGERPRINT_MISMATCH') {
    throw new Error('Fixture image tag fingerprint mismatch; existing image was left untouched.');
  }
  if (disposition === 'INVALID_FINGERPRINT') throw new Error('Fixture image build fingerprint is invalid.');
  if (disposition === 'BUILD_MISSING_TAG') {
    docker(['build', '--network=none', `--label=trustlayer.fixture-build-fingerprint=${fingerprint}`,
      '-t', imageTag, '-f', 'worker/Dockerfile.local-fixture-test', '.'], 120_000);
    const builtFingerprint = docker(['image', 'inspect', imageTag,
      '--format={{index .Config.Labels "trustlayer.fixture-build-fingerprint"}}']);
    if (builtFingerprint !== fingerprint) throw new Error('Fixture worker image build identity did not match its inputs.');
  }
  return { imageTag, fingerprint };
}

function removeOwnedDockerResource({ kind, name, createdId, ownerMarker }) {
  const inspectArgs = kind === 'container' ? ['inspect'] : ['network', 'inspect'];
  const removeArgs = kind === 'container' ? ['rm', '-f'] : ['network', 'rm'];
  return removeDockerResourceIfOwned({
    lookup: isDockerResourceId(createdId) ? createdId : name,
    createdId: isDockerResourceId(createdId) ? createdId : null,
    expectedMarker: ownerMarker,
    inspect: async target => {
      const markerPath = kind === 'container' ? '.Config.Labels' : '.Labels';
      const output = docker([...inspectArgs, target,
        `--format={{.Id}}|{{index ${markerPath} "trustlayer.test-run-id"}}`]);
      const [id, marker] = output.split('|');
      return { id, marker };
    },
    remove: id => docker([...removeArgs, id]),
    verifyAbsent: async id => {
      try { docker([...inspectArgs, id, '--format={{.Id}}']); return false; }
      catch (error) { if (isDockerNotFoundError(error)) return true; throw error; }
    }
  });
}

function redactFixtureLog(value) {
  return String(value)
    .replace(/((?:password|token|secret|authorization|cookie)["'\s:=]+)[^\s,}"']+/gi, '$1[REDACTED]')
    .replace(/\bBearer\s+\S+/gi, 'Bearer [REDACTED]')
    .replace(/(https?:\/\/)[^/@\s:]+:[^/@\s]+@/gi, '$1[REDACTED]@')
    .replace(/([?&](?:token|secret|key|password)=)[^&\s]+/gi, '$1[REDACTED]')
    .slice(-4_000);
}

function redactDiagnosticField(value) {
  return redactFixtureLog(value).slice(0, 500);
}

function printFixtureReadinessDiagnostics({ fixtureName, fixtureContainerId, fixtureNetworkName, readinessTarget }) {
  const diagnostics = { type: 'fixture-readiness-failure', containerName: fixtureName,
    containerId: fixtureContainerId || null, expectedNetwork: fixtureNetworkName, readinessTarget };
  try {
    const state = JSON.parse(docker(['inspect', fixtureName, '--format={{json .State}}'], 5000));
    diagnostics.state = { status: state.Status, running: state.Running, exitCode: state.ExitCode,
      oomKilled: state.OOMKilled, error: redactFixtureLog(state.Error || '') };
  } catch {
    diagnostics.state = 'container inspect unavailable';
  }
  try {
    const networks = JSON.parse(docker(['inspect', fixtureName, '--format={{json .NetworkSettings.Networks}}'], 5000));
    diagnostics.networkAttachments = Object.entries(networks || {}).map(([name, item]) => ({
      name, ipAddress: item.IPAddress || '', aliases: (item.Aliases || []).slice(0, 8)
    }));
  } catch {
    diagnostics.networkAttachments = 'container network inspect unavailable';
  }
  try {
    // This purpose-built fixture receives no credentials and does not log requests.
    diagnostics.logs = redactFixtureLog(docker(['logs', '--tail', '60', fixtureName], 5000));
  } catch {
    diagnostics.logs = 'fixture logs unavailable';
  }
  console.error(`[trustlayer-fixture-diagnostic] ${JSON.stringify(diagnostics)}`);
}

function inspectContainerForFailure(role, name) {
  const item = { role, name };
  try {
    const state = JSON.parse(docker(['inspect', name, '--format={{json .State}}'], 4000));
    item.containerId = docker(['inspect', name, '--format={{.Id}}'], 4000);
    item.state = { status: state.Status, running: state.Running, exitCode: state.ExitCode,
      oomKilled: state.OOMKilled, error: redactFixtureLog(state.Error || '') };
  } catch {
    item.state = 'container inspect unavailable';
  }
  try {
    const networks = JSON.parse(docker(['inspect', name, '--format={{json .NetworkSettings.Networks}}'], 4000));
    item.networkAttachments = Object.entries(networks || {}).map(([network, value]) => ({
      name: network, ipAddress: value.IPAddress || '', aliases: (value.Aliases || []).slice(0, 8)
    }));
  } catch {
    item.networkAttachments = 'container network inspect unavailable';
  }
  try {
    const lines = docker(['logs', '--tail', '80', name], 4000).split(/\r?\n/);
    const safeLines = role === 'worker'
      ? lines.filter(line => /^(?:TRUSTLAYER_WORKER_FAILURE=|Usage: node worker\/browser_worker\.js)/.test(line))
      : (role === 'proxy'
        ? lines.filter(line => /^(?:TRUST_LAYER_EGRESS_READY|Egress proxy (?:requires|rejected|failed to start):|Failed to persist egress observations:)/.test(line))
        : lines);
    item.logs = redactFixtureLog(safeLines.join('\n'));
  }
  catch { item.logs = 'container logs unavailable'; }
  return item;
}

function readSafeProxySummary(tempDir) {
  if (!tempDir) return 'proxy output directory unavailable';
  try {
    const outputPath = path.join(tempDir, 'egress.json');
    if (!fs.existsSync(outputPath) || fs.statSync(outputPath).size > 7 * 1024 * 1024) return 'proxy observations unavailable';
    const observations = JSON.parse(fs.readFileSync(outputPath, 'utf8'));
    const requests = (items, allowed) => (Array.isArray(items) ? items : []).slice(-20).map(item => allowed
      ? { method: item.method, status: item.status, destinationHost: item.destinationHost,
        targetIp: item.targetIp, resolvedIps: (item.resolvedIps || []).slice(0, 8) }
      : { method: item.method, type: item.type, reason: redactDiagnosticField(item.reason || '') });
    return { allowedRequests: requests(observations.allowedRequests, true).slice(-10),
      blockedRequests: requests(observations.blockedRequests, false).slice(-10) };
  } catch {
    return 'proxy observations unavailable or malformed';
  }
}

function printRuntimeFailureDiagnostics({ caseId, status, error, browserContainerName, egressContainerName,
  workerError, workerStatus, workerHttpStatus, sandboxVerification, networkFailures, tempDir,
  fixtureName, fixtureNetworkName, fixtureHost, fixturePort }) {
  const diagnostics = {
    type: 'interactive-worker-readiness-failure', caseId, status,
    error: redactFixtureLog(error || ''), workerStatus: redactFixtureLog(workerStatus || ''),
    workerError: redactFixtureLog(workerError || ''), workerHttpStatus,
    sandboxVerification, networkFailures: (networkFailures || []).slice(-8).map(item => ({
      method: item.method, type: item.type, status: item.status, error: redactDiagnosticField(item.error || '')
    })),
    readinessTarget: `http://${fixtureHost}:${fixturePort}/ through the job's authenticated egress proxy`,
    containers: [
      inspectContainerForFailure('worker', browserContainerName),
      inspectContainerForFailure('proxy', egressContainerName),
      inspectContainerForFailure('fixture', fixtureName)
    ],
    expectedFixtureNetwork: fixtureNetworkName,
    proxyObservations: readSafeProxySummary(tempDir)
  };
  console.error(`[trustlayer-runtime-diagnostic] ${JSON.stringify(diagnostics)}`);
}

function fixtureScript() {
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>Trust Layer Local Fixture</title><style>
body{margin:0;min-height:1800px}#state{position:fixed;left:50px;top:40px}#change{position:fixed;left:50px;top:100px}#note{position:fixed;left:50px;top:160px}
#updates-label{position:fixed;left:50px;top:220px}#region-north-label{position:fixed;left:50px;top:260px}#region-south-label{position:fixed;left:150px;top:260px}#choice-label{position:fixed;left:50px;top:300px}#choice{position:fixed;left:50px;top:325px}
#disclosure{position:fixed;left:50px;top:380px}#tab-one{position:fixed;left:50px;top:455px}#tab-two{position:fixed;left:150px;top:455px}#tab-state{position:fixed;left:50px;top:500px}
#same-page-link{position:fixed;left:50px;top:550px}#fixture-two-link{position:fixed;left:50px;top:585px}#unsafe-link{position:fixed;left:50px;top:620px}
#information-link{position:fixed;left:50px;top:660px}#logout-link{position:fixed;left:50px;top:695px}#download-link{position:fixed;left:50px;top:730px}#external-link{position:fixed;left:50px;top:765px}
#blocked-request-trigger{position:fixed;left:50px;top:700px}
</style></head>
<body><h1>We only need your email address to provide this service. We never ask for passwords.</h1>
<form id="claim-form" action="/submit" method="post"><label for="claim-email">Email address</label><input id="claim-email" name="email" type="email">
<label for="claim-password">Password</label><input id="claim-password" name="password" type="password" value="fixture-password-value-DO_NOT_EXPOSE"><button type="submit">Sign in</button></form>
<h2>Your information is sent only to claims.example.test.</h2>
<h2>Local interactive fixture</h2><p id="state">State: ready</p>
<button id="change" type="button" onclick="document.getElementById('state').textContent='State: changed for local test';"><span>Change state</span></button>
<button id="blocked-request-trigger" type="button" onclick="fetch('/telemetry-blocked',{method:'POST',body:'synthetic fixture payload'}).catch(()=>{});">Trigger blocked local request</button>
<label for="note">Local note</label><input id="note" type="text" autocomplete="off" oninput="document.getElementById('state').textContent='State: text entered for local test';">
<label id="updates-label"><input id="updates" type="checkbox" name="updates"> Receive local updates</label>
<label id="region-north-label"><input id="region-north" type="radio" name="region" value="north"> North</label><label id="region-south-label"><input id="region-south" type="radio" name="region" value="south"> South</label>
<label id="choice-label" for="choice">Local choice</label><select id="choice" name="choice" aria-label="Local choice" onchange="document.getElementById('state').textContent='State: choice '+this.value"><option value="one">One</option><option value="two">Two</option></select>
<details id="disclosure"><summary>Expand local details</summary><p>Expanded fixture details</p></details>
<div role="tablist" aria-label="Local fixture tabs"><button id="tab-one" type="button" role="tab" aria-selected="true" tabindex="0" onclick="document.getElementById('tab-state').textContent='Tab one selected'" onkeydown="if(event.key==='ArrowRight'){document.getElementById('tab-state').textContent='Tab two selected';document.getElementById('tab-two').focus()}">Tab one</button><button id="tab-two" type="button" role="tab" aria-selected="false" tabindex="-1" onclick="document.getElementById('tab-state').textContent='Tab two selected'">Tab two</button></div><p id="tab-state">Tab one selected</p>
<a id="same-page-link" href="#same-page-target">Same-page fixture link</a><a id="fixture-two-link" href="/fixture-two">Second fixture page</a><a id="unsafe-link" href="javascript:document.title='blocked'">Unsafe fixture link</a><nav><a id="information-link" href="/information">Read service information</a></nav><a id="ambiguous-link" href="/autonomous-control-page">A different place</a><a id="logout-link" href="/logout">Log out</a><a id="download-link" href="/information.pdf" download>Download information</a><a id="external-link" href="https://outside.invalid/help">External help</a><p id="same-page-target" style="position:fixed;left:50px;top:800px">Same-page target</p></body></html>`;
  const secondPage = '<!doctype html><html><head><title>Trust Layer Fixture Page Two</title></head><body><h1 id="second-page-state">Second local fixture page</h1><h2>We never ask for passwords.</h2><form action="/control-submit" method="post"><label for="control-email">Email address</label><input id="control-email" name="email" type="email"><button type="submit">Continue</button></form><a href="/">Return to fixture</a></body></html>';
  const informationPage = '<!doctype html><html><head><title>Service information</title></head><body><h1>Service information</h1><p>We provide a service using only your email address.</p><form action="/information-submit" method="post"><label>Email address <input type="email" name="email"></label><label>Password <input type="password" name="password" value="destination-secret-DO_NOT_EXPOSE"></label><button type="submit" onclick="fetch(\'/information-control\',{method:\'POST\'});">Continue</button></form><a href="/account">Account</a></body></html>';
  return `const http=require('node:http');const html=${JSON.stringify(html)};const secondPage=${JSON.stringify(secondPage)};const informationPage=${JSON.stringify(informationPage)};const credentialMarker=${fixtureCredentialMarker.toString()};http.createServer((req,res)=>{console.log(credentialMarker(req.headers));const pathname=new URL(req.url,'http://fixture.local').pathname;console.log('FIXTURE_GET='+pathname);if(req.method!=='GET'){res.writeHead(405);return res.end()}const body=pathname==='/fixture-two'?secondPage:(pathname==='/information'?informationPage:html);res.writeHead(200,{'content-type':'text/html; charset=utf-8','content-length':Buffer.byteLength(body),'cache-control':'no-store'});res.end(body)}).listen(${fixturePort},'0.0.0.0',()=>console.log('TRUSTLAYER_FIXTURE_READY'))`;
}

async function waitFor(predicate, label, timeoutMs = 90_000) {
  const deadline = Date.now() + timeoutMs;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const result = await predicate();
      if (result) return result;
    } catch (error) { lastError = error; }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`${label} timed out${lastError ? ` (${lastError.message})` : ''}`);
}

async function settleTasksWithin(tasks, timeoutMs) {
  let timer;
  try {
    return await Promise.race([
      Promise.allSettled(tasks).then(() => true),
      new Promise(resolve => { timer = setTimeout(() => resolve(false), timeoutMs); })
    ]);
  } finally { clearTimeout(timer); }
}

async function clickForApiResponse({ page, button, base, pathname, appRequests, appResponses,
  failedAppRequests, label, caseId, handleRef, timeline = [], recordTimeline = () => {}, timeoutMs = 15_000 }) {
  const expectedUrl = new URL(pathname, base);
  const responsePromise = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === expectedUrl.origin && url.pathname === expectedUrl.pathname &&
      response.request().method() === 'POST';
  }, { timeout: timeoutMs });
  try {
    // Promise.all attaches rejection handlers to both operations immediately.
    // This prevents a fast response timeout from becoming an unhandled
    // rejection while Playwright is still waiting for the button click.
    if (label === 'typing interaction') recordTimeline('first-typing-click-started');
    const [response] = await Promise.all([responsePromise, button.click({ timeout: 5_000 })]);
    return response;
  } catch (error) {
    const pathOf = value => {
      try { return new URL(value).pathname; } catch { return '[invalid-url]'; }
    };
    const activeHandle = caseId ? [...globalJobController.activeJobs.values()].find(item => item.job?.caseId === caseId) : null;
    // `activeJobs` is intentionally cleared at cleanup. Use the retained handle
    // reference for historical readiness/exit evidence; absence from the live
    // map must never be reported as proof that readiness was not received.
    const handle = handleRef || activeHandle;
    const lifecycle = handle ? interactiveLifecycleEvidence(handle) : null;
    logDiagnosticSafely('trustlayer-ui-action-diagnostic', () => ({
      type: 'ui-api-action-failure', label, operation: 'click-and-api-response',
      errorName: /^[A-Za-z][A-Za-z0-9]*$/.test(error?.name || '') ? error.name : 'Error',
      expectedPath: expectedUrl.pathname, currentUrl: safeUiPath(page.url()), pageClosed: page.isClosed(),
      matchingRequests: appRequests.filter(item => pathOf(item.url) === expectedUrl.pathname)
        .slice(-4).map(item => ({ method: item.method, path: pathOf(item.url) })),
      matchingResponses: appResponses.filter(item => pathOf(item.url) === expectedUrl.pathname)
        .slice(-4).map(item => ({ method: item.method, path: pathOf(item.url), status: item.status })),
      matchingRequestFailures: failedAppRequests.filter(item => item.path === expectedUrl.pathname)
        .slice(-4).map(({ path, errorCode, method, resourceType }) => ({ path, errorCode, method, resourceType })),
      workerReadiness: {
        active: Boolean(activeHandle),
        historicalEvidenceAvailable: Boolean(lifecycle),
        ...(lifecycle || { readyEventReceived: null, endReason: null, workerExitCode: null, workerSignalCode: null })
      },
      timeline: timeline.slice(-12)
    }));
    throw error;
  }
}

async function openEvents(base, caseId, operatorToken, caseToken) {
  const abort = new AbortController();
  const response = await fetch(`${base}/api/cases/${caseId}/events`, {
    headers: { Authorization: `Bearer ${operatorToken}`, 'X-TrustLayer-Case-Access': caseToken }, signal: abort.signal
  });
  assert.equal(response.status, 200, 'authorized SSE connection must open');
  const messages = [];
  const reader = response.body.getReader();
  const pump = (async () => {
    let buffer = '';
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += new TextDecoder().decode(value, { stream: true });
        let boundary;
        while ((boundary = buffer.indexOf('\n\n')) >= 0) {
          const frame = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          const data = frame.split('\n').filter(line => line.startsWith('data:')).map(line => line.slice(5).trim()).join('\n');
          if (data) { try { messages.push(JSON.parse(data)); } catch {} }
        }
      }
    } catch {}
  })();
  return {
    messages,
    async waitFor(predicate, label, timeoutMs = 12_000) {
      return waitFor(() => messages.find(predicate), label, timeoutMs);
    },
    async close() {
      abort.abort();
      await reader.cancel().catch(() => {});
      await Promise.race([pump, new Promise(resolve => setTimeout(resolve, 1000))]);
    }
  };
}

async function createInvestigation(base, operatorToken, target) {
  const response = await fetch(`${base}/api/cases`, {
    method: 'POST', headers: { Authorization: `Bearer ${operatorToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ target, targetType: 'URL', inspectionMode: 'ISOLATED_LIVE', consentConfirmed: true,
      captureDelayMs: 0, interactive: true })
  });
  assert.equal(response.status, 201);
  const created = await response.json();
  assert.equal(typeof created.caseAccessToken, 'string');
  assert.equal(created.caseAccessToken.length, 43);
  assert.equal(JSON.stringify(created).includes(operatorToken), false);
  return created;
}

async function createAutonomousInvestigation(base, operatorToken, target) {
  const response = await fetch(`${base}/api/cases`, {
    method: 'POST', headers: { Authorization: `Bearer ${operatorToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ target, targetType: 'URL', inspectionMode: 'ISOLATED_LIVE', consentConfirmed: true,
      captureDelayMs: 0, autonomousObservation: true })
  });
  assert.equal(response.status, 201);
  const created = await response.json();
  assert.equal(created.autonomousObservationEnabled, true);
  assert.equal(created.interactiveEnabled, false);
  return created;
}

async function getCase(base, operatorToken, created) {
  const response = await fetch(`${base}/api/cases/${created.caseId}`, {
    headers: { Authorization: `Bearer ${operatorToken}`, 'X-TrustLayer-Case-Access': created.caseAccessToken }
  });
  assert.equal(response.status, 200);
  return response.json();
}

async function readCaseForFailureDiagnostic(base, operatorToken, created, timeoutMs = 1500) {
  const controller = new AbortController();
  const startedAt = performance.now();
  let stage = 'REQUEST_HEADERS';
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(`${base}/api/cases/${created.caseId}`, {
      headers: { Authorization: `Bearer ${operatorToken}`, 'X-TrustLayer-Case-Access': created.caseAccessToken },
      signal: controller.signal
    });
    if (!response.ok) return { readStatus: 'HTTP_ERROR', httpStatus: response.status, schema: null };
    stage = 'RESPONSE_BODY';
    try {
      const schema = await response.json();
      if (!schema || schema.id !== created.caseId || typeof schema.interactiveSession !== 'object') {
        return { readStatus: 'INVALID_SCHEMA', httpStatus: response.status, schema: null };
      }
      return { readStatus: 'OK', httpStatus: response.status, schema };
    } catch {
      return { readStatus: 'INVALID_JSON', httpStatus: response.status, schema: null };
    }
  } catch (error) {
    return { readStatus: controller.signal.aborted ? 'TIMEOUT' : 'NETWORK_ERROR',
      errorName: ['AbortError', 'TimeoutError', 'TypeError'].includes(error?.name) ? error.name : 'Error',
      stage, elapsedMs: Math.max(0, Math.round(performance.now() - startedAt)), schema: null };
  } finally {
    clearTimeout(timer);
  }
}

async function readInteractiveUiSnapshot(page) {
  return page.evaluate(() => {
    const statuses = document.querySelectorAll('#interactive-status');
    const cards = document.querySelectorAll('#ov-interactive-browser-card');
    const controls = document.querySelectorAll('#interactive-type');
    const status = statuses.length === 1 ? statuses[0] : null;
    const card = cards.length === 1 ? cards[0] : null;
    const control = controls.length === 1 ? controls[0] : null;
    const isVisible = element => {
      if (!element) return false;
      const style = getComputedStyle(element);
      const rect = element.getBoundingClientRect();
      return style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0;
    };
    const schema = window.activeCase?.schema || null;
    const sse = (window.__trustLayerSseMessages || []).slice(-24).flatMap(entry => {
      try {
        const message = JSON.parse(entry.data);
        return [{
          receivedAt: Number.isFinite(entry.receivedAt) ? entry.receivedAt : null,
          event: ['snapshot', 'stage', 'complete', 'evidence_event'].includes(message.event) ? message.event : 'other',
          stage: typeof message.data?.stage === 'string' && /^[A-Z0-9_]{1,64}$/.test(message.data.stage) ? message.data.stage : null,
          caseStatus: typeof message.schema?.status === 'string' ? message.schema.status : null,
          interactiveStatus: typeof message.schema?.interactiveSession?.status === 'string' ? message.schema.interactiveSession.status : null,
          runtimeSessionActive: typeof message.schema?.liveInspection?.runtimeSessionActive === 'boolean'
            ? message.schema.liveInspection.runtimeSessionActive : null,
          evidenceEventType: typeof message.data?.type === 'string' && /^[a-z_]{1,40}$/.test(message.data.type) ? message.data.type : null
        }];
      } catch { return []; }
    });
    return {
      documentReadyState: document.readyState,
      caseStatus: typeof schema?.status === 'string' ? schema.status : null,
      interactiveStatus: typeof schema?.interactiveSession?.status === 'string' ? schema.interactiveSession.status : null,
      runtimeSessionActive: typeof schema?.liveInspection?.runtimeSessionActive === 'boolean' ? schema.liveInspection.runtimeSessionActive : null,
      displayedStatus: status?.innerText || null,
      statusCount: statuses.length,
      cardCount: cards.length,
      cardVisible: isVisible(card),
      controlCount: controls.length,
      controlVisible: isVisible(control),
      controlEnabled: control ? control.matches(':enabled') : false,
      activeViewId: document.querySelector('.view-pane.active')?.id || null,
      sse
    };
  });
}

async function readInteractiveUiSnapshotBounded(page, timeoutMs = 750) {
  if (page.isClosed()) return { readStatus: 'PAGE_CLOSED' };
  let timer;
  try {
    const snapshot = await Promise.race([
      readInteractiveUiSnapshot(page).then(value => ({ readStatus: 'OK', value }), error => ({
        readStatus: 'EVALUATION_ERROR',
        errorName: /^[A-Za-z][A-Za-z0-9]*$/.test(error?.name || '') ? error.name : 'Error'
      })),
      new Promise(resolve => { timer = setTimeout(() => resolve({ readStatus: 'TIMEOUT' }), timeoutMs); })
    ]);
    return snapshot;
  } finally {
    clearTimeout(timer);
  }
}

async function prepareTypingControlForClick(page, onOperation = () => {}) {
  const view = page.locator('#view-website');
  const card = view.locator('#ov-interactive-browser-card');
  const button = card.locator('#interactive-type');
  const step = async (name, run) => {
    onOperation(name);
    return withPlaywrightStepDeadline(name, run, 1_000);
  };
  await step('wait-for-card', () => card.waitFor({ state: 'visible', timeout: 1_000 }));
  const count = await step('count-button', () => button.count());
  if (count !== 1) throw new Error(`typing control count was ${count}`);
  await step('wait-for-button', () => button.waitFor({ state: 'visible', timeout: 1_000 }));
  await step('scroll-button', () => button.scrollIntoViewIfNeeded({ timeout: 1_000 }));
  const enabled = await step('check-button-enabled', () => button.isEnabled());
  if (!enabled) throw new Error('typing control was disabled after UI readiness');
  onOperation('read-control-state');
  return {
    button,
    state: {
      interactiveStatus: await step('read-interactive-status', () => page.locator('#interactive-status').innerText({ timeout: 1_000 })),
      enabled
    }
  };
}

function validateCaseEvents(schema) {
  const items = schema.interactiveSession.events;
  const knownEvidenceIds = new Set((schema.evidence || []).map(item => item.id));
  const knownEventIds = new Set();
  for (let i = 0; i < items.length; i++) {
    const result = validateEvidenceEvent(items[i], { investigationId: schema.id, knownEvidenceIds,
      expectedSequence: i + 1, knownEventIds });
    assert.equal(result.valid, true, `event ${i + 1} must satisfy the event schema: ${result.errors.join(', ')}`);
    knownEventIds.add(items[i].eventId);
  }
  return items;
}

async function waitReady(base, operatorToken, created) {
  const outcome = await waitFor(async () => {
    const schema = await getCase(base, operatorToken, created);
    if (schema.interactiveSession?.status === 'FAILED' || schema.liveInspection?.status === 'FAILED') {
      return { failed: schema };
    }
    if (schema.interactiveSession?.status === 'RUNNING' && schema.liveInspection?.runtimeSessionActive === true) {
      return { ready: schema };
    }
    return null;
  }, `investigation ${created.caseId} worker readiness`);
  if (outcome.failed) {
    throw new Error(`interactive worker failed before readiness (session=${outcome.failed.interactiveSession?.status || 'unknown'}, inspection=${outcome.failed.liveInspection?.status || 'unknown'})`);
  }
  return outcome.ready;
}

async function postAction(base, operatorToken, created, action) {
  const response = await fetch(`${base}/api/cases/${created.caseId}/interactions`, {
    method: 'POST', headers: { Authorization: `Bearer ${operatorToken}`, 'X-TrustLayer-Case-Access': created.caseAccessToken,
      'Content-Type': 'application/json' }, body: JSON.stringify({ action })
  });
  const body = await response.json();
  assert.equal(response.status, 200, `action ${action.type} must succeed: ${JSON.stringify(body)}`);
  return body;
}

async function assertJobReleased(caseId, jobId) {
  await waitFor(() => ![...globalJobController.activeJobs.values()].some(handle => handle.job?.caseId === caseId),
    `controller reservation cleanup for ${caseId}`, 15_000);
  assert.equal(globalJobController.admittedJobs.has(jobId), false);
}

test('opt-in Playwright UI workflow through the local Mode C fixture, supervisor, proxy and Chromium', {
  skip: !enabled, timeout: testTimeoutMs
}, async t => {
  assert.equal(process.env.NODE_ENV, 'test', 'fixture integration must run with NODE_ENV=test');
  assert.equal(process.env.DOCKER_CONTEXT, 'desktop-linux', 'use the authorized desktop-linux Docker context');

  const nonce = randomUUID().replaceAll('-', '').slice(0, 16).toLowerCase();
  const runOwnerId = randomBytes(16).toString('hex');
  const testStartedAt = performance.now();
  const timeline = [];
  const testStartedWallAt = Date.now();
  const recordTimeline = (step, details = {}) => timeline.push({ step,
    elapsedMs: Math.max(0, Math.round(performance.now() - testStartedAt)),
    wallElapsedMs: Math.max(0, Date.now() - testStartedWallAt), ...details });
  const fixtureName = `trustlayer-local-fixture-${process.pid}-${nonce}`;
  const fixtureHost = `trustlayer-fixture-${nonce}.test`;
  const fixtureNetworkName = `trustlayer-fixture-net-${nonce}`;
  const existingFiles = new Set(fs.readdirSync(screenshotRoot, { withFileTypes: true }).flatMap(entry => entry.isFile() ? [entry.name] : []));
  const operatorToken = randomBytes(32).toString('base64url');
  const cases = new Map();
  const createdCases = [];
  const collectors = [];
  const appRequests = [];
  const appResponses = [];
  const failedAppRequests = [];
  const blockedExternalRequests = [];
  const browserConsoleErrors = [];
  const interactiveCardObservations = [];
  const browserDialogs = [];
  const dialogFailures = [];
  const dialogTasks = new Set();
  const browserLifecycle = [];
  let workflowPhase = 'setup';
  let activeDialog = null;
  const recordBrowserLifecycle = (event, details = {}) => {
    browserLifecycle.push({ event, phase: workflowPhase, at: Date.now(), ...details });
    if (browserLifecycle.length > 20) browserLifecycle.shift();
  };
  const priorNodeEnv = process.env.NODE_ENV;
  const priorDnsResolve = DNSReconInvestigator.resolve;
  const previousFixturePolicy = globalJobController._testLocalFixturePolicy;
  const previousRuntimeFailureDiagnostics = globalJobController._testRuntimeFailureDiagnostics;
  // Exercise the same loopback-only, same-origin browser session used by local
  // development. Direct fixture API calls below continue to use the test-only
  // bearer token; browser UI requests authenticate with the HttpOnly session.
  const server = createApp({ apiToken: operatorToken, localDevelopmentAuth: true, cases }).listen(0, '127.0.0.1');
  let fixtureAddress;
  let fixtureContainerId;
  let fixtureNetworkId;
  let fixtureWorkerImageTag;
  let base;
  let uiBrowser;
  let uiBrowserServer;
  let uiBrowserProcess;
  let uiContext;
  let uiPage;
  let bodyError;
  try {
    await new Promise(resolve => server.once('listening', resolve));
    base = `http://127.0.0.1:${server.address().port}`;

    assert.equal(docker(['network', 'inspect', 'trustlayer-isolated-net', '--format={{.Internal}}']), 'true');
    fixtureNetworkId = docker(['network', 'create', '--driver', 'bridge', '--internal',
      `--label=trustlayer.test-run-id=${runOwnerId}`, fixtureNetworkName]);
    assert.equal(docker(['network', 'inspect', fixtureNetworkName, '--format={{.Driver}} {{.Internal}}']), 'bridge true');
    const fixtureImage = ensureFixtureWorkerImage(runOwnerId);
    fixtureWorkerImageTag = fixtureImage.imageTag;
    fixtureContainerId = docker(['run', '-d', '--name', fixtureName,
      `--label=trustlayer.test-run-id=${runOwnerId}`, `--network=${fixtureNetworkName}`, `--network-alias=${fixtureHost}`,
      '--user=pwuser', '--read-only', '--tmpfs', '/tmp:rw,noexec,nosuid,size=4m', '--cap-drop=ALL',
      '--security-opt=no-new-privileges', '--pids-limit=8', '--memory=32m', '--cpus=0.25',
      '--entrypoint', 'node', fixtureWorkerImageTag, '-e', fixtureScript()]);
    const readinessTarget = `HTTP fixture endpoint http://127.0.0.1:${fixturePort}/ inside ${fixtureName}; listener marker confirms bind 0.0.0.0:${fixturePort} (network alias ${fixtureHost})`;
    try {
      await waitFor(() => {
        try {
          return docker(['logs', '--tail', '20', fixtureName], 3000).includes('TRUSTLAYER_FIXTURE_READY');
        } catch { return false; }
      }, 'fixture server readiness', 10_000);
    } catch (error) {
      printFixtureReadinessDiagnostics({ fixtureName, fixtureContainerId, fixtureNetworkName, readinessTarget });
      throw error;
    }
    const networkData = JSON.parse(docker(['inspect', fixtureName, '--format={{json .NetworkSettings.Networks}}']));
    const fixtureNetwork = networkData[fixtureNetworkName];
    assert.ok(fixtureNetwork, 'fixture must attach only to its internal local-fixture network');
    assert.deepEqual(Object.keys(networkData), [fixtureNetworkName]);
    assert.ok(fixtureNetwork.Aliases?.includes(fixtureHost), 'fixture hostname must be registered as an alias on its isolated network');
    fixtureAddress = fixtureNetwork.IPAddress;
    assert.match(fixtureAddress, /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/);
    globalJobController.configureLocalFixtureForTests({ hostname: fixtureHost, address: fixtureAddress,
      port: fixturePort, networkName: fixtureNetworkName, resourceOwnerId: runOwnerId, workerImageTag: fixtureWorkerImageTag }, {
      onRuntimeFailure: details => printRuntimeFailureDiagnostics({ ...details, fixtureName,
        fixtureNetworkName, fixtureHost, fixturePort })
    });

    // Mode C starts asynchronous DNS enrichment. Keep this exact synthetic
    // fixture hostname local and deterministic; every other name retains the
    // production resolver, and the test target contains no external links.
    DNSReconInvestigator.resolve = hostname => hostname.toLowerCase() === fixtureHost
      ? Promise.resolve({ status: 'SUCCESS', hostname: fixtureHost, ipAddresses: [fixtureAddress], dnsRecords: [],
        nameservers: [], asn: 'Docker local fixture', tlsMetadata: null, source: 'Test fixture mapping', timestamp: Date.now(), error: null })
      : priorDnsResolve.call(DNSReconInvestigator, hostname);

    const fixtureUrl = `http://${fixtureHost}:${fixturePort}/`;
    uiBrowserServer = await chromium.launchServer({ headless: true });
    uiBrowserProcess = uiBrowserServer.process();
    uiBrowserServer.on('close', (exitCode, signal) => recordBrowserLifecycle('browser-server-closed', {
      source: 'Playwright BrowserServer close event (launched ChildProcess onExit)',
      trackedProcessMatchesServer: uiBrowserServer.process() === uiBrowserProcess,
      exitCode: Number.isInteger(exitCode) ? exitCode : null,
      signal: typeof signal === 'string' ? signal : null,
      processExitCode: uiBrowserProcess.exitCode,
      processSignalCode: uiBrowserProcess.signalCode
    }));
    uiBrowserProcess.once('exit', (exitCode, signal) => recordBrowserLifecycle('child-process-exit', {
      exitCode: Number.isInteger(exitCode) ? exitCode : null, signal: typeof signal === 'string' ? signal : null
    }));
    uiBrowserProcess.once('close', (exitCode, signal) => recordBrowserLifecycle('child-process-close', {
      exitCode: Number.isInteger(exitCode) ? exitCode : null, signal: typeof signal === 'string' ? signal : null
    }));
    uiBrowser = await chromium.connect(uiBrowserServer.wsEndpoint());
    recordTimeline('playwright-browser-started');
    uiBrowser.on('disconnected', () => recordBrowserLifecycle('browser-disconnected'));
    uiContext = await uiBrowser.newContext();
    uiContext.on('close', () => recordBrowserLifecycle('context-closed'));
    // Observe messages delivered by the browser's native EventSource without
    // replacing the stream, its network request, or the frontend callback.
    await uiContext.addInitScript(() => {
      window.__trustLayerSseMessages = [];
      const descriptor = Object.getOwnPropertyDescriptor(EventSource.prototype, 'onmessage');
      if (!descriptor?.get || !descriptor?.set) return;
      Object.defineProperty(EventSource.prototype, 'onmessage', {
        configurable: descriptor.configurable,
        enumerable: descriptor.enumerable,
        get() { return descriptor.get.call(this); },
        set(handler) {
          descriptor.set.call(this, typeof handler === 'function' ? function(event) {
            window.__trustLayerSseMessages.push({ receivedAt: Date.now(), data: event.data });
            return handler.call(this, event);
          } : handler);
        }
      });
    });
    await uiContext.addInitScript(installInteractiveCardObserver);
    await uiContext.route('**/*', route => {
      const requestUrl = new URL(route.request().url());
      if (requestUrl.origin === base) return route.continue();
      if (['fonts.googleapis.com', 'fonts.gstatic.com'].includes(requestUrl.hostname)) {
        return route.fulfill({ status: 200, contentType: 'text/css', body: '' });
      }
      blockedExternalRequests.push(requestUrl.origin);
      return route.abort();
    });
    uiPage = await uiContext.newPage();
    uiPage.on('close', () => recordBrowserLifecycle('page-closed'));
    uiPage.on('crash', () => recordBrowserLifecycle('page-crashed'));
    uiPage.on('framenavigated', frame => {
      if (frame !== uiPage.mainFrame()) return;
      let path = 'unavailable';
      try { const url = new URL(frame.url()); path = `${url.origin}${url.pathname}`; } catch {}
      recordBrowserLifecycle('main-frame-navigated', { path });
    });
    uiPage.on('pageerror', error => recordBrowserLifecycle('page-error', {
      errorName: /^[A-Za-z][A-Za-z0-9]*$/.test(error?.name || '') ? error.name : 'Error'
    }));
    uiPage.on('request', request => {
      if (new URL(request.url()).origin === base) {
        const headers = request.headers();
        const cookies = headers.cookie || '';
        appRequests.push({ url: request.url(), path: new URL(request.url()).pathname,
          method: request.method(), phase: workflowPhase,
          resourceType: request.resourceType(),
          operatorSessionCookiePresent: /(?:^|;\s*)trustlayer_session=/.test(cookies),
          caseScopedCookiePresent: /(?:^|;\s*)trustlayer_case_TL-/.test(cookies),
          redirected: Boolean(request.redirectedFrom()) });
      }
    });
    uiPage.on('requestfailed', request => {
      if (new URL(request.url()).origin === base) {
        const failureText = request.failure()?.errorText || '';
        failedAppRequests.push({ path: new URL(request.url()).pathname, method: request.method(),
          resourceType: request.resourceType(),
          errorCode: /^net::ERR_[A-Z_]+$/.test(failureText) ? failureText : 'REQUEST_FAILED', phase: workflowPhase });
      }
    });
    uiPage.on('response', response => {
      if (new URL(response.url()).origin === base) {
        const responseCookies = response.request().headers().cookie || '';
        appResponses.push({ url: response.url(), path: new URL(response.url()).pathname,
          method: response.request().method(), resourceType: response.request().resourceType(),
          operatorSessionCookiePresent: /(?:^|;\s*)trustlayer_session=/.test(responseCookies),
          status: response.status(), contentType: response.headers()['content-type'] || 'missing',
          contentLength: response.headers()['content-length'] || null,
          phase: workflowPhase, receivedAt: Date.now(), response });
      }
    });
    uiPage.on('console', message => {
      if (message.type() === 'info' && message.text().startsWith('[trustlayer-ui-card-state]')) {
        try {
          const observation = JSON.parse(message.text().slice('[trustlayer-ui-card-state]'.length));
          interactiveCardObservations.push({ observedAt: Date.now(), ...observation });
          if (interactiveCardObservations.length > 16) interactiveCardObservations.shift();
        } catch {}
      }
      if (message.type() !== 'error') return;
      const source = message.location().url;
      if (!source || new URL(source).origin === base) {
        browserConsoleErrors.push(classifyConsoleError({ text: message.text(), sourceUrl: source, baseUrl: base, phase: workflowPhase }));
      }
    });
    uiPage.on('dialog', dialog => {
      const type = dialog.type();
      const phase = workflowPhase;
      browserDialogs.push(type);
      const dialogState = { type, phase, openedAt: Date.now() };
      activeDialog = dialogState;
      recordBrowserLifecycle(`dialog-${type}`);
      const task = (async () => {
        try {
          await dialog.dismiss();
          dialogFailures.push({ type, phase, code: 'unexpected-dialog-dismissed' });
        } catch (error) {
          const failure = { type, phase, code: 'dialog-command-failed',
            errorName: /^[A-Za-z][A-Za-z0-9]*$/.test(error?.name || '') ? error.name : 'Error',
            pageClosed: uiPage?.isClosed() ?? null, browserConnected: uiBrowser?.isConnected() ?? null,
            lifecycle: browserLifecycle.slice(-8) };
          dialogFailures.push(failure);
          console.error(`[trustlayer-dialog-diagnostic] ${JSON.stringify(failure)}`);
        }
      })();
      dialogTasks.add(task);
      task.then(() => {
        dialogTasks.delete(task);
        if (activeDialog === dialogState) activeDialog = null;
      });
    });

    workflowPhase = 'home';
    const homeResponse = await uiPage.goto(`${base}/`, { waitUntil: 'domcontentloaded', timeout: 10_000 });
    assert.equal(homeResponse.status(), 200);
    assert.doesNotMatch(await uiPage.locator('body').innerText(), /Verified Safe Web Link/i);
    workflowPhase = 'console';
    const consoleResponse = await uiPage.goto(`${base}/investigation.html`, { waitUntil: 'domcontentloaded', timeout: 10_000 });
    assert.equal(consoleResponse.status(), 200);
    assert.equal(await uiPage.locator('#intake-mode-c-interactive-optin').isChecked(), false,
      'interactive inspection must be unchecked by default');
    await uiPage.locator('#btn-hdr-mode-c').click();
    assert.equal(await uiPage.locator('input[name="inspection-mode"][value="ISOLATED_LIVE"]').isChecked(), true);
    const interactiveOptIn = uiPage.locator('#intake-mode-c-interactive-optin');
    assert.equal(await interactiveOptIn.isEnabled(), true, 'Mode C opt-in is selectable before case creation');
    await uiPage.locator('label[for="intake-mode-c-interactive-optin"]').click();
    assert.equal(await interactiveOptIn.isChecked(), true, 'clicking the option label checks the input');
    await uiPage.locator('label[for="intake-mode-c-interactive-optin"]').click();
    assert.equal(await interactiveOptIn.isChecked(), false, 'clicking the option label again unchecks the input');
    await interactiveOptIn.check();
    assert.equal(await interactiveOptIn.isChecked(), true);
    await uiPage.locator('#intake-input').fill(fixtureUrl);
    await uiPage.locator('#intake-submit-btn').click();
    await uiPage.locator('#mode-c-consent-modal').waitFor({ state: 'visible', timeout: 5_000 });
    assert.equal(await uiPage.locator('#mode-c-interactive-consent-summary').isVisible(), true,
      'the authorization modal must reflect the pre-creation opt-in without offering case conversion');
    assert.equal(await uiPage.locator('#mode-c-consent-modal #intake-mode-c-interactive-optin').count(), 0,
      'the authorization modal must not offer an interactive flag that could convert an existing case');
    await uiPage.locator('#mode-c-capture-delay').selectOption('0');
    workflowPhase = 'case-creation';
    if (process.env.TRUSTLAYER_DESTINATION_ONLY === '1') {
      workflowPhase = 'destination-investigation';
      const destinationCase = await createAutonomousInvestigation(base, operatorToken, fixtureUrl);
      createdCases.push(destinationCase);
      const destinationEvents = await openEvents(base, destinationCase.caseId, operatorToken, destinationCase.caseAccessToken);
      collectors.push(destinationEvents);
      await destinationEvents.waitFor(message => message.event === 'stage' && message.data?.stage === 'AUTONOMOUS_ANALYZING',
        'autonomous page analysis before linked destination inspection', 60_000);
      await destinationEvents.waitFor(message => message.event === 'stage' && message.data?.stage === 'AUTONOMOUS_COMPLETED',
        'autonomous destination inspection completion', 150_000);
      const destinationSchema = await waitFor(async () => {
        const schema = await getCase(base, operatorToken, destinationCase);
        return schema.completedAt ? schema : null;
      }, 'completed case with linked destination observations', 30_000);
      const sourceEvidence = destinationSchema.evidence.find(item => item.type === 'OBSERVED' && item.category === 'page' && /^DOM Analysis:/.test(item.title));
      const sourceExtraction = destinationSchema.liveInspection.pageExtraction;
      const visited = destinationSchema.destinationInvestigations.find(item => item.label === 'Read service information');
      assert.equal(destinationSchema.autonomousInspection.status, 'COMPLETED');
      assert.ok(sourceEvidence && sourceEvidence.data === sourceExtraction,
        'the original page extraction remains tied to its exact observed ledger evidence');
      assert.ok(visited && visited.status === 'INSPECTED' && visited.eligibility === 'ELIGIBLE');
      assert.equal(visited.sourceEvidenceId, sourceEvidence.id);
      assert.ok(visited.resultEvidenceId && destinationSchema.evidence.find(item => item.id === visited.resultEvidenceId)?.type === 'OBSERVED');
      const visitedEvidence = destinationSchema.evidence.find(item => item.id === visited.pageEvidenceId);
      assert.ok(visitedEvidence && visitedEvidence.type === 'OBSERVED' && visitedEvidence.category === 'page');
      assert.ok(visited.pageIntent?.primary && visited.intelligence?.websiteClaims);
      assert.ok(destinationSchema.destinationInvestigations.some(item => item.label === 'Log out' && item.reason === 'SENSITIVE_OR_STATEFUL_SEMANTICS'));
      assert.ok(destinationSchema.destinationInvestigations.some(item => item.label === 'Download information' && item.reason === 'DOWNLOAD_LINK'));
      assert.ok(destinationSchema.destinationInvestigations.some(item => item.label === 'External help' && item.reason === 'CROSS_ORIGIN_DESTINATION'));
      assert.ok(destinationSchema.destinationInvestigations.some(item => item.label === 'A different place' && item.reason === 'AMBIGUOUS_DESTINATION_SEMANTICS'));
      assert.ok(!visited.networkMethods.includes('POST'));
      assert.equal(visited.observedBehaviour.formSubmission, 'NOT_OBSERVED');
      assert.equal(visited.observedBehaviour.dataTransmission, 'UNKNOWN');
      assert.doesNotMatch(JSON.stringify(destinationSchema), /destination-secret-DO_NOT_EXPOSE|inspectionTargetUrl|\?token=|#same-page-target/);
      const fixturePaths = docker(['logs', '--tail', '100', fixtureName]).split(/\r?\n/)
        .filter(line => line.startsWith('FIXTURE_GET=')).map(line => line.slice('FIXTURE_GET='.length));
      assert.ok(fixturePaths.includes('/information'), 'the isolated browser must actually request the eligible destination');
      for (const pathValue of ['/logout', '/information.pdf', '/autonomous-control-page']) {
        assert.equal(fixturePaths.includes(pathValue), false, `${pathValue} must remain unvisited`);
      }

      const sessionResponse = await fetch(`${base}/api/auth/session`, { method: 'POST', headers: { Origin: base, 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: operatorToken }) });
      assert.equal(sessionResponse.status, 204);
      const sessionCookie = /(?:^|;\s*)trustlayer_session=([^;]+)/.exec(sessionResponse.headers.get('set-cookie') || '')?.[1];
      assert.ok(sessionCookie);
      await uiContext.addCookies([{ name: 'trustlayer_session', value: sessionCookie, url: `${base}/api/`, httpOnly: true, sameSite: 'Strict' },
        { name: `trustlayer_case_${destinationCase.caseId}`, value: destinationCase.caseAccessToken, url: `${base}/api/`, httpOnly: true, sameSite: 'Strict' }]);
      await uiPage.evaluate(caseId => window.loadCaseById(caseId), destinationCase.caseId);
      await uiPage.evaluate(() => window.switchView('website'));
      await uiPage.locator('#action-trace-launcher-list button').filter({ hasText: 'Sign in' }).click();
      await uiPage.locator('#view-actiontrace.active').waitFor({ state: 'visible', timeout: 5_000 });
      const rendered = await uiPage.locator('#view-actiontrace').innerText();
      assert.match(rendered, /Linked Destination Investigation/i);
      assert.match(rendered, /Read service information · INSPECTED/);
      assert.match(rendered, new RegExp(`Observed page evidence: ${visited.pageEvidenceId}`));
      assert.match(rendered, /Page purpose:/);
      assert.doesNotMatch(rendered, /destination-secret-DO_NOT_EXPOSE|token=|<script/i);
      console.log('destination-investigation-workflow', JSON.stringify({ caseId: destinationCase.caseId,
        sourceEvidenceId: sourceEvidence.id, destinationResultEvidenceId: visited.resultEvidenceId,
        destinationPageEvidenceId: visited.pageEvidenceId, finalOrigin: visited.finalOrigin,
        pageIntent: visited.pageIntent.primary, excludedCount: destinationSchema.destinationInvestigations.filter(item => item.status === 'EXCLUDED').length,
        consoleRendered: true }));
      return;
    }
    const authFlowResponseOffset = appResponses.length;
    const authFlowRequestOffset = appRequests.length;
    const authFlowFailureOffset = failedAppRequests.length;
    await uiPage.locator('#modal-confirm-btn').click({ timeout: 5_000 });
    const authFlow = await waitFor(() => {
      const responses = appResponses.slice(authFlowResponseOffset);
      const caseResponses = responses.filter(item => item.method === 'POST' && new URL(item.url).pathname === '/api/cases');
      const authResponses = responses.filter(item => item.method === 'POST' && new URL(item.url).pathname === '/api/auth/session');
      const finalCaseResponse = caseResponses.find(item => item.status !== 401);
      const failedLogin = authResponses.find(item => item.status !== 204);
      if (finalCaseResponse) return { caseResponses, authResponses, finalCaseResponse };
      if (failedLogin) return { caseResponses, authResponses, failedLogin };
      return null;
    }, 'operator authentication exchange and retried case creation', 20_000);
    if (authFlow.failedLogin) {
      throw new Error(`operator session exchange returned HTTP ${authFlow.failedLogin.status}`);
    }
    assert.equal(authFlow.caseResponses[0]?.status, 401,
      'fresh browser context must receive the initial authentication challenge');
    assert.equal(authFlow.authResponses.length, 1, 'the UI must submit one operator session exchange');
    assert.equal(authFlow.authResponses[0].status, 204, 'operator session exchange must succeed');
    assert.equal(authFlow.finalCaseResponse.status, 201, 'case creation retry must succeed after authentication');
    recordTimeline('authenticated-case-created');
    assert.equal(authFlow.caseResponses.length, 2, 'case creation must be retried once after the initial challenge');
    const authFlowRequests = appRequests.slice(authFlowRequestOffset);
    const createRequests = authFlowRequests.filter(item => item.method === 'POST' && new URL(item.url).pathname === '/api/cases');
    const sessionRequest = authFlowRequests.find(item => item.method === 'POST' && new URL(item.url).pathname === '/api/auth/session');
    assert.equal(createRequests.length, 2);
    assert.equal(createRequests[0].operatorSessionCookiePresent, false);
    assert.equal(createRequests[1].operatorSessionCookiePresent, true,
      'retried case creation must carry the HttpOnly operator session cookie');
    assert.equal(sessionRequest?.redirected, false);
    assert.ok(authFlowRequests.every(item => !item.redirected), 'operator authentication flow must not redirect');
    assert.equal(failedAppRequests.length, authFlowFailureOffset,
      'operator authentication flow must not fail at the browser transport layer');
    const createResponse = authFlow.finalCaseResponse.response;
    assert.equal(createResponse.status(), 201, `case creation returned HTTP ${createResponse.status()}`);
    const caseResponseBodyStartedAt = performance.now();
    const first = await createResponse.json();
    recordTimeline('case-creation-response-body-read', {
      durationMs: Math.max(0, Math.round(performance.now() - caseResponseBodyStartedAt))
    });
    createdCases.push(first);
    assert.equal(typeof first.caseAccessToken, 'string');
    assert.equal(first.caseAccessToken.length, 43);
    assert.equal(first.inspectionMode, 'ISOLATED_LIVE');
    assert.equal(JSON.stringify(first).includes(operatorToken), false);

    // Check the synchronous accepted-case UI state immediately. The UI builds
    // and renders its STARTING schema before opening SSE; the supplied run
    // showed ~64s between case creation and this assertion, while cookie and
    // other browser protocol checks were ahead of it. Their individual cost
    // was not recorded, so the specific slow operation is not established.
    recordTimeline('interactive-card-wait-started');
    const cardWaitStartedAt = performance.now();
    try {
      await uiPage.locator('.nav-item[data-view="website"]').click();
      const card = uiPage.locator('#view-website #ov-interactive-browser-card');
      await card.waitFor({ state: 'visible', timeout: 5_000 });
      const initialInteractiveStatus = await uiPage.locator('#view-website #interactive-status').innerText({ timeout: 1_000 });
      assert.ok(['STARTING', 'RUNNING'].includes(initialInteractiveStatus),
        `accepted interactive case must render a recognized live state, got ${initialInteractiveStatus}`);
      if (initialInteractiveStatus === 'STARTING') {
        for (const id of ['interactive-navigate', 'interactive-click', 'interactive-type', 'interactive-scroll', 'interactive-screenshot', 'interactive-cancel']) {
          assert.equal(await card.locator(`#${id}`).isDisabled(), true,
            `${id} must remain disabled until the backend confirms the worker start handshake`);
        }
      }
      recordTimeline('interactive-card-visible', {
        durationMs: Math.max(0, Math.round(performance.now() - cardWaitStartedAt)),
        interactiveStatus: initialInteractiveStatus
      });
    } catch (error) {
      recordTimeline('interactive-card-wait-rejected', {
        durationMs: Math.max(0, Math.round(performance.now() - cardWaitStartedAt)),
        errorName: /^[A-Za-z][A-Za-z0-9]*$/.test(error?.name || '') ? error.name : 'Error'
      });
      const frontendReadStartedAt = performance.now();
      const frontendRead = await readInteractiveUiSnapshotBounded(uiPage);
      recordTimeline('interactive-card-failure-frontend-sample-finished', {
        durationMs: Math.max(0, Math.round(performance.now() - frontendReadStartedAt)),
        readStatus: frontendRead.readStatus
      });
      let backendRead = { readStatus: 'NOT_CAPTURED', schema: null };
      const backendReadStartedAt = performance.now();
      try { backendRead = await readCaseForFailureDiagnostic(base, operatorToken, first); }
      catch (diagnosticError) {
        backendRead = { readStatus: 'DIAGNOSTIC_FAILED',
          errorName: /^[A-Za-z][A-Za-z0-9]*$/.test(diagnosticError?.name || '') ? diagnosticError.name : 'Error', schema: null };
      }
      recordTimeline('interactive-card-failure-backend-read-finished', {
        durationMs: Math.max(0, Math.round(performance.now() - backendReadStartedAt)),
        readStatus: backendRead.readStatus
      });
      const summarizeSchema = schema => schema ? {
        status: schema.status || null,
        interactiveEnabled: schema.interactiveSession?.enabled === true,
        interactiveStatus: schema.interactiveSession?.status || null,
        endedReason: schema.interactiveSession?.endedReason || null,
        runtimeSessionActive: schema.liveInspection?.runtimeSessionActive ?? null,
        liveInspectionStatus: schema.liveInspection?.status || null
      } : null;
      const handle = [...globalJobController.activeJobs.values()].find(item => item.job?.caseId === first.caseId);
      recordBrowserLifecycle('interactive-card-startup-failure', {
        errorName: /^[A-Za-z][A-Za-z0-9]*$/.test(error?.name || '') ? error.name : 'Error'
      });
      logDiagnosticSafely('trustlayer-interactive-card-startup', () => ({
        type: 'interactive-card-startup-failure',
        testClock: {
          elapsedMonotonicMs: Math.max(0, Math.round(performance.now() - testStartedAt)),
          elapsedWallMs: Math.max(0, Date.now() - testStartedWallAt),
          startedWallAt: testStartedWallAt,
          sampledWallAt: Date.now()
        },
        frontendReadStatus: frontendRead.readStatus,
        frontend: frontendRead.value || null,
        backendRead: { readStatus: backendRead.readStatus, httpStatus: backendRead.httpStatus ?? null,
          errorName: backendRead.errorName || null, stage: backendRead.stage || null,
          elapsedMs: backendRead.elapsedMs ?? null },
        backend: summarizeSchema(backendRead.schema),
        browser: { pageClosed: uiPage.isClosed(), connected: uiBrowser.isConnected(),
          contextPageCount: uiContext.pages().length, processExitCode: uiBrowserProcess.exitCode,
          processSignalCode: uiBrowserProcess.signalCode, lifecycle: browserLifecycle.slice(-12) },
        uiCardObservations: interactiveCardObservations,
        worker: handle ? interactiveLifecycleEvidence(handle) : { activeHandle: false },
        apiRequests: appRequests.slice(-16).map(item => ({ method: item.method, path: new URL(item.url).pathname })),
        apiResponses: appResponses.slice(-16).map(item => ({ method: item.method, path: new URL(item.url).pathname, status: item.status })),
        apiRequestFailures: failedAppRequests.slice(-8).map(item => ({ path: new URL(item.url).pathname,
          errorCode: /ERR_[A-Z_]+/.exec(item.error || '')?.[0] || 'request-failed' })),
        timeline: timeline.slice(-20)
      }));
      throw error;
    }

    workflowPhase = 'worker-readiness';
    recordTimeline('waiting-for-case-and-worker-readiness');
    const firstReady = await waitReady(base, operatorToken, first);
    recordTimeline('case-reported-worker-ready');
    assert.equal(firstReady.liveInspection.isolationReport.chromiumSandboxVerification.status, 'VERIFIED',
      'fresh renderer evidence must pass before the inspected page is navigated');
    assert.equal(firstReady.liveInspection.httpStatus, 200);
    assert.equal(firstReady.liveInspection.finalUrl, `http://${fixtureHost}:${fixturePort}/`);
    assert.equal(firstReady.liveInspection.runtimeSessionActive, true);
    const positiveSchema = await waitFor(async () => {
      const schema = await getCase(base, operatorToken, first);
      return schema.investigationIntelligence && Array.isArray(schema.claimDiscrepancyEvidence) ? schema : null;
    }, 'initial intelligence and claim discrepancy evidence from the inspected fixture');
    const positiveClaim = positiveSchema.investigationIntelligence.websiteClaims.find(item =>
      item.normalizedClaim?.topic === 'PASSWORD_REQUEST');
    assert.ok(positiveClaim, 'the pipeline must extract the password-related claim from observed page text');
    assert.match(positiveClaim.text, /only need your email address.*never ask for passwords/i);
    const positiveComparison = positiveSchema.investigationIntelligence.claimComparisons.find(item => item.claimRef === positiveClaim.claimId);
    assert.equal(positiveComparison?.status, 'DISCREPANCY', 'observed editable password input must contradict the displayed claim');
    assert.match(positiveComparison.explanation, /observed editable field.*PASSWORD/i);
    assert.equal(positiveSchema.claimDiscrepancyEvidence.length, 2, 'password and configured-destination discrepancies should produce additive records');
    const discrepancy = positiveSchema.claimDiscrepancyEvidence.find(item => item.claimId === positiveClaim.claimId);
    assert.ok(discrepancy, 'password discrepancy should retain its additive evidence record');
    assert.equal(discrepancy.claimId, positiveClaim.claimId);
    assert.equal(discrepancy.originalComparisonStatus, 'DISCREPANCY');
    assert.equal(discrepancy.caseId, first.caseId);
    assert.equal(discrepancy.evidenceReferences.length, 1);
    const sourceEvidenceId = discrepancy.evidenceReferences[0].evidenceId;
    const sourceEvidence = positiveSchema.evidence.find(item => item.id === sourceEvidenceId);
    assert.ok(sourceEvidence, 'claim evidence reference must resolve in this case ledger');
    assert.equal(sourceEvidence.type, 'OBSERVED');
    assert.equal(sourceEvidence.category, 'page');
    assert.match(sourceEvidence.title, /^DOM Analysis:/);
    assert.deepEqual(sourceEvidence.data, positiveSchema.liveInspection.pageExtraction,
      'the evidence row must contain the exact serialized extraction snapshot used by the investigation');
    assert.ok(discrepancy.evidenceReferences[0].provenance.some(ref => ref.path === 'pageExtraction.forms' && ref.field === 'requestedInformation'),
      `discrepancy evidence must retain source form provenance: ${JSON.stringify(discrepancy.evidenceReferences[0].provenance)}`);
    assert.doesNotMatch(JSON.stringify(positiveSchema), /fixture-password-value-DO_NOT_EXPOSE/,
      'the extraction and report must not expose the fixture password value');

    const destinationClaim = positiveSchema.investigationIntelligence.websiteClaims.find(item =>
      item.normalizedClaim?.topic === 'FORM_DESTINATION_PROMISE');
    assert.ok(destinationClaim, 'the explicit destination promise must be extracted from observed fixture text');
    const destinationComparison = positiveSchema.investigationIntelligence.claimComparisons.find(item => item.claimRef === destinationClaim.claimId);
    assert.equal(destinationComparison?.status, 'DISCREPANCY', 'the observed local form origin must contradict the named fixture claim domain');
    assert.match(destinationComparison.explanation, /configured observed form destination/i);
    assert.ok(destinationComparison.limitations.some(item => /does not establish user submission, request transmission, server receipt/i.test(item)));
    const destinationEvidence = positiveSchema.claimDiscrepancyEvidence.find(item => item.claimId === destinationClaim.claimId);
    assert.ok(destinationEvidence, 'destination discrepancy must link to observed source evidence');
    assert.equal(destinationEvidence.evidenceReferences.length, 1);
    const destinationSourceId = destinationEvidence.evidenceReferences[0].evidenceId;
    assert.equal(destinationSourceId, sourceEvidenceId, 'both comparisons should resolve to the same exact observed DOM Analysis ledger row');
    assert.ok(destinationEvidence.evidenceReferences[0].provenance.some(ref => ref.path === 'pageExtraction.forms[0]'),
      'destination discrepancy must preserve the exact observed form path');

    await waitFor(() => uiPage.evaluate(({ caseId, claimId }) => window.activeCase?.id === caseId &&
      window.activeCase?.schema?.claimDiscrepancyEvidence?.some(item => item.claimId === claimId),
    { caseId: first.caseId, claimId: destinationClaim.claimId }),
    'Investigation Console SSE update with discrepancy evidence');
    await uiPage.locator('.nav-item[data-view="overview"]').click();
    const discrepancyCard = uiPage.locator('#ov-investigation-intelligence-content');
    await waitFor(() => discrepancyCard.evaluate(element => element.innerText.includes('Supporting observed evidence')),
      'discrepancy evidence rendered in the Investigation Console');
    const renderedEvidence = await discrepancyCard.innerText();
    assert.ok(renderedEvidence.includes(positiveClaim.text), 'Console must display the observed claim text');
    assert.match(renderedEvidence, /DISCREPANCY/);
    assert.ok(renderedEvidence.includes(sourceEvidenceId), 'Console evidence ID must match the original ledger record ID');
    assert.match(renderedEvidence, /Supporting observed evidence/);
    assert.match(renderedEvidence, /liveInspection\.pageExtraction \/ pageExtraction\.forms \/ requestedInformation/);
    assert.match(renderedEvidence, /Safe DOM observation preview/);
    assert.match(renderedEvidence, /Field observed: PASSWORD · input type: password/);
    assert.match(renderedEvidence, /Field observed: EMAIL · input type: email/);
    assert.match(renderedEvidence, /Submission: not established by this DOM evidence/);
    assert.match(renderedEvidence, /Interaction: not established by this DOM evidence/);
    assert.ok(renderedEvidence.includes(destinationClaim.text), 'Console must display the explicit destination claim');
    assert.ok(renderedEvidence.includes(destinationSourceId), 'destination evidence ID must match the DOM Analysis ledger row');
    assert.doesNotMatch(renderedEvidence, /fixture-password-value-DO_NOT_EXPOSE/);
    const capturedConsoleScreenshot = await uiPage.screenshot({ fullPage: true });
    assert.ok(capturedConsoleScreenshot.length > 1_000, 'capture the rendered Investigation Console with discrepancy evidence');
    await uiPage.locator('.nav-item[data-view="website"]').click();
    const firstHandle = [...globalJobController.activeJobs.values()].find(handle => handle.job?.caseId === first.caseId);
    assert.ok(firstHandle, 'real supervisor job must be active for the interactive session');
    assert.equal(firstHandle.interactiveReady, true, 'supervisor must have received the worker page-ready event');
    assert.ok(Number.isFinite(firstHandle.sessionReadyAt), 'supervisor must retain the current worker readiness time');
    assert.equal(interactiveLifecycleEvidence(firstHandle).readyEventReceived, true);
    assert.equal(firstHandle.interactiveStarted, true, 'worker must acknowledge the supervisor start command before controls are enabled');
    assert.ok(Number.isFinite(firstHandle.sessionStartedAt), 'finite user interaction deadline starts at supervisor acknowledgement');

    const uiReadinessSamples = [];
    let lastReadinessSnapshot = null;
    try {
      await waitFor(async () => {
        const snapshot = await readInteractiveUiSnapshot(uiPage);
        lastReadinessSnapshot = { observedAt: Date.now(),
          elapsedMs: Math.max(0, Math.round(performance.now() - testStartedAt)), ...snapshot };
        const sample = { observedAt: Date.now(), ...snapshot };
        sample.ready = isInteractiveUiReady(snapshot);
        uiReadinessSamples.push({ observedAt: sample.observedAt,
          elapsedMs: Math.max(0, Math.round(performance.now() - testStartedAt)),
          wallElapsedMs: Math.max(0, Date.now() - testStartedWallAt),
          displayedStatus: sample.displayedStatus,
          interactiveStatus: sample.interactiveStatus, runtimeSessionActive: sample.runtimeSessionActive,
          statusCount: sample.statusCount, cardCount: sample.cardCount, cardVisible: sample.cardVisible,
          controlCount: sample.controlCount, controlEnabled: sample.controlEnabled,
          activeViewId: sample.activeViewId, ready: sample.ready });
        if (uiReadinessSamples.length > 12) uiReadinessSamples.shift();
        return sample.ready;
      }, 'UI controls enabled after supervisor start acknowledgement', 5_000);
    } catch (error) {
      let backendRead = { readStatus: 'NOT_CAPTURED', schema: null };
      try { backendRead = await readCaseForFailureDiagnostic(base, operatorToken, first); }
      catch (diagnosticError) {
        backendRead = { readStatus: 'DIAGNOSTIC_FAILED',
          errorName: /^[A-Za-z][A-Za-z0-9]*$/.test(diagnosticError?.name || '') ? diagnosticError.name : 'Error', schema: null };
      }
      const summarizeSchema = schema => schema ? {
        status: schema.status || null,
        interactiveStatus: schema.interactiveSession?.status || null,
        endedReason: schema.interactiveSession?.endedReason || null,
        runtimeSessionActive: schema.liveInspection?.runtimeSessionActive ?? null,
        liveInspectionStatus: schema.liveInspection?.status || null
      } : null;
      const lifecycle = interactiveLifecycleEvidence(firstHandle);
      const readyStateObserved = Boolean(lastReadinessSnapshot?.sse?.some(item =>
        (item.event === 'stage' && item.stage === 'INTERACTIVE_SESSION_READY') || item.interactiveStatus === 'RUNNING'));
      const backendState = summarizeSchema(backendRead.schema);
      const uiState = lastReadinessSnapshot ? { ...lastReadinessSnapshot, sse: lastReadinessSnapshot.sse.slice(-12) } : null;
      recordBrowserLifecycle('interactive-ui-readiness-failure', {
        errorName: /^[A-Za-z][A-Za-z0-9]*$/.test(error?.name || '') ? error.name : 'Error'
      });
      logDiagnosticSafely('trustlayer-interactive-ui-startup', () => ({
        type: 'interactive-ui-startup-timeout',
        classification: classifyInteractiveUiReadiness({
          commandSentAt: lifecycle?.startCommandSentAt,
          acknowledgementReceivedAt: lifecycle?.startAcknowledgementReceivedAt,
          backendStatus: backendState?.interactiveStatus,
          frontendSchemaStatus: uiState?.interactiveStatus,
          displayedStatus: uiState?.displayedStatus,
          controlEnabled: uiState?.controlEnabled === true,
          readyStateObserved,
          endReason: lifecycle?.endReason || backendState?.endedReason
        }),
        backendRead: { readStatus: backendRead.readStatus, httpStatus: backendRead.httpStatus ?? null,
          errorName: backendRead.errorName || null, stage: backendRead.stage || null, elapsedMs: backendRead.elapsedMs ?? null },
        backend: backendState,
        frontend: uiState,
        readinessSamples: uiReadinessSamples,
        lifecycle,
        jobStillActive: [...globalJobController.activeJobs.values()].includes(firstHandle),
        apiRequests: appRequests.slice(-20).map(item => ({ method: item.method, path: new URL(item.url).pathname })),
        apiResponses: appResponses.slice(-20).map(item => ({ method: item.method, path: new URL(item.url).pathname, status: item.status })),
        apiRequestFailures: failedAppRequests.slice(-12).map(item => ({ path: new URL(item.url).pathname,
          errorCode: /ERR_[A-Z_]+/.exec(item.error || '')?.[0] || 'request-failed' })),
        timeline: timeline.slice(-16)
      }));
      throw error;
    }
    recordTimeline('ui-interaction-controls-enabled');
    const fallbackControls = uiPage.locator('#ov-interactive-browser-card details');
    if (!(await fallbackControls.evaluate(details => details.open))) {
      await fallbackControls.locator('summary').click();
    }
    assert.equal(await fallbackControls.evaluate(details => details.open), true,
      'the visible fallback disclosure must be opened through its UI summary before preparing selector-based typing');
    assert.equal(await uiPage.locator('#interactive-type-selector').isVisible(), true,
      'the selector field must be visible before the fixture fills it');
    assert.equal(await uiPage.locator('#interactive-type-text').isVisible(), true,
      'the text field must be visible before the fixture fills it');
    workflowPhase = 'interaction-input-preflight';
    const typeInputPreparationStartedAt = performance.now();
    try {
      const inputSummary = await prepareTypingActionInputs(uiPage, {
        expectedSelector: '#note', text: 'local-only-note'
      });
      recordTimeline('interactive-type-inputs-prepared', {
        ...inputSummary,
        durationMs: Math.max(0, Math.round(performance.now() - typeInputPreparationStartedAt))
      });
    } catch (error) {
      recordTimeline('interactive-type-input-preparation-failed', {
        ...(error?.inputSummary || {}),
        errorName: /^[A-Za-z][A-Za-z0-9]*$/.test(error?.name || '') ? error.name : 'Error'
      });
      throw error;
    }
    workflowPhase = 'interaction-preflight';
    recordTimeline('typing-control-positioning-started');
    const positioningStartedAt = performance.now();
    let typingControl;
    let typingPreparationOperation = 'initialize-locators';
    let typingPreparationOperationStartedAt = performance.now();
    try {
      typingControl = await prepareTypingControlForClick(uiPage, operation => {
        typingPreparationOperation = operation;
        typingPreparationOperationStartedAt = performance.now();
        recordTimeline('typing-control-preparation-step', { operation });
      });
      recordTimeline('typing-control-positioned', {
        durationMs: Math.max(0, Math.round(performance.now() - positioningStartedAt))
      });
    } catch (error) {
      const errorName = /^[A-Za-z][A-Za-z0-9]*$/.test(error?.name || '') ? error.name : 'Error';
      recordBrowserLifecycle('typing-control-preparation-failure', { operation: typingPreparationOperation, errorName });
      recordTimeline('typing-control-preparation-failed', { operation: typingPreparationOperation,
        errorName, operationDurationMs: Math.max(0, Math.round(performance.now() - typingPreparationOperationStartedAt)) });
      logDiagnosticSafely('trustlayer-typing-position-diagnostic', () => buildTypingControlFailureDiagnostic({
        error, operation: typingPreparationOperation, phase: workflowPhase, url: uiPage.url(),
        elapsedMonotonicMs: Math.max(0, Math.round(performance.now() - testStartedAt)),
        elapsedWallMs: Math.max(0, Date.now() - testStartedWallAt), pageClosed: uiPage.isClosed(),
        browserConnected: uiBrowser.isConnected(), contextPageCount: uiContext.pages().length,
        serverProcessExitCode: uiBrowserProcess.exitCode, serverProcessSignalCode: uiBrowserProcess.signalCode,
        browserLifecycle, activeDialog, lastReadinessSample: lastReadinessSnapshot }));
      throw error;
    }
    const clickPosition = typingControl.state;
    const clickSessionElapsedMs = Number.isFinite(firstHandle.sessionStartedAt)
      ? Math.max(0, Date.now() - firstHandle.sessionStartedAt) : null;
    recordTimeline('typing-control-positioned-for-click', {
      interactiveStatusAtClick: clickPosition.interactiveStatus,
      displayedStatusAtClick: clickPosition.interactiveStatus,
      clickPosition,
      sessionElapsedMsAtClick: clickSessionElapsedMs
    });
    const clickPositionDiagnostic = JSON.stringify(clickPosition);
    assert.equal(clickPosition.interactiveStatus, 'RUNNING',
      `interactive session must still be running before the first click: ${clickPositionDiagnostic}`);
    assert.equal(clickPosition.enabled, true,
      `typing control must still be enabled before the first click: ${clickPositionDiagnostic}`);
    workflowPhase = 'interactive-actions';
    const typeResponse = await clickForApiResponse({ page: uiPage, button: typingControl.button,
      base, pathname: `/api/cases/${first.caseId}/interactions`, appRequests, appResponses,
      failedAppRequests, label: 'typing interaction', caseId: first.caseId, handleRef: firstHandle, timeline,
      recordTimeline: (step) => recordTimeline(step, {
        sessionElapsedMsAtClick: Number.isFinite(firstHandle.sessionStartedAt)
          ? Math.max(0, Date.now() - firstHandle.sessionStartedAt) : null
      }) });
    recordTimeline('first-typing-action-response');
    if (typeResponse.status() !== 200) {
      const interactionFailure = await summarizeInteractionFailure(typeResponse, { expectedFixtureSelector: '#note' });
      let caseState = null;
      try {
        const current = await getCase(base, operatorToken, first);
        caseState = {
          caseStatus: current.status || null,
          liveInspectionStatus: current.liveInspection?.status || null,
          interactiveStatus: current.interactiveSession?.status || null,
          interactiveEndReason: current.interactiveSession?.endedReason || null,
          workerLifecycle: current.interactiveSession?.workerLifecycle || null,
          eventSequence: (current.interactiveSession?.events || []).slice(-8).map(event => ({
            sequence: event.sequence, type: event.type
          }))
        };
      } catch { caseState = { unavailable: true }; }
      const handle = firstHandle;
      console.error('[trustlayer-interaction-failure]', JSON.stringify({
        ...interactionFailure, actionType: 'type',
        caseState,
        jobState: handle ? {
          interactive: handle.interactive === true,
          ready: handle.interactiveReady === true,
          childExitCode: handle.child?.exitCode ?? null,
          childSignalCode: handle.child?.signalCode ?? null,
          lifecycle: interactiveLifecycleEvidence(handle),
          sessionDeadlineExpired: Number.isFinite(handle.sessionDeadline) ? Date.now() >= handle.sessionDeadline : null,
          interactionCount: handle.interactionCount
        } : { activeHandle: false }
      }));
    }
    assert.equal(typeResponse.status(), 200, `typing interaction returned HTTP ${typeResponse.status()}`);

    // Inspect browser cookie metadata after the first live action. These
    // checks are required authorization assertions, but they are not a
    // prerequisite for rendering or issuing the already-authenticated case.
    const operatorCookieCheckStartedAt = performance.now();
    recordTimeline('operator-cookie-check-started');
    const sessionCookie = (await uiContext.cookies(`${base}/api/`)).find(cookie => cookie.name === 'trustlayer_session');
    recordTimeline('operator-cookie-check-finished', {
      durationMs: Math.max(0, Math.round(performance.now() - operatorCookieCheckStartedAt))
    });
    assert.ok(sessionCookie?.httpOnly, 'operator session must be held in an HttpOnly cookie');
    assert.equal(sessionCookie.path, '/api');
    assert.equal(sessionCookie.sameSite, 'Strict');
    assert.equal(sessionCookie.secure, false, 'test server uses HTTP; production adds Secure for HTTPS');
    const caseCookieCheckStartedAt = performance.now();
    recordTimeline('case-cookie-check-started');
    const firstCookie = (await uiContext.cookies(`${base}/api/`))
      .find(cookie => cookie.name === `trustlayer_case_${first.caseId}`);
    recordTimeline('case-cookie-check-finished', {
      durationMs: Math.max(0, Math.round(performance.now() - caseCookieCheckStartedAt))
    });
    assert.ok(firstCookie?.httpOnly, 'case credential must be stored in the HttpOnly case cookie');
    assert.ok(firstCookie.value === first.caseAccessToken, 'case cookie must contain the issued case credential');
    assert.equal(firstCookie.path, '/api');
    assert.equal(firstCookie.sameSite, 'Strict');
    assert.equal(firstCookie.secure, false, 'test server uses HTTP; production adds Secure for HTTPS');
    const optInCheckStartedAt = performance.now();
    assert.equal(await uiPage.locator('#intake-mode-c-interactive-optin').isChecked(), true);
    recordTimeline('interactive-opt-in-confirmed', {
      durationMs: Math.max(0, Math.round(performance.now() - optInCheckStartedAt))
    });
    assert.equal(new URL(uiPage.url()).search.includes(first.caseAccessToken), false);
    await waitFor(() => uiPage.locator('#interactive-failure').innerText().then(value => /type completed/i.test(value)),
      'typing action result in the console', 10_000);
    const firstEvents = await openEvents(base, first.caseId, operatorToken, first.caseAccessToken);
    collectors.push(firstEvents);
    // Do not spend the bounded 120-second worker interaction window on
    // sequential Docker CLI diagnostics before the first user action.
    const [browserInspect, proxyInspect] = JSON.parse(docker(
      ['inspect', firstHandle.browserContainerName, firstHandle.egressContainerName], 10_000));
    assert.equal(browserInspect.State.Running, true);
    assert.equal(proxyInspect.State.Running, true);
    assert.deepEqual(Object.keys(browserInspect.NetworkSettings.Networks), ['trustlayer-isolated-net'],
      'browser must not share the fixture-only network');
    assert.deepEqual(Object.keys(proxyInspect.NetworkSettings.Networks).sort(),
      [fixtureNetworkName, 'trustlayer-isolated-net'].sort());
    const beforeClickSchema = await getCase(base, operatorToken, first);
    const beforeEvents = validateCaseEvents(beforeClickSchema);
    assert.ok(beforeEvents.some(event => event.type === 'dom_change' && /visibleTextLength/.test(event.observation)));

    const initialArtifactResponseCount = appResponses.filter(item =>
      new URL(item.url).pathname.startsWith(`/api/cases/${first.caseId}/interactive-artifacts/`)).length;
    const initialScreenshotAction = await clickForApiResponse({ page: uiPage, button: uiPage.locator('#interactive-screenshot'), caseId: first.caseId,
      base, pathname: `/api/cases/${first.caseId}/interactions`, appRequests, appResponses,
      failedAppRequests, label: 'initial screenshot interaction' });
    assert.equal(initialScreenshotAction.status(), 200,
      `initial screenshot interaction returned HTTP ${initialScreenshotAction.status()}`);
    const beforeScreenshotResponse = await waitFor(() => appResponses.filter(item =>
      new URL(item.url).pathname.startsWith(`/api/cases/${first.caseId}/interactive-artifacts/`))
      .slice(initialArtifactResponseCount).find(item => item.status === 200)?.response,
    'authorized initial screenshot API response', 15_000);
    const beforeScreenshotBytes = Buffer.from(await beforeScreenshotResponse.body());
    await waitFor(() => uiPage.locator('#interactive-screenshot-preview').evaluate(image => image.complete && image.naturalWidth > 0),
      'authorized screenshot rendered in the console', 10_000);
    assert.ok(beforeScreenshotBytes.length > 1000 && beforeScreenshotBytes.length <= 5 * 1024 * 1024);
    assert.deepEqual([...beforeScreenshotBytes.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);

    const viewportPath = `/api/cases/${first.caseId}/interactive-viewport`;
    const viewportResponse = await waitFor(() => appResponses.filter(item => item.path === viewportPath && item.status === 200).at(-1)?.response,
      'authenticated isolated viewport frame', 10_000);
    assert.match(viewportResponse.headers()['content-type'] || '', /image\/jpeg/);
    const initialContentLength = Number(viewportResponse.headers()['content-length']);
    assert.ok(initialContentLength >= 256 && initialContentLength <= 512 * 1024,
      `successful viewport response must advertise a non-empty bounded JPEG body; Content-Length=${viewportResponse.headers()['content-length'] || 'missing'}`);
    const liveViewport = uiPage.locator('#interactive-live-viewport');
    await waitFor(() => liveViewport.evaluate(image => image.complete && image.naturalWidth === 1280 && image.naturalHeight === 800),
      'live worker viewport displayed in the Website view', 10_000);
    const baselineViewportFrame = await readDisplayedViewportFrame(liveViewport);
    assert.equal(baselineViewportFrame?.type, 'image/jpeg');
    assert.ok(baselineViewportFrame.bytes >= 256 && baselineViewportFrame.bytes <= 512 * 1024,
      `displayed viewport blob must contain bounded JPEG bytes; received ${baselineViewportFrame?.bytes ?? 'no frame'}`);
    assert.equal(baselineViewportFrame.width, 1280);
    assert.equal(baselineViewportFrame.height, 800);
    const baselineViewportHash = baselineViewportFrame.sha256;
    const beforeViewportClick = await getCase(base, operatorToken, first);
    const viewportClickBaselineState = latestVisibleTextState(validateCaseEvents(beforeViewportClick));
    assert.ok(viewportClickBaselineState, 'worker must have published a DOM state observation before viewport click');
    const sendViewportAction = (type) => uiPage.waitForResponse(response => {
      if (new URL(response.url()).pathname !== `/api/cases/${first.caseId}/interactions` || response.request().method() !== 'POST') return false;
      try { return response.request().postDataJSON()?.action?.type === type; } catch { return false; }
    }, { timeout: 10_000 });
    const viewportMetrics = await liveViewport.evaluate(image => {
      const rect = image.getBoundingClientRect();
      return { box: { width: rect.width, height: rect.height }, viewport: { width: image.naturalWidth, height: image.naturalHeight } };
    });
    const clickPoint = viewportFixtureCssPosition(viewportMetrics.box, { x: 80, y: 110 }, viewportMetrics.viewport);
    recordTimeline('viewport-fixture-click-coordinate', {
      cssX: Math.round(clickPoint.x * 100) / 100, cssY: Math.round(clickPoint.y * 100) / 100,
      workerX: 80, workerY: 110, viewportWidth: 1280, viewportHeight: 800
    });
    const hoverResponsePromise = sendViewportAction('pointer_move');
    await liveViewport.hover({ position: clickPoint, timeout: 5_000 });
    const hoverResponse = await hoverResponsePromise;
    const hoverBody = await hoverResponse.json();
    assert.equal(hoverResponse.status(), 200, 'hover observation must use the existing case-scoped live browser interaction');
    assert.equal(hoverBody.hover?.label, 'Change state', 'pointer over nested button text resolves the enclosing button');
    assert.equal(hoverBody.hover?.kind, 'button');
    assert.equal(hoverBody.hover?.transient, true, 'live hover metadata is not represented as durable evidence');
    assert.doesNotMatch(JSON.stringify(hoverBody.hover), /fixture-password-value-DO_NOT_EXPOSE|password.*value/i);
    await uiPage.locator('#live-hover-preview').getByRole('button', { name: 'Open Action Trace' }).waitFor({ state: 'visible', timeout: 5_000 });
    assert.match(await uiPage.locator('#live-hover-preview').innerText(), /Change state.*LIVE TRANSIENT/);
    await uiPage.locator('#live-hover-preview').getByRole('button', { name: 'Open Action Trace' }).click();
    await uiPage.locator('#view-actiontrace.active').waitFor({ state: 'visible', timeout: 5_000 });
    assert.match(await uiPage.locator('#action-trace-source-status').innerText(), /LIVE (TRANSIENT OBSERVATION|EVIDENCE TIMELINE)/);
    assert.match(await uiPage.locator('#action-trace-identity').innerText(), /Live transient observation; not persisted|Journey ID:.*Mode: ISOLATED_LIVE/s);
    await uiPage.locator('#action-trace-return').click();
    await uiPage.locator('#ov-interactive-browser-card').waitFor({ state: 'visible', timeout: 5_000 });
    const afterHover = await getCase(base, operatorToken, first);
    assert.equal(latestVisibleTextState(validateCaseEvents(afterHover)).sequence, viewportClickBaselineState.sequence,
      'hover observation must not activate the target button or change page state');
    const viewportClickResponsePromise = sendViewportAction('pointer_click');
    await liveViewport.click({ position: clickPoint, timeout: 5_000 });
    const viewportClickResponse = await viewportClickResponsePromise;
    let clickActionResult = {};
    try {
      const body = await viewportClickResponse.json();
      clickActionResult = { ok: body.ok === true, action: body.action === 'pointer_click' ? body.action : 'unexpected' };
    } catch { clickActionResult = { responseBody: 'unavailable' }; }
    assert.equal(viewportClickResponse.status(), 200,
      `a normal click on the live viewport must reach the isolated worker; safe response=${JSON.stringify(clickActionResult)}`);
    assert.equal(clickActionResult.ok, true, 'the isolated worker must complete the viewport click');
    assert.equal(clickActionResult.action, 'pointer_click');
    const viewportClickState = await waitFor(async () => {
      const current = await getCase(base, operatorToken, first);
      return hasVisibleTextChangeAfter(validateCaseEvents(current), viewportClickBaselineState) ? current : null;
    }, 'observable fixture text state change after viewport click');
    const viewportClickObservedState = latestVisibleTextState(validateCaseEvents(viewportClickState));
    recordTimeline('viewport-click-dom-state-observed', {
      priorEventSequence: viewportClickBaselineState.sequence,
      priorVisibleTextLength: viewportClickBaselineState.visibleTextLength,
      observedEventSequence: viewportClickObservedState?.sequence ?? null,
      observedVisibleTextLength: viewportClickObservedState?.visibleTextLength ?? null
    });
    const viewportClickAt = Date.now();
    let changedViewportHash;
    try {
      changedViewportHash = await waitFor(async () => {
        const frame = await readDisplayedViewportFrame(liveViewport);
        return frame?.sha256 && frame.sha256 !== baselineViewportHash ? frame.sha256 : null;
      }, 'viewport frame reflecting the isolated mouse click', 10_000);
    } catch (error) {
      const frameResponses = [];
      for (const entry of appResponses.filter(item => item.path === viewportPath && item.receivedAt > viewportClickAt).slice(-8)) {
        frameResponses.push({ status: entry.status, receivedAt: entry.receivedAt,
          contentType: entry.contentType, contentLength: entry.contentLength });
      }
      let displayedFrame = null;
      try { displayedFrame = await readDisplayedViewportFrame(liveViewport); } catch {}
      recordTimeline('viewport-click-frame-timeout', {
        actionHttpStatus: viewportClickResponse.status(), ...clickActionResult,
        baselineHashPrefix: baselineViewportHash.slice(0, 12), frameResponseCount: frameResponses.length,
        displayedFrame: displayedFrame && { type: displayedFrame.type, bytes: displayedFrame.bytes,
          hashPrefix: displayedFrame.sha256?.slice(0, 12) || null, width: displayedFrame.width, height: displayedFrame.height },
        frameResponses, elapsedAfterClickMs: Math.max(0, Date.now() - viewportClickAt)
      });
      throw new Error(`viewport frame did not change after worker click (HTTP ${viewportClickResponse.status()}, action=${clickActionResult.action || 'unknown'}, newFrames=${frameResponses.length}, lastContentLength=${frameResponses.at(-1)?.contentLength || 'missing'}, baseline=${baselineViewportHash.slice(0, 12)}, displayed=${displayedFrame?.sha256?.slice(0, 12) || 'unavailable'}): ${error.message}`);
    }

    const viewportInputClickPromise = sendViewportAction('pointer_click');
    const inputMetrics = await liveViewport.evaluate(image => {
      const rect = image.getBoundingClientRect();
      return { box: { width: rect.width, height: rect.height }, viewport: { width: image.naturalWidth, height: image.naturalHeight } };
    });
    const inputPoint = viewportFixtureCssPosition(inputMetrics.box, { x: 80, y: 175 }, inputMetrics.viewport);
    await liveViewport.click({ position: inputPoint, timeout: 5_000 });
    assert.equal((await viewportInputClickPromise).status(), 200, 'the viewport must focus the safe local text field');
    await uiPage.locator('#interactive-viewport-shell').focus();
    const focusedTextPromise = sendViewportAction('type_focused');
    const enterKeyPromise = sendViewportAction('key');
    await uiPage.keyboard.type('local viewport query');
    await uiPage.keyboard.press('Enter');
    assert.equal((await focusedTextPromise).status(), 200, 'buffered harmless text must reach the focused worker field');
    assert.equal((await enterKeyPromise).status(), 200, 'Enter must submit through the isolated worker');
    const textViewportHash = await waitFor(async () => {
      const frame = await readDisplayedViewportFrame(liveViewport);
      return frame?.sha256 && frame.sha256 !== changedViewportHash ? frame.sha256 : null;
    }, 'viewport frame reflecting isolated keyboard input', 10_000);
    assert.notEqual(textViewportHash, changedViewportHash);

    let lastControlFrameHash = textViewportHash;
    const clickFixtureControl = async (cssPoint, expectedKind, label) => {
      const metrics = await liveViewport.evaluate(image => {
        const rect = image.getBoundingClientRect();
        return { box: { width: rect.width, height: rect.height }, viewport: { width: image.naturalWidth, height: image.naturalHeight } };
      });
      const point = viewportFixtureCssPosition(metrics.box, cssPoint, metrics.viewport);
      const responsePromise = sendViewportAction('pointer_click');
      await liveViewport.click({ position: point, timeout: 5_000 });
      const response = await responsePromise;
      const body = await response.json();
      assert.equal(response.status(), 200, `${label} pointer action should succeed (HTTP ${response.status()}, ${body.errorCode || 'no error code'})`);
      assert.equal(body.targetKind, expectedKind, `${label} should be identified as a real ${expectedKind} control`);
      return body;
    };
    const pressFixtureKey = async (key, expectedKind) => {
      const responsePromise = sendViewportAction('key');
      await uiPage.locator('#interactive-viewport-shell').focus();
      await uiPage.keyboard.press(key);
      const response = await responsePromise;
      const body = await response.json();
      assert.equal(response.status(), 200, `${key} key action should succeed (HTTP ${response.status()}, ${body.errorCode || 'no error code'})`);
      if (expectedKind) assert.equal(body.targetKind, expectedKind);
      return body;
    };
    const waitForControlFrame = async label => {
      const nextHash = await waitFor(async () => {
        const frame = await readDisplayedViewportFrame(liveViewport);
        return frame?.sha256 && frame.sha256 !== lastControlFrameHash ? frame.sha256 : null;
      }, label, 10_000);
      lastControlFrameHash = nextHash;
      return nextHash;
    };

    await clickFixtureControl({ x: 90, y: 230 }, 'checkbox', 'checkbox');
    await waitForControlFrame('frame showing the real checkbox state change');
    await pressFixtureKey('Space', 'checkbox');
    await waitForControlFrame('frame showing keyboard checkbox activation');
    await clickFixtureControl({ x: 170, y: 270 }, 'radio', 'radio option');
    await waitForControlFrame('frame showing radio selection');
    await clickFixtureControl({ x: 90, y: 337 }, 'select', 'native select');
    await pressFixtureKey('ArrowDown', 'select');
    await pressFixtureKey('Enter', 'select');
    await waitForControlFrame('frame showing the selected native option');
    await clickFixtureControl({ x: 115, y: 395 }, 'disclosure', 'expandable summary');
    await waitForControlFrame('frame showing expanded details');
    await clickFixtureControl({ x: 80, y: 468 }, 'tab', 'custom tab');
    await pressFixtureKey('ArrowRight', 'tab');
    await waitForControlFrame('frame showing keyboard tab activation');
    const samePageLink = await clickFixtureControl({ x: 145, y: 560 }, 'link', 'same-page hyperlink');
    assert.equal(samePageLink.navigationChanged, true,
      'the worker must report the real URL change without exposing a potentially sensitive fragment');
    const blockedLinkResponsePromise = sendViewportAction('pointer_click');
    await liveViewport.click({ position: viewportFixtureCssPosition(
      (await liveViewport.boundingBox()), { x: 100, y: 630 }, { width: 1280, height: 800 }), timeout: 5_000 });
    const blockedLinkResponse = await blockedLinkResponsePromise;
    const blockedLinkBody = await blockedLinkResponse.json();
    assert.equal(blockedLinkResponse.status(), 409, 'unsafe-scheme fixture link must remain blocked');
    assert.equal(blockedLinkBody.errorCode, 'TARGET_NOT_PERMITTED');
    const blockedLinkConsoleRejectionEvidence = {
      caseId: first.caseId, phase: workflowPhase, responseStatus: blockedLinkResponse.status(), errorCode: blockedLinkBody.errorCode
    };
    const secondPageLink = await clickFixtureControl({ x: 140, y: 595 }, 'link', 'second local hyperlink');
    const secondPageUrl = new URL(secondPageLink.url);
    assert.equal(secondPageLink.navigationChanged, true,
      `ordinary same-tab fixture navigation must be observed (path=${secondPageUrl.pathname}, pathType=${typeof secondPageUrl.pathname}, targetKind=${secondPageLink.targetKind || 'missing'})`);
    assert.equal(secondPageUrl.pathname, '/[path-redacted]',
      `API URL reporting must preserve path redaction (observedPath=${secondPageUrl.pathname}, navigationChanged=${secondPageLink.navigationChanged === true})`);
    await waitForControlFrame('viewport frame from the second same-tab fixture page');
    const runFallbackNavigation = async (name, actionType) => {
      const responsePromise = sendViewportAction(actionType);
      await uiPage.locator(`#interactive-${name}`).click();
      const response = await responsePromise;
      assert.equal(response.status(), 200, `${name} should use the existing worker navigation action`);
      return response;
    };
    await runFallbackNavigation('back', 'back');
    await runFallbackNavigation('forward', 'forward');
    await runFallbackNavigation('back', 'back');
    await runFallbackNavigation('back', 'back');
    await runFallbackNavigation('reload', 'reload');

    await uiPage.locator('#interactive-selector').fill('#change');
    const clickResponse = await clickForApiResponse({ page: uiPage, button: uiPage.locator('#interactive-click'), caseId: first.caseId,
      base, pathname: `/api/cases/${first.caseId}/interactions`, appRequests, appResponses,
      failedAppRequests, label: 'button click interaction' });
    assert.equal(clickResponse.status(), 200, `button click interaction returned HTTP ${clickResponse.status()}`);
    await waitFor(() => uiPage.locator('#interactive-events').innerText().then(value => /dom_change|user_action/.test(value)),
      'SSE observation displayed in the console', 12_000);
    const uiSseMessages = await uiPage.evaluate(() => window.__trustLayerSseMessages.map(entry => {
      try { return JSON.parse(entry.data); } catch { return null; }
    }).filter(Boolean));
    assert.ok(uiSseMessages.some(message => message.event === 'evidence_event' &&
      message.data?.investigationId === first.caseId && ['dom_change', 'user_action'].includes(message.data?.type)),
    'the browser UI must receive a real evidence event through its native SSE connection');
    assert.ok(appRequests.some(request => new URL(request.url).pathname === `/api/cases/${first.caseId}/events`),
      'the UI must establish its authenticated case event stream');
    const afterClickSchema = await getCase(base, operatorToken, first);
    validateCaseEvents(afterClickSchema);
    assert.deepEqual(afterClickSchema.investigationIntelligence, positiveSchema.investigationIntelligence,
      'post-interaction telemetry must not mutate the initial intelligence snapshot');
    assert.deepEqual(afterClickSchema.claimDiscrepancyEvidence, positiveSchema.claimDiscrepancyEvidence,
      'interactive observations must not alter claim discrepancy evidence');
    assert.ok(afterClickSchema.interactiveObservationSummary.pageStateChanges.some(item => item.mutationCount > 0),
      'the real local button click must publish bounded DOM mutation metadata');
    const observedDomMutation = afterClickSchema.interactiveSession.events.find(event => event.type === 'dom_change' &&
      event.telemetry?.category === 'dom_change' && event.telemetry.mutationCount > 0);
    assert.ok(observedDomMutation,
    'the case ledger must contain the structured DOM telemetry event');
    assert.ok(afterClickSchema.interactiveSession.events.some(event => event.type === 'user_action' &&
      ['accepted', 'started'].includes(event.telemetry?.phase) &&
      event.telemetry.actionCorrelationId === observedDomMutation.telemetry.actionCorrelationId),
    `DOM metadata should be correlated to the investigator action that triggered it; observed correlation ${observedDomMutation.telemetry.actionCorrelationId || 'none'}`);
    assert.ok(afterClickSchema.interactiveSession.events.some(event => event.type === 'network_observation' &&
      event.telemetry?.phase === 'completed' && event.telemetry.outcome === 'COMPLETED'),
    'the worker should distinguish request completion from response receipt');
    assert.ok(afterClickSchema.interactiveSession.events.some(event => event.type === 'navigation_observation' &&
      event.telemetry?.phase === 'url_changed'), 'real same-tab URL changes must be recorded as observed navigation');
    assert.match(await uiPage.locator('#ov-investigation-intelligence-content').innerText(), /Interactive Investigation[\s\S]*DOM mutation metadata/,
      'the Console must render the structured mutation summary');
    const browserEvent = await firstEvents.waitFor(message => message.event === 'evidence_event' &&
      ['dom_change', 'user_action'].includes(message.data?.type), 'browser event delivery over authenticated SSE');
    assert.ok(browserEvent.data.investigationId === first.caseId);
    assert.equal(JSON.stringify(browserEvent).includes(first.caseAccessToken), false,
      'case credential must not enter SSE payloads');
    validateCaseEvents(afterClickSchema);

    await uiPage.locator('#interactive-selector').fill('#blocked-request-trigger');
    const blockedTelemetryAction = await clickForApiResponse({ page: uiPage, button: uiPage.locator('#interactive-click'), caseId: first.caseId,
      base, pathname: `/api/cases/${first.caseId}/interactions`, appRequests, appResponses,
      failedAppRequests, label: 'explicitly blocked local telemetry request' });
    assert.equal(blockedTelemetryAction.status(), 200, 'the safe fixture control click itself should be acknowledged');
    const blockedTelemetrySchema = await waitFor(async () => {
      const schema = await getCase(base, operatorToken, first);
      return schema.interactiveObservationSummary?.blockedRequests?.length ? schema : null;
    }, 'explicit worker policy blocked-request telemetry');
    validateCaseEvents(blockedTelemetrySchema);
    const blockedTelemetry = blockedTelemetrySchema.interactiveSession.events.find(event => event.type === 'blocked_request');
    assert.ok(blockedTelemetry, 'worker route policy must publish an explicit blocked-request event');
    assert.equal(blockedTelemetry.telemetry.blockingSource, 'WORKER_ROUTE_POLICY');
    assert.equal(blockedTelemetry.telemetry.blocked, true);
    const blockedAction = blockedTelemetrySchema.interactiveSession.events.find(event => event.type === 'user_action' &&
      event.telemetry?.phase === 'started' && event.sequence < blockedTelemetry.sequence &&
      event.telemetry.actionCorrelationId === blockedTelemetry.telemetry.actionCorrelationId);
    assert.ok(blockedAction, 'the explicitly blocked request should retain its triggering action correlation');
    assert.equal(JSON.stringify(blockedTelemetry).includes('synthetic fixture payload'), false,
      'request bodies must never enter structured events');
    await waitFor(() => uiPage.locator('#ov-investigation-intelligence-content').innerText()
      .then(text => /Request blocked by WORKER_ROUTE_POLICY/.test(text) ? text : null),
    'the Console must render explicit blocked-request metadata after its case refresh');

    const postInteractionArtifactResponseCount = appResponses.filter(item =>
      new URL(item.url).pathname.startsWith(`/api/cases/${first.caseId}/interactive-artifacts/`)).length;
    const afterScreenshotAction = await clickForApiResponse({ page: uiPage, button: uiPage.locator('#interactive-screenshot'), caseId: first.caseId,
      base, pathname: `/api/cases/${first.caseId}/interactions`, appRequests, appResponses,
      failedAppRequests, label: 'post-interaction screenshot action' });
    assert.equal(afterScreenshotAction.status(), 200,
      `post-interaction screenshot action returned HTTP ${afterScreenshotAction.status()}`);
    const afterScreenshotResponse = await waitFor(() => appResponses.filter(item =>
      new URL(item.url).pathname.startsWith(`/api/cases/${first.caseId}/interactive-artifacts/`))
      .slice(postInteractionArtifactResponseCount).find(item => item.status === 200)?.response,
    'authorized post-interaction screenshot API response', 15_000);
    const artifactBytes = Buffer.from(await afterScreenshotResponse.body());
    const displayedArtifactUrl = await uiPage.locator('#interactive-screenshot-preview').getAttribute('src');
    const shot = { artifactId: new URL(displayedArtifactUrl, base).pathname.split('/').at(-1) };
    assert.match(shot.artifactId, /^[a-f0-9]{32}$/);
    await waitFor(() => uiPage.locator('#interactive-screenshot-preview').evaluate(image => image.complete && image.naturalWidth > 0),
      'post-interaction screenshot rendered in the console', 10_000);
    assert.ok(artifactBytes.length > 1000 && artifactBytes.length <= 5 * 1024 * 1024);
    assert.deepEqual([...artifactBytes.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);
    assert.notEqual(createHash('sha256').update(beforeScreenshotBytes).digest('hex'),
      createHash('sha256').update(artifactBytes).digest('hex'), 'fixture click must produce a visually changed screenshot');

    const browserScreenshot = await uiPage.screenshot({ fullPage: true });
    assert.equal(JSON.stringify(afterClickSchema.interactiveSession.events).includes(first.caseAccessToken), false,
      'case credential must not enter evidence events');
    assert.equal(JSON.stringify(firstReady).includes(first.caseAccessToken), false,
      'case credential must not enter the case record');
    assert.equal((await uiPage.locator('body').innerText()).includes(first.caseAccessToken), false,
      'case credential must not appear in UI page content');
    assert.equal(browserScreenshot.includes(Buffer.from(first.caseAccessToken)), false,
      'case credential must not appear in the frontend screenshot');
    assert.equal(artifactBytes.includes(Buffer.from(first.caseAccessToken)), false,
      'case credential must not appear in the worker screenshot artifact');
    assert.ok(appRequests.every(request => !request.url.includes(first.caseAccessToken)), 'case credential must not enter request URLs');
    assert.equal(JSON.stringify(firstHandle.job).includes(first.caseAccessToken), false,
      'case credential must not be forwarded to the worker job');
    const fixtureLogs = docker(['logs', '--tail', '80', fixtureName]);
    const fixtureCredentialSummary = summarizeFixtureCredentialObservations(fixtureLogs);
    assert.ok(fixtureCredentialSummary.observationCount > 0 &&
      Object.values(fixtureCredentialSummary.received).every(received => !received),
    `fixture credential-isolation observations failed: ${JSON.stringify(fixtureCredentialSummary)}`);
    assert.equal(fixtureLogs.includes(first.caseAccessToken), false);
    assert.equal(docker(['logs', '--tail', '80', firstHandle.browserContainerName]).includes(first.caseAccessToken), false);
    assert.equal(docker(['logs', '--tail', '80', firstHandle.egressContainerName]).includes(first.caseAccessToken), false);

    const unauthenticatedCase = await fetch(`${base}/api/cases/${first.caseId}`);
    assert.equal(unauthenticatedCase.status, 401, 'unauthenticated case reads must be rejected');
    const operatorOnlyCase = await fetch(`${base}/api/cases/${first.caseId}`, { headers: { Authorization: `Bearer ${operatorToken}` } });
    assert.equal(operatorOnlyCase.status, 404, 'operator authentication without case access must be rejected');

    const unsafe = await createInvestigation(base, operatorToken, 'http://127.0.0.1/private/');
    createdCases.push(unsafe);
    const unsafeSchema = await waitFor(async () => {
      const schema = await getCase(base, operatorToken, unsafe);
      return schema.completedAt ? schema : null;
    }, 'unsafe destination rejection', 10_000);
    assert.equal(unsafeSchema.status, 'BLOCKED');
    assert.equal(unsafeSchema.assessment.verificationState, 'INVESTIGATION_INCOMPLETE');

    workflowPhase = 'cancellation';
    await uiPage.locator('#interactive-cancel').click();
    await waitFor(() => uiPage.locator('#interactive-failure').innerText().then(value => value === 'Browser stop requested.'),
      'cancellation confirmation in the console', 10_000);
    const cancelledFirstSchema = await waitFor(async () => {
      const current = await getCase(base, operatorToken, first);
      return current.interactiveSession?.status === 'CANCELLED' && current.liveInspection?.runtimeSessionActive === false &&
        ['COMPLETED', 'INCOMPLETE'].includes(current.status) ? current : null;
    }, 'cancelled investigation state', 10_000);
    assert.equal(await uiPage.locator('#interactive-status').innerText(), 'CANCELLED',
      'the console must display the actual cancelled session state');
    const stoppedViewport = await fetch(`${base}/api/cases/${first.caseId}/interactive-viewport`, {
      headers: { Authorization: `Bearer ${operatorToken}`, 'X-TrustLayer-Case-Access': first.caseAccessToken }
    });
    assert.equal(stoppedViewport.status, 204, 'a cancelled session returns no viewport frame without reporting a worker error');
    await firstEvents.close();
    const oldBrowserName = firstHandle.browserContainerName;
    const oldProxyName = firstHandle.egressContainerName;
    const oldTempDir = firstHandle.tempDir;
    const firstJobId = firstHandle.job.jobId;
    const firstEventIds = new Set(afterClickSchema.interactiveSession.events.map(event => event.eventId));
    await assertJobReleased(first.caseId, firstJobId);
    assert.throws(() => docker(['inspect', oldBrowserName, '--format={{.Id}}']));
    assert.throws(() => docker(['inspect', oldProxyName, '--format={{.Id}}']));
    assert.equal(fs.existsSync(oldTempDir), false);

    const second = await createInvestigation(base, operatorToken, `http://${fixtureHost}:${fixturePort}/fixture-two`);
    createdCases.push(second);
    const secondReady = await waitReady(base, operatorToken, second);
    assert.equal(secondReady.liveInspection.isolationReport.chromiumSandboxVerification.status, 'VERIFIED');
    assert.equal(secondReady.liveInspection.httpStatus, 200);
    const controlSchema = await waitFor(async () => {
      const schema = await getCase(base, operatorToken, second);
      return schema.investigationIntelligence && Array.isArray(schema.claimDiscrepancyEvidence) ? schema : null;
    }, 'negative-control intelligence report from the inspected local fixture');
    const controlClaim = controlSchema.investigationIntelligence.websiteClaims.find(item =>
      item.normalizedClaim?.topic === 'PASSWORD_REQUEST');
    assert.ok(controlClaim, 'the negative-control password claim must be derived from its observed heading');
    const controlComparison = controlSchema.investigationIntelligence.claimComparisons.find(item => item.claimRef === controlClaim.claimId);
    assert.equal(controlComparison?.status, 'UNVERIFIED', 'email-only form must not be classified as contradicting the password claim');
    assert.deepEqual(controlSchema.claimDiscrepancyEvidence, [], 'the negative control must not manufacture discrepancy evidence');
    t.diagnostic(`claim-discrepancy-workflow ${JSON.stringify({
      claim: positiveClaim.text,
      comparisonStatus: positiveComparison.status,
      evidenceId: sourceEvidenceId,
      evidenceType: sourceEvidence.type,
      destinationClaim: destinationClaim.text,
      destinationComparisonStatus: destinationComparison.status,
      destinationEvidenceId: destinationSourceId,
      negativeControlStatus: controlComparison.status,
      negativeControlEvidenceCount: controlSchema.claimDiscrepancyEvidence.length
    })}`);
    assert.equal(secondReady.interactiveSession.events.some(event => firstEventIds.has(event.eventId)), false,
      'new job must not inherit prior event IDs');
    const secondHandle = [...globalJobController.activeJobs.values()].find(handle => handle.job?.caseId === second.caseId);
    assert.ok(secondHandle && secondHandle.job.jobId !== firstHandle.job.jobId);
    const secondEvents = await openEvents(base, second.caseId, operatorToken, second.caseAccessToken);
    collectors.push(secondEvents);

    for (const route of [
      `/api/cases/${second.caseId}/events`,
      `/api/cases/${second.caseId}/interactive-artifacts/${shot.artifactId}`,
      `/api/cases/${second.caseId}/interactive-viewport`
    ]) {
      const denied = await fetch(`${base}${route}`, { headers: { Authorization: `Bearer ${operatorToken}`,
        'X-TrustLayer-Case-Access': first.caseAccessToken } });
      assert.equal(denied.status, 404, `case A credential must not access ${route}`);
    }
    const crossInteraction = await fetch(`${base}/api/cases/${second.caseId}/interactions`, {
      method: 'POST', headers: { Authorization: `Bearer ${operatorToken}`, 'X-TrustLayer-Case-Access': first.caseAccessToken,
        'Content-Type': 'application/json' }, body: JSON.stringify({ action: { type: 'click', selector: '#change' } })
    });
    assert.equal(crossInteraction.status, 404);

    const secondShot = await postAction(base, operatorToken, second, { type: 'screenshot' });
    assert.notEqual(secondShot.artifactId, shot.artifactId);
    const secondEventsSchema = await getCase(base, operatorToken, second);
    assert.equal(secondEventsSchema.interactiveSession.events.some(event => firstEventIds.has(event.eventId)), false);
    assert.equal(secondEventsSchema.interactiveSession.events.some(event => /State: changed for local test/.test(event.observation)), false);
    const secondArtifact = await fetch(`${base}/api/cases/${second.caseId}/interactive-artifacts/${secondShot.artifactId}`, {
      headers: { Authorization: `Bearer ${operatorToken}`, 'X-TrustLayer-Case-Access': second.caseAccessToken }
    });
    assert.equal(secondArtifact.status, 200);
    const secondBytes = Buffer.from(await secondArtifact.arrayBuffer());
    assert.ok(secondBytes.length > 1000);
    assert.notEqual(createHash('sha256').update(secondBytes).digest('hex'),
      createHash('sha256').update(artifactBytes).digest('hex'), 'second job screenshot must reflect its own initial fixture state');

    const cancelSecond = await fetch(`${base}/api/cases/${second.caseId}/cancel-live`, {
      method: 'POST', headers: { Authorization: `Bearer ${operatorToken}`, 'X-TrustLayer-Case-Access': second.caseAccessToken }
    });
    assert.equal(cancelSecond.status, 200);
    await secondEvents.close();
    const secondBrowserName = secondHandle.browserContainerName;
    const secondProxyName = secondHandle.egressContainerName;
    const secondTempDir = secondHandle.tempDir;
    const secondJobId = secondHandle.job.jobId;
    await assertJobReleased(second.caseId, secondJobId);
    assert.throws(() => docker(['inspect', secondBrowserName, '--format={{.Id}}']));
    assert.throws(() => docker(['inspect', secondProxyName, '--format={{.Id}}']));
    assert.equal(fs.existsSync(secondTempDir), false);

    workflowPhase = 'autonomous-observation';
    const autonomousCase = await createAutonomousInvestigation(base, operatorToken, `http://${fixtureHost}:${fixturePort}/`);
    createdCases.push(autonomousCase);
    const autonomousEvents = await openEvents(base, autonomousCase.caseId, operatorToken, autonomousCase.caseAccessToken);
    collectors.push(autonomousEvents);
    let autonomousHandleDuringObservation = null;
    await autonomousEvents.waitFor(message => {
      if (message.event !== 'stage' || message.data?.stage !== 'AUTONOMOUS_OBSERVING') return false;
      autonomousHandleDuringObservation = [...globalJobController.activeJobs.values()].find(handle => handle.job?.caseId === autonomousCase.caseId);
      return true;
    }, 'AUTONOMOUS_OBSERVING event from the real isolated browser', 30_000);
    assert.ok(autonomousHandleDuringObservation && autonomousHandleDuringObservation.autonomousObservation === true && autonomousHandleDuringObservation.interactive === false);
    await autonomousEvents.waitFor(message => message.event === 'stage' && message.data?.stage === 'AUTONOMOUS_ANALYZING',
      'AUTONOMOUS_ANALYZING event from the real isolated browser', 30_000);
    try {
      await autonomousEvents.waitFor(message => message.event === 'stage' && message.data?.stage === 'AUTONOMOUS_COMPLETED',
        'AUTONOMOUS_COMPLETED event after bounded destination investigation', 150_000);
    } catch (error) {
      const current = await getCase(base, operatorToken, autonomousCase).catch(() => null);
      const progress = autonomousEvents.messages.filter(message => message.event === 'stage' &&
        /^DESTINATION_|^AUTONOMOUS_/.test(message.data?.stage || '')).map(message => ({ stage: message.data.stage,
        status: message.data.status || message.data.autonomousInspection?.status || null,
        origin: message.data.destinationOrigin || null }));
      console.error('[trustlayer-destination-timeout]', JSON.stringify({ caseId: autonomousCase.caseId,
        caseStatus: current?.status || null, currentStage: current?.currentStage || null,
        autonomousStatus: current?.autonomousInspection?.status || null,
        destinationStatuses: (current?.destinationInvestigations || []).map(item => ({ label: item.label, status: item.status,
          analysisStatus: item.analysisStatus, processingPhase: item.processingPhase, pageEvidenceId: item.pageEvidenceId,
          resultEvidenceId: item.resultEvidenceId, reason: item.reason })),
        progress }));
      throw error;
    }
    const autonomousSchema = await waitFor(async () => {
      const schema = await getCase(base, operatorToken, autonomousCase);
      return schema.completedAt && schema.investigationIntelligence ? schema : null;
    }, 'autonomous Mode C investigation and intelligence report', 30_000);
    assert.equal(autonomousSchema.autonomousInspection.status, 'COMPLETED');
    assert.equal(autonomousSchema.interactiveSession?.enabled, undefined,
      'autonomous execution must not create manual interaction controls');
    assert.equal(autonomousSchema.liveInspection.isolationReport.chromiumSandboxVerification.status, 'VERIFIED');
    assert.equal(autonomousSchema.liveInspection.httpStatus, 200);
    const autonomousObservation = autonomousSchema.liveInspection.pageExtraction.autonomousObservation;
    assert.equal(autonomousObservation.source, 'RENDERED_BROWSER_DOM');
    assert.ok(autonomousObservation.scrollOperations > 0 && autonomousObservation.scrolledPixels > 0,
      'the isolated Chromium worker must perform real bounded scroll operations');
    assert.ok(autonomousObservation.snapshots.some(item => item.visibleText.length > 0),
      'viewport observations must contain visible rendered text');
    assert.ok(autonomousSchema.liveInspection.screenshotCapture.capturedAt <= autonomousObservation.startedAt,
      'configured screenshot capture must precede autonomous scrolling');
    const autonomousDomEvidence = autonomousSchema.evidence.find(item => item.type === 'OBSERVED' && item.category === 'page' && /^DOM Analysis:/.test(item.title));
    assert.ok(autonomousDomEvidence, 'the normal observed DOM Analysis evidence row must be persisted');
    assert.deepEqual(autonomousDomEvidence.data, autonomousSchema.liveInspection.pageExtraction,
      'the DOM Analysis ledger row must contain the exact worker extraction, including autonomous snapshots');
    assert.equal(autonomousSchema.actionTraceEvidenceId, autonomousDomEvidence.id,
      'Action Trace must bind to the exact observed DOM Analysis row');
    assert.ok(Array.isArray(autonomousSchema.liveInspection.pageExtraction.interactiveElements));
    const observedSignIn = autonomousSchema.liveInspection.pageExtraction.interactiveElements.find(item => item.kind === 'button' && item.label === 'Sign in');
    assert.ok(observedSignIn, 'the real rendered form submit control must be passively extracted');
    assert.equal(observedSignIn.form.method, 'POST');
    assert.equal(observedSignIn.form.actionConfigured, true);
    assert.ok(observedSignIn.form.fields.some(field => field.type === 'password' && field.label === 'Password'));
    assert.ok(observedSignIn.form.fields.some(field => field.type === 'email' && field.label === 'Email address'));
    assert.ok(autonomousSchema.actionTraces.some(trace => trace.element.elementId === observedSignIn.elementId &&
      trace.sourceEvidence.evidenceId === autonomousDomEvidence.id));
    assert.doesNotMatch(JSON.stringify(autonomousSchema.liveInspection.pageExtraction.interactiveElements), /fixture-password-value-DO_NOT_EXPOSE/);
    assert.doesNotMatch(JSON.stringify(autonomousSchema), /fixture-password-value-DO_NOT_EXPOSE/,
      'autonomous observations and report must not include the synthetic input value');
    const destinationResults = autonomousSchema.destinationInvestigations || [];
    const informationResult = destinationResults.find(item => item.label === 'Read service information');
    assert.ok(informationResult, 'the discovered informational link must have an eligibility result');
    assert.equal(informationResult.eligibility, 'ELIGIBLE');
    assert.equal(informationResult.status, 'INSPECTED');
    assert.equal(informationResult.finalOrigin, `http://${fixtureHost}:${fixturePort}`);
    assert.ok(informationResult.pageIntent?.primary, 'the separately rendered destination page must have its own Page Intent result');
    assert.ok(informationResult.intelligence?.websiteClaims, 'the destination receives its own per-page claims and comparison analysis');
    const destinationPageEvidence = autonomousSchema.evidence.find(item => item.id === informationResult.pageEvidenceId);
    assert.ok(destinationPageEvidence && destinationPageEvidence.type === 'OBSERVED' && destinationPageEvidence.category === 'page');
    assert.ok(destinationResults.filter(item => item.label !== 'Read service information').some(item => item.status === 'EXCLUDED'),
      'unsafe, ambiguous and external links must be classified without navigation');
    assert.ok(destinationResults.some(item => item.label === 'Log out' && item.status === 'EXCLUDED'));
    assert.ok(destinationResults.some(item => item.label === 'A different place' && item.status === 'EXCLUDED'));
    assert.ok(destinationResults.some(item => item.label === 'Download information' && item.reason === 'DOWNLOAD_LINK'));
    assert.ok(destinationResults.some(item => item.label === 'External help' && item.reason === 'CROSS_ORIGIN_DESTINATION'));
    assert.ok(!informationResult.networkMethods.includes('POST'), 'destination form and controls remain passive');
    assert.equal(informationResult.observedBehaviour.formSubmission, 'NOT_OBSERVED');
    assert.equal(informationResult.observedBehaviour.dataTransmission, 'UNKNOWN');
    assert.doesNotMatch(JSON.stringify(autonomousSchema), /destination-secret-DO_NOT_EXPOSE|inspectionTargetUrl|\?token=|#same-page-target/);
    const fixtureRequestPaths = docker(['logs', '--tail', '300', fixtureName]).split(/\r?\n/)
      .filter(line => line.startsWith('FIXTURE_GET=')).map(line => line.slice('FIXTURE_GET='.length));
    assert.ok(fixtureRequestPaths.includes('/information'), 'the eligible page must be requested by the actual isolated browser');
    for (const excludedPath of ['/logout', '/information.pdf', '/autonomous-control-page']) {
      assert.equal(fixtureRequestPaths.includes(excludedPath), false, `${excludedPath} must not be navigated`);
    }
    await uiContext.addCookies([{ name: `trustlayer_case_${autonomousCase.caseId}`, value: autonomousCase.caseAccessToken,
      url: `${base}/api/`, httpOnly: true, sameSite: 'Strict' }]);
    await uiPage.evaluate(caseId => window.loadCaseById(caseId), autonomousCase.caseId);
    await uiPage.locator('#ov-autonomous-inspection').waitFor({ state: 'visible', timeout: 5_000 });
    assert.equal(await uiPage.locator('#ov-autonomous-status').innerText(), 'COMPLETED');
    const autonomousRendered = await uiPage.locator('#ov-autonomous-details').innerText();
    assert.match(autonomousRendered, /Rendered page observation:/);
    assert.match(autonomousRendered, /Observed viewport text excerpts/);
    assert.match(autonomousRendered, /We only need your email address/i);
    assert.doesNotMatch(autonomousRendered, /fixture-password-value-DO_NOT_EXPOSE/);
    await uiPage.evaluate(() => window.switchView('website'));
    await uiPage.locator('#action-trace-launcher-list button').filter({ hasText: 'Sign in' }).click();
    await uiPage.locator('#view-actiontrace.active').waitFor({ state: 'visible', timeout: 5_000 });
    await uiPage.locator('#action-trace-steps > details > summary').click();
    const actionTraceRendered = await uiPage.locator('#view-actiontrace').innerText();
    assert.match(actionTraceRendered, /Action Trace/);
    assert.match(actionTraceRendered, new RegExp(`OBSERVED SOURCE · ${autonomousDomEvidence.id}`));
    assert.match(actionTraceRendered, /Password/);
    assert.match(actionTraceRendered, /PREDICTED/);
    assert.match(actionTraceRendered, /Outcome not observed/);
    assert.match(actionTraceRendered, /No submission or transmission is established/);
    assert.match(actionTraceRendered, /Linked Destination Investigation/i);
    assert.match(actionTraceRendered, /Read service information · INSPECTED/);
    assert.match(actionTraceRendered, new RegExp(`Observed page evidence: ${informationResult.pageEvidenceId}`));
    assert.doesNotMatch(actionTraceRendered, /fixture-password-value-DO_NOT_EXPOSE|token=|<script/i);
    console.log('action-trace-workflow', JSON.stringify({ caseId: autonomousCase.caseId, element: observedSignIn.label,
      sourceEvidenceId: autonomousDomEvidence.id, knowledgeClasses: [...new Set(autonomousSchema.actionTraces
        .find(trace => trace.element.elementId === observedSignIn.elementId).steps.map(step => step.knowledge))] }));
    console.log('destination-investigation-workflow', JSON.stringify({ caseId: autonomousCase.caseId,
      sourceEvidenceId: autonomousDomEvidence.id, destinationEvidenceId: informationResult.pageEvidenceId,
      eligibleDestinationCount: destinationResults.filter(item => item.eligibility === 'ELIGIBLE').length,
      excludedCount: destinationResults.filter(item => item.status === 'EXCLUDED').length,
      finalOrigin: informationResult.finalOrigin, pageIntent: informationResult.pageIntent.primary }));
    const autonomousJobId = autonomousHandleDuringObservation.job.jobId;
    await autonomousEvents.close();
    await assertJobReleased(autonomousCase.caseId, autonomousJobId);

    const cancelLiveResponseStatus = appResponses.find(item => item.method === 'POST' &&
      new URL(item.url).pathname === `/api/cases/${first.caseId}/cancel-live`)?.status ?? null;
    const frontendEventStreamWasOpen = appRequests.some(request => request.method === 'GET' &&
      request.resourceType === 'eventsource' && new URL(request.url).pathname === `/api/cases/${first.caseId}/events`) &&
      appResponses.some(item => item.method === 'GET' && item.status === 200 &&
        new URL(item.url).pathname === `/api/cases/${first.caseId}/events`);
    const expectedCancellationAborts = failedAppRequests.filter(item => isExpectedCancelledEventStreamAbort(item, {
      caseId: first.caseId,
      eventStreamOpened: frontendEventStreamWasOpen,
      cancellationResponseStatus: cancelLiveResponseStatus,
      caseStatus: cancelledFirstSchema.status,
      interactiveStatus: cancelledFirstSchema.interactiveSession?.status,
      runtimeSessionActive: cancelledFirstSchema.liveInspection?.runtimeSessionActive
    }));
    const unexpectedAppRequestFailures = failedAppRequests.filter(item => !expectedCancellationAborts.includes(item));
    assert.deepEqual(unexpectedAppRequestFailures, [],
      'unexpected frontend request failures must remain visible; only the confirmed cancelled-case EventSource ERR_ABORTED is expected');
    assert.deepEqual(blockedExternalRequests, [], 'the frontend must not attempt unapproved external requests');
    const unauthenticatedCaseCreation401Count = appResponses.filter(item => item.phase === 'case-creation' &&
      item.method === 'POST' && item.path === '/api/cases' && item.status === 401 &&
      !item.operatorSessionCookiePresent).length;
    const authenticatedCaseCreation201Count = appResponses.filter(item => item.method === 'POST' &&
      item.path === '/api/cases' && item.status === 201 && item.phase === 'case-creation').length;
    const authSession204Count = appResponses.filter(item => item.method === 'POST' &&
      item.path === '/api/auth/session' && item.status === 204 && item.phase === 'case-creation').length;
    const allApplication401ResponseCount = appResponses.filter(item => item.status === 401).length;
    const safeUnexpected401Responses = appResponses.filter(item => item.status === 401 &&
      !(item.method === 'POST' && item.path === '/api/cases' && item.phase === 'case-creation' &&
        !item.operatorSessionCookiePresent)).map(item => ({ path: item.path, method: item.method,
      resourceType: item.resourceType, phase: item.phase, operatorSessionCookiePresent: item.operatorSessionCookiePresent }));
    const expectedAuthChallengeErrors = browserConsoleErrors.filter(error => isExpectedCaseCreationAuthChallenge(error, {
      unauthenticatedCaseCreation401Count, authenticatedCaseCreation201Count, authSession204Count,
      allApplication401ResponseCount,
      authSessionEstablished: authSession204Count === 1 && authenticatedCaseCreation201Count === 1
    }));
    assert.ok(expectedAuthChallengeErrors.length <= 1, 'only one browser console error may correspond to the single initial authentication challenge');
    const expectedUnsafeRejectionErrors = browserConsoleErrors.filter(error =>
      isExpectedUnsafeInteractiveRejection(error, blockedLinkConsoleRejectionEvidence));
    assert.ok(expectedUnsafeRejectionErrors.length <= 1,
      'only one console error may correspond to the explicitly asserted unsafe-link rejection');
    const expectedConsoleErrors = [...expectedAuthChallengeErrors, ...expectedUnsafeRejectionErrors];
    const unexpectedConsoleErrors = browserConsoleErrors.filter(error => !expectedConsoleErrors.includes(error));
    assert.deepEqual(unexpectedConsoleErrors, [],
      `frontend console errors must not occur except for the verified initial case-creation challenge or exact unsafe-link rejection; safe 401 response metadata: ${JSON.stringify(safeUnexpected401Responses)}`);
    assert.deepEqual(browserDialogs, [], 'loopback local-session authentication must not prompt for an API token');
    assert.equal(appResponses.some(item => item.status >= 500), false, 'frontend API responses must not contain server errors');
    assert.equal(appResponses.some(item => item.status === 401 && !(item.method === 'POST' && new URL(item.url).pathname === '/api/cases')), false,
      `the only unauthenticated application response should be the expected case-creation challenge; unexpected 401 metadata: ${JSON.stringify(safeUnexpected401Responses)}`);
    for (const pathname of ['/api/auth/session', '/api/cases', `/api/cases/${first.caseId}/events`,
      `/api/cases/${first.caseId}/interactions`, `/api/cases/${first.caseId}/interactive-artifacts/`,
      `/api/cases/${first.caseId}/cancel-live`]) {
      assert.ok(appRequests.some(request => new URL(request.url).pathname.startsWith(pathname)),
        `the real frontend must call ${pathname}`);
    }
  } catch (error) {
    bodyError = error;
    recordTimeline('test-body-failed', { phase: workflowPhase,
      errorName: /^[A-Za-z][A-Za-z0-9]*$/.test(error?.name || '') ? error.name : 'Error' });
  } finally {
    recordTimeline('cleanup-started');
    const cleanupErrors = [];
    if (uiBrowserServer) {
      workflowPhase = 'pre-browser-teardown';
      if (dialogTasks.size) {
        const drained = await settleTasksWithin([...dialogTasks], 1_500);
        if (!drained) recordTimeline('dialog-drain-before-browser-close-deadline');
      }
      recordTimeline('ui-browser-close-started');
      const browserCloseStartedAt = performance.now();
      let shutdownOutcome;
      try {
        shutdownOutcome = await closeBrowserBounded({
          closeGracefully: async () => {
            if (uiContext) await uiContext.close();
            if (uiBrowser) await uiBrowser.close();
            await uiBrowserServer.close();
          },
          killBrowserServer: () => uiBrowserServer.kill(),
          process: uiBrowserProcess,
          gracefulTimeoutMs: 2_000,
          serverKillTimeoutMs: 1_500,
          processExitTimeoutMs: 1_500
        });
        console.log(`[trustlayer-browser-shutdown] ${JSON.stringify(shutdownOutcome)}`);
      } catch (error) {
        shutdownOutcome = error.outcome || { strategy: 'failed', errorCode: 'BROWSER_SHUTDOWN_FAILED' };
        cleanupErrors.push('Playwright browser shutdown failed; see structured shutdown diagnostic');
        console.error(`[trustlayer-browser-shutdown-failure] ${JSON.stringify(shutdownOutcome)}`);
      }
      recordTimeline('ui-browser-close-finished', {
        durationMs: Math.max(0, Math.round(performance.now() - browserCloseStartedAt)),
        ...(shutdownOutcome || { strategy: 'failed' })
      });
      if (dialogTasks.size && !(await settleTasksWithin([...dialogTasks], 500))) {
        cleanupErrors.push('dialog handlers remained pending after bounded browser shutdown');
      }
      if (dialogFailures.length) {
        const safeFailures = dialogFailures.map(({ type, phase, code, errorName, pageClosed, browserConnected }) =>
          ({ type, phase, code, errorName, pageClosed, browserConnected }));
        cleanupErrors.push(`dialog handling failed: ${JSON.stringify(safeFailures)}`);
      }
    }
    for (const events of collectors) {
      try { await events.close(); } catch { cleanupErrors.push('SSE disconnect'); }
    }
    const remainingJobs = [...globalJobController.activeJobs.entries()]
      .filter(([, handle]) => createdCases.some(item => item.caseId === handle.job?.caseId));
    for (const [jobId, handle] of remainingJobs) {
      try { await handle.cancel?.(); } catch { cleanupErrors.push('worker cancellation'); }
      try {
        const cleanup = await globalJobController._cleanup(jobId);
        if (cleanup.status !== 'CLEANED') cleanupErrors.push('supervisor cleanup was not confirmed; possible owned-container orphan left untouched');
      } catch { cleanupErrors.push('supervisor cleanup'); }
      if (globalJobController.admittedJobs.has(jobId)) cleanupErrors.push('job reservation remained after cleanup');
      for (const name of [handle.browserContainerName, handle.egressContainerName]) {
        try { docker(['inspect', name, '--format={{.Id}}']); cleanupErrors.push('container remains after ownership-checked cleanup'); }
        catch (error) { if (!isDockerNotFoundError(error)) cleanupErrors.push('container absence could not be confirmed'); }
      }
      if (fs.existsSync(handle.tempDir)) cleanupErrors.push('supervisor temporary directory remained after cleanup');
    }
    recordTimeline('supervisor-cleanup-finished');
    try { server.closeAllConnections(); } catch { cleanupErrors.push('API server connections'); }
    try { await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())); }
    catch { cleanupErrors.push('API server close'); }
    recordTimeline('api-server-close-finished');
    DNSReconInvestigator.resolve = priorDnsResolve;
    try { globalJobController.clearLocalFixtureForTests(); } catch { cleanupErrors.push('fixture policy reset'); }
    globalJobController._testLocalFixturePolicy = previousFixturePolicy;
    globalJobController._testRuntimeFailureDiagnostics = previousRuntimeFailureDiagnostics;
    if (priorNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = priorNodeEnv;
    for (const resource of [
      { kind: 'container', name: fixtureName, createdId: fixtureContainerId },
      { kind: 'network', name: fixtureNetworkName, createdId: fixtureNetworkId }
    ]) {
      try {
        const outcome = await removeOwnedDockerResource({ ...resource, ownerMarker: runOwnerId });
        if (outcome.status === 'LEFT_UNTOUCHED') {
          cleanupErrors.push(`${resource.kind} ownership unconfirmed (${outcome.reason}); resource left untouched`);
        }
      } catch {
        cleanupErrors.push(`${resource.kind} ownership verification or cleanup failed; resource left untouched where ownership was not confirmed`);
      }
    }
    for (const created of createdCases) {
      const icase = cases.get(created.caseId);
      for (const artifactPath of icase?._interactiveArtifacts?.values() || []) {
        const resolved = path.resolve(artifactPath);
        if (resolved.startsWith(screenshotRoot + path.sep) && !existingFiles.has(path.basename(resolved))) {
          try { fs.rmSync(resolved, { force: true }); } catch { cleanupErrors.push('case artifact cleanup'); }
        }
      }
      for (const name of [`${created.caseId}.png`, `${created.caseId}-initial.png`]) {
        if (!existingFiles.has(name)) {
          try { fs.rmSync(path.join(screenshotRoot, name), { force: true }); } catch { cleanupErrors.push('case screenshot cleanup'); }
        }
      }
    }
    recordTimeline('test-cleanup-finished', { cleanupErrorCount: cleanupErrors.length });
    if (bodyError) console.error(`[trustlayer-interactive-test-timeline] ${JSON.stringify({
      timeline: timeline.slice(-24), browserLifecycle: browserLifecycle.slice(-16)
    })}`);
    if (bodyError && cleanupErrors.length) throw new AggregateError([bodyError, new Error(`Cleanup failures: ${cleanupErrors.join(', ')}`)], 'Integration workflow and cleanup failed.');
    if (bodyError) throw bodyError;
    if (cleanupErrors.length) throw new Error(`Integration cleanup failed: ${cleanupErrors.join(', ')}`);
  }
});
