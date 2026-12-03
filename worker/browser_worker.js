/**
 * Trust Layer — Isolated Browser Worker v2.0
 * Executed only by the disposable Docker worker runtime supervised by LiveJobController.
 * Uses real Playwright Chromium rendering with network interception & screenshot capture.
 * Zero database access, zero application secrets, zero user browser profiles.
 * All outbound network traffic routed through Controlled Egress Proxy.
 */

import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { createHash } from 'node:crypto';
import { URL } from 'node:url';
import { routeInfo } from '../core/investigator/route_shape.js';
import { redactSensitiveUrl } from '../core/investigators/url_redaction.js';
import { redactOperationalText } from '../core/log_redaction.js';
import { classifyWorkerResultStatus, classifyNavigationFailure } from '../core/investigators/worker_result_status.js';
import { verifyChromiumSandbox } from './chromium_sandbox_verifier.js';
import { appendBounded, isBoundedPng, serializeBoundedJson, MAX_RESULT_BYTES, MAX_TEXT_FIELD_CHARS } from './resource_limits.js';
import { validateInteractiveAction, hasSensitiveText, isSafeTextTarget,
  MAX_INTERACTIVE_ACTIONS, MAX_INTERACTIVE_POINTER_MOVES, MAX_INTERACTIVE_SCREENSHOTS, MAX_INTERACTIVE_VIEWPORT_FRAME_BYTES,
  INTERACTION_TIMEOUT_MS, MAX_SESSION_MS } from '../core/interactive_action.js';
import { clickPointerInteractiveTarget, clickSelectedInteractiveTarget,
  InteractiveActionPolicyError, pressFocusedInteractiveKey, typeFocusedInteractiveText } from '../core/interactive_browser_actions.js';
import { RequestRegistry } from './request_registry.js';
import { captureWithContentCheck, screenshotContent } from '../core/investigators/screenshot_content.js';
import { collectDomSemantics } from '../core/intelligence/dom_semantics_snapshot.js';
import { traceElementAtPoint } from './element_trace.js';
import { observePrimaryPage, canaryProbe, choiceProbe, variantObserve, safeInput, liveProbeView } from './investigator_probes.js';
import { INVESTIGATOR_ACTOR, INVESTIGATOR_ACTIONS, validateInvestigatorAction } from '../core/investigator/investigator_actions.js';
// AI Investigator canary hook: inspected inside the worker route policy; never retains request content.
let investigatorRouteHook = null;
import { receiveSessionHandoff, validatePolicyMarker } from './token_handoff.js';

// Phase 1B.3: Receive the per-job policy token via one-time startup handoff from stdin.
// Stored in memory only, wiped on session termination. Never received via CLI argument.
const policyToken = await receiveSessionHandoff(process.stdin);

// Parse command-line flags
function parseArgs() {
  const args = {};
  for (const arg of process.argv.slice(2)) {
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        args[key] = val;
      }
    }
  }
  return args;
}

const args = parseArgs();
const targetUrl = args.url;
const jobId = args.jobId || 'job-' + Date.now();
const proxyUrl = args.proxy;
const proxyUsername = args.proxyUsername;
const proxyPassword = args.proxyPassword;
const outputPath = args.output;
const screenshotPath = args.screenshot;
const initialScreenshotPath = args.initialScreenshot;
const timeoutMs = parseInt(args.timeout || '25000', 10);
const keepAliveMs = Math.min(MAX_SESSION_MS, Math.max(0, parseInt(args.keepAlive || '0', 10)));
const interactive = args.interactive === '1';
const autonomousObservation = args.autonomousObservation === '1' && !interactive;
const maxScrollOperations = Math.min(8, Math.max(0, Number.parseInt(args.maxScrollOperations || '8', 10) || 0));
const maxScrollPixels = Math.min(6400, Math.max(0, Number.parseInt(args.maxScrollPixels || '6400', 10) || 0));
const maxObservationTextChars = Math.min(24000, Math.max(0, Number.parseInt(args.maxObservationTextChars || '24000', 10) || 0));
const handoffGraceMs = Math.min(5000, Math.max(0, parseInt(args.handoffGrace || '0', 10)));
const requestedCaptureDelayMs = Number.parseInt(args.captureDelayMs || '10000', 10);
const captureDelayMs = [0, 5000, 10000].includes(requestedCaptureDelayMs) ? requestedCaptureDelayMs : 10000;
const captureStatusPath = args.captureStatus || (outputPath ? `${outputPath}.capture-status.json` : null);
const maxHops = parseInt(args.maxRedirects || '5', 10);
const maxBytes = Math.min(5 * 1024 * 1024, Math.max(16 * 1024, Number.parseInt(args.maxBytes || '1000000', 10) || 1000000));
// Output bounds are worker policy, with container memory/tmpfs and supervisor
// time limits providing the outer resource boundary.

if (!targetUrl || !outputPath) {
  console.error('Usage: node worker/browser_worker.js --url=<url> --output=<path> [--screenshot=<path>] [--proxy=<proxyUrl>] [--timeout=<ms>]');
  process.exit(1);
}

const startTime = Date.now();
const stageTimings = { browser_launch_ms: 0, navigation_ms: 0, render_readiness_ms: 0, user_countdown_ms: 0, screenshot_capture_ms: 0 };
const networkEvents = [];
const pendingRenderRequests = new Map();
let lastRenderNetworkActivityAt = Date.now();
const blockedRequests = [];
const redirectChain = [];
const warnings = [];
const errors = [];
const limitations = [];
let sandboxVerification = null;
const INTERACTIVE_RESOURCE_TYPES = new Set(['document', 'stylesheet', 'image', 'media', 'font', 'script', 'texttrack',
  'xhr', 'fetch', 'eventsource', 'websocket', 'manifest', 'other']);
const safeTelemetryMethod = value => typeof value === 'string' && /^[A-Z]{1,16}$/.test(value) ? value : 'OTHER';
const safeTelemetryResourceType = value => INTERACTIVE_RESOURCE_TYPES.has(value) ? value : 'other';

// What the page did wrong and what it requested, for the investigator. Nothing here changes what the page does or what
// is allowed. It keeps a count, a bounded list of redacted request facts (never a body, cookie, token or header value
// beyond a few safe ones) and a few shortened error messages.
const pageHealth = { documentStatus: null, documentError: null, failed: [], failedCount: 0, errors: [], errorCount: 0, consoleErrors: 0, popups: 0 };
const resetHealth = () => { Object.assign(pageHealth, { documentStatus: null, documentError: null, failed: [], failedCount: 0, errors: [], errorCount: 0, consoleErrors: 0, popups: 0 }); };
const readHealth = () => ({ ...pageHealth, failed: [...pageHealth.failed], errors: [...pageHealth.errors] });

const MAX_NETWORK_ENTRIES = 150;
const SENSITIVE_PARAM_KEY = /^(e-?mail|mail|user(name)?|login|phone|mobile|tel|token|access_?token|id_?token|auth|session(id)?|sid|sess|jwt|bearer|password|passwd|pwd|pass|otp|code|key|api_?key|card|cc|account|ssn|dob|address|name)$/i;
const network = { documentUrl: null, startedAt: 0, entries: [], byRequest: new Map(), dropped: 0, nextId: 1 };
const resetNetwork = url => { network.documentUrl = url; network.startedAt = Date.now(); network.entries = []; network.byRequest = new Map(); network.dropped = 0; network.nextId = 1; };
const sensitiveKeysOf = rawUrl => { try { return [...new Set([...new URL(rawUrl).searchParams.keys()].filter(k => SENSITIVE_PARAM_KEY.test(k)).map(k => k.toLowerCase()))].slice(0, 6); } catch { return []; } };
// Request facts keep the origin and the privacy-safe route shape of the path; never the query values, which are not needed.
const factsOf = rawUrl => { try { const u = new URL(rawUrl); const r = routeInfo(rawUrl); return { origin: u.origin, route: r.routeShape || null, path: r.observedPath || null }; } catch { return { origin: null, route: null, path: null }; } };
const readNetwork = () => ({ documentUrl: network.documentUrl, entries: network.entries.map(x => ({ ...x })), dropped: network.dropped, total: network.entries.length + network.dropped });

function trackPageHealth(page) {
  const isMainDocument = request => request.isNavigationRequest() && request.frame() === page.mainFrame();
  const noteFailed = (request, detail) => { pageHealth.failedCount++; if (pageHealth.failed.length < 12) pageHealth.failed.push({ type: safeTelemetryResourceType(request.resourceType()), ...detail, path: redactSensitiveUrl(request.url()).slice(0, 160) }); };
  const entryOf = request => network.byRequest.get(request) || null;
  page.on('request', request => {
    if (isMainDocument(request) && !request.url().startsWith('chrome-error:')) { resetHealth(); resetNetwork(redactSensitiveUrl(request.url()).slice(0, 200)); }
    if (request.url().startsWith('data:') || request.url().startsWith('blob:') || request.url().startsWith('chrome-error:')) return;
    if (network.entries.length >= MAX_NETWORK_ENTRIES) { network.dropped++; return; }
    const redirectedFrom = request.redirectedFrom();
    const entry = { id: network.nextId++, method: /^[A-Z]{1,16}$/.test(request.method()) ? request.method() : 'OTHER', type: safeTelemetryResourceType(request.resourceType()), ...factsOf(request.url()),
      main: isMainDocument(request), startedAt: Date.now() - network.startedAt, durationMs: null, status: null, contentType: null, location: null, redirectedFrom: redirectedFrom ? factsOf(redirectedFrom.url()) : null,
      error: null, upstreamError: null, policyBlocked: false, policyReason: null, corsBlocked: false, cancelled: false, initiator: null, sensitiveParams: sensitiveKeysOf(request.url()), settled: false };
    // The full address is kept only to match the browser's own later reports to this entry; it is never exported.
    Object.defineProperty(entry, '_raw', { value: request.url(), enumerable: false });
    network.entries.push(entry); network.byRequest.set(request, entry);
  });
  page.on('response', response => {
    const request = response.request();
    if (isMainDocument(request)) pageHealth.documentStatus = response.status(); else if (response.status() >= 400) noteFailed(request, { status: response.status() });
    const entry = entryOf(request); if (!entry) return;
    const headers = response.headers();
    const marker = validatePolicyMarker(headers['x-trustlayer-egress-policy'], policyToken);
    entry.status = response.status();
    entry.contentType = String(headers['content-type'] || '').split(';')[0].slice(0, 60) || null;
    if (headers.location) { try { entry.location = factsOf(new URL(headers.location, request.url()).href); } catch { /* an unparseable Location is left unrecorded */ } }
    if (marker.valid) { entry.policyBlocked = true; entry.policyReason = marker.reason; }
    else if (marker.isUpstreamFailed) entry.upstreamError = /^(DNS|CONNECTION|TLS|TIMEOUT|OTHER)$/.test(headers['x-trustlayer-upstream-error'] || '') ? headers['x-trustlayer-upstream-error'] : 'OTHER';
  });
  page.on('requestfailed', request => {
    const error = String(request.failure()?.errorText || 'failed').replace(/^net::/, '').slice(0, 60);
    const entry = entryOf(request);
    if (entry) { entry.settled = true; entry.error = error; entry.cancelled = /ERR_ABORTED/.test(error); entry.durationMs = Date.now() - network.startedAt - entry.startedAt; }
    if (/ERR_ABORTED/.test(error)) return;
    if (isMainDocument(request)) pageHealth.documentError = error; else noteFailed(request, { error });
  });
  page.on('requestfinished', request => { const entry = entryOf(request); if (entry) { entry.settled = true; entry.durationMs = Date.now() - network.startedAt - entry.startedAt; } });
  page.on('pageerror', error => { pageHealth.errorCount++; if (pageHealth.errors.length < 3) pageHealth.errors.push(String(error?.message || error).slice(0, 160)); });
  page.on('console', message => {
    if (message.type() !== 'error') return;
    pageHealth.consoleErrors++;
    // The browser's own CORS refusal is reported only as a console message; it is not a server failure.
    const text = String(message.text?.() ?? ''); // the console message's own text, not a response body
    const cors = /Access to (?:fetch|XMLHttpRequest) at '([^']+)'[^]*blocked by CORS policy/i.exec(text);
    if (cors) { const hit = [...network.entries].reverse().find(x => x._raw === cors[1]); if (hit) hit.corsBlocked = true; }
  });
  page.on('popup', () => { pageHealth.popups++; });
  // Where a request came from (the parser, a script and which one), as the browser itself reports it. Best effort.
  page.context().newCDPSession(page).then(async cdp => {
    await cdp.send('Network.enable');
    cdp.on('Network.requestWillBeSent', event => {
      const entry = [...network.entries].reverse().find(x => x._raw === event.request?.url && x.initiator === null);
      if (!entry) return;
      const frames = event.initiator?.stack?.callFrames || [];
      const scriptUrl = event.initiator?.url || frames.find(f => f.url)?.url || null;
      entry.initiator = { type: ['parser', 'script', 'preload', 'other'].includes(event.initiator?.type) ? event.initiator.type : 'other', ...(scriptUrl ? factsOf(scriptUrl) : { origin: null, route: null, path: null }) };
    });
  }).catch(() => {});
}

function emitAutonomousStatus(status, details = {}) {
  if (!autonomousObservation || !['STARTING', 'NAVIGATING', 'OBSERVING', 'ANALYZING'].includes(status)) return;
  process.stdout.write(`TL_EVENT:${JSON.stringify({ type: 'autonomous_status', autonomousStatus: status, timestamp: Date.now(), ...details })}\n`);
}

function writeBoundedJson(filePath, value) {
  fs.writeFileSync(filePath, serializeBoundedJson(value, MAX_RESULT_BYTES), { flag: 'wx' });
}

// Try to load Playwright
let playwright = null;
try {
  playwright = await import('playwright');
} catch (e) {
  errors.push(`Playwright is unavailable; refusing Mode C without rendered browser inspection: ${e.message}`);
}

/**
 * Execute real Playwright browser inspection and screenshot capture
 */
async function runPlaywrightInspection() {
  const chromium = playwright.chromium;
  const launchOptions = {
    headless: true,
    chromiumSandbox: true,
    args: [
      '--disable-background-networking',
      '--disable-sync',
      '--disable-default-apps',
      '--disable-extensions',
      '--mute-audio',
      '--no-first-run'
    ]
  };

  // Interactive sessions also open short-lived comparison contexts under a fixed --pids-limit. The software GL
  // stack alone used 28 threads, so renderer creation could fail ("Target crashed"). Disabling GL and extra
  // raster threads keeps the container limit and the sandbox unchanged; WebGL is unavailable in these sessions.
  if (interactive) launchOptions.args.push('--use-gl=disabled', '--disable-software-rasterizer', '--disable-gpu-compositing', '--num-raster-threads=1');
  if (proxyUrl) {
    launchOptions.proxy = {
      server: proxyUrl,
      ...(proxyUsername && proxyPassword ? { username: proxyUsername, password: proxyPassword } : {})
    };
  }

  const launchStartedAt = Date.now();
  let browser = await chromium.launch(launchOptions);
  emitAutonomousStatus('STARTING');
  stageTimings.browser_launch_ms = Date.now() - launchStartedAt;
  let context = null;
  let page = null;
  let interactiveEventEmitter = null;
  let screenshotCaptured = false;
  let screenshotContentCheck = null;
  let screenshotBytes = 0;
  let finalScreenshotCapturedAt = null;
  let initialScreenshotCaptured = false;

function safeResponseHeaders(headers = {}, responseUrl = undefined) {
  const safeNames = ['content-type', 'content-length', 'server', 'via', 'location', 'date',
    'x-cache', 'x-request-id', 'cf-ray'];
  return Object.fromEntries(safeNames.filter(name => headers[name] !== undefined)
    .map(name => [name, name === 'location'
      ? redactSensitiveUrl(String(headers[name]), responseUrl)
      : String(headers[name]).slice(0, 512)]));
}

function safeRequestHeaders(headers = {}) {
  const safeNames = ['user-agent', 'accept', 'accept-language', 'sec-fetch-site',
    'sec-fetch-mode', 'sec-fetch-dest', 'upgrade-insecure-requests'];
  return Object.fromEntries(safeNames.filter(name => headers[name] !== undefined)
    .map(name => [name, String(headers[name]).slice(0, 512)]));
}

async function extractRedirectChain(finalResponse) {
  if (!finalResponse) return [];
  const reversed = [];
  let request = finalResponse.request();
  while (request && reversed.length < 10) {
    const response = await request.response().catch(() => null);
    const observed = response && networkEvents.findLast(event =>
      event.url === redactSensitiveUrl(request.url()) && event.status === response.status());
    reversed.push({
      url: redactSensitiveUrl(request.url()),
      status: response?.status() ?? null,
      location: response?.headers()?.location
        ? redactSensitiveUrl(response.headers().location, request.url()) : null,
      timingMs: observed?.timingMs ?? null,
      correlationId: jobId,
      final: request === finalResponse.request()
    });
    request = request.redirectedFrom();
  }
  return reversed.reverse();
}


  try {
    context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      ignoreHTTPSErrors: false,
      permissions: [], acceptDownloads: false, serviceWorkers: 'block'
    });

    page = await context.newPage();
    trackPageHealth(page);

    // Observe meaningful page mutations from document start. InnerHTML snapshots
    // are expensive and miss quiet periods between hydration bursts.
    await page.addInitScript(() => {
      window.__trustLayerRenderSignals = { lastMutationAt: Date.now(), mutations: 0, mutationCategories: {} };
      const observe = () => {
        if (!document.documentElement || window.__trustLayerRenderSignals.observer) return;
        const observer = new MutationObserver((records) => {
          if (records.some(record => record.type === 'childList' || record.type === 'characterData' ||
              (record.type === 'attributes' && ['src', 'srcset', 'href', 'class', 'style'].includes(record.attributeName)))) {
            window.__trustLayerRenderSignals.lastMutationAt = Date.now();
            const signals = window.__trustLayerRenderSignals;
            signals.mutations = Math.min(1000000, signals.mutations + records.length);
            const categoryOf = node => {
              const tag = String(node?.nodeType === 1 ? node.tagName : node?.parentElement?.tagName || '').toLowerCase();
              return ['form', 'input', 'button', 'a', 'dialog', 'iframe', 'video', 'audio'].includes(tag)
                ? ({ a: 'link', video: 'media', audio: 'media' }[tag] || tag) : 'other';
            };
            for (const record of records.slice(0, 100)) {
              const categories = new Set([categoryOf(record.target), ...[...(record.addedNodes || []), ...(record.removedNodes || [])]
                .slice(0, 20).map(categoryOf)]);
              for (const category of categories) signals.mutationCategories[category] = Math.min(1000000,
                (signals.mutationCategories[category] || 0) + 1);
            }
          }
        });
        observer.observe(document.documentElement, { subtree: true, childList: true, characterData: true,
          attributes: true, attributeFilter: ['src', 'srcset', 'href', 'class', 'style'] });
        window.__trustLayerRenderSignals.observer = observer;
      };
      observe();
      document.addEventListener('DOMContentLoaded', observe, { once: true });
    });

    // ── Network Request Interception (Observation Mode: Block non-GET/HEAD mutations) ──
    await page.route('**/*', async (route) => {
      const req = route.request();
      const method = req.method();
      const reqUrl = req.url();
      const resourceType = req.resourceType();

      if (investigatorRouteHook) {
        let verdict = null;
        try { verdict = investigatorRouteHook(req); } catch {}
        if (verdict === 'ABORT') { await route.abort('blockedbyclient'); return; }
      }

      // Block state-changing mutation requests
      if (method !== 'GET' && method !== 'HEAD') {
        const blockedItem = {
          time: new Date().toISOString(),
          method,
          url: redactSensitiveUrl(reqUrl),
          resourceType,
          reason: `Disallowed HTTP method ${method} — Observation mode prohibits data transmission / state mutation.`
        };
        appendBounded(blockedRequests, blockedItem);
        await route.abort('blockedbyclient');
        interactiveEventEmitter?.('request_blocked', 'Request blocked by the worker route policy.', reqUrl, {
          telemetry: { category: 'blocked_request', phase: 'blocked', observedAt: Date.now(), method: safeTelemetryMethod(method),
            resourceType: safeTelemetryResourceType(resourceType), url: redactSensitiveUrl(reqUrl), blocked: true,
            blockingSource: 'WORKER_ROUTE_POLICY', blockingReason: 'NON_READ_METHOD' }
        });
        return;
      }

      route.continue();
    });

    // Record response events
    const renderResourceTypes = new Set(['document', 'stylesheet', 'script', 'image', 'font']);
    page.on('request', (req) => {
      if (!renderResourceTypes.has(req.resourceType())) return;
      pendingRenderRequests.set(req, { type: req.resourceType(), url: req.url(), startedAt: Date.now() });
      lastRenderNetworkActivityAt = Date.now();
    });
    const finishRenderRequest = (req) => {
      if (pendingRenderRequests.delete(req)) lastRenderNetworkActivityAt = Date.now();
    };
    page.on('requestfinished', finishRenderRequest);
    page.on('requestfailed', finishRenderRequest);

    page.on('response', (res) => {
      try {
        const req = res.request();
        appendBounded(networkEvents, {
          time: new Date().toISOString(),
          method: req.method(),
          url: redactSensitiveUrl(req.url()),
          status: res.status(),
          type: req.resourceType() || res.headers()['content-type'] || 'resource',
          size: res.headers()['content-length'] ? `${res.headers()['content-length']} B` : 'Unknown',
          timingMs: Date.now() - startTime
        });
      } catch {}
    });

    // Record request failures (including proxy blocks)
    page.on('requestfailed', (req) => {
      const failure = req.failure();
      appendBounded(networkEvents, {
        time: new Date().toISOString(),
        method: req.method(),
        url: redactSensitiveUrl(req.url()),
        status: 'FAILED',
        type: req.resourceType(),
        error: failure?.errorText || 'Request failed'
      });
    });

    // ── Navigate to Target ──
    // Verify Chromium's renderer sandbox against live /proc state on a local
    // fixture before the submitted target URL is ever navigated.
    sandboxVerification = await verifyChromiumSandbox(browser, page);
    if (sandboxVerification.status !== 'VERIFIED') {
      throw new Error(`Required Chromium renderer sandbox verification failed: ${sandboxVerification.failures?.join(', ') || sandboxVerification.status}`);
    }

    let response = null;
    let observedMainDocumentResponse = null;
    page.on('response', (candidate) => {
      try {
        if (candidate.request().isNavigationRequest() && candidate.request().frame() === page.mainFrame()) {
          observedMainDocumentResponse = candidate;
        }
      } catch {}
    });
    emitAutonomousStatus('NAVIGATING');
    const navigationStartedAt = Date.now();
    let navigationError = null;
    try {
      response = await page.goto(targetUrl, {
        // Reserve time for readiness checks and screenshot capture instead of
        // letting slow document navigation consume the full job budget.
        // Capture a useful initial viewport early; later readiness checks can
        // continue while that first screenshot is already being published.
        timeout: Math.min(15000, Math.max(7000, Math.floor(timeoutMs * 0.4))),
        // Commit is sufficient for the first (explicitly partial) viewport.
        // DOMContentLoaded is handled by the separate bounded readiness phase
        // so a slow document does not delay the first screenshot.
        waitUntil: 'commit'
      });
    } catch (navErr) {
      navigationError = navErr;
      errors.push('Browser navigation did not finish; the structured failure category describes the observed outcome.');
    }
    stageTimings.navigation_ms = Date.now() - navigationStartedAt;
    if (!response && observedMainDocumentResponse) response = observedMainDocumentResponse;

    // Publish an explicitly partial first viewport as soon as navigation
    // settles. Waiting for image/font/DOM stability before this point can push
    // otherwise useful evidence past the UI's ten-second first-image target.
    if (initialScreenshotPath) {
      try {
        if (response || observedMainDocumentResponse) await page.waitForTimeout(300);
        fs.mkdirSync(path.dirname(initialScreenshotPath), { recursive: true });
        const initialPng = await page.screenshot({ type: 'png', fullPage: false });
        if (!isBoundedPng(initialPng)) throw new Error('Initial screenshot exceeded PNG dimension or byte limits.');
        // The first viewport is taken as early as possible and may still be blank; it is labelled, not hidden.
        if (screenshotContent(initialPng).blank) warnings.push('The first viewport was blank (captured before the page painted).');
        fs.writeFileSync(initialScreenshotPath, initialPng, { flag: 'wx' });
        initialScreenshotCaptured = true;
        if (!initialScreenshotCaptured) warnings.push('Initial viewport screenshot was outside the accepted artifact size bounds.');
      } catch (initialShotError) {
        warnings.push(`Initial viewport screenshot failed: ${initialShotError.message}`);
      }
    }

    // Bounded render readiness. Background polling/websockets never hold the
    // capture open; the wait is driven by document lifecycle, visible resources,
    // meaningful content, and a short mutation quiet window.
    let renderStatus = 'RENDER_PARTIAL';
    let readinessDiagnostics = {};
    const renderStartedAt = Date.now();
    try {
      const readinessDeadline = Date.now() + Math.min(12000, Math.max(3000, Math.floor(timeoutMs * 0.4)));
      const remaining = () => Math.max(1, readinessDeadline - Date.now());
      const domContentLoaded = await page.waitForFunction(
        () => document.readyState === 'interactive' || document.readyState === 'complete', null,
        { timeout: Math.min(2500, remaining()) }
      ).then(() => true).catch(() => false);
      let state = null;
      let stableAt = 0;
      while (Date.now() < readinessDeadline) {
        state = await page.evaluate(() => {
          const visible = (el) => {
            const rect = el.getBoundingClientRect();
            const style = getComputedStyle(el);
            return rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none';
          };
          const images = [...(document.images || [])].filter(img => {
            const r = img.getBoundingClientRect();
            return r.bottom > 0 && r.top < innerHeight && r.right > 0 && r.left < innerWidth;
          });
          const pendingImages = images.filter(img => !img.complete || (img.currentSrc && img.naturalWidth === 0)).length;
          const visibleText = (document.body?.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 120);
          const hasRenderedContent = Boolean(visibleText || [...document.querySelectorAll('img,svg,canvas,video')].some(visible));
          const pendingStylesheets = [...document.querySelectorAll('link[rel="stylesheet"]')]
            .filter(link => !link.sheet).length;
          const signals = window.__trustLayerRenderSignals || {};
          return { readyState: document.readyState, hasRenderedContent, visibleTextLength: visibleText.length,
            visibleImageCount: images.length, pendingImages, pendingStylesheets,
            lastMutationAt: signals.lastMutationAt || Date.now(), mutationCount: signals.mutations || 0,
            fontStatus: document.fonts?.status || 'unsupported' };
        }).catch(() => null);
        if (!state) break;
        const pendingCriticalRequests = pendingRenderRequests.size;
        const networkQuiet = Date.now() - lastRenderNetworkActivityAt >= 350;
        const resourcesReady = state.pendingImages === 0 && state.pendingStylesheets === 0 &&
          pendingCriticalRequests === 0 && networkQuiet;
        const mutationQuiet = Date.now() - state.lastMutationAt >= 700;
        if (state.hasRenderedContent && resourcesReady && mutationQuiet) { stableAt = Date.now(); break; }
        await page.waitForTimeout(Math.min(200, remaining())).catch(() => {});
      }
      // Decode viewport images after their network loads; decode is separately
      // bounded and never allows a broken image to hold the worker open.
      const imageDecodesReady = await page.evaluate(async () => {
        const images = [...(document.images || [])].filter(img => {
          const r = img.getBoundingClientRect();
          return r.bottom > 0 && r.top < innerHeight && r.right > 0 && r.left < innerWidth &&
            img.complete && img.naturalWidth > 0 && typeof img.decode === 'function';
        });
        return Promise.race([
          Promise.allSettled(images.map(img => img.decode())).then(results => results.every(result => result.status === 'fulfilled')),
          new Promise(resolve => setTimeout(() => resolve(false), 700))
        ]);
      }).catch(() => false);
      // Font loading is useful but non-critical: bound it separately so late
      // third-party fonts cannot starve the screenshot.
      const fontsReady = await page.evaluate(() => !document.fonts?.ready ? true :
        Promise.race([document.fonts.ready.then(() => true), new Promise(resolve => setTimeout(() => resolve(false), 500))])
      ).catch(() => false);
      readinessDiagnostics = { domContentLoaded, readyState: state?.readyState || 'unavailable',
        hasRenderedContent: state?.hasRenderedContent || false, visibleTextLength: state?.visibleTextLength || 0,
        visibleImageCount: state?.visibleImageCount || 0, pendingImages: state?.pendingImages ?? null,
        pendingStylesheets: state?.pendingStylesheets ?? null,
        pendingCriticalRequests: pendingRenderRequests.size,
        networkQuietMs: Date.now() - lastRenderNetworkActivityAt,
        imageDecodesReady, mutationCount: state?.mutationCount || 0,
        stableAt: stableAt || null, fontsReady, waitMs: Date.now() - renderStartedAt,
        timedOut: Date.now() >= readinessDeadline && !stableAt };
      const isAccessDenied = response && [401, 403].includes(response.status());
      renderStatus = isAccessDenied ? 'ACCESS_DENIED'
        : (response?.status() >= 500 ? 'HTTP_SERVER_ERROR'
          : (response?.status() >= 400 ? 'HTTP_ERROR'
            : (domContentLoaded && stableAt && imageDecodesReady ? 'RENDER_COMPLETE'
              : (readinessDiagnostics.timedOut ? 'RENDER_TIMEOUT' : 'RENDER_PARTIAL'))));
    } catch {
      renderStatus = 'RENDER_PARTIAL';
    }
    stageTimings.render_readiness_ms = Date.now() - renderStartedAt;

    // Countdown begins only after the bounded DOM/readiness milestone. A
    // status file is the backend-authoritative clock consumed by the UI.
    const countdownStartedAt = Date.now();
    const countdownEndsAt = countdownStartedAt + captureDelayMs;
    const writeCaptureStatus = (status, extra = {}) => {
      if (!captureStatusPath) return;
      try {
        fs.writeFileSync(captureStatusPath, JSON.stringify({ status, captureDelayMs,
          countdownStartedAt, countdownEndsAt, updatedAt: Date.now(), renderStatus, ...extra }));
      } catch {}
    };
    writeCaptureStatus(captureDelayMs ? 'COUNTDOWN' : 'CAPTURING', { readinessDiagnostics });
    if (captureDelayMs > 0) {
      while (Date.now() < countdownEndsAt) {
        await page.waitForTimeout(Math.min(250, countdownEndsAt - Date.now())).catch(() => {});
        writeCaptureStatus(Date.now() >= countdownEndsAt ? 'CAPTURING' : 'COUNTDOWN', { readinessDiagnostics });
      }
    }
    stageTimings.user_countdown_ms = Date.now() - countdownStartedAt;

    // The user-configured deadline is the screenshot capture point. Capture
    // before DOM extraction, OCR preparation, or any post-render analysis.
    if (screenshotPath) {
      try {
        fs.mkdirSync(path.dirname(screenshotPath), { recursive: true });
        const screenshotStartedAt = Date.now();
        const checked = await captureWithContentCheck(() => page.screenshot({ type: 'png', fullPage: false }), ms => page.waitForTimeout(ms));
        const screenshotBuffer = checked.buffer;
        if (!isBoundedPng(screenshotBuffer)) throw new Error('Screenshot exceeded PNG dimension or byte limits.');
        screenshotContentCheck = checked.content;
        if (checked.content.blank) {
          warnings.push(`The captured viewport is blank after ${checked.content.attempts} attempts.`);
          if (renderStatus === 'RENDER_COMPLETE') renderStatus = 'RENDER_PARTIAL';
        }
        fs.writeFileSync(screenshotPath, screenshotBuffer, { flag: 'wx' });
        screenshotBytes = screenshotBuffer.length;
        screenshotCaptured = true;
        finalScreenshotCapturedAt = Date.now();
        stageTimings.screenshot_capture_ms = Date.now() - screenshotStartedAt;
        writeCaptureStatus(screenshotCaptured ? 'READY' : 'FAILED', { capturedAt: finalScreenshotCapturedAt, screenshotBytes, readinessDiagnostics, content: screenshotContentCheck });
      } catch (shotErr) {
        warnings.push(`Screenshot capture failed: ${shotErr.message}`);
        writeCaptureStatus('FAILED', { error: shotErr.message });
      }
    }

    // Autonomous mode performs bounded, read-only scrolling after the initial
    // viewport capture. It never activates page controls or submits forms.
    let autonomousPageObservation = null;
    const observedInteractiveElements = new Map();
    if (autonomousObservation && response && ![401, 403].includes(response.status())) {
      emitAutonomousStatus('OBSERVING');
      const startedAt = Date.now();
      const snapshots = [];
      let totalTextChars = 0;
      let scrolledPixels = 0;
      let scrollOperations = 0;
      let stopReason = 'SCROLL_LIMIT_REACHED';
      for (let index = 0; index <= maxScrollOperations && totalTextChars < maxObservationTextChars && Date.now() - startedAt < 12000; index++) {
        const observation = await page.evaluate(() => ({
          scrollY: Math.round(window.scrollY), scrollHeight: Math.round((document.scrollingElement || document.documentElement).scrollHeight),
          viewportHeight: Math.max(1, window.innerHeight || 1),
          text: (() => {
            const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT);
            const lines = [];
            let length = 0;
            while (length < 6000 && walker.nextNode()) {
              const node = walker.currentNode;
              const parent = node.parentElement;
              if (!parent || parent.closest('input,textarea,select,script,style,noscript')) continue;
              const style = getComputedStyle(parent);
              if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) continue;
              const rect = parent.getBoundingClientRect();
              if (rect.width <= 0 || rect.height <= 0 || rect.bottom <= 0 || rect.top >= window.innerHeight || rect.right <= 0 || rect.left >= window.innerWidth) continue;
              const value = (node.nodeValue || '').replace(/\s+/g, ' ').trim();
              if (!value) continue;
              const clipped = value.slice(0, Math.max(0, 6000 - length));
              if (clipped) { lines.push(clipped); length += clipped.length; }
            }
            return lines.join(' ').slice(0, 6000);
          })(),
          headings: Array.from(document.querySelectorAll('h1,h2,h3')).filter(node => {
            const rect = node.getBoundingClientRect();
            const style = getComputedStyle(node);
            return rect.width > 0 && rect.height > 0 && rect.bottom > 0 && rect.top < window.innerHeight &&
              rect.right > 0 && rect.left < window.innerWidth && style.display !== 'none' && style.visibility !== 'hidden';
          }).slice(0, 40).map(node => (node.innerText || '').trim().slice(0, 300)).filter(Boolean),
          interactiveElements: (() => {
            const pathOf = element => {
              const parts = [];
              let current = element;
              while (current && current !== document.body && parts.length < 32) {
                const tag = current.tagName.toLowerCase();
                const siblings = current.parentElement ? [...current.parentElement.children].filter(item => item.tagName === current.tagName) : [];
                parts.unshift(`${tag}:nth-of-type(${Math.max(1, siblings.indexOf(current) + 1)})`);
                current = current.parentElement;
              }
              return current === document.body && parts.length ? parts.join('>') : null;
            };
            const isVisible = element => {
              const rect = element.getBoundingClientRect();
              const style = getComputedStyle(element);
              return rect.width > 0 && rect.height > 0 && rect.bottom > 0 && rect.top < window.innerHeight &&
                rect.right > 0 && rect.left < window.innerWidth && style.display !== 'none' &&
                style.visibility !== 'hidden' && Number(style.opacity) !== 0;
            };
            const fieldLabel = input => {
              const linked = input.id ? [...document.querySelectorAll('label[for]')].find(label => label.htmlFor === input.id) : null;
              const parentLabel = input.closest('label');
              return String(input.getAttribute('aria-label') || linked?.innerText || parentLabel?.innerText || input.getAttribute('placeholder') || '')
                .replace(/\\s+/g, ' ').trim().slice(0, 120);
            };
            const records = [];
            document.querySelectorAll('a[href],button,input[type="submit"],input[type="button"],[role="button"]').forEach(element => {
              if (records.length >= 160 || !isVisible(element)) return;
              const isLink = element.tagName === 'A';
              const form = element.form || element.closest('form');
              const tag = element.tagName.toLowerCase();
              const type = String(element.getAttribute('type') || (isLink ? 'link' : (tag === 'button' ? 'submit' : 'button'))).toLowerCase().slice(0, 24);
              const label = String(element.getAttribute('aria-label') || element.getAttribute('title') ||
                (isLink ? element.innerText : (tag === 'input' ? element.value : element.innerText)) || '')
                .replace(/\\s+/g, ' ').trim().slice(0, 180);
              if (!label) return;
              const rect = element.getBoundingClientRect();
              const container = element.closest('form,section,article,nav,main');
              const context = container?.querySelector('h1,h2,h3')?.innerText?.replace(/\\s+/g, ' ').trim().slice(0, 180) || null;
              const associatedForm = form ? {
                method: String(form.method || 'get').toUpperCase().slice(0, 12),
                actionConfigured: form.hasAttribute('action'),
                action: form.hasAttribute('action') ? form.action : null,
                fields: [...form.querySelectorAll('input,select,textarea')].slice(0, 24).map(input => ({
                  type: String(input.getAttribute('type') || (input.tagName === 'TEXTAREA' ? 'textarea' : input.tagName === 'SELECT' ? 'select' : 'text')).toLowerCase().slice(0, 24),
                  label: fieldLabel(input), required: input.required === true, disabled: input.disabled === true
                }))
              } : null;
              const domPath = pathOf(element);
              if (!domPath) return;
              records.push({
                kind: isLink ? 'link' : 'button', tag, type, label,
                destinationUrl: isLink ? element.href : null,
                download: isLink && element.hasAttribute('download'),
                targetBlank: isLink && element.target === '_blank',
                enabled: element.disabled !== true && element.getAttribute('aria-disabled') !== 'true',
                visible: true, context, form: associatedForm, domPath,
                bounds: { width: Math.round(rect.width), height: Math.round(rect.height) }
              });
            });
            return records;
          })(),
          domNodeCount: document.querySelectorAll('*').length
        })).catch(() => null);
        if (!observation) { stopReason = 'PAGE_OBSERVATION_FAILED'; break; }
        for (const item of observation.interactiveElements || []) {
          if (observedInteractiveElements.size >= 120) break;
          if (typeof item?.domPath !== 'string' || !item.domPath || item.domPath.length > 2048) continue;
          const stableKey = `${item.kind}|${item.domPath}`;
          if (observedInteractiveElements.has(stableKey)) continue;
          const elementId = `ACT-${createHash('sha256').update(stableKey).digest('hex').slice(0, 20)}`;
          const safeUrl = value => typeof value === 'string' && value
            ? redactSensitiveUrl(value, page.url() || targetUrl).slice(0, 2048) : null;
          const safeForm = item.form ? {
            method: ['GET', 'POST', 'DIALOG'].includes(item.form.method) ? item.form.method : 'UNKNOWN',
            actionConfigured: item.form.actionConfigured === true,
            action: item.form.actionConfigured === true ? safeUrl(item.form.action) : null,
            fields: (Array.isArray(item.form.fields) ? item.form.fields : []).slice(0, 24).map(field => ({
              type: /^[a-z-]{1,24}$/i.test(field?.type || '') ? field.type.toLowerCase() : 'unknown',
              label: redactOperationalText(String(field?.label || '')).slice(0, 120),
              required: field?.required === true, disabled: field?.disabled === true
            }))
          } : null;
          observedInteractiveElements.set(stableKey, {
            elementId, kind: item.kind, tag: item.tag, type: item.type,
            label: redactOperationalText(item.label).slice(0, 180),
            destinationUrl: safeUrl(item.destinationUrl), targetBlank: item.targetBlank === true,
            ...(autonomousObservation && item.kind === 'link' && typeof item.destinationUrl === 'string'
              ? { inspectionTargetUrl: item.destinationUrl.slice(0, 4096) } : {}),
            download: item.download === true,
            enabled: item.enabled === true, visible: item.visible === true,
            context: item.context ? redactOperationalText(item.context).slice(0, 180) : null,
            form: safeForm, observedAt: Date.now(), source: 'RENDERED_BROWSER_DOM',
            sourcePath: 'pageExtraction.interactiveElements', domPath: item.domPath
          });
        }
        scrolledPixels = Math.min(maxScrollPixels, Math.max(scrolledPixels, observation.scrollY));
        const remaining = Math.max(0, maxObservationTextChars - totalTextChars);
        const text = redactOperationalText(observation.text).slice(0, Math.min(4000, remaining));
        totalTextChars += text.length;
        snapshots.push({ index: index, scrollY: observation.scrollY, viewportHeight: observation.viewportHeight,
          headings: observation.headings.slice(0, 20).map(redactOperationalText), visibleText: text, domNodeCount: observation.domNodeCount,
          domNodeCountChange: snapshots.length ? observation.domNodeCount - snapshots[snapshots.length - 1].domNodeCount : 0,
          observedAt: Date.now() });
        if (observation.scrollY >= observation.scrollHeight - observation.viewportHeight) { stopReason = 'PAGE_BOTTOM_REACHED'; break; }
        if (totalTextChars >= maxObservationTextChars) { stopReason = 'CONTENT_LIMIT_REACHED'; break; }
        if (index >= maxScrollOperations) { stopReason = 'SCROLL_LIMIT_REACHED'; break; }
        const nextY = Math.min(observation.scrollHeight - observation.viewportHeight, maxScrollPixels,
          observation.scrollY + Math.round(observation.viewportHeight * 0.8));
        if (nextY <= observation.scrollY) { stopReason = 'SCROLL_PIXEL_LIMIT_REACHED'; break; }
        const scrolled = await page.evaluate(y => { window.scrollTo({ top: y, behavior: 'instant' }); return Math.round(window.scrollY); }, nextY)
          .catch(() => null);
        if (scrolled === null) { stopReason = 'PAGE_OBSERVATION_FAILED'; break; }
        scrollOperations++;
        scrolledPixels = Math.min(maxScrollPixels, Math.max(scrolledPixels, scrolled));
        await page.waitForTimeout(350).catch(() => {});
      }
      if (Date.now() - startedAt >= 12000) stopReason = 'TIME_LIMIT_REACHED';
      autonomousPageObservation = { status: snapshots.length ? 'COMPLETED' : 'PARTIAL', source: 'RENDERED_BROWSER_DOM',
        startedAt, completedAt: Date.now(), scrollOperations, scrolledPixels, textCharacters: totalTextChars,
        stopReason, snapshots, limitations: ['DOM node-count changes are metadata, not a DOM diff.', 'Visible text is bounded and may omit content.',
          'Scrolling may trigger page-originated lazy-load requests, subject to the existing egress policy.',
          'No links, buttons, forms, downloads, or other controls were activated.'] };
    }
    emitAutonomousStatus('ANALYZING');

    if (observedMainDocumentResponse) response = observedMainDocumentResponse;
    const finalUrl = page.url();
    const httpStatus = response ? response.status() : null;
    const contentType = response?.headers()['content-type'] || 'text/html';
    const responseHeaders = safeResponseHeaders(response?.headers() || {}, response?.url());
    const tlsDetails = response ? await response.securityDetails().catch(() => null) : null;
    const browserPeerAddress = response ? await response.serverAddr().catch(() => null) : null;
    redirectChain.push(...await extractRedirectChain(response));

    // ── Extract Live Rendered DOM ──
    const renderedData = await page.evaluate(({ maxHtmlBytes, maxTextFieldChars }) => {
      const bounded = value => String(value || '').slice(0, maxTextFieldChars);
      const title = bounded(document.title) || null;
      const metaDesc = bounded(document.querySelector('meta[name="description"]')?.getAttribute('content')) || null;

      // Headings
      const headings = [];
      document.querySelectorAll('h1, h2, h3').forEach((h) => {
        if (headings.length >= 100) return;
        const t = (h.textContent || '').trim();
        if (t && t.length > 1 && !headings.includes(t)) headings.push(bounded(t));
      });

      // Buttons / CTAs
      const buttons = [];
      document.querySelectorAll('button, input[type="submit"], input[type="button"], a.btn, a.button').forEach((b) => {
        if (buttons.length >= 200) return;
        const val = b.value || b.textContent || '';
        const t = val.trim();
        if (t && !buttons.includes(t)) buttons.push(bounded(t));
      });

      // Forms
      const forms = [];
      document.querySelectorAll('form').forEach((f) => {
        if (forms.length >= 100) return;
          const action = bounded(f.getAttribute('action'));
        const method = (f.getAttribute('method') || 'GET').toUpperCase();
        const inputs = [];
        let hasPassword = false;
        let hasSensitive = false;

        f.querySelectorAll('input, select, textarea').forEach((inp) => {
          if (inputs.length >= 100) return;
          const type = (inp.getAttribute('type') || 'text').toLowerCase();
          const name = bounded(inp.getAttribute('name') || inp.getAttribute('id'));
          const placeholder = bounded(inp.getAttribute('placeholder'));
          const isHidden = type === 'hidden' || inp.style?.display === 'none';
          const isPassword = type === 'password';
          const isSensitive = isPassword || /otp|cvv|card|ssn|pin|token|secret/i.test(name);
          if (isPassword) hasPassword = true;
          if (isSensitive) hasSensitive = true;

          inputs.push({
            name,
            type,
            placeholder,
            isPassword,
            isSensitive,
            isHidden,
            isUserEditable: !isHidden
          });
        });

        const isExternal = action.startsWith('http') && !action.includes(window.location.hostname);
        forms.push({
          action,
          method,
          destinationHost: action.startsWith('http') ? (new URL(action, window.location.href)).hostname : window.location.hostname,
          fields: inputs.map(i => i.name).filter(Boolean),
          inputs,
          hasPassword,
          hasSensitive,
          isExternal
        });
      });

      // Scripts
      const scripts = [];
      document.querySelectorAll('script').forEach((s) => {
        if (scripts.length >= 200) return;
        const src = s.getAttribute('src');
        if (src) {
          try {
            const parsed = new URL(src, window.location.href);
            scripts.push({
              src: bounded(src),
              domain: parsed.hostname,
              isExternal: parsed.hostname !== window.location.hostname,
              isInline: false
            });
          } catch {
            scripts.push({ src, domain: null, isExternal: false, isInline: false });
          }
        } else {
          scripts.push({ src: null, domain: null, isExternal: false, isInline: true });
        }
      });

      // Links
      const links = [];
      document.querySelectorAll('a[href]').forEach((a) => {
        if (links.length >= 500) return;
        const href = a.getAttribute('href');
        if (href && !href.startsWith('#') && !href.startsWith('javascript:')) {
          try {
            const parsed = new URL(href, window.location.href);
            links.push({
              href: bounded(href),
              isExternal: parsed.hostname !== window.location.hostname
            });
          } catch {}
        }
      });

      const externalDomains = [...new Set(scripts.filter(s => s.domain).map(s => s.domain))];
      const domNodes = document.querySelectorAll('*').length;
      // Estimate size without serializing the entire untrusted DOM into a new
      // large string. Stop text counting at the configured inspection budget.
      const textWalker = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_TEXT);
      let textLength = 0;
      while (textLength < maxHtmlBytes && textWalker.nextNode()) {
        textLength += Math.min(maxHtmlBytes - textLength, textWalker.currentNode.nodeValue?.length || 0);
      }
      const htmlBytes = Math.min(maxHtmlBytes, domNodes * 16 + textLength * 2);
      const visibleTextExcerpt = (document.body?.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 4000);

      return {
        title,
        metaDescription: metaDesc,
        headings,
        buttons,
        forms,
        scripts,
        links,
        externalDomains,
        visibleTextExcerpt,
        domNodes,
        htmlBytes,
        htmlBytesIsEstimate: true,
      };
    }, { maxHtmlBytes: maxBytes, maxTextFieldChars: MAX_TEXT_FIELD_CHARS });
    renderedData.forms = renderedData.forms.map(form => ({
      ...form, action: redactSensitiveUrl(form.action, page.url() || targetUrl)
    }));
    renderedData.scripts = renderedData.scripts.map(script => ({
      ...script, ...(script.src ? { src: redactSensitiveUrl(script.src, page.url() || targetUrl) } : {})
    }));
    renderedData.links = renderedData.links.map(link => ({
      ...link, href: redactSensitiveUrl(link.href, page.url() || targetUrl)
    }));
    if (!renderedData.domNodes) {
      renderStatus = navigationError && /timeout/i.test(navigationError.message) ? 'RENDER_TIMEOUT' : 'RENDER_FAILED';
    } else if (response && [401, 403].includes(response.status())) {
      renderStatus = 'ACCESS_DENIED';
    } else if (navigationError && renderStatus !== 'RENDER_COMPLETE') {
      renderStatus = /timeout/i.test(navigationError.message) ? 'RENDER_TIMEOUT' : 'RENDER_PARTIAL';
    }
    const policyValidation = validatePolicyMarker(response?.headers()['x-trustlayer-egress-policy'], policyToken);
    const failureSummary = classifyNavigationFailure({ httpStatus,
      navigationError: navigationError?.message,
      responseHeaders: response?.headers() || {}, renderedText: renderedData.visibleTextExcerpt,
      domNodes: renderedData.domNodes, renderStatus,
      isEgressPolicyBlocked: policyValidation.valid });
    const responseDocumentRendered = Boolean(response && readinessDiagnostics.hasRenderedContent);
    const targetContentAvailable = responseDocumentRendered && !['HTTP_ACCESS_DENIED', 'BOT_PROTECTION_OR_CHALLENGE', 'PROXY_FAILURE'].includes(failureSummary?.failureCategory) &&
      Number(httpStatus) >= 200 && Number(httpStatus) < 400;

    if (autonomousPageObservation && Array.isArray(autonomousPageObservation.snapshots)) {
      const knownHeadings = new Set(renderedData.headings);
      for (const snapshot of autonomousPageObservation.snapshots) {
        for (const heading of snapshot.headings || []) {
          if (renderedData.headings.length >= 100) break;
          if (!knownHeadings.has(heading)) { knownHeadings.add(heading); renderedData.headings.push(heading); }
        }
      }
    }
    // Structured DOM semantics for page understanding. Structure and author
    // attributes only: the collector never reads field values. URLs are redacted.
    let domSemantics = null;
    try {
      const raw = await page.evaluate(collectDomSemantics, { maxTextChars: Math.min(200, MAX_TEXT_FIELD_CHARS) });
      const base = page.url() || targetUrl;
      const redact = value => (typeof value === 'string' && value ? redactSensitiveUrl(value, base) : value);
      domSemantics = { ...raw, pageUrl: redact(raw.pageUrl),
        forms: raw.forms.map(form => ({ ...form, action: redact(form.action) })),
        links: raw.links.slice(0, 150).map(link => ({ ...link, href: redact(link.href) })),
        frames: raw.frames.map(frame => ({ ...frame, src: redact(frame.src) })) };
    } catch {
      domSemantics = null;
    }
    const pageExtraction = {
      status: 'COMPLETED',
      title: renderedData.title,
      headings: renderedData.headings,
      metaDescription: renderedData.metaDescription,
      buttons: renderedData.buttons,
      domNodes: renderedData.domNodes,
      htmlBytes: renderedData.htmlBytes,
      htmlBytesIsEstimate: renderedData.htmlBytesIsEstimate,
      forms: renderedData.forms,
      domSemantics,
      scripts: renderedData.scripts,
      iframes: [],
      links: renderedData.links,
      interactiveElements: autonomousObservation ? [...observedInteractiveElements.values()] : [],
      externalDomains: renderedData.externalDomains,
      domFingerprint: `DOM-${renderedData.domNodes}N-${renderedData.forms.length}F-${renderedData.scripts.length}S`,
      screenshotAvailable: screenshotCaptured,
      screenshotBytes,
      initialScreenshotAvailable: initialScreenshotCaptured,
      renderStatus,
      screenshotMetadata: screenshotCaptured ? { checkpoint: 'FINAL', capturedAt: finalScreenshotCapturedAt, finalUrl,
        renderStatus, readinessDiagnostics } : null
    };
    if (autonomousPageObservation) pageExtraction.autonomousObservation = autonomousPageObservation;

    const inspectionResult = {
      jobId,
      targetUrl,
      browserDiagnostics: {
        browser: 'Chromium',
        browserVersion: browser.version(),
        playwrightVersion: '1.64.1',
        headless: launchOptions.headless,
        chromiumSandbox: launchOptions.chromiumSandbox,
        chromiumSandboxVerification: sandboxVerification,
        launchArguments: launchOptions.args,
        userAgent: await page.evaluate(() => navigator.userAgent).catch(() => null),
        proxyConfigured: Boolean(proxyUrl),
        navigationWaitUntil: 'commit',
        navigationTimeoutMs: Math.min(15000, Math.max(7000, Math.floor(timeoutMs * 0.4))),
        renderReadinessTimeoutMs: Math.min(12000, Math.max(3000, Math.floor(timeoutMs * 0.4)))
      },
      durationMs: Date.now() - startTime,
      warnings,
      errors,
      limitations,
      status: classifyWorkerResultStatus(httpStatus, renderedData.domNodes, renderStatus),
      failureCategory: failureSummary?.failureCategory || null,
      failureSummary: failureSummary ? { ...failureSummary, httpStatus: Number.isInteger(httpStatus) ? httpStatus : null,
        responseDocumentRendered, targetContentAvailable,
        partialObservationsCollected: renderedData.domNodes > 0 && renderStatus !== 'RENDER_COMPLETE' } : null,
      finalUrl,
      httpStatus,
      responseHeaders,
      responseDiagnostics: {
        statusCode: httpStatus,
        statusText: response?.statusText() || null,
        finalResponseUrl: response?.url() || finalUrl,
        origin: policyValidation.valid ? 'EGRESS_PROXY_POLICY' : (response ? 'TARGET_TLS_TUNNEL' : 'NO_HTTP_RESPONSE'),
        tls: tlsDetails,
        browserPeerAddress,
        browserPeerRole: proxyUrl ? 'CONFIGURED_EGRESS_PROXY_SOCKET' : 'DIRECT_SOCKET_NOT_PERMITTED_BY_MODE_C_POLICY'
      },
      requestHeaders: safeRequestHeaders(response?.request().headers() || {}),
      correlationId: jobId,
      contentType,
      redirectChain,
      pageExtraction,
      networkEvents,
      blockedRequests,
      screenshotCaptured,
      screenshotBytes,
      modeCTimings: { ...stageTimings },
      renderStatus,
      readinessDiagnostics,
      screenshotCapture: { content: screenshotContentCheck, status: screenshotCaptured ? 'READY' : 'FAILED', captureDelayMs,
        countdownStartedAt, countdownEndsAt, capturedAt: finalScreenshotCapturedAt, screenshotBytes },
      isolationReport: {
        sandboxType: 'PLAYWRIGHT_WORKER_IN_CONTAINER',
        playwrightAvailable: true,
        chromiumSandboxEnabled: sandboxVerification?.status === 'VERIFIED',
        chromiumSandboxVerification: sandboxVerification,
        credentialsIsolated: true,
        cookiesIsolated: true,
        downloadsBlocked: true,
        storageEphemeral: true,
        proxyEnforced: !!proxyUrl,
        networkIsolated: null,
        runtimeMode: 'WORKER_RUNTIME_PENDING_SUPERVISOR_VALIDATION',
        workerPid: process.pid,
        screenshotCaptured
      }
    };

    // Publish real page data as soon as capture and extraction finish. The
    // supervisor can complete the case while this isolated browser remains
    // available for the requested short live session.
    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    writeBoundedJson(`${outputPath}.ready`, inspectionResult);
    if (interactive && keepAliveMs > 0) await runInteractiveSession(page, context, Math.min(keepAliveMs, MAX_SESSION_MS), emitter => {
      interactiveEventEmitter = emitter;
      return () => { if (interactiveEventEmitter === emitter) interactiveEventEmitter = null; };
    });
    else if (keepAliveMs > 0) await page.waitForTimeout(keepAliveMs).catch(() => {});
    if (context) { await context.close().catch(() => {}); context = null; }
    if (browser) { await browser.close().catch(() => {}); browser = null; }
    return inspectionResult;

  } finally {
    if (context) await context.close().catch(() => {});
    if (browser) await browser.close().catch(() => {});
  }
}

async function runInteractiveSession(page, context, durationMs, registerEventEmitter = null) {
  let endsAt = null;
  let started = false;
  let sessionTimer = null;
  page.setDefaultTimeout(INTERACTION_TIMEOUT_MS);
  page.setDefaultNavigationTimeout(INTERACTION_TIMEOUT_MS);
  let count = 0;
  let pointerMoveCount = 0;
  let screenshotCount = 0;
  let sequence = 0;
  let activeActionCorrelationId = null;
  // Phase 1B.2: Request lifecycle registry � scoped to this interactive session.
  const onLifecycleEvent = (event) => {
    if (event.type === 'telemetry_gap') {
      process.stderr.write(`[WARN] RequestRegistry capacity gap: ${JSON.stringify(event)}\n`);
    }
  };
  const requestRegistry = new RequestRegistry({ policyToken, onLifecycleEvent });
  const emit = (type, observation, url = page.url(), details = {}) => {
    if (sequence >= 512) return;
    const safeUrl = (() => { const redacted = redactSensitiveUrl(url); return redacted.startsWith('http') ? redacted.slice(0, 2048) : undefined; })();
    const reason = ['SESSION_LIMIT_REACHED', 'INPUT_CLOSED'].includes(details.reason) ? details.reason : undefined;
    const timestamp = Date.now();
    const telemetry = details.telemetry && typeof details.telemetry === 'object' ? { ...details.telemetry,
      observedAt: Number.isFinite(details.telemetry.observedAt) ? details.telemetry.observedAt : timestamp,
      ...((details.actionCorrelationId || activeActionCorrelationId) && /^[A-Za-z0-9_-]{1,80}$/.test(details.actionCorrelationId || activeActionCorrelationId)
        ? { actionCorrelationId: details.actionCorrelationId || activeActionCorrelationId } : {}) } : null;
    process.stdout.write(`TL_EVENT:${JSON.stringify({ type, observation: String(observation).slice(0, 512), url: safeUrl,
      ...(reason ? { reason } : {}), ...(telemetry ? { telemetry } : {}), sequence: ++sequence, timestamp })}\n`);
  };
  const unregisterEmitter = registerEventEmitter?.(emit);
  const commands = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  let resolveStarted;
  let resolveClosed;
  const startedPromise = new Promise(resolve => { resolveStarted = resolve; });
  const closedPromise = new Promise(resolve => { resolveClosed = resolve; });
  let endReason = 'INPUT_CLOSED';
  commands.once('close', () => {
    clearTimeout(sessionTimer);
    resolveStarted(false);
    resolveClosed();
  });
  page.on('framenavigated', frame => {
    if (frame === page.mainFrame()) emit('navigation_committed', 'Main frame URL change observed.', frame.url(), {
      actionCorrelationId: activeActionCorrelationId,
      telemetry: { category: 'navigation', phase: 'url_changed', outcome: 'UNKNOWN' }
    });
  });
  emit('navigation_completed', 'Initial browser page is ready for interaction.', page.url(), { telemetry: {
    category: 'navigation', phase: 'completed', outcome: 'COMPLETED'
  } });
  page.on('request', request => {
    const url = request.url();
    requestRegistry.registerRequest(request);
    emit('request_started', 'Browser request observed.', url, { actionCorrelationId: activeActionCorrelationId, telemetry: { category: 'network', phase: 'request',
      method: safeTelemetryMethod(request.method()), resourceType: safeTelemetryResourceType(request.resourceType()), outcome: 'PENDING', url: redactSensitiveUrl(url) } });
    if (request.redirectedFrom() && request.resourceType() === 'document') emit('redirect', 'Playwright reported a document redirect.', url, { actionCorrelationId: activeActionCorrelationId, telemetry: {
      category: 'navigation', phase: 'redirect', outcome: 'UNKNOWN', url: redactSensitiveUrl(url) } });
  });
  page.on('requestfailed', request => {
    requestRegistry.settle(request, 'requestfailed', request.failure()?.errorText || null);
    emit('request_failed', 'Browser request failed; blocking was not established.', request.url(), { actionCorrelationId: activeActionCorrelationId,
      telemetry: { category: 'network', phase: 'failed', method: safeTelemetryMethod(request.method()), resourceType: safeTelemetryResourceType(request.resourceType()),
        outcome: 'FAILED', url: redactSensitiveUrl(request.url()) }
    });
  });
  page.on('response', response => {
    requestRegistry.recordResponse(response.request(), response);
    emit('response_received', 'Browser response observed.', response.url(), { actionCorrelationId: activeActionCorrelationId, telemetry: {
      category: 'network', phase: 'response', method: safeTelemetryMethod(response.request().method()),
      resourceType: safeTelemetryResourceType(response.request().resourceType()), responseStatus: response.status(), outcome: 'UNKNOWN',
      url: redactSensitiveUrl(response.url()) }
    });
  });
  page.on('requestfinished', async request => {
    const response = await request.response().catch(() => null);
    requestRegistry.settle(request, 'requestfinished', null);
    emit('request_completed', 'Browser request completion observed.', request.url(), { actionCorrelationId: activeActionCorrelationId, telemetry: {
      category: 'network', phase: 'completed', method: safeTelemetryMethod(request.method()),
      resourceType: safeTelemetryResourceType(request.resourceType()),
      ...(response ? { responseStatus: response.status() } : {}), outcome: 'COMPLETED', url: redactSensitiveUrl(request.url()) }
    });
  });
  page.on('popup', popup => { emit('popup_blocked', 'A new page was closed by session policy.', popup.url()); popup.close().catch(() => {}); });
  const onLine = async line => {
    let message;
    try { message = JSON.parse(line); } catch { return; }
    if (message?.command === 'START_INTERACTIVE') {
      if (!started) {
        started = true;
        endsAt = Date.now() + durationMs;
        sessionTimer = setTimeout(() => {
          endReason = 'SESSION_LIMIT_REACHED';
          commands.close();
        }, durationMs);
        emit('interactive_session_started', 'Supervisor opened the bounded interaction window.');
        resolveStarted(true);
      }
      return;
    }
    const { requestId, action } = message || {};
    if (typeof requestId !== 'string' || requestId.length > 80) return;
    const actionCorrelationId = typeof message.actionCorrelationId === 'string' && /^[A-Za-z0-9_-]{1,80}$/.test(message.actionCorrelationId)
      ? message.actionCorrelationId : undefined;
    const viewportCapture = message?.command === 'CAPTURE_VIEWPORT';
    if (viewportCapture) {
      if (!started || Date.now() >= endsAt) {
        process.stdout.write(`TL_RESPONSE:${JSON.stringify({ requestId, ok: false, error: 'Interactive browser session is unavailable.' })}\n`);
        return;
      }
      try {
        // While a comparison probe runs in its own fresh context, show THAT context and say so.
        let probeView = liveProbeView();
        const shoot = target => target.screenshot({ type: 'jpeg', quality: 45, fullPage: false, timeout: INTERACTION_TIMEOUT_MS });
        // A comparison page can close or navigate mid-capture; show the primary page (labelled as primary) instead
        // of reporting the whole worker as disconnected.
        let bytes = probeView ? await shoot(probeView.page).catch(() => null) : null;
        if (!bytes) { probeView = null; bytes = await shoot(page); }
        if (!Buffer.isBuffer(bytes) || bytes.length < 256 || bytes.length > MAX_INTERACTIVE_VIEWPORT_FRAME_BYTES) throw new Error('viewport frame exceeded limit');
        process.stdout.write(`TL_RESPONSE:${JSON.stringify({ requestId, ok: true, viewportBase64: bytes.toString('base64'), ...(probeView ? { frameContext: probeView.label.slice(0, 120) } : {}) })}\n`);
      } catch {
        process.stdout.write(`TL_RESPONSE:${JSON.stringify({ requestId, ok: false, error: 'Viewport frame unavailable.' })}\n`);
      }
      return;
    }
    if (!started) {
      process.stdout.write(`TL_RESPONSE:${JSON.stringify({ requestId, ok: false, error: 'Interactive session has not started.' })}\n`);
      return;
    }
    // AI Investigator actions are accepted only when the supervisor tags them with the investigator actor.
    const investigatorAction = message.actor === INVESTIGATOR_ACTOR && INVESTIGATOR_ACTIONS.includes(action?.type);
    const validation = investigatorAction ? validateInvestigatorAction(action) : validateInteractiveAction(action);
    const pointerMove = action?.type === 'pointer_move';
    if (!validation.valid || (!pointerMove && count >= MAX_INTERACTIVE_ACTIONS) ||
        (pointerMove && pointerMoveCount >= MAX_INTERACTIVE_POINTER_MOVES) || (action?.type === 'screenshot' && screenshotCount >= MAX_INTERACTIVE_SCREENSHOTS) || Date.now() >= endsAt) {
      const errorCode = !validation.valid ? 'INVALID_ACTION'
        : (Date.now() >= endsAt ? 'SESSION_LIMIT_REACHED'
          : (pointerMove && pointerMoveCount >= MAX_INTERACTIVE_POINTER_MOVES ? 'POINTER_LIMIT_REACHED'
            : (action?.type === 'screenshot' && screenshotCount >= MAX_INTERACTIVE_SCREENSHOTS ? 'SCREENSHOT_LIMIT_REACHED' : 'ACTION_LIMIT_REACHED')));
      process.stdout.write(`TL_RESPONSE:${JSON.stringify({ requestId, ok: false, errorCode, error: 'Action rejected by session policy.' })}\n`); return;
    }
    const navigationAction = ['navigate', 'back', 'forward', 'reload'].includes(action.type);
    activeActionCorrelationId = actionCorrelationId || null;
    const initialUrl = page.url();
    const mutationBefore = await page.evaluate(() => window.__trustLayerRenderSignals ? {
      count: window.__trustLayerRenderSignals.mutations || 0,
      categories: window.__trustLayerRenderSignals.mutationCategories || {}
    } : null).catch(() => null);
    if (!pointerMove) emit('action_started', 'Investigator action dispatched to the isolated browser.', page.url(), {
      actionCorrelationId, telemetry: { category: 'action', phase: 'started', actionType: action.type }
    });
    if (navigationAction) emit('navigation_started', 'Investigator navigation action started.', page.url(), {
      actionCorrelationId, telemetry: { category: 'navigation', phase: 'started', outcome: 'PENDING' }
    });
    let response = { requestId, ok: true, action: action.type, url: redactSensitiveUrl(page.url()) };
    let pointerLinkClick = false;
    let pageContextMayChange = false;
    let navigationResponse = null;
    try {
      // Shorter than the supervisor's wait, so a slow action is reported instead of costing the session.
      const timeout = { timeout: Math.max(1000, INTERACTION_TIMEOUT_MS - 1500) };
      if (action.type === 'navigate') navigationResponse = await page.goto(action.url, { ...timeout, waitUntil: 'domcontentloaded' });
      else if (action.type === 'back') navigationResponse = await page.goBack({ ...timeout, waitUntil: 'domcontentloaded' });
      else if (action.type === 'forward') navigationResponse = await page.goForward({ ...timeout, waitUntil: 'domcontentloaded' });
      else if (action.type === 'reload') navigationResponse = await page.reload({ ...timeout, waitUntil: 'domcontentloaded' });
      else if (action.type === 'scroll') await page.evaluate(({ direction, pixels }) => window.scrollBy(0, (direction === 'up' ? -1 : 1) * pixels), action);
      else if (action.type === 'trace_element') {
        // Explicit element investigation: describe, decide (policy), activate at most once,
        // observe a bounded window. Never types or reads field values.
        const viewport = page.viewportSize();
        const tx = Math.min(viewport.width - 1, Math.round(action.x * (viewport.width - 1) / 10000));
        const ty = Math.min(viewport.height - 1, Math.round(action.y * (viewport.height - 1) / 10000));
        response.elementTrace = await traceElementAtPoint(page, { x: tx, y: ty }, { settleMs: 2500,
          redact: value => redactSensitiveUrl(value),
          isPolicyBlockedResponse: res => validatePolicyMarker(res.headers()['x-trustlayer-egress-policy'], policyToken).valid });
        pageContextMayChange = true;
      }
      else if (investigatorAction) {
        const env = { redact: value => redactSensitiveUrl(value), setRouteHook: fn => { investigatorRouteHook = fn; }, health: readHealth, network: readNetwork,
          isPolicyBlocked: res => validatePolicyMarker(res.headers()['x-trustlayer-egress-policy'], policyToken).valid };
        if (action.type === 'observe') response.investigator = await observePrimaryPage(page, action, env);
        else if (action.type === 'canary_probe') response.investigator = await canaryProbe(page, action, env);
        else if (action.type === 'choice_probe') response.investigator = await choiceProbe(context.browser(), action, env);
        else if (action.type === 'variant_observe') response.investigator = await variantObserve(context.browser(), action, env);
        else if (action.type === 'safe_input') response.investigator = await safeInput(page, action);
        pageContextMayChange = true;
      }
      else if (['pointer_move', 'pointer_click', 'pointer_scroll'].includes(action.type)) {
        const viewport = page.viewportSize();
        const x = Math.min(viewport.width - 1, Math.round(action.x * (viewport.width - 1) / 10000));
        const y = Math.min(viewport.height - 1, Math.round(action.y * (viewport.height - 1) / 10000));
        if (action.type === 'pointer_move') {
          await page.mouse.move(x, y);
          // Read only the live DOM node under the user's pointer. This is a bounded
          // metadata read; it never invokes page handlers or activates the control.
          const raw = await page.evaluate(({ x, y }) => {
            let node = document.elementFromPoint(x, y);
            const actionable = el => el?.closest?.('a[href],button,input[type="button"],input[type="submit"],[role="button"]');
            node = actionable(node);
            if (!node || !node.isConnected) return null;
            const tag = node.tagName.toLowerCase();
            const link = tag === 'a';
            const form = node.form || node.closest('form');
            const rect = node.getBoundingClientRect();
            const clean = value => String(value || '').replace(/\\s+/g, ' ').trim().slice(0, 160);
            const fields = form ? [...form.querySelectorAll('input,select,textarea')].slice(0, 20).map(field => ({
              type: String(field.type || (field.tagName === 'TEXTAREA' ? 'textarea' : field.tagName === 'SELECT' ? 'select' : 'text')).toLowerCase().slice(0, 24),
              required: field.required === true, disabled: field.disabled === true
            })) : [];
            const parts = []; let current = node;
            while (current && current !== document.body && parts.length < 20) {
              const siblings = current.parentElement ? [...current.parentElement.children].filter(item => item.tagName === current.tagName) : [];
              parts.unshift(`${current.tagName.toLowerCase()}:${Math.max(1, siblings.indexOf(current) + 1)}`); current = current.parentElement;
            }
            const context = node.closest('form,section,article,nav,main')?.querySelector('h1,h2,h3')?.innerText || '';
            const labelledBy = String(node.getAttribute('aria-labelledby') || '').split(/\s+/).filter(Boolean)
              .map(id => document.getElementById(id)?.innerText || '').join(' ');
            return { kind: link ? 'link' : 'button', tag, label: clean(tag === 'input' ? node.value : node.innerText),
              accessibleName: clean(node.getAttribute('aria-label') || labelledBy || (tag === 'input' ? node.value : node.innerText) || node.getAttribute('title')),
              type: String(node.getAttribute('type') || (link ? 'link' : 'button')).toLowerCase().slice(0, 24), enabled: node.disabled !== true && node.getAttribute('aria-disabled') !== 'true',
              href: link ? node.href : null, targetBlank: link && node.target === '_blank', method: form ? String(form.method || 'get').toUpperCase() : null,
              action: form?.hasAttribute('action') ? form.action : null, fields, context: clean(context), path: parts.join('>'),
              pageUrl: location.href, visible: rect.width > 0 && rect.height > 0 && getComputedStyle(node).visibility !== 'hidden' };
          }, { x, y }).catch(() => null);
          if (raw?.visible && raw.label && !hasSensitiveText(raw.label)) {
            const safeUrl = value => { if (!value) return null; const redacted = redactSensitiveUrl(value, page.url()); return /^https?:\/\//i.test(redacted) ? redacted.slice(0, 2048) : null; };
            const identity = `${raw.kind}|${raw.path}|${raw.label}`;
            response.hover = { elementId: `LIVE-${createHash('sha256').update(identity).digest('hex').slice(0, 20)}`,
              kind: raw.kind, tag: raw.tag, label: raw.label.slice(0, 160), accessibleName: raw.accessibleName.slice(0, 160), type: raw.type, enabled: raw.enabled,
              destinationUrl: raw.kind === 'link' ? safeUrl(raw.href) : null, destinationOrigin: raw.kind === 'link' && safeUrl(raw.href) ? new URL(safeUrl(raw.href)).origin : null,
              targetBlank: raw.targetBlank, context: raw.context || null, pageOrigin: (() => { try { return new URL(page.url()).origin; } catch { return null; } })(),
              form: raw.kind === 'button' && raw.method ? { method: raw.method.slice(0, 12), actionConfigured: Boolean(raw.action), action: safeUrl(raw.action),
                destinationOrigin: raw.action && safeUrl(raw.action) ? new URL(safeUrl(raw.action)).origin : null, fields: raw.fields } : null,
              transient: true, observedAt: Date.now() };
          } else response.hover = null;
        }
        else if (action.type === 'pointer_scroll') {
          await page.mouse.move(x, y);
          await page.mouse.wheel(0, (action.direction === 'up' ? -1 : 1) * action.pixels);
        } else {
          const clicked = await clickPointerInteractiveTarget(page, x, y);
          response.targetKind = clicked.targetKind;
          if (clicked.navigationChanged) response.navigationChanged = true;
          pointerLinkClick = clicked.targetKind === 'link';
        }
      }
      else if (action.type === 'type_focused') {
        await typeFocusedInteractiveText(page, action.text);
        response.typed = true;
        response.targetKind = 'text';
      }
      else if (action.type === 'key') {
        const result = await pressFocusedInteractiveKey(page, action.key);
        response.targetKind = result.targetKind;
        if (result.navigationChanged) response.navigationChanged = true;
        pageContextMayChange = result.contextMayChange === true;
      }
      else if (action.type === 'click') {
        const clicked = await clickSelectedInteractiveTarget(page, action.selector, timeout);
        response.targetKind = clicked.targetKind;
      } else if (action.type === 'type') {
        const locator = page.locator(action.selector).first();
        if (!await page.locator(action.selector).count()) throw new InteractiveActionPolicyError('TARGET_UNAVAILABLE');
        const target = await locator.evaluate(el => ({ visible: el.isConnected && el.getClientRects().length > 0,
          tagName: el.tagName, type: el.getAttribute('type') || '', name: el.getAttribute('name') || '', id: el.id || '',
          autocomplete: el.getAttribute('autocomplete') || '', ariaLabel: el.getAttribute('aria-label') || '',
          withinForm: Boolean(el.closest('form')), formMethod: el.closest('form')?.method || '',
          disabled: Boolean(el.disabled), readOnly: Boolean(el.readOnly) }));
        if (!target.visible || !isSafeTextTarget(target) || hasSensitiveText(action.text)) throw new Error('The selected element or text is not allowed.');
        await locator.fill(action.text, timeout);
        response.typed = true;
      } else if (action.type === 'screenshot') {
        const shot = await page.screenshot({ type: 'png', fullPage: false, timeout: INTERACTION_TIMEOUT_MS });
        if (!isBoundedPng(shot)) throw new Error('Screenshot exceeded artifact limits.');
        response.screenshotBase64 = shot.toString('base64');
        screenshotCount++;
      }
      response.url = redactSensitiveUrl(page.url());
      const observedNavigation = Boolean(navigationResponse) || response.url !== redactSensitiveUrl(initialUrl);
      if (observedNavigation) {
        emit('navigation_completed', 'Browser reported navigation completion for the action.', page.url(), {
          actionCorrelationId, telemetry: { category: 'navigation', phase: 'completed', outcome: 'COMPLETED',
            ...(navigationResponse?.status() ? { responseStatus: navigationResponse.status() } : {}) }
        });
      }
      if (pointerMove) {
        if (pointerMoveCount % 20 === 0) emit('pointer_position_sampled', 'Coalesced pointer position updated.');
      } else {
        const pageState = pointerLinkClick || pageContextMayChange ? null : await page.evaluate(() => {
          const signals = window.__trustLayerRenderSignals;
          return signals ? { count: signals.mutations || 0, categories: signals.mutationCategories || {},
            titleLength: document.title.length, visibleTextLength: document.body?.innerText?.length || 0,
            formCount: document.forms.length, inputTypes: [...document.querySelectorAll('input')].slice(0, 32).map(input => input.type || 'text') } : null;
        }).catch(() => null);
        if (pageState) {
          const reset = pageState.count < (mutationBefore?.count || 0);
          const mutationCount = Math.min(1000, reset ? pageState.count : pageState.count - (mutationBefore?.count || 0));
          const categories = ['form', 'input', 'button', 'link', 'dialog', 'iframe', 'media', 'other']
            .filter(category => (pageState.categories?.[category] || 0) > (reset ? 0 : (mutationBefore?.categories?.[category] || 0))).slice(0, 8);
          if (mutationCount > 0) emit('dom_change', `Page state metadata: ${JSON.stringify({ titleLength: pageState.titleLength,
            visibleTextLength: pageState.visibleTextLength, formCount: pageState.formCount, inputTypes: pageState.inputTypes }).slice(0, 400)}.`, page.url(), {
            telemetry: { category: 'dom_change', phase: 'mutation', mutationCount, elementCategories: categories }
          });
        }
        emit('action_completed', `Investigator ${action.type} action completed.`, page.url(), {
          actionCorrelationId, telemetry: { category: 'action', phase: 'completed', actionType: action.type }
        });
        // Phase 1B.2: DIRECTLY_OBSERVED attribution for unmediated browser API calls only.
        // All other requests (clicks, forms, timers) remain UNATTRIBUTED.
        if (navigationAction && navigationResponse && actionCorrelationId) {
          try {
            const navReq = typeof navigationResponse.request === 'function' ? navigationResponse.request() : null;
            if (navReq) {
              const attribution = requestRegistry.createDirectAttribution(actionCorrelationId, navReq, navigationResponse);
              if (attribution) {
                process.stdout.write('TL_EVENT:' + JSON.stringify({ type: 'direct_attribution', attribution, timestamp: Date.now() }) + '\n');
              }
            }
          } catch {}
        }
      }
    } catch (error) {
      const errorCode = error instanceof InteractiveActionPolicyError ? error.code
        : (error?.name === 'TimeoutError' ? 'ACTION_TIMEOUT' : 'BROWSER_ACTION_FAILED');
      const safeError = errorCode === 'TARGET_UNAVAILABLE' ? 'The selected control is no longer available.'
        : errorCode === 'TARGET_NOT_PERMITTED' || errorCode === 'KEY_NOT_PERMITTED' ? 'The selected control or key is not permitted.'
          : errorCode === 'ACTION_TIMEOUT' ? 'The browser action timed out.' : 'The browser could not complete this action.';
      response = { requestId, ok: false, errorCode, error: safeError };
      if (navigationAction) emit('navigation_failed', 'Browser reported navigation action failure.', page.url(), {
        actionCorrelationId, telemetry: { category: 'navigation', phase: 'failed', outcome: 'FAILED' }
      });
      if (!pointerMove) emit('action_failed', `Investigator ${action.type} action failed.`, page.url(), {
        actionCorrelationId, telemetry: { category: 'action', phase: 'failed', actionType: action.type }
      });
    }
    if (response.ok) {
      if (pointerMove) pointerMoveCount++;
      else count++;
    }
    activeActionCorrelationId = null;
    process.stdout.write(`TL_RESPONSE:${JSON.stringify(response)}\n`);
  };
  let commandChain = Promise.resolve();
  // Viewport frames are read-only captures: one may run beside the serialized action chain so the live view
  // keeps updating while long investigator actions execute. At most one frame capture is in flight.
  let viewportCaptureInFlight = false;
  commands.on('line', line => {
    if (!viewportCaptureInFlight && line.includes('"CAPTURE_VIEWPORT"')) {
      viewportCaptureInFlight = true;
      Promise.resolve().then(() => onLine(line)).catch(() => {}).finally(() => { viewportCaptureInFlight = false; });
      return;
    }
    commandChain = commandChain.then(() => onLine(line)).catch(() => {});
  });
  const startAcknowledged = await startedPromise;
  if (startAcknowledged) await closedPromise;
  // Phase 1B.2: Close the registry before final session event; settle remaining requests.
  requestRegistry.terminateAll('TERMINATED_WITH_SESSION');
  if (requestRegistry.hasTelemetryGap()) {
    emit('request_failed', 'Telemetry capacity gap: some requests were not fully indexed.', page.url(), {
      telemetry: { category: 'network', phase: 'failed', outcome: 'FAILED',
        url: redactSensitiveUrl(page.url()) }
    });
  }
  emit('interactive_session_ended', 'Interactive worker session ended.', page.url(), { reason: endReason });
  unregisterEmitter?.();
}

// ── Main Entrypoint ──
(async () => {
  try {
    if (!playwright) throw new Error('Playwright is required for Mode C; HTTP-only fallback is disabled.');
    const result = await runPlaywrightInspection();

    result.jobId = jobId;
    result.targetUrl = targetUrl;
    result.durationMs = Date.now() - startTime;
    result.warnings = warnings;
    result.errors = errors;
    result.limitations = limitations;

    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    writeBoundedJson(outputPath, result);
    if (handoffGraceMs > 0) await new Promise(resolve => setTimeout(resolve, handoffGraceMs));
    process.exit(0);
  } catch (fatal) {
    const safeFailureType = /^[A-Za-z][A-Za-z0-9]*$/.test(String(fatal?.name || '')) ? fatal.name : 'Error';
    const safeFailureCode = /^[A-Z0-9_]+$/.test(String(fatal?.code || '')) ? `:${fatal.code}` : '';
    const safeFailureDetail = String(fatal?.message || '').split('\n')[0]
      .replaceAll(targetUrl, '[TARGET]')
      .replace(/https?:\/\/[^\s"'<>]+/ig, '[URL]')
      .replace(/(token|secret|password|cookie|authorization)\s*[=:]\s*[^\s&]+/ig, '$1=[REDACTED]')
      .replace(/[A-Za-z0-9_-]{32,}/g, '[REDACTED]').slice(0, 180);
    console.error(`TRUSTLAYER_WORKER_FAILURE=${safeFailureType}${safeFailureCode}:${safeFailureDetail}`);
    const fatalSummary = classifyNavigationFailure({ navigationError: fatal?.message, renderStatus: 'RENDER_FAILED' });
    const errorResult = {
      jobId,
      targetUrl,
      status: 'FAILED',
      error: fatalSummary?.explanation || 'The isolated browser could not complete the inspection.',
      failureCategory: fatalSummary?.failureCategory || 'RENDERING_FAILURE',
      failureSummary: { ...(fatalSummary || { failureCategory: 'RENDERING_FAILURE',
        explanation: 'The isolated browser could not complete the inspection.', outsideTrustLayerControl: false }),
        httpStatus: null, responseDocumentRendered: false, targetContentAvailable: false,
        partialObservationsCollected: false },
      durationMs: Date.now() - startTime,
      isolationReport: {
        sandboxType: 'WORKER_RUNTIME_UNVERIFIED',
        workerPid: process.pid,
        chromiumSandboxEnabled: false,
        chromiumSandboxVerification: sandboxVerification || {
          status: 'UNAVAILABLE', browserSandboxEnabled: false,
          failures: ['BROWSER_LAUNCH_OR_SANDBOX_DIAGNOSTIC_NOT_COMPLETED']
        },
        error: 'Browser failure details are not available in the case report.'
      }
    };
    try {
      fs.mkdirSync(path.dirname(outputPath), { recursive: true });
      writeBoundedJson(outputPath, errorResult);
    } catch {}
    process.exit(1);
  }
})();




