import { syncActionJourneys } from '../core/action_trace_builder.js';
import { createExecution, reconcile, transition, userMayAct, EXECUTION_MODE, EXECUTION_STATE } from '../core/execution_mode.js';
import { buildApplicationMap } from '../core/investigator/application_map.js';
import { InvestigationOrchestrator } from '../core/orchestrator/index.js';
import { globalTrustMemoryStore } from '../core/memory/index.js';
/**
 * Trust Layer — Backend Investigation Server v2.5
 * REST & SSE APIs serving structured case schema telemetry.
 * Control Plane only: Does not perform arbitrary fetches or run browsers in-process.
 */

import express from 'express';
import fs from 'node:fs';
import { createServer } from 'node:http';
import { isIP } from 'node:net';
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import path from 'path';
import { fileURLToPath } from 'url';
import { InvestigationEngine, INSPECTION_MODE } from '../core/investigation_engine.js';
import { CASE_STATE } from '../core/case_schema.js';
import { buildInteractiveObservationSummary, createInteractiveObservationPublisher } from '../core/interactive_observation_summary.js';
import { globalJobController } from '../core/investigators/live_job_controller.js';
import { validateInteractiveAction, MAX_INTERACTIVE_ACTIONS, MAX_INTERACTIVE_SCREENSHOTS, MAX_INTERACTIVE_VIEWPORT_FRAME_BYTES, DEFAULT_INTERACTIVE_SESSION_MS, INTERACTIVE_IDLE_MS, isIdleSession,
  INTERACTION_DISCRETE_BURST, INTERACTION_DISCRETE_PER_MINUTE, INTERACTION_POINTER_BURST, INTERACTION_POINTER_PER_MINUTE } from '../core/interactive_action.js';
import { redactSensitiveUrl } from '../core/investigators/url_redaction.js';
import { createCaseAccessCredential, verifyCaseAccessCredential } from '../core/case_access.js';
import { buildEvidenceReport } from '../core/evidence_report.js';
import { buildLiveHoverActionTrace } from '../core/action_trace.js';
import { initializeLocalDevelopmentEnvironment } from './local_development_env.js';
import { analyzeExtensionUrl, BoundedAnalysisCache, extensionUrlIdentity, validateExtensionTarget } from '../core/extension_intelligence.js';
import { PageIntentInterpreter } from '../core/intelligence/page_intent_interpreter.js';
import { analyzeExtensionAction, normalizeExtensionActionObservation } from '../core/extension_action_intelligence.js';
import { buildUrlAssessmentView, buildFailedUrlAssessmentView, normalizeLandingTarget } from '../core/url_assessment_view.js';
import { buildElementJourney } from '../core/element_trace_journey.js';
import { buildCaseIntelligenceViews } from '../core/intelligence/case_intelligence_views.js';
import { parseDomainAnatomy } from '../core/identity/public_suffix.js';
import { AutonomousInvestigator, INVESTIGATION_STATUS } from '../core/investigator/autonomous_investigator.js';
import { InvestigatorMemory } from '../core/investigator/investigator_memory.js';
import { ModelAdapter } from '../core/investigator/model_adapter.js';
import { LiveSessionDriver } from '../core/investigator/session_driver.js';
import { buildReconstructionReport, reconstructionMarkdown } from '../core/investigator/reconstruction_report.js';
import { loadSigningKey, signReport } from '../core/investigator/evidence_chain.js';
import { ConversationService } from '../core/investigator/conversation.js';
import { panelStatus } from '../core/investigator/panel_status.js';
import { restoreInvestigation } from '../core/investigator/restore_report.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

function secureEqual(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

function parseCookies(header = '') {
  const cookies = new Map();
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator <= 0) continue;
    const name = part.slice(0, separator).trim();
    if (/^[A-Za-z0-9_-]+$/.test(name)) cookies.set(name, part.slice(separator + 1).trim());
  }
  return cookies;
}

export function consumeTokenBucket(map, key, { capacity, refillPerMinute }, now = Date.now()) {
  if (!(map instanceof Map) || typeof key !== 'string' || !Number.isFinite(capacity) || capacity < 1 ||
      !Number.isFinite(refillPerMinute) || refillPerMinute <= 0 || !Number.isFinite(now)) return false;
  const refillPerMs = refillPerMinute / 60_000;
  const previous = map.get(key);
  const elapsed = previous ? Math.max(0, now - previous.updatedAt) : 0;
  const tokens = previous ? Math.min(capacity, previous.tokens + elapsed * refillPerMs) : capacity;
  const bucket = { tokens, updatedAt: now };
  if (tokens < 1) {
    map.delete(key);
    map.set(key, bucket);
    while (map.size > 2048) map.delete(map.keys().next().value);
    return false;
  }
  bucket.tokens -= 1;
  map.delete(key);
  map.set(key, bucket);
  while (map.size > 2048) map.delete(map.keys().next().value);
  return true;
}

export function isLoopbackAddress(address) {
  if (address === '::1') return true;
  const ipv4 = address?.startsWith('::ffff:') ? address.slice(7) : address;
  return isIP(ipv4) === 4 && Number(ipv4.split('.')[0]) === 127;
}

// Two model calls (an answer and one correction), each limited to 120 s by the explainer.
const MODEL_ANSWER_TIMEOUT_MS = 260_000;

export function createApp({ apiToken = process.env.TRUSTLAYER_API_TOKEN, localDevelopmentAuth = false, cases = new Map(), rateLimits = {},
  investigateCase = icase => InvestigationEngine.investigate(icase),
  interactiveIdleMs: idleMs = INTERACTIVE_IDLE_MS,
  idleSweepMs = 15_000,
  orchestrator = new InvestigationOrchestrator(),
  extensionGrants: _sharedExtensionGrants = null,
  // AI Investigator: memory is in-memory unless the entrypoint passes a persistent store.
  investigatorMemory = new InvestigatorMemory({ persist: false }),
  createModelAdapter = () => new ModelAdapter(),
  investigatorController = globalJobController } = {}) {
  const conversations = new ConversationService({ memory: investigatorMemory, modelFactory: createModelAdapter });
  // A local model explains results when asked. It is not called while investigating unless explicitly enabled.
  const investigationModel = () => {
    const model = createModelAdapter();
    return (model.provider === 'ollama' || model.provider === 'openai') && process.env.TRUSTLAYER_AI_SCOPE !== 'investigation' ? new ModelAdapter({}) : model;
  };
  if (typeof apiToken !== 'string' || Buffer.byteLength(apiToken) < 32 || Buffer.byteLength(apiToken) > 1024) {
    throw new Error('TRUSTLAYER_API_TOKEN must contain 32 to 1024 bytes of random secret material.');
  }
  const app = express();
  app.disable('x-powered-by');
  const sessions = new Map();
  const extensionPairings = new Map();
  const extensionGrants = _sharedExtensionGrants instanceof Map ? _sharedExtensionGrants : new Map();
  const extensionAnalysisCache = new BoundedAnalysisCache({ maxEntries: 256, ttlMs: 5 * 60_000 });
  const loginAttempts = new Map();
  const requestBuckets = new Map();
  const interactionBuckets = new Map();
  const interactiveIdempotencyKey = randomBytes(32);
  const maxCases = 1000;
  const activeCaseLimit = 16;
  const sseClients = new Set();
  const sessionTtlMs = 8 * 60 * 60 * 1000;
  // Active sessions slide forward, but never beyond this absolute lifetime.
  const sessionAbsoluteMaxMs = 24 * 60 * 60 * 1000;
  const sessionCookieName = 'trustlayer_session';
  const cookieSecure = process.env.NODE_ENV === 'production';
  const requestOrigin = (req) => process.env.TRUSTLAYER_PUBLIC_ORIGIN || `${req.protocol}://${req.get('host')}`;
  const originMatches = (req) => typeof req.get('origin') === 'string' && req.get('origin') === requestOrigin(req);

  function consumeLimit(map, key, { limit, windowMs }) {
    const now = Date.now();
    let bucket = map.get(key);
    if (!bucket || bucket.until <= now) bucket = { count: 0, until: now + windowMs };
    if (bucket.count >= limit) return false;
    bucket.count++;
    map.delete(key);
    map.set(key, bucket);
    while (map.size > 2048) map.delete(map.keys().next().value);
    return true;
  }

  function findCase(req, res) {
    const id = req.params.id;
    if (typeof id !== 'string' || !/^TL-\d{4}-\d{4}-\d{4}-[A-Z0-9]{3,12}$/.test(id)) return null;
    const icase = cases.get(id);
    if (!icase || !hasCaseAccess(req, id, icase)) return null;
    return icase;
  }

  function hasCaseAccess(req, id, icase) {
    if (!Number.isSafeInteger(icase?._caseAccessExpiresAt) || icase._caseAccessExpiresAt <= Date.now()) return false;
    const headerCredential = req.get('x-trustlayer-case-access');
    const cookieCredential = parseCookies(req.headers.cookie).get(`trustlayer_case_${id}`);
    const credential = headerCredential === undefined ? cookieCredential : headerCredential;
    return verifyCaseAccessCredential(credential, icase?._caseAccessVerifier) ||
      [...(icase?._extensionCaseAccessVerifiers?.values?.() || [])].some(verifier => verifyCaseAccessCredential(credential, verifier));
  }

  function attachExtensionObservation(icase, sourceContext, target) {
    if (!sourceContext || icase.schema.extensionSourceObservation) return;
    icase.schema.extensionSourceObservation = sourceContext;
    const provenance = path => [{ source: 'extensionSourceObservation', path }];
    const observed = (value, path) => ({ value, status: 'OBSERVED', provenance: provenance(path), limitations: ['Passive extension DOM metadata; no interaction was performed.'] });
    const forms = sourceContext.form ? observed([{
      action: sourceContext.form.actionConfigured ? sourceContext.form.actionOrigin : null, actionConfigured: sourceContext.form.actionConfigured, method: sourceContext.form.method,
      destinationHost: sourceContext.form.actionConfigured && sourceContext.form.actionOrigin ? new URL(sourceContext.form.actionOrigin).hostname : null,
      isExternal: Boolean(sourceContext.form.actionConfigured && sourceContext.form.actionOrigin && sourceContext.form.actionOrigin !== sourceContext.pageOrigin),
      fields: sourceContext.form.fields.map(field => ({ name: field.label, type: field.type, placeholder: '', required: field.required,
        isDisabled: field.disabled, isPassword: field.type === 'password', isUserEditable: !field.disabled }))
    }], 'form') : { value: null, status: 'UNAVAILABLE', provenance: provenance('form'), limitations: ['No form association was observed.'] };
    const normalizedPageIntentInput = {
      caseId: observed(icase.id, 'caseId'),
      headings: sourceContext.nearbyHeading ? observed([sourceContext.nearbyHeading], 'nearbyHeading') : { value: null, status: 'UNAVAILABLE', provenance: provenance('nearbyHeading'), limitations: [] },
      buttons: ['button', 'field'].includes(sourceContext.kind) ? observed([sourceContext.accessibleName || sourceContext.visibleLabel], 'accessibleName')
        : { value: null, status: 'UNAVAILABLE', provenance: provenance('accessibleName'), limitations: [] },
      links: sourceContext.kind === 'link' ? observed([{ text: sourceContext.accessibleName || sourceContext.visibleLabel, href: new URL(target).origin, download: sourceContext.download === true }], 'accessibleName')
        : { value: null, status: 'UNAVAILABLE', provenance: provenance('accessibleName'), limitations: [] },
      forms,
      requestedInformation: sourceContext.form ? observed(sourceContext.form.fields.map(field => ({ name: field.label, type: field.type,
        placeholder: '', isPassword: field.type === 'password', isDisabled: field.disabled, isUserEditable: !field.disabled })), 'form.fields')
        : { value: null, status: 'UNAVAILABLE', provenance: provenance('form.fields'), limitations: [] }
    };
    icase.schema.extensionPageIntent = PageIntentInterpreter.interpret(normalizedPageIntentInput);
    const traceForm = sourceContext.form ? { method: sourceContext.form.method, actionConfigured: sourceContext.form.actionConfigured,
      action: sourceContext.form.actionOrigin, fields: sourceContext.form.fields.map(field => ({ type: field.type, label: field.label, required: field.required, disabled: field.disabled })) } : null;
    const traceObservation = { source: 'EXTENSION_PASSIVE_DOM', transient: true, elementId: 'extension-hover',
      kind: sourceContext.kind, tag: sourceContext.elementType.split(':')[0], type: sourceContext.elementType,
      label: sourceContext.accessibleName || sourceContext.visibleLabel, accessibleName: sourceContext.accessibleName || sourceContext.visibleLabel,
      enabled: sourceContext.enabled, visible: true, download: sourceContext.download === true, destinationUrl: sourceContext.kind === 'link' ? new URL(target).origin : null,
      targetBlank: false, context: sourceContext.nearbyHeading || null, form: traceForm, pageOrigin: sourceContext.pageOrigin,
      pageIntent: { purpose: icase.schema.extensionPageIntent.pagePurpose.primary,
        requestedActions: icase.schema.extensionPageIntent.requestedActions.map(item => item.classification) } };
    icase.schema.extensionActionTrace = buildLiveHoverActionTrace({ caseSchema: { id: icase.id }, observation: traceObservation });
  }

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // Public extensions authenticate with one-use, console-issued scoped grants.
  // CORS is limited to real Chrome extension origins and never enables cookies.
  app.use((req, res, next) => {
    const origin = req.get('origin') || '';
    if (/^chrome-extension:\/\/[a-p]{32}$/.test(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
      res.setHeader('Access-Control-Max-Age', '300');
    }
    if (req.method === 'OPTIONS' && origin.startsWith('chrome-extension://')) return res.status(204).end();
    next();
  });

  app.post('/api/extension/exchange', express.json({ limit: '2kb' }), (req, res) => {
    const origin = req.get('origin') || '';
    if (!/^chrome-extension:\/\/[a-p]{32}$/.test(origin) || typeof req.body?.code !== 'string' || req.body.code.length > 128) {
      return res.status(400).json({ error: 'A valid extension pairing code is required.' });
    }
    const ip = req.socket.remoteAddress || 'unknown';
    if (!consumeLimit(requestBuckets, `extension-exchange:${ip}`, { limit: 30, windowMs: 60_000 })) return res.status(429).json({ error: 'Extension pairing rate limit reached.' });
    const entry = extensionPairings.get(req.body.code);
    if (!entry || entry.expiresAt <= Date.now() || entry.extensionOrigin !== origin) return res.status(401).json({ error: 'Pairing code expired or invalid.' });
    extensionPairings.delete(req.body.code);
    const token = randomBytes(32).toString('base64url');
    extensionGrants.set(token, { extensionOrigin: origin, expiresAt: Date.now() + 30 * 24 * 60 * 60 * 1000 });
    while (extensionGrants.size > 2048) extensionGrants.delete(extensionGrants.keys().next().value);
    return res.json({ token, expiresAt: Date.now() + 30 * 24 * 60 * 60 * 1000, scope: ['url:intelligence', 'action:intelligence', 'case:create-url-only', 'case:read-own'] });
  });

  app.post('/api/auth/session', express.json({ limit: '2kb' }), (req, res) => {
    const now = Date.now();
    for (const [ip, attempt] of loginAttempts) if (attempt.until <= now) loginAttempts.delete(ip);
    const ip = req.socket.remoteAddress || 'unknown';
    const attempt = loginAttempts.get(ip) || { count: 0, until: now + 60_000 };
    if (attempt.count >= 5) return res.status(429).json({ error: 'Authentication temporarily unavailable.' });
    attempt.count++;
    loginAttempts.set(ip, attempt);
    if (loginAttempts.size > 1024) loginAttempts.delete(loginAttempts.keys().next().value);
    const hasToken = typeof req.body?.token === 'string' && req.body.token.length > 0;
    const localSessionAllowed = localDevelopmentAuth
      && process.env.NODE_ENV !== 'production'
      && !hasToken
      && isLoopbackAddress(req.socket.remoteAddress)
      && isLoopbackAddress(req.socket.localAddress)
      && originMatches(req);
    if (req.get('origin') && !originMatches(req)) return res.status(403).json({ error: 'Origin rejected.' });
    if (!localSessionAllowed && !secureEqual(req.body?.token, apiToken)) return res.status(401).json({ error: 'Invalid API credentials.' });
    loginAttempts.delete(ip);
    for (const [id, session] of sessions) if (session.expiresAt <= now) sessions.delete(id);
    if (sessions.size >= 2048) return res.status(503).json({ error: 'Session capacity reached; retry later.' });
    const sessionId = randomBytes(32).toString('base64url');
    sessions.set(sessionId, { createdAt: now, expiresAt: now + sessionTtlMs });
    res.setHeader('Set-Cookie', `${sessionCookieName}=${sessionId}; Path=/api; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(sessionTtlMs / 1000)}${cookieSecure ? '; Secure' : ''}`);
    res.setHeader('Cache-Control', 'no-store');
    return res.status(204).end();
  });

  // Browser-local sign-out must also clear stale HttpOnly cookies after a
  // backend restart has invalidated its in-memory session table. It only
  // expires credentials and requires an exact same-origin request.
  app.post('/api/auth/clear', (req, res) => {
    if (!originMatches(req)) return res.status(403).json({ error: 'Origin rejected.' });
    const sessionId = parseCookies(req.headers.cookie).get(sessionCookieName);
    if (sessionId) sessions.delete(sessionId);
    const expired = [`${sessionCookieName}=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0${cookieSecure ? '; Secure' : ''}`];
    for (const cookieName of parseCookies(req.headers.cookie).keys()) {
      if (/^trustlayer_case_TL-\d{4}-\d{4}-\d{4}-[A-Z0-9]{3,12}$/.test(cookieName)) {
        expired.push(`${cookieName}=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0${cookieSecure ? '; Secure' : ''}`);
      }
    }
    res.setHeader('Set-Cookie', expired);
    return res.status(204).end();
  });

  // A case-scoped bearer passed once in the console URL fragment is exchanged
  // for an HttpOnly, same-origin cookie. The fragment is never sent in HTTP.
  app.post('/api/extension/cases/:id/adopt', express.json({ limit: '2kb' }), (req, res) => {
    if (!originMatches(req)) return res.status(403).json({ error: 'Origin rejected.' });
    const id = req.params.id;
    const icase = cases.get(id);
    const token = req.body?.caseAccessToken;
    const valid = icase && Number.isSafeInteger(icase._caseAccessExpiresAt) && icase._caseAccessExpiresAt > Date.now() &&
      (verifyCaseAccessCredential(token, icase._caseAccessVerifier) ||
        [...(icase._extensionCaseAccessVerifiers?.values?.() || [])].some(verifier => verifyCaseAccessCredential(token, verifier)));
    if (!valid) return res.status(404).json({ error: 'Investigation handoff unavailable.' });
    res.setHeader('Set-Cookie', `trustlayer_case_${id}=${token}; Path=/api; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(sessionTtlMs / 1000)}${cookieSecure ? '; Secure' : ''}`);
    return res.status(204).end();
  });

  app.use('/api', (req, res, next) => {
    const authorization = req.get('authorization');
    if (authorization !== undefined) {
      const match = /^Bearer ([^\s]+)$/.exec(authorization);
      if (!match) return res.status(401).json({ error: 'Authentication required.' });
      if (secureEqual(match[1], apiToken)) { req.trustLayerAuth = 'bearer'; return next(); }
      const grant = extensionGrants.get(match[1]);
      const origin = req.get('origin') || '';
      if (!grant || grant.expiresAt <= Date.now()) { if (grant) extensionGrants.delete(match[1]); return res.status(401).json({ error: 'Authentication required.' }); }
      // The panel route is read only and also demands the token of a case this extension created.
      const panelRoute = /^\/extension\/cases\/TL-\d{4}-\d{4}-\d{4}-[A-Z0-9]{3,12}\/panel-status$/.test(req.path);
      if (!(panelRoute || ['/extension/intelligence', '/extension/action-intelligence', '/extension/cases', '/orchestrator/quick-protection', '/orchestrator/handoff'].includes(req.path)) || origin !== grant.extensionOrigin) return res.status(403).json({ error: 'Extension grant scope rejected.' });
      req.trustLayerAuth = 'extension'; req.trustLayerExtensionGrant = grant;
      req.trustLayerExtensionGrantId = createHash('sha256').update(match[1], 'utf8').digest('hex');
      return next();
    }
    const sessionId = parseCookies(req.headers.cookie).get(sessionCookieName);
    const session = sessionId && sessions.get(sessionId);
    if (session && session.expiresAt > Date.now()) {
      if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && !originMatches(req)) {
        return res.status(403).json({ error: 'Origin rejected.' });
      }
      req.trustLayerAuth = 'session';
      // Sliding renewal: once half the TTL has elapsed, extend the same session
      // (no new identifier, so in-flight investigations are never interrupted),
      // bounded by the absolute lifetime from creation.
      const now = Date.now();
      const createdAt = Number.isFinite(session.createdAt) ? session.createdAt : now;
      if (session.expiresAt - now < sessionTtlMs / 2) {
        const renewedExpiry = Math.min(now + sessionTtlMs, createdAt + sessionAbsoluteMaxMs);
        if (renewedExpiry > session.expiresAt) {
          session.expiresAt = renewedExpiry;
          res.append('Set-Cookie', `${sessionCookieName}=${sessionId}; Path=/api; HttpOnly; SameSite=Strict; Max-Age=${Math.max(1, Math.floor((renewedExpiry - now) / 1000))}${cookieSecure ? '; Secure' : ''}`);
        }
      }
      return next();
    }
    if (sessionId) sessions.delete(sessionId);
    res.setHeader('WWW-Authenticate', 'Bearer realm="Trust Layer API"');
    return res.status(401).json({ error: 'Authentication required.' });
  });
  app.use('/api', express.json({ limit: '64kb' }));
  app.post('/api/extension/pair', (req, res) => {
    const ip = req.socket.remoteAddress || 'unknown';
    if (!consumeLimit(requestBuckets, `extension-pair:${ip}`, { limit: 10, windowMs: 15 * 60_000 })) return res.status(429).json({ error: 'Extension pairing rate limit reached.' });
    const extensionId = req.body?.extensionId;
    if (req.trustLayerAuth !== 'session' && req.trustLayerAuth !== 'bearer') return res.status(403).json({ error: 'Operator authentication required.' });
    if (req.trustLayerAuth === 'session' && !originMatches(req)) return res.status(403).json({ error: 'Origin rejected.' });
    if (typeof extensionId !== 'string' || !/^[a-p]{32}$/.test(extensionId)) return res.status(400).json({ error: 'Invalid Chrome extension identifier.' });
    const code = randomBytes(32).toString('base64url');
    extensionPairings.set(code, { extensionOrigin: `chrome-extension://${extensionId}`, expiresAt: Date.now() + 2 * 60_000 });
    while (extensionPairings.size > 256) extensionPairings.delete(extensionPairings.keys().next().value);
    return res.json({ code, expiresInSeconds: 120 });
  });

  app.post('/api/extension/intelligence', async (req, res) => {
    if (req.trustLayerAuth !== 'extension') return res.status(403).json({ error: 'Scoped extension authentication required.' });
    const ip = req.socket.remoteAddress || 'unknown';
    if (!consumeLimit(requestBuckets, `extension-analysis:${ip}`, { limit: rateLimits.extensionPerMinute || 60, windowMs: 60_000 })) {
      return res.status(429).json({ error: 'Extension analysis rate limit reached.' });
    }
    if (!consumeLimit(requestBuckets, `extension-grant-analysis:${req.trustLayerExtensionGrantId}`, { limit: rateLimits.extensionGrantPerMinute || 60, windowMs: 60_000 })) {
      return res.status(429).json({ error: 'Extension grant analysis rate limit reached.' });
    }
    const target = validateExtensionTarget(req.body?.url);
    if (!target) return res.status(400).json({ error: 'A valid HTTP(S) URL without embedded credentials is required.' });
    const identity = extensionUrlIdentity(target.href);
    try {
      const cached = await extensionAnalysisCache.getOrAnalyze(identity, () => analyzeExtensionUrl(target.href));
      return res.json({ ...cached.result, cache: cached.cached ? 'HIT' : 'MISS' });
    } catch { return res.status(503).json({ status: 'UNAVAILABLE', classification: 'UNKNOWN', reasons: ['Server URL intelligence is temporarily unavailable.'], deeperInvestigationRecommended: true }); }
  });

  app.post('/api/extension/action-intelligence', (req, res) => {
    if (req.trustLayerAuth !== 'extension') return res.status(403).json({ error: 'Scoped extension authentication required.' });
    const ip = req.socket.remoteAddress || 'unknown';
    if (!consumeLimit(requestBuckets, `extension-action:${ip}`, { limit: rateLimits.extensionActionPerMinute || 90, windowMs: 60_000 }) ||
        !consumeLimit(requestBuckets, `extension-grant-action:${req.trustLayerExtensionGrantId}`, { limit: rateLimits.extensionGrantActionPerMinute || 90, windowMs: 60_000 })) {
      return res.status(429).json({ error: 'Extension action analysis rate limit reached.' });
    }
    const observation = normalizeExtensionActionObservation(req.body?.observation);
    if (!observation) return res.status(400).json({ error: 'Bounded passive action metadata is required.' });
    try {
      const result = analyzeExtensionAction(observation);
      if (!result) return res.status(400).json({ error: 'Action metadata could not be interpreted.' });
      return res.json(result);
    } catch { return res.status(503).json({ error: 'Action intelligence is temporarily unavailable.' }); }
  });

  app.post('/api/extension/cases', async (req, res) => {
    if (req.trustLayerAuth !== 'extension') return res.status(403).json({ error: 'Scoped extension authentication required.' });
    const ip = req.socket.remoteAddress || 'unknown';
    if (!consumeLimit(requestBuckets, `extension-case:${ip}`, { limit: rateLimits.extensionCasesPerMinute || 6, windowMs: 60_000 })) return res.status(429).json({ error: 'Extension investigation rate limit reached.' });
    if (!consumeLimit(requestBuckets, `extension-grant-case:${req.trustLayerExtensionGrantId}`, { limit: rateLimits.extensionGrantCasesPerMinute || 6, windowMs: 60_000 })) return res.status(429).json({ error: 'Extension grant investigation rate limit reached.' });
    const parsed = validateExtensionTarget(req.body?.url);
    if (!parsed) return res.status(400).json({ error: 'A valid HTTP(S) URL without embedded credentials is required.' });
    const source = req.body?.sourceObservation;
    let sourceContext = null;
    if (source !== undefined && source !== null) {
      if (typeof source !== 'object' || Array.isArray(source) || !['link', 'button', 'field'].includes(source.kind) ||
          typeof source.elementType !== 'string' || source.elementType.length > 32 || typeof source.enabled !== 'boolean' ||
          typeof source.accessibleName !== 'string' || source.accessibleName.length > 180 ||
          typeof source.label !== 'string' || source.label.length > 180 ||
          source.download !== undefined && typeof source.download !== 'boolean' ||
          (source.context !== undefined && (typeof source.context !== 'string' || source.context.length > 180)) ||
          (source.pageOrigin !== undefined && (typeof source.pageOrigin !== 'string' || source.pageOrigin.length > 512)) ||
          (source.form !== undefined && source.form !== null && (typeof source.form !== 'object' || Array.isArray(source.form) ||
            typeof source.form.method !== 'string' || source.form.method.length > 12 ||
            typeof source.form.actionConfigured !== 'boolean' ||
            (source.form.actionOrigin !== null && source.form.actionOrigin !== undefined && typeof source.form.actionOrigin !== 'string') ||
            !Array.isArray(source.form.fields) || source.form.fields.length > 24 || source.form.fields.some(field => !field || typeof field.type !== 'string' || field.type.length > 24 ||
              typeof field.label !== 'string' || field.label.length > 120 || typeof field.required !== 'boolean' || typeof field.disabled !== 'boolean')))) {
        return res.status(400).json({ error: 'Source element metadata is invalid.' });
      }
      const safeOrigin = value => { try { const url = new URL(value); return ['http:', 'https:'].includes(url.protocol) ? url.origin : null; } catch { return null; } };
      sourceContext = { source: 'extension-passive-dom', knowledgeStages: ['OBSERVED', 'INFERRED', 'PREDICTED', 'UNKNOWN'], kind: source.kind,
        elementType: source.elementType.toLowerCase(), enabled: source.enabled, download: source.download === true,
        accessibleName: source.accessibleName.trim(), visibleLabel: source.label.trim(), pageOrigin: safeOrigin(source.pageOrigin),
        ...(source.context ? { nearbyHeading: source.context.trim() } : {}),
        ...(source.form ? { form: { method: source.form.method.toUpperCase(), actionConfigured: source.form.actionConfigured,
          actionOrigin: source.form.actionConfigured ? safeOrigin(source.form.actionOrigin) : null,
          fields: source.form.fields.map(field => ({ type: field.type.toLowerCase(), label: field.label.trim(), required: field.required, disabled: field.disabled })) } } : {}),
        limitations: ['Only element metadata was observed; entered values were not collected.', 'No activation, submission, navigation, or download was performed.'] };
    }
    const target = parsed.href;
    const identity = extensionUrlIdentity(target);
    let handoffEvidence = [];
    const rawHandoff = req.body?.quickProtectionHandoff;
    if (rawHandoff && typeof rawHandoff === 'object' && !Array.isArray(rawHandoff) && rawHandoff.version === 1) {
      const handoffTarget = validateExtensionTarget(rawHandoff.targetUrl);
      const isCompatible = handoffTarget && extensionUrlIdentity(handoffTarget.href) === identity;
      const isFresh = Number.isFinite(rawHandoff.generatedAt) && Date.now() - rawHandoff.generatedAt <= 5 * 60_000 && rawHandoff.generatedAt <= Date.now() + 60_000;
      if (isCompatible && isFresh && Array.isArray(rawHandoff.reusableEvidence)) {
        handoffEvidence = rawHandoff.reusableEvidence.slice(0, 16)
          .filter(ev => ev && typeof ev === 'object' && typeof ev.title === 'string' && typeof ev.detail === 'string')
          .map(ev => ({
            id: String(ev.id || randomUUID()).slice(0, 64),
            type: String(ev.type || 'URL_SIGNAL').slice(0, 48),
            category: String(ev.category || 'QUICK_PROTECTION').slice(0, 48),
            title: ev.title.slice(0, 140),
            detail: ev.detail.slice(0, 280),
            timestamp: Number.isFinite(ev.timestamp) ? ev.timestamp : rawHandoff.generatedAt,
            epistemicTier: ['OBSERVED', 'INFERRED', 'PREDICTED', 'UNKNOWN'].includes(ev.epistemicTier) ? ev.epistemicTier : 'OBSERVED',
            source: 'quick_protection_handoff',
            originalSource: typeof ev.source === 'string' && /^[A-Za-z0-9_.:-]{1,80}$/.test(ev.source) ? ev.source : 'unknown',
            handoffSource: 'quick_protection_handoff'
          }));
      }
    }
    for (const existing of cases.values()) {
      const existingTarget = existing._extensionUrlIdentity ? null : validateExtensionTarget(existing.target)?.href;
      if ((existing._extensionUrlIdentity === identity || existingTarget === target) && Number.isSafeInteger(existing._caseAccessExpiresAt) &&
        existing._caseAccessExpiresAt > Date.now() && !existing.schema?.completedAt &&
        ![CASE_STATE.COMPLETED, CASE_STATE.FAILED, CASE_STATE.INCOMPLETE, CASE_STATE.BLOCKED].includes(existing.schema?.status)) {
        const caseAccess = createCaseAccessCredential();
        if (!existing._extensionCaseAccessVerifiers) existing._extensionCaseAccessVerifiers = new Map();
        existing._extensionCaseAccessVerifiers.set(randomUUID(), caseAccess.verifier);
        while (existing._extensionCaseAccessVerifiers.size > 8) existing._extensionCaseAccessVerifiers.delete(existing._extensionCaseAccessVerifiers.keys().next().value);
        existing._extensionGrants?.add(req.trustLayerExtensionGrantId);
        attachExtensionObservation(existing, sourceContext, target);
        return res.json({ caseId: existing.id, caseAccessToken: caseAccess.token, status: existing.status, reused: true,
          consolePath: `/investigation.html?caseId=${encodeURIComponent(existing.id)}` });
      }
    }
    if (cases.size >= maxCases) return res.status(503).json({ error: 'Investigation capacity reached.' });
    let activeCases = 0;
    for (const item of cases.values()) if (!item.schema?.completedAt && ![CASE_STATE.COMPLETED, CASE_STATE.FAILED, CASE_STATE.INCOMPLETE, CASE_STATE.BLOCKED].includes(item.schema?.status)) activeCases++;
    if (activeCases >= activeCaseLimit) return res.status(429).json({ error: 'Investigation concurrency limit reached.' });
    const safeTarget = new URL(target);
    safeTarget.username = ''; safeTarget.password = ''; safeTarget.hash = '';
    for (const key of [...safeTarget.searchParams.keys()]) if (/(?:token|auth|secret|password|passwd|otp|one.?time|verification.?code|code$|(?:api|client|access|refresh)[_-]?key|credential|email|phone|account|state|nonce|jwt|bearer|ticket|assertion|sso|session|signature|(?:^|[_-])sig(?:$|[_-]))/i.test(key)) safeTarget.searchParams.delete(key);
    const icase = InvestigationEngine.createCase(safeTarget.href, 'URL', INSPECTION_MODE.URL_ONLY);
    const caseAccess = createCaseAccessCredential();
    icase._caseAccessVerifier = caseAccess.verifier;
    icase._caseAccessExpiresAt = Date.now() + sessionTtlMs;
    icase._extensionUrlIdentity = identity;
    icase._extensionGrants = new Set([req.trustLayerExtensionGrantId]);
    attachExtensionObservation(icase, sourceContext, target);
    cases.set(icase.id, icase);
    icase._sseClients = new Set();
    icase.on('*', msg => { const payload = `data: ${JSON.stringify(msg)}\n\n`; for (const client of icase._sseClients) { try { client.write(payload); } catch {} } });
    icase.schema.emit = (ev, data) => icase.emit(ev, data);
    Promise.resolve().then(async () => {
      try {
        icase.setStage(CASE_STATE.NORMALIZING);
        await orchestrator.startDeepInvestigation({
          caseSchema: icase.schema,
          reusableEvidence: handoffEvidence,
          consentConfirmed: false,
          interactive: false,
          autonomous: false,
          abortSignal: icase._abortSignal || icase._abortController?.signal || null
        });
        syncActionJourneys(icase.schema);
        icase.schema.status = CASE_STATE.COMPLETED;
        icase.schema.lifecycleState = 'completed';
        icase.schema.completedAt = Date.now();
        InvestigationEngine.CASE_HISTORY.set(icase.id, icase.schema);
        icase.setStage(CASE_STATE.COMPLETED);
        icase.emit('complete', icase.schema);
      } catch (err) {
        icase.log(`ORCHESTRATOR EXCEPTION: ${err.message}`, 'error');
        icase.schema.status = CASE_STATE.FAILED;
        icase.schema.lifecycleState = 'failed';
        icase.schema.completedAt = Date.now();
        InvestigationEngine.CASE_HISTORY.set(icase.id, icase.schema);
        icase.emit('complete', icase.schema);
      }
    });
    return res.status(201).json({ caseId: icase.id, caseAccessToken: caseAccess.token, status: icase.status, reused: false,
      executionPath: 'ORCHESTRATOR',
      consolePath: `/investigation.html?caseId=${encodeURIComponent(icase.id)}` });
  });

  // ── Side panel: progress of cases this extension created ──
  // Read only. The extension has no AI route and cannot start Mode B or C, authorise an action or change a case.
  app.post('/api/extension/cases/:id/panel-status', (req, res) => {
    if (req.trustLayerAuth !== 'extension') return res.status(403).json({ error: 'Scoped extension authentication required.' });
    if (!consumeLimit(requestBuckets, `extension-panel:${req.trustLayerExtensionGrantId}`, { limit: rateLimits.extensionPanelPerMinute || 90, windowMs: 60_000 })) return res.status(429).json({ error: 'Panel rate limit reached.' });
    const origin = cases.get(req.params.id);
    const token = req.body?.caseAccessToken;
    const valid = origin && origin._extensionGrants?.has(req.trustLayerExtensionGrantId) && origin._caseAccessExpiresAt > Date.now() &&
      (verifyCaseAccessCredential(token, origin._caseAccessVerifier) || [...(origin._extensionCaseAccessVerifiers?.values?.() || [])].some(v => verifyCaseAccessCredential(token, v)));
    if (!valid) return res.status(404).json({ error: 'Investigation not available to this extension.' });
    res.setHeader('Cache-Control', 'no-store');
    return res.json(panelStatus(origin, cases));
  });

  app.post('/api/extension/cases/:id/handoff', (req, res) => {
    if (req.trustLayerAuth !== 'extension') return res.status(403).json({ error: 'Scoped extension authentication required.' });
    const icase = cases.get(req.params.id);
    if (!icase || !verifyCaseAccessCredential(req.body?.caseAccessToken, icase._caseAccessVerifier) || icase._caseAccessExpiresAt <= Date.now()) {
      return res.status(404).json({ error: 'Investigation handoff unavailable.' });
    }
    const cookieSecureFlag = cookieSecure ? '; Secure' : '';
    res.setHeader('Set-Cookie', `trustlayer_case_${icase.id}=${req.body.caseAccessToken}; Path=/api; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(sessionTtlMs / 1000)}${cookieSecureFlag}`);
    return res.json({ caseId: icase.id, consolePath: `/investigation.html?caseId=${encodeURIComponent(icase.id)}` });
  });
  app.post('/api/auth/logout', (req, res) => {
    const sessionId = parseCookies(req.headers.cookie).get(sessionCookieName);
    if (sessionId) sessions.delete(sessionId);
    const expired = [`${sessionCookieName}=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0${cookieSecure ? '; Secure' : ''}`];
    for (const cookieName of parseCookies(req.headers.cookie).keys()) {
      if (/^trustlayer_case_TL-\d{4}-\d{4}-\d{4}-[A-Z0-9]{3,12}$/.test(cookieName)) {
        expired.push(`${cookieName}=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0${cookieSecure ? '; Secure' : ''}`);
      }
    }
    res.setHeader('Set-Cookie', expired);
    res.status(204).end();
  });

  // ── Shared Investigation Orchestrator Endpoints (Milestone 2) ──
  app.post('/api/orchestrator/quick-protection', async (req, res) => {
    const ip = req.socket.remoteAddress || 'unknown';
    if (!consumeLimit(requestBuckets, `quick-prot:${ip}`, { limit: rateLimits.extensionPerMinute || 60, windowMs: 60_000 })) {
      return res.status(429).json({ error: 'Quick Protection rate limit reached.' });
    }
    const targetUrl = req.body?.url || req.body?.target;
    if (!targetUrl || typeof targetUrl !== 'string') {
      return res.status(400).json({ error: 'Field "target" or "url" is required.' });
    }
    try {
      const result = await orchestrator.quickProtect({
        targetUrl,
        targetType: req.body?.targetType || 'URL',
        passiveObservation: req.body?.passiveObservation || null,
        budgetOverrides: req.body?.budget || {}
      });
      return res.json(result);
    } catch (err) {
      return res.status(500).json({ error: err.message || 'Quick protection analysis failed.' });
    }
  });

  // Mode C → seven-service integration. The isolated browser run (LiveInspector via
  // the legacy pipeline) stays the only browser execution. Just before the case is
  // finalized, the Deep profile evaluates the evidence it captured (page extraction,
  // network observations) so Identity, Integrity, Trust Memory and Drift views are
  // populated. interactive/autonomous are false here: they would mean 'run Mode C',
  // which has already happened. Manual/autonomous attribution stays on the case.
  function attachModeCEnrichment(icase) {
    // Do NOT attach an event function to icase.schema here: the Mode C pipeline
    // structuredClone()s the schema (interactive start state, SSE snapshots), and a
    // function property makes that clone throw DataCloneError, failing the case.
    // Orchestrator stage events are optional; the engine emits SPECIALIST_ANALYSIS itself.
    icase._postObservationEnrichment = () => orchestrator.startDeepInvestigation({
      caseSchema: icase.schema, reusableEvidence: [], consentConfirmed: false, interactive: false, autonomous: false,
      abortSignal: icase._abortSignal || icase._abortController?.signal || null, mergeIntoExistingCase: true
    });
  }

  // Landing-page URL assessment: the canonical Quick Protection profile,
  // projected for human review. It never fetches the target and never starts
  // Mode C. Operator sessions only (not extension grants).
  app.post('/api/url-assessment', async (req, res) => {
    if (req.trustLayerAuth !== 'session' && req.trustLayerAuth !== 'bearer') {
      return res.status(403).json({ error: 'Operator authentication required.' });
    }
    const ip = req.socket.remoteAddress || 'unknown';
    if (!consumeLimit(requestBuckets, `url-assess:${ip}`, { limit: rateLimits.urlAssessmentPerMinute || 30, windowMs: 60_000 })) {
      return res.status(429).json({ error: 'URL assessment rate limit reached. Wait a minute and try again.' });
    }
    const analysisId = `UA-${randomUUID()}`;
    const normalized = normalizeLandingTarget(req.body?.url);
    res.setHeader('Cache-Control', 'no-store');
    if (!normalized.ok) {
      return res.status(400).json(buildFailedUrlAssessmentView({ analysisId, requestedUrl: null, code: normalized.code, message: normalized.message }));
    }
    try {
      const quickResult = await orchestrator.quickProtect({ targetUrl: normalized.url, targetType: 'URL' });
      return res.json(buildUrlAssessmentView(quickResult, { analysisId, requestedUrl: normalized.url }));
    } catch {
      return res.status(500).json(buildFailedUrlAssessmentView({ analysisId, requestedUrl: redactSensitiveUrl(normalized.url),
        code: 'ANALYSIS_FAILED', message: 'URL intelligence could not complete this assessment.' }));
    }
  });

  app.post('/api/orchestrator/handoff', (req, res) => {
    const quickResult = req.body?.quickResult;
    if (!quickResult || !quickResult.assessment) {
      return res.status(400).json({ error: 'Valid quickResult object is required for handoff.' });
    }
    try {
      const handoff = orchestrator.createHandoff(quickResult);
      return res.json(handoff);
    } catch (err) {
      return res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/orchestrator/investigate', async (req, res) => {
    if (req.trustLayerAuth !== 'session' && req.trustLayerAuth !== 'bearer') {
      return res.status(403).json({ error: 'Operator authentication required for deep investigation.' });
    }
    const { target, targetType, consentConfirmed, interactive, autonomous, reusableEvidence, budget } = req.body || {};
    if (!target || typeof target !== 'string' || !target.trim()) {
      return res.status(400).json({ error: 'Field "target" is required.' });
    }
    const cleanTarget = target.trim();
    const icase = InvestigationEngine.createCase(cleanTarget, targetType || 'URL', 'ISOLATED_LIVE');
    const caseAccess = createCaseAccessCredential();
    icase._caseAccessVerifier = caseAccess.verifier;
    icase._caseAccessExpiresAt = Date.now() + sessionTtlMs;
    cases.set(icase.id, icase);
    res.setHeader('Set-Cookie', `trustlayer_case_${icase.id}=${caseAccess.token}; Path=/api; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(sessionTtlMs / 1000)}${cookieSecure ? '; Secure' : ''}`);

    try {
      const result = await orchestrator.startDeepInvestigation({
        caseSchema: icase.schema,
        reusableEvidence,
        consentConfirmed: consentConfirmed === true,
        interactive: interactive === true,
        autonomous: autonomous === true,
        budgetOverrides: budget || {}
      });
      return res.status(201).json({
        caseId: icase.id,
        caseAccessToken: caseAccess.token,
        status: icase.status,
        result
      });
    } catch (err) {
      return res.status(500).json({ error: err.message || 'Deep investigation failed to start.' });
    }
  });

  app.get('/api/orchestrator/cases/:id/status', (req, res) => {
    const icase = findCase(req, res);
    if (!icase) return res.status(404).json({ error: 'Case not found' });
    const orchestrated = orchestrator.getInvestigation(req.params.id);
    return res.json({
      caseId: icase.id,
      orchestrated: orchestrated || null,
      schemaStatus: icase.schema.status,
      assessment: icase.schema.assessment
    });
  });

  app.post('/api/orchestrator/cases/:id/cancel', (req, res) => {
    const icase = findCase(req, res);
    if (!icase) return res.status(404).json({ error: 'Case not found' });
    const reason = req.body?.reason || 'Cancelled by user';
    const cancelled = orchestrator.cancelInvestigation(req.params.id, reason);
    if (icase._abortController) icase._abortController.abort(reason);
    return res.json({ caseId: icase.id, cancelled, reason });
  });

  app.get('/api/orchestrator/services', (req, res) => {
    const services = orchestrator.registry.getAll().map(s => ({
      id: s.id,
      name: s.name,
      description: s.description,
      requiredInputs: s.requiredInputs,
      producedEvidence: s.producedEvidence,
      executionCost: s.executionCost,
      applicableProfiles: s.applicableProfiles,
      epistemicTier: s.epistemicTier
    }));
    return res.json({ services });
  });

  // Trust Memory ownership is bound to the authenticated principal, never to a
  // caller-supplied value. This deployment has one operator principal (session,
  // bearer and paired-extension credentials all belong to it), whose scope is
  // the one the investigation profiles record under. Any attempt to name a
  // different scope is refused rather than silently honoured.
  const OPERATOR_MEMORY_SCOPE = 'local:default';
  const memoryScopeFor = (req, res) => {
    const requested = req.headers['x-owner-scope'] ?? req.query.ownerScope ?? req.body?.ownerScope;
    if (requested !== undefined && String(requested).toLowerCase().trim() !== OPERATOR_MEMORY_SCOPE) {
      res.status(403).json({ error: 'Trust Memory scope is bound to the authenticated operator and cannot be selected by the caller.' });
      return null;
    }
    return OPERATOR_MEMORY_SCOPE;
  };
  const validMemoryDomain = domain => typeof domain === 'string' && /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)+$/i.test(domain);

  // Milestone 4: Website Trust Memory & Behavioural Drift APIs
  app.get('/api/memory/status', (req, res) => {
    if (req.trustLayerAuth !== 'session' && req.trustLayerAuth !== 'bearer' && req.trustLayerAuth !== 'extension') {
      return res.status(403).json({ error: 'Operator authentication required.' });
    }
    const ownerScope = memoryScopeFor(req, res);
    if (!ownerScope) return;
    const status = globalTrustMemoryStore.getMemoryStatus(ownerScope);
    return res.json(status);
  });

  app.get('/api/memory/sites/:domain', (req, res) => {
    if (req.trustLayerAuth !== 'session' && req.trustLayerAuth !== 'bearer' && req.trustLayerAuth !== 'extension') {
      return res.status(403).json({ error: 'Operator authentication required.' });
    }
    const ownerScope = memoryScopeFor(req, res);
    if (!ownerScope) return;
    const domain = String(req.params.domain || '').toLowerCase();
    if (!validMemoryDomain(domain)) return res.status(400).json({ error: 'A valid registrable domain is required.' });
    const includeExpired = req.query.includeExpired === 'true';
    const versions = globalTrustMemoryStore.getAllVersions(ownerScope, domain, { includeExpired });
    const baseline = globalTrustMemoryStore.getBaseline(ownerScope, domain, { includeExpired });
    return res.json({
      registrableDomain: domain,
      ownerScope,
      baseline,
      versions,
      versionsCount: versions.length
    });
  });

  app.delete('/api/memory/sites/:domain', (req, res) => {
    if (req.trustLayerAuth !== 'session' && req.trustLayerAuth !== 'bearer') {
      return res.status(403).json({ error: 'Operator authentication required.' });
    }
    const ownerScope = memoryScopeFor(req, res);
    if (!ownerScope) return;
    const domain = String(req.params.domain || '').toLowerCase();
    if (!validMemoryDomain(domain)) return res.status(400).json({ error: 'A valid registrable domain is required.' });
    const deleted = globalTrustMemoryStore.deleteDomainMemory(ownerScope, domain);
    return res.json({ success: true, deleted, domain, ownerScope });
  });

  app.delete('/api/memory/clear', (req, res) => {
    if (req.trustLayerAuth !== 'session' && req.trustLayerAuth !== 'bearer') {
      return res.status(403).json({ error: 'Operator authentication required.' });
    }
    const ownerScope = memoryScopeFor(req, res);
    if (!ownerScope) return;
    const cleared = globalTrustMemoryStore.clearScopeMemory(ownerScope);
    return res.json({ success: true, cleared, ownerScope });
  });

  app.post('/api/memory/settings', (req, res) => {
    if (req.trustLayerAuth !== 'session' && req.trustLayerAuth !== 'bearer') {
      return res.status(403).json({ error: 'Operator authentication required.' });
    }
    const ownerScope = memoryScopeFor(req, res);
    if (!ownerScope) return;
    const enabled = req.body?.enabled !== false;
    globalTrustMemoryStore.setEnabled(ownerScope, enabled);
    return res.json({
      success: true,
      ownerScope,
      enabled: globalTrustMemoryStore.isMemoryEnabled(ownerScope)
    });
  });

// 1. Landing page / main pre-investigation dashboard
app.get('/', (req, res) => {
  res.sendFile(path.join(rootDir, 'index.html'));
});

// 2. Investigation console routes
app.get('/investigate', (req, res) => {
  res.sendFile(path.join(rootDir, 'investigation.html'));
});

app.get('/console', (req, res) => {
  res.sendFile(path.join(rootDir, 'investigation.html'));
});

app.get('/investigation', (req, res) => {
  res.sendFile(path.join(rootDir, 'investigation.html'));
});

app.get('/investigation.html', (req, res) => {
  res.sendFile(path.join(rootDir, 'investigation.html'));
});

// Only explicitly referenced vendor assets are public. Serving the repository
// root would expose local source, audit documents, and screenshot files.
app.use('/vendor', express.static(path.join(rootDir, 'vendor'), { dotfiles: 'deny', index: false }));
app.get('/workspace/reverse_engineer.js', (req, res) => res.sendFile(path.join(rootDir, 'workspace', 'reverse_engineer.js')));

// ── Case Management REST API ──────────────────────────────────────────────

/**
 * POST /api/cases
 * Create and execute a new forensic investigation case
 */
app.post('/api/cases', (req, res) => {
  const ip = req.socket.remoteAddress || 'unknown';
  if (!consumeLimit(requestBuckets, `create:${ip}`, { limit: rateLimits.createPerMinute || 20, windowMs: 60_000 })) {
    return res.status(429).json({ error: 'Investigation creation rate limit reached.' });
  }
  if (cases.size >= maxCases) return res.status(503).json({ error: 'Investigation capacity reached.' });
  let activeCases = 0;
  for (const item of cases.values()) if (!item.schema?.completedAt && ![CASE_STATE.COMPLETED, CASE_STATE.FAILED, CASE_STATE.INCOMPLETE, CASE_STATE.BLOCKED].includes(item.schema?.status)) activeCases++;
  if (activeCases >= activeCaseLimit) return res.status(429).json({ error: 'Investigation concurrency limit reached.' });
  const { target, targetType, expectedContext, inspectionMode, consentConfirmed, captureDelayMs, interactive, autonomousObservation, reusableEvidence, executionMode, aiConsentConfirmed } = req.body || {};
  if (executionMode !== undefined) {
    if (!Object.values(EXECUTION_MODE).includes(executionMode)) return res.status(400).json({ error: 'executionMode must be MANUAL or AUTONOMOUS.' });
    if (interactive !== true) return res.status(400).json({ error: 'An execution mode applies to an interactive Mode C browser session.' });
    if (executionMode === EXECUTION_MODE.AUTONOMOUS && aiConsentConfirmed !== true) return res.status(400).json({ error: 'Autonomous AI Investigation needs explicit consent for the AI to act in the isolated browser.' });
  }
  if (!target || typeof target !== 'string' || Buffer.byteLength(target, 'utf8') > 4096 || target.trim().length === 0) {
    return res.status(400).json({ error: 'Field "target" is required.' });
  }
  if (targetType !== undefined && !['URL', 'QR', 'UPI'].includes(targetType)) return res.status(400).json({ error: 'Invalid target type.' });
  if (expectedContext !== undefined && (typeof expectedContext !== 'string' || expectedContext.length > 1000)) return res.status(400).json({ error: 'Invalid expected context.' });

  const cleanTarget = target.trim();
  const selectedMode = inspectionMode || INSPECTION_MODE.URL_ONLY;
  if (!Object.values(INSPECTION_MODE).includes(selectedMode)) return res.status(400).json({ error: 'Invalid inspection mode.' });
  if (selectedMode === INSPECTION_MODE.ISOLATED_LIVE && captureDelayMs !== undefined && ![0, 5000, 10000].includes(captureDelayMs)) {
    return res.status(400).json({ error: 'captureDelayMs must be 0, 5000, or 10000.' });
  }
  if (interactive !== undefined && typeof interactive !== 'boolean') return res.status(400).json({ error: 'interactive must be a boolean.' });
  if (autonomousObservation !== undefined && typeof autonomousObservation !== 'boolean') return res.status(400).json({ error: 'autonomousObservation must be a boolean.' });
  if (interactive && selectedMode !== INSPECTION_MODE.ISOLATED_LIVE) return res.status(400).json({ error: 'Interactive sessions require isolated live inspection.' });
  if (autonomousObservation && selectedMode !== INSPECTION_MODE.ISOLATED_LIVE) return res.status(400).json({ error: 'Autonomous observation requires isolated live inspection.' });
  if (interactive && autonomousObservation) return res.status(400).json({ error: 'Choose either interactive controls or autonomous observation.' });
  if ([INSPECTION_MODE.MODE_B, INSPECTION_MODE.ISOLATED_LIVE].includes(selectedMode) && consentConfirmed !== true) {
    return res.status(400).json({ error: 'Explicit consent is required before active HTTP tracing or isolated live inspection.' });
  }
  // Continue an extension-created case: only an operator who holds access to it, for the same URL.
  let continued = null;
  const { continuesCaseId } = req.body || {};
  if (typeof continuesCaseId === 'string' && /^TL-\d{4}-\d{4}-\d{4}-[A-Z0-9]{3,12}$/.test(continuesCaseId)) {
    const previous = cases.get(continuesCaseId);
    const identityOf = value => { const parsed = validateExtensionTarget(value); return parsed ? extensionUrlIdentity(parsed.href) : null; };
    if (previous?._extensionGrants && hasCaseAccess(req, continuesCaseId, previous) && identityOf(cleanTarget) &&
      [previous._extensionUrlIdentity, identityOf(previous.target)].includes(identityOf(cleanTarget))) continued = previous;
  }
  const icase = InvestigationEngine.createCase(cleanTarget, targetType || 'URL', selectedMode);
  const caseAccess = createCaseAccessCredential();
  if (continued) {
    icase._extensionGrants = new Set(continued._extensionGrants);
    icase._extensionCaseAccessVerifiers = new Map(continued._extensionCaseAccessVerifiers || []);
    // The original token must keep opening the follow-on case from the panel's report link.
    if (continued._caseAccessVerifier) icase._extensionCaseAccessVerifiers.set(randomUUID(), continued._caseAccessVerifier);
    (continued._followOnCaseIds ||= []).push(icase.id);
  }
  // Keep only a verifier on the in-memory case. The raw credential is returned
  // once to the authenticated creator and stored by browsers in an HttpOnly cookie.
  icase._caseAccessVerifier = caseAccess.verifier;
  icase._caseAccessExpiresAt = Date.now() + sessionTtlMs;
  icase.schema.captureDelayMs = selectedMode === INSPECTION_MODE.ISOLATED_LIVE ? (captureDelayMs ?? 10000) : 10000;
  icase.schema.screenshotCapture.captureDelayMs = icase.schema.captureDelayMs;
  if (autonomousObservation) icase.schema.autonomousInspection = { enabled: true, status: 'QUEUED', createdAt: Date.now(), startedAt: null, completedAt: null,
    limits: { maxScrollOperations: 8, maxScrollPixels: 6400, maxTextCharacters: 24000, maxDurationMs: 12000 },
    observations: null, limitations: ['Observation only: no links, buttons, forms, or other controls are activated.', 'Scroll reveals content but does not guarantee all page content was inspected.'] };
  if (selectedMode === INSPECTION_MODE.MODE_B) icase.schema.modeBConsentAt = Date.now();
  if (selectedMode === INSPECTION_MODE.ISOLATED_LIVE) icase.schema.modeCConsentAt = Date.now();
  if (interactive) {
    // Unspecified means manual: the investigator runs only for a case that was explicitly created for it.
    icase.schema.execution = createExecution(executionMode === EXECUTION_MODE.AUTONOMOUS ? EXECUTION_MODE.AUTONOMOUS : EXECUTION_MODE.MANUAL);
    icase._lastHeartbeatAt = Date.now();
    icase.schema.interactiveSession = { enabled: true, status: 'STARTING', startedAt: Date.now(), maxDurationMs: DEFAULT_INTERACTIVE_SESSION_MS, idleTimeoutMs: idleMs,
      maxActions: MAX_INTERACTIVE_ACTIONS, actionCount: 0, screenshotCount: 0, maxScreenshots: MAX_INTERACTIVE_SCREENSHOTS,
      currentUrl: redactSensitiveUrl(cleanTarget), events: [], limitations: ['Form submissions, downloads, permissions, popups, and sensitive controls are blocked.'] };
    icase.schema.interactiveObservationSummary = buildInteractiveObservationSummary(icase.id, []);
  }
  if (expectedContext) {
    icase.schema.expectedContext = expectedContext;
  }
  cases.set(icase.id, icase);
  res.setHeader('Set-Cookie', `trustlayer_case_${icase.id}=${caseAccess.token}; Path=/api; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(sessionTtlMs / 1000)}${cookieSecure ? '; Secure' : ''}`);

  // SSE client set
  icase._sseClients = new Set();

  // Broadcast events to SSE subscribers
  icase.on('*', (msg) => {
    syncExecution(icase);
    const payload = `data: ${JSON.stringify(msg)}\n\n`;
    for (const client of icase._sseClients) {
      try { client.write(payload); } catch {}
    }
  });

  if (interactive) {
    icase._publishInteractiveObservation = createInteractiveObservationPublisher(icase);
    icase.schema.interactiveObservationSummary = buildInteractiveObservationSummary(icase.id, icase.schema.interactiveSession.events);
    syncActionJourneys(icase.schema);
  }

  const isModeC = selectedMode === INSPECTION_MODE.ISOLATED_LIVE;
  const executionPath = isModeC ? 'LEGACY_MODE_C' : 'ORCHESTRATOR';

  // Execute pipeline in background
  if (isModeC) {
    attachModeCEnrichment(icase);
    Promise.resolve().then(() => investigateCase(icase)).catch((err) => {
      icase.log('PIPELINE EXCEPTION: internal processing failure', 'error');
    });
  } else {
    icase.schema.emit = (ev, data) => icase.emit(ev, data);
    Promise.resolve().then(async () => {
      try {
        icase.setStage(CASE_STATE.NORMALIZING);
        await orchestrator.startDeepInvestigation({
          caseSchema: icase.schema,
          reusableEvidence: Array.isArray(reusableEvidence) ? reusableEvidence : [],
          consentConfirmed: consentConfirmed === true,
          interactive: false,
          autonomous: false,
          abortSignal: icase._abortSignal || icase._abortController?.signal || null
        });
        syncActionJourneys(icase.schema);
        icase.schema.status = CASE_STATE.COMPLETED;
        icase.schema.lifecycleState = 'completed';
        icase.schema.completedAt = Date.now();
        InvestigationEngine.CASE_HISTORY.set(icase.id, icase.schema);
        icase.setStage(CASE_STATE.COMPLETED);
        icase.emit('complete', icase.schema);
      } catch (err) {
        icase.log(`ORCHESTRATOR EXCEPTION: ${err.message}`, 'error');
        icase.schema.status = CASE_STATE.FAILED;
        icase.schema.lifecycleState = 'failed';
        icase.schema.completedAt = Date.now();
        InvestigationEngine.CASE_HISTORY.set(icase.id, icase.schema);
        icase.emit('complete', icase.schema);
      }
    });
  }

  res.status(201).json({
    caseId: icase.id,
    caseAccessToken: caseAccess.token,
    target: icase.target,
    status: icase.status,
    currentStage: icase.currentStage,
    inspectionMode: icase.schema.inspectionMode,
    executionPath,
    interactiveEnabled: icase.schema.interactiveSession?.enabled === true,
    autonomousObservationEnabled: icase.schema.autonomousInspection?.enabled === true,
    createdAt: icase.schema.createdAt
  });
});

/**
 * POST /api/cases/:id/live-inspect
 * Explicitly trigger Mode C (Isolated Live Inspection) with user consent
 */
app.post('/api/cases/:id/live-inspect', (req, res) => {
  const ip = req.socket.remoteAddress || 'unknown';
  if (!consumeLimit(requestBuckets, `live:${ip}`, { limit: rateLimits.livePerMinute || 10, windowMs: 60_000 })) return res.status(429).json({ error: 'Live inspection rate limit reached.' });
  const icase = findCase(req, res);
  if (!icase) {
    return res.status(404).json({ error: 'Case not found' });
  }
  if (icase.schema.lifecycleState === 'running') return res.status(409).json({ error: 'Investigation is already running.' });

  const { consentConfirmed, captureDelayMs } = req.body || {};
  if (!consentConfirmed) {
    return res.status(400).json({ error: 'Explicit user consent is required to execute live inspection.' });
  }
  if (captureDelayMs !== undefined && ![0, 5000, 10000].includes(captureDelayMs)) {
    return res.status(400).json({ error: 'captureDelayMs must be 0, 5000, or 10000.' });
  }

  // The upgrade reuses this case, so an HTTP check already made on it is kept for the record.
  const priorProbe = icase.schema.redirectAssessment || icase.schema.orchestrationResult?.taskResults?.task_comm?.output?.redirectAssessment;
  if (priorProbe?.status && icase.schema.inspectionMode !== INSPECTION_MODE.ISOLATED_LIVE) {
    icase.schema.priorHttpRecon = { status: priorProbe.status, hopsCount: priorProbe.hopsCount ?? null, error: priorProbe.error ?? null, blockedReason: priorProbe.blockedReason ?? null, limitations: priorProbe.limitations ?? [] };
  }
  icase.schema.inspectionMode = INSPECTION_MODE.ISOLATED_LIVE;
  icase.schema.captureDelayMs = captureDelayMs ?? icase.schema.captureDelayMs ?? 10000;
  icase.schema.screenshotCapture = { status: 'STARTING', captureDelayMs: icase.schema.captureDelayMs,
    countdownStartedAt: null, countdownEndsAt: null, capturedAt: null };
  // A reinspection must leave the previous terminal state immediately so SSE/UI
  // consumers can show live progress instead of retaining stale INCOMPLETE.
  icase.schema.status = CASE_STATE.NORMALIZING;
  icase.schema.completedAt = null;
  icase._abortController = new AbortController();
  icase._abortSignal = icase._abortController.signal;
  icase.log('OPERATOR AUTHORIZED: Upgrading case to Mode C (Isolated Live Inspection)');
  icase.emit('stage', { stage: 'ISOLATED_LIVE_AUTHORIZED' });

  // Re-run pipeline with Mode C active
  attachModeCEnrichment(icase);
  Promise.resolve().then(() => investigateCase(icase)).catch((err) => {
    icase.log('LIVE INSPECTION EXCEPTION: internal processing failure', 'error');
  });

  res.json({
    caseId: icase.id,
    mode: INSPECTION_MODE.ISOLATED_LIVE,
    status: icase.status,
    message: 'Isolated Live Inspection started in background worker.'
  });
});

app.post('/api/cases/:id/interactions', async (req, res) => {
  const icase = findCase(req, res);
  if (!icase) return res.status(404).json({ error: 'Case not found' });
  if (!icase.schema.interactiveSession?.enabled || icase.schema.interactiveSession.status !== 'RUNNING') return res.status(409).json({ error: 'Interactive session is unavailable.' });
  icase._lastHeartbeatAt = Date.now();
  // Actor separation: while the AI investigator drives the session, manual actions are refused
  // so that every action keeps a single, unambiguous attribution.
  // The one exception: the investigator is waiting at an access barrier for a person to act.
  syncExecution(icase);
  if (!userMayAct(icase.schema.execution)) return res.status(409).json({ error: icase.schema.execution.state === EXECUTION_STATE.MANUAL_BROWSER_STARTING ? 'The isolated browser is not ready yet.' : 'This browser is controlled by the AI investigator and is read-only for you. Stop the investigation and start a Manual Live Browser case to interact.', errorCode: 'NOT_IN_CONTROL' });
  if (icase._aiInvestigator?.status === INVESTIGATION_STATUS.RUNNING && !icase._aiInvestigator.barrier && icase.schema.execution?.state !== EXECUTION_STATE.MANUAL_HANDOVER) return res.status(409).json({ error: 'The AI investigator is controlling this session. Cancel it to resume manual control.', errorCode: 'AI_INVESTIGATOR_ACTIVE' });
  const validation = validateInteractiveAction(req.body?.action);
  if (!validation.valid) {
    icase._publishInteractiveObservation?.({ type: 'action_rejected', observation: 'Investigator action rejected by the interaction schema.' });
    return res.status(400).json({ error: 'Invalid interaction action.', errorCode: 'INVALID_ACTION', details: validation.errors });
  }
  const action = req.body.action;
  const actionId = req.body.actionId;
  if (actionId !== undefined && (typeof actionId !== 'string' || !/^[a-f0-9]{32}$/.test(actionId))) {
    return res.status(400).json({ error: 'Invalid interaction request identifier.' });
  }
  const fingerprint = actionId ? createHmac('sha256', interactiveIdempotencyKey).update(JSON.stringify(action)).digest('hex') : null;
  const useIdempotency = Boolean(actionId && action.type !== 'pointer_move');
  const now = Date.now();
  let requestCache = icase._interactiveActionRequests;
  if (!requestCache) icase._interactiveActionRequests = requestCache = new Map();
  if (useIdempotency) {
    const existing = requestCache.get(actionId);
    if (existing) {
      if (existing.fingerprint !== fingerprint) return res.status(409).json({ error: 'Interaction request identifier was already used for a different action.' });
      const cached = await existing.promise;
      return res.status(cached.status).json(cached.body);
    }
  }

  const execute = async () => {
    if (action.type === 'screenshot' && icase.schema.interactiveSession.screenshotCount >= MAX_INTERACTIVE_SCREENSHOTS) {
      return { status: 429, body: { error: 'Interactive screenshot limit reached.' } };
    }
    const pointerMove = action.type === 'pointer_move';
    const category = pointerMove ? 'pointer' : 'discrete';
    const capacity = pointerMove ? INTERACTION_POINTER_BURST : INTERACTION_DISCRETE_BURST;
    const refillPerMinute = pointerMove ? INTERACTION_POINTER_PER_MINUTE : INTERACTION_DISCRETE_PER_MINUTE;
    if (!consumeTokenBucket(interactionBuckets, `interact:${category}:${req.socket.remoteAddress || 'unknown'}:${icase.id}`,
      { capacity, refillPerMinute })) {
      return { status: 429, body: { error: 'Interaction request rate limit reached.', errorCode: 'RATE_LIMITED' } };
    }
    if (!pointerMove) icase._publishInteractiveObservation?.({ type: 'action_accepted', observation: `Investigator ${action.type} action accepted for worker validation.`,
      actionCorrelationId: actionId, telemetry: { actionType: action.type } });
    const result = await globalJobController.interact(icase.id, action, actionId);
    if (!result.ok) {
      if (!pointerMove) icase._publishInteractiveObservation?.({ type: 'action_rejected', observation: 'Investigator action was rejected by the worker session or destination policy.',
        actionCorrelationId: actionId, telemetry: { actionType: action.type } });
      return { status: 409, body: { error: result.error, ...(result.errorCode ? { errorCode: result.errorCode } : {}) } };
    }
    if (!pointerMove) icase.schema.interactiveSession.actionCount++;
    icase.schema.interactiveSession.currentUrl = result.url || icase.schema.interactiveSession.currentUrl;
    if (pointerMove) return { status: 200, body: { ok: true, action: result.action, url: result.url, hover: result.hover || null,
      hoverTrace: result.hover ? buildLiveHoverActionTrace({ caseSchema: icase.schema, observation: result.hover }) : null } };
    if (result.screenshotBase64) {
      try {
        const bytes = Buffer.from(result.screenshotBase64, 'base64');
        if (bytes.length < 1000 || bytes.length > 5 * 1024 * 1024 || bytes.readUInt32BE(16) > 1280 || bytes.readUInt32BE(20) > 800 || !bytes.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10]))) throw new Error('invalid image');
        const artifactId = randomUUID().replaceAll('-', '');
        const storageRoot = path.resolve(rootDir, 'data', 'screenshots');
        fs.mkdirSync(storageRoot, { recursive: true });
        const artifactPath = path.resolve(storageRoot, `${icase.id}-interactive-${artifactId}.png`);
        if (!artifactPath.startsWith(storageRoot + path.sep)) throw new Error('invalid path');
        fs.writeFileSync(artifactPath, bytes, { flag: 'wx', mode: 0o600 });
        if (!icase._interactiveArtifacts) icase._interactiveArtifacts = new Map();
        icase._interactiveArtifacts.set(artifactId, artifactPath);
        const evidence = icase.addEvidence('OBSERVED', 'screenshot', 'Interactive Browser Screenshot Captured', 'A bounded viewport screenshot was captured in the isolated worker.', { artifactId, bytes: bytes.length });
        icase.schema.interactiveSession.screenshotCount++;
        icase._publishInteractiveObservation?.({ type: 'screenshot', observation: 'Interactive screenshot captured; evidence reference recorded.', url: result.url,
          actionCorrelationId: actionId, evidenceRefs: [evidence.id] });
        return { status: 200, body: { ok: true, action: result.action, url: result.url, artifactId, evidenceId: evidence.id } };
      } catch { return { status: 502, body: { error: 'Screenshot artifact was rejected.' } }; }
    }
    if (action.type === 'trace_element' && result.elementTrace && typeof result.elementTrace === 'object') {
      const journey = buildElementJourney(result.elementTrace, { caseId: icase.id });
      const evidence = icase.addEvidence('OBSERVED', 'action_trace', `Element trace: ${String(journey.element?.label || 'selected element').slice(0, 80)}`,
        journey.outcome.summary, { traceId: journey.traceId, decision: journey.decision, stopCode: journey.stopCode, steps: journey.steps.length });
      journey.evidenceId = evidence.id;
      if (!Array.isArray(icase.schema.elementTraces)) icase.schema.elementTraces = [];
      icase.schema.elementTraces.push(journey);
      if (icase.schema.elementTraces.length > 25) icase.schema.elementTraces.splice(0, icase.schema.elementTraces.length - 25);
      icase._publishInteractiveObservation?.({ type: 'action_completed', observation: `Element trace: ${journey.outcome.summary}`, url: result.url, telemetry: { actionType: 'trace_element' },
        actionCorrelationId: actionId, evidenceRefs: [evidence.id] });
      icase.emit?.('element_trace', { traceId: journey.traceId });
      return { status: 200, body: { ok: true, action: result.action, url: result.url, elementJourney: journey } };
    }
    icase._publishInteractiveObservation?.({ type: `action_${result.action}`, observation: `Investigator ${result.action} action completed.`,
      url: result.url, actionCorrelationId: actionId });
    return { status: 200, body: { ok: true, action: result.action, url: result.url,
      ...(result.typed ? { typed: true } : {}), ...(result.targetKind ? { targetKind: result.targetKind } : {}),
      ...(result.navigationChanged ? { navigationChanged: true } : {}) } };
  };

  let execution;
  if (useIdempotency) {
    if (requestCache.size >= MAX_INTERACTIVE_ACTIONS) return res.status(429).json({ error: 'Interactive action id capacity reached for this session.' });
    const entry = { fingerprint, settled: false, promise: null };
    entry.promise = execute().then(outcome => { entry.settled = true; return outcome; }, () => {
      entry.settled = true;
      return { status: 502, body: { error: 'Interaction request could not be completed.' } };
    });
    requestCache.set(actionId, entry);
    execution = entry.promise;
  } else execution = execute();
  const outcome = await execution;
  return res.status(outcome.status).json(outcome.body);
});

app.get('/api/cases/:id/interactive-viewport', async (req, res) => {
  const icase = findCase(req, res);
  if (!icase) return res.status(404).json({ error: 'Interactive viewport unavailable.' });
  const sessionStatus = icase.schema.interactiveSession?.status;
  const sessionEnded = ['ENDED', 'CANCELLED', 'FAILED', 'COMPLETED'].includes(sessionStatus) &&
    icase.schema.liveInspection?.runtimeSessionActive !== true;
  if (sessionEnded) return res.status(204).end();
  icase._lastHeartbeatAt = Date.now();
  if (!icase.schema.interactiveSession?.enabled || icase.schema.interactiveSession.status !== 'RUNNING' ||
      icase.schema.liveInspection?.runtimeSessionActive !== true) {
    return res.status(409).json({ error: 'Interactive viewport is unavailable.' });
  }
  if (!consumeLimit(requestBuckets, `viewport:${req.socket.remoteAddress || 'unknown'}:${icase.id}`, { limit: 2, windowMs: 1000 })) {
    return res.status(429).json({ error: 'Interactive viewport refresh is rate limited.' });
  }
  const frame = await globalJobController.captureViewport(icase.id);
  // Cancellation or worker termination can race an in-flight capture. Do not
  // publish a stale frame or turn an expected terminal transition into 409.
  const latestStatus = icase.schema.interactiveSession?.status;
  if (['ENDED', 'CANCELLED', 'FAILED', 'COMPLETED'].includes(latestStatus) &&
      icase.schema.liveInspection?.runtimeSessionActive !== true) return res.status(204).end();
  // A rate-limited capture is not a disconnection: report it so the client keeps its connected state.
  if (!frame?.ok && frame?.errorCode === 'RATE_LIMITED') return res.status(429).json({ error: 'Interactive viewport refresh is rate limited.' });
  if (!frame?.ok || typeof frame.viewportBase64 !== 'string') return res.status(409).json({ error: 'Interactive viewport disconnected.' });
  // Set when the frame shows a separate comparison session rather than the primary browser page.
  if (typeof frame.frameContext === 'string') res.setHeader('X-TrustLayer-Frame-Context', encodeURIComponent(frame.frameContext.slice(0, 120)));
  try {
    const bytes = Buffer.from(frame.viewportBase64, 'base64');
    if (bytes.length < 256 || bytes.length > MAX_INTERACTIVE_VIEWPORT_FRAME_BYTES || bytes[0] !== 0xff || bytes[1] !== 0xd8 || bytes[2] !== 0xff) {
      return res.status(502).json({ error: 'Interactive viewport frame was rejected.' });
    }
    res.setHeader('Content-Type', 'image/jpeg');
    res.setHeader('Cache-Control', 'private, no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Length', String(bytes.length));
    return res.end(bytes);
  } catch { return res.status(502).json({ error: 'Interactive viewport frame was rejected.' }); }
});

app.get('/api/cases/:id/interactive-artifacts/:artifactId', (req, res) => {
  const icase = findCase(req, res);
  if (!icase) return res.status(404).json({ error: 'Artifact unavailable.' });
  const artifactId = req.params.artifactId;
  const artifactPath = /^[a-f0-9]{32}$/.test(artifactId) ? icase._interactiveArtifacts?.get(artifactId) : null;
  if (!artifactPath) return res.status(404).json({ error: 'Artifact unavailable.' });
  try {
    const root = fs.realpathSync(path.resolve(rootDir, 'data', 'screenshots'));
    const real = fs.realpathSync(artifactPath);
    const stat = fs.statSync(real);
    if (!real.startsWith(root + path.sep) || !stat.isFile() || stat.size > 5 * 1024 * 1024) return res.status(404).json({ error: 'Artifact unavailable.' });
    res.type(real.endsWith('.jpg') ? 'jpeg' : 'png').sendFile(real);
  } catch { res.status(404).json({ error: 'Artifact unavailable.' }); }
});

/**
 * POST /api/cases/:id/cancel-live
 * Abort active live inspection
 */
function syncExecution(icase) {
  const execution = icase?.schema?.execution;
  if (!execution) return;
  const inv = icase._aiInvestigator;
  reconcile(execution, { sessionStatus: icase.schema.interactiveSession?.status,
    investigator: inv ? { status: inv.status, paused: inv.paused, barrier: inv.barrier, stopReason: inv.stopReason } : null });
}

// The investigator reaches the browser only while it is the controller; a stopped or paused run sends nothing.
function controlledDriver(icase, driver) {
  return { async act(action) {
    syncExecution(icase);
    const execution = icase.schema.execution;
    const authorisedByUser = icase._aiInvestigator?.userActionInProgress && execution?.state === EXECUTION_STATE.COMPLETED;
    if (execution && execution.controller !== 'INVESTIGATOR' && !authorisedByUser && execution.state !== EXECUTION_STATE.AUTONOMOUS_PAUSED) {
      return { ok: false, errorCode: 'NOT_IN_CONTROL', error: 'The investigator does not control this browser.' };
    }
    if (execution?.state === EXECUTION_STATE.AUTONOMOUS_PAUSED && !authorisedByUser) return { ok: false, errorCode: 'NOT_IN_CONTROL', error: 'The investigation is paused.' };
    return driver.act(action);
  } };
}

// Stops a case's live browser: the same steps whether a person asked or the session sat unused.
function stopLive(icase, note) {
  if (icase._aiInvestigator?.status === INVESTIGATION_STATUS.RUNNING) icase._aiInvestigator.cancel?.();
  if (icase.schema.execution) transition(icase.schema.execution, EXECUTION_STATE.STOPPED, { actor: 'USER', reason: 'The live browser was stopped' });
  if (icase._abortController) icase._abortController.abort();
  if (icase.schema.interactiveSession?.enabled && icase.schema.interactiveSession.status === 'RUNNING') {
    icase.schema.interactiveSession.status = 'CANCELLED';
    icase.schema.interactiveSession.endedAt = Date.now();
  }
  const wasCompleted = icase.schema.status === CASE_STATE.COMPLETED;
  if (icase.schema.liveInspection) {
    icase.schema.liveInspection.runtimeSessionActive = false;
    icase.schema.liveInspection.runtimeSessionEndedAt = Date.now();
  }
  if (!wasCompleted) icase.schema.status = CASE_STATE.INCOMPLETE;
  if (!wasCompleted) icase.schema.lifecycleState = 'cancelled';
  icase.log(note(wasCompleted), 'warn');
  icase.emit('complete', icase.schema);
}

function closeIdleSessions(now = Date.now()) {
  for (const icase of cases.values()) {
    const session = icase.schema?.interactiveSession;
    if (!session?.enabled) continue;
    // An investigation in progress is use of the session, whether or not anyone is watching.
    const investigating = icase._aiInvestigator?.status === INVESTIGATION_STATUS.RUNNING && !icase._aiInvestigator.barrier;
    if (investigating) { icase._lastHeartbeatAt = now; continue; }
    if (!isIdleSession({ status: session.status, lastHeartbeatAt: icase._lastHeartbeatAt, investigating }, now, idleMs)) continue;
    icase._sessionEndReason = 'IDLE_TIMEOUT';
    session.endedReason = 'IDLE_TIMEOUT';
    icase._aiInvestigator?.cancel?.();
    stopLive(icase, () => 'LIVE BROWSER SESSION CLOSED AFTER BEING IDLE');
  }
}
const idleSweep = setInterval(() => { try { closeIdleSessions(); } catch {} }, idleSweepMs);
idleSweep.unref?.();

app.post('/api/cases/:id/cancel-live', (req, res) => {
  const icase = findCase(req, res);
  if (!icase) {
    return res.status(404).json({ error: 'Case not found' });
  }

  const alreadyStopped = icase._abortController?.signal?.aborted === true &&
    icase.schema.liveInspection?.runtimeSessionActive !== true &&
    (!icase.schema.interactiveSession?.enabled || ['ENDED', 'CANCELLED', 'FAILED', 'COMPLETED'].includes(icase.schema.interactiveSession.status));
  if (alreadyStopped) return res.json({ message: 'Live inspection already stopped', caseId: icase.id, alreadyStopped: true });

  stopLive(icase, wasCompleted => (wasCompleted ? 'LIVE BROWSER SESSION STOPPED BY OPERATOR' : 'LIVE INSPECTION CANCELLED BY OPERATOR'));

  res.json({ message: 'Live inspection cancelled', caseId: icase.id });
});

/**
 * GET /api/cases
 * List recent investigation cases
 */
app.get('/api/cases', (req, res) => {
  const list = [];
  const recent = [...cases.entries()].slice(-100).reverse();
  for (const [id, icase] of recent) {
    if (!hasCaseAccess(req, id, icase)) continue;
    list.push({
      id,
      target: icase.target,
      status: icase.status,
      currentStage: icase.currentStage,
      inspectionMode: icase.schema.inspectionMode || 'URL_ONLY',
      assessment: icase.assessment,
      evidenceCount: icase.evidence.length,
      createdAt: icase.schema.createdAt,
      completedAt: icase.schema.completedAt,
      isDemo: icase.isDemo
    });
  }
  res.json({ cases: list });
});

/**
 * GET /api/cases/:id
 * Retrieve complete structured case schema
 */
app.get('/api/cases/:id', (req, res) => {
  const icase = findCase(req, res);
  if (!icase) {
    return res.status(404).json({ error: 'Case not found' });
  }
  syncExecution(icase);
  res.json(icase.schema);
});

// An autonomous investigation owns its browser. There is no take-over and no return: stop it and start a Manual Live Browser case.
const readOnlyNotice = (req, res) => {
  const icase = findCase(req, res);
  if (!icase) return res.status(404).json({ error: 'Case not found.' });
  res.status(409).json({ error: 'The autonomous investigation controls this browser and it is read-only for you. Stop the investigation, then start a Manual Live Browser case if you want to interact.', errorCode: 'AUTONOMOUS_READ_ONLY' });
};
app.post('/api/cases/:id/execution/handover', readOnlyNotice);
app.post('/api/cases/:id/execution/resume', express.json({ limit: '2kb' }), readOnlyNotice);

/**
 * GET /api/cases/:id/intelligence-views
 * Domain & Host, Network & Behaviour, Data Flow Topology, Trust Breakpoints and
 * Drift Analysis for one case, derived together so they share finding ids and
 * evidence references. Drift uses only the authenticated operator's Trust Memory.
 */
app.get('/api/cases/:id/intelligence-views', (req, res) => {
  const icase = findCase(req, res);
  if (!icase) return res.status(404).json({ error: 'Case not found' });
  try {
    let domain = icase.schema.trustMemory?.registrableDomain || icase.schema.driftAssessment?.registrableDomain || null;
    if (!domain) { try { domain = parseDomainAnatomy(new URL(icase.schema.target).hostname).registrableDomain || null; } catch { domain = null; } }
    const memoryVersions = domain ? globalTrustMemoryStore.getAllVersions(OPERATOR_MEMORY_SCOPE, domain) : [];
    res.setHeader('Cache-Control', 'no-store');
    return res.json(buildCaseIntelligenceViews(icase.schema, { memoryVersions }));
  } catch {
    return res.status(500).json({ error: 'Intelligence views could not be built for this case.' });
  }
});

app.get('/api/cases/:id/evidence-report', (req, res) => {
  const icase = findCase(req, res);
  if (!icase) return res.status(404).json({ error: 'Case not found' });
  return res.json(buildEvidenceReport(icase.schema));
});

/**
 * GET /api/cases/:id/events
 * SSE stream for real-time investigation telemetry
 */
app.get('/api/cases/:id/events', (req, res) => {
  const icase = findCase(req, res);
  if (!icase) {
    return res.status(404).json({ error: 'Case not found' });
  }

  if (!icase._sseClients) icase._sseClients = new Set();
  if (sseClients.size >= 128 || icase._sseClients.size >= 8) return res.status(429).json({ error: 'Event stream capacity reached.' });
  res.setHeader('X-Accel-Buffering', 'no');
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    'Connection': 'keep-alive'
  });
  icase._sseClients.add(res);
  sseClients.add(res);
  const heartbeat = setInterval(() => { try { if (!res.writableEnded) res.write(': keepalive\n\n'); } catch {} }, 20_000);
  heartbeat.unref?.();
  const closeTimer = setTimeout(() => res.end(), 30 * 60_000);
  closeTimer.unref?.();

  // Send current schema snapshot immediately
  res.write(`data: ${JSON.stringify({ event: 'snapshot', schema: icase.schema })}\n\n`);

  let streamClosed = false;
  const closeStream = () => {
    if (streamClosed) return;
    streamClosed = true;
    clearInterval(heartbeat);
    clearTimeout(closeTimer);
    icase._sseClients.delete(res);
    sseClients.delete(res);
  };
  res.once('close', closeStream);
  req.once('aborted', closeStream);
});

/**
 * POST /api/cases/:id/cancel
 */
app.post('/api/cases/:id/cancel', (req, res) => {
  const icase = findCase(req, res);
  if (!icase) {
    return res.status(404).json({ error: 'Case not found' });
  }

  if (icase._abortController) {
    icase._abortController.abort();
  }
  if (icase.schema.interactiveSession?.enabled && icase.schema.interactiveSession.status === 'RUNNING') {
    icase.schema.interactiveSession.status = 'CANCELLED';
    icase.schema.interactiveSession.endedAt = Date.now();
  }
  icase.schema.status = CASE_STATE.INCOMPLETE;
  icase.schema.lifecycleState = 'cancelled';
  icase.schema.completedAt = Date.now();
  icase.log('INVESTIGATION HALTED BY OPERATOR', 'warn');
  icase.emit('complete', icase.schema);

  res.json({ message: 'Investigation cancelled', caseId: icase.id });
});

// /console is an alias for the unified SPA — keeps legacy bookmarks working

/**
 * GET /api/cases/:id/screenshot
 * Stream validated webpage screenshot artifact
 */
app.get('/api/cases/:id/screenshot', (req, res) => {
  const caseId = req.params.id;

  // 1. Validate Case ID format to block path traversal attempts
  // 2. Enforce case access / existence check
  const icase = cases.get(caseId);
  if (!/^TL-\d{4}-\d{4}-\d{4}-[A-Z0-9]{3,12}$/.test(caseId) || !icase || !hasCaseAccess(req, caseId, icase)) {
    return res.status(404).json({ error: 'Screenshot unavailable.' });
  }

  if (req.query.type !== undefined && req.query.type !== 'initial') return res.status(404).json({ error: 'Screenshot unavailable.' });

  // 3. Resolve path strictly within approved storage root
  const storageRoot = path.resolve(rootDir, 'data', 'screenshots');
  const shotFileName = req.query.type === 'initial' ? `${caseId}-initial.png` : `${caseId}.png`;
  let shotPath = path.resolve(storageRoot, shotFileName);
  if (!shotPath.startsWith(storageRoot + path.sep)) {
    return res.status(403).json({ error: 'Access denied: Path traversal detected' });
  }

  // Fallback to primary screenshot if initial checkpoint doesn't exist
  if (!fs.existsSync(shotPath) && req.query.type === 'initial') {
    shotPath = path.resolve(storageRoot, `${caseId}.png`);
  }

  if (!fs.existsSync(shotPath)) {
    return res.status(404).json({
      error: 'Screenshot unavailable',
      reason: 'No screenshot artifact exists for this case (e.g. Mode A URL-only or failed navigation).'
    });
  }

  try {
    const realRoot = fs.realpathSync(storageRoot);
    const realShot = fs.realpathSync(shotPath);
    if (!realShot.startsWith(realRoot + path.sep)) return res.status(404).json({ error: 'Screenshot unavailable.' });
    const stat = fs.statSync(realShot);
    if (!stat.isFile() || stat.size > 5 * 1024 * 1024) return res.status(404).json({ error: 'Screenshot unavailable.' });
    const header = Buffer.alloc(8);
    const fd = fs.openSync(realShot, 'r');
    try { fs.readSync(fd, header, 0, 8, 0); }
    finally { fs.closeSync(fd); }

    const isPng = header[0] === 0x89 && header[1] === 0x50 && header[2] === 0x4e && header[3] === 0x47 &&
                  header[4] === 0x0d && header[5] === 0x0a && header[6] === 0x1a && header[7] === 0x0a;

    if (!isPng) {
      return res.status(415).json({ error: 'Invalid or corrupt screenshot artifact' });
    }

    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Cache-Control', 'private, max-age=3600');
    const stream = fs.createReadStream(realShot);
    stream.on('error', () => { if (!res.headersSent) res.status(404).json({ error: 'Screenshot unavailable.' }); else res.destroy(); });
    stream.pipe(res);
  } catch {
    res.status(500).json({ error: 'Failed to stream screenshot artifact' });
  }
});

app.get('/console', (req, res) => {
  res.sendFile(path.join(rootDir, 'investigation.html'));
});

// --- Trust Layer 2.0: Autonomous AI Investigator ---
// A third actor, separate from Manual and Autonomous Mode C. It drives an already
// running isolated interactive session through the supervisor, never directly.
app.get('/api/ai-investigator/status', (req, res) => {
  res.json({ model: createModelAdapter().describe(), memory: investigatorMemory.status(),
    note: 'DETERMINISTIC mode needs no model and costs nothing. Local models run through Ollama on this machine; external models are opt-in and paid.' });
});

app.post('/api/cases/:id/ai-investigation', express.json({ limit: '4kb' }), (req, res) => {
  const icase = findCase(req, res);
  if (!icase) return res.status(404).json({ error: 'Case not found' });
  if (req.body?.consentConfirmed !== true) return res.status(400).json({ error: 'Explicit consent is required before the AI investigator acts in the isolated browser.' });
  if (!icase.schema.interactiveSession?.enabled || icase.schema.interactiveSession.status !== 'RUNNING') {
    return res.status(409).json({ error: 'Start an isolated interactive session (Mode C, interactive) first; the AI investigator works inside it.', errorCode: 'SESSION_REQUIRED' });
  }
  // The mode was fixed when the case was created. A manual case never gets an investigator.
  if (icase.schema.execution?.mode === EXECUTION_MODE.MANUAL) return res.status(409).json({ error: 'This case is in manual browser mode, so the AI investigator does not run in it. Create an Autonomous AI Investigation case.', errorCode: 'MANUAL_MODE' });
  if (icase.schema.execution?.state === EXECUTION_STATE.MANUAL_HANDOVER) return res.status(409).json({ error: 'You hold the browser. Return control before starting another run.', errorCode: 'NOT_IN_CONTROL' });
  if (icase._aiInvestigator?.status === INVESTIGATION_STATUS.RUNNING) return res.status(409).json({ error: 'An AI investigation is already running for this case.' });
  const requested = req.body?.budget && typeof req.body.budget === 'object' ? req.body.budget : {};
  const budget = {};
  if (Number.isInteger(requested.maxSteps)) budget.maxSteps = Math.min(400, Math.max(4, requested.maxSteps));
  if (Number.isInteger(requested.maxDurationMs)) budget.maxDurationMs = Math.min(25 * 60_000, Math.max(60_000, requested.maxDurationMs));
  const mode = req.body?.mode === 'RECONSTRUCT' ? 'RECONSTRUCT' : 'INVESTIGATE';
  // The validated case target, never interactiveSession.currentUrl: that value is privacy-redacted.
  const targetUrl = icase.schema.target;
  const bridge = {
    // What the case's own isolated browser load recorded, so a report can say how access went.
    caseFacts: () => {
      const http = icase.schema.priorHttpRecon || icase.schema.httpAnalysis || null;
      const origin = value => { try { return new URL(value).origin; } catch { return null; } };
      const headers = http?.headers || {};
      const urlRisk = icase.schema.urlRiskAssessment ? { riskCategory: icase.schema.urlRiskAssessment.riskCategory, classification: icase.schema.urlRiskAssessment.classification, riskIndex: icase.schema.urlRiskAssessment.riskIndex ?? null, probability: icase.schema.modelPrediction?.probability ?? null } : null;
      return { urlRisk, httpStatus: icase.schema.liveInspection?.httpStatus ?? null, renderStatus: icase.schema.renderStatus ?? null, failureCategory: icase.schema.liveInspection?.failureCategory ?? icase.schema.liveInspection?.failureSummary?.failureCategory ?? null,
        // Mode B's own result, reduced to facts that are safe to carry: statuses, origins, and whether common security headers were present.
        httpRecon: http ? { status: http.status || null, blockedReason: http.blockedReason ? String(http.blockedReason).slice(0, 160) : null, statusCode: Number.isInteger(http.statusCode) ? http.statusCode : null, error: http.error ? String(http.error).slice(0, 200) : null, finalOrigin: origin(http.finalUrl),
          redirects: (http.redirectChain || []).filter(hop => Number(hop.status) >= 300 && Number(hop.status) < 400).slice(0, 10).map(hop => ({ status: hop.status, toOrigin: origin(hop.location), crossOrigin: Boolean(origin(hop.location)) && origin(hop.location) !== origin(http.initialUrl) })),
          securityHeaders: http.status === 'COMPLETED' ? Object.fromEntries(['strict-transport-security', 'content-security-policy', 'x-content-type-options', 'x-frame-options', 'referrer-policy'].map(name => [name, Boolean(headers[name])])) : null } : null };
    },
    addEvidence: (type, category, title, detail, data) => icase.addEvidence(type, category, title, detail, data)?.id || null,
    pushElementTrace: journey => {
      if (!Array.isArray(icase.schema.elementTraces)) icase.schema.elementTraces = [];
      icase.schema.elementTraces.push({ ...journey, actor: 'AI_INVESTIGATOR' });
      if (icase.schema.elementTraces.length > 25) icase.schema.elementTraces.splice(0, icase.schema.elementTraces.length - 25);
    },
    publish: event => { icase.schema.aiInvestigation = investigator.state(); syncExecution(icase); icase.emit?.('ai_investigation', event); },
    // State screenshots captured by the worker are stored as ordinary case artifacts (same storage and access control).
    storeScreenshot: image => {
      if (!image || image.mediaType !== 'image/jpeg' || typeof image.base64 !== 'string') return null;
      const bytes = Buffer.from(image.base64, 'base64');
      if (bytes.length < 256 || bytes.length > 600 * 1024 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
      const artifactId = randomUUID().replaceAll('-', '');
      const storageRoot = path.resolve(rootDir, 'data', 'screenshots');
      fs.mkdirSync(storageRoot, { recursive: true });
      const artifactPath = path.resolve(storageRoot, `${icase.id}-ai-${artifactId}.jpg`);
      if (!artifactPath.startsWith(storageRoot + path.sep)) return null;
      fs.writeFileSync(artifactPath, bytes, { flag: 'wx', mode: 0o600 });
      if (!icase._interactiveArtifacts) icase._interactiveArtifacts = new Map();
      icase._interactiveArtifacts.set(artifactId, artifactPath);
      return artifactId;
    }
  };
  const investigator = new AutonomousInvestigator({ caseId: icase.id, targetUrl, memory: investigatorMemory, caseBridge: bridge, budget,
    model: investigationModel(), driver: controlledDriver(icase, new LiveSessionDriver(investigatorController, icase.id)), mode });
  investigator.assistant = createModelAdapter().describe();
  // Read-only for the user: an access barrier is recorded as a boundary, never waited on or passed by a person.
  investigator.humanInTheLoop = false;
  // Every run is kept so an earlier finished investigation stays reachable after a later one.
  icase._aiInvestigator = investigator;
  (icase._aiInvestigations ||= []).push(investigator);
  icase.schema.aiInvestigation = investigator.state();
  syncExecution(icase);
  icase.log?.('AI INVESTIGATOR AUTHORIZED: adaptive investigation started inside the isolated session.');
  Promise.resolve().then(() => investigator.run()).then(() => { icase.schema.aiInvestigation = investigator.state(); syncExecution(icase); persistInvestigationReport(investigator); })
    .catch(() => { icase.schema.aiInvestigation = { ...investigator.state(), status: INVESTIGATION_STATUS.FAILED }; syncExecution(icase); });
  res.status(202).json({ investigationId: investigator.id, status: investigator.status, model: investigator.model.describe() });
});

app.get('/api/cases/:id/ai-investigation', (req, res) => {
  const icase = findCase(req, res);
  if (!icase?._aiInvestigator) return res.status(404).json({ error: 'No AI investigation for this case.' });
  res.json({ ...icase._aiInvestigator.state(), investigations: (icase._aiInvestigations || [icase._aiInvestigator]).map(item => ({ id: item.id, status: item.status, startedAt: item.startedAt })) });
});

app.post('/api/cases/:id/ai-investigation/cancel', (req, res) => {
  const icase = findCase(req, res);
  if (!icase?._aiInvestigator) return res.status(404).json({ error: 'No AI investigation for this case.' });
  const writing = icase._aiInvestigator.phase === 'REPORTING';
  icase._aiInvestigator.cancel();
  res.json({ ok: true, status: 'CANCELLING', note: writing ? 'Only the summary generation is stopped; the investigation has already finished exploring.' : 'The investigator stops after the current bounded action.' });
});

app.get('/api/cases/:id/ai-investigation/report', (req, res) => {
  const icase = findCase(req, res);
  const investigator = icase?._aiInvestigator;
  if (!investigator?.report) return res.status(404).json({ error: 'The investigation report is not available yet.' });
  // While a continuation or follow-up runs, the attached report describes the previous run.
  if (investigator.status === INVESTIGATION_STATUS.RUNNING) return res.status(409).json({ error: 'The report is being updated; it is available when the investigation finishes.' });
  res.setHeader('Content-Disposition', `attachment; filename="trustlayer-${investigator.id}.json"`);
  res.json(investigator.signed || { report: investigator.report, integrity: null });
});

function persistInvestigationReport(investigator) {
  // Signed reports are kept locally so earlier investigations and their conversations can be reopened.
  try {
    if (!investigator?.signed || !/^AI-[a-f0-9]{8}$/.test(investigator.id)) return;
    const dir = path.resolve(rootDir, 'data', 'investigator_reports');
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(dir, `${investigator.id}.json`), JSON.stringify(investigator.signed), { mode: 0o600 });
    if (investigator.mapText) {
      const maps = path.resolve(rootDir, 'data', 'investigator_maps');
      fs.mkdirSync(maps, { recursive: true, mode: 0o700 });
      fs.writeFileSync(path.join(maps, `${investigator.id}.json`), investigator.mapText, { mode: 0o600 });
    }
  } catch {}
}

// Continue from the retained frontier, twin, evidence and hypotheses (same case, same running session).
app.post('/api/cases/:id/ai-investigation/continue', express.json({ limit: '2kb' }), async (req, res) => {
  const icase = findCase(req, res);
  const inv = icase?._aiInvestigator;
  if (!inv) return res.status(404).json({ error: 'No AI investigation for this case.' });
  if (req.body?.consentConfirmed !== true) return res.status(400).json({ error: 'Explicit consent is required to continue acting in the isolated browser.' });
  if (!icase.schema.interactiveSession?.enabled || icase.schema.interactiveSession.status !== 'RUNNING') return res.status(409).json({ error: 'The isolated browser session is no longer running, so this exploration cannot be continued in it.', errorCode: 'SESSION_REQUIRED' });
  const result = await inv.continueExploration();
  if (!result.ok) return res.status(409).json({ error: result.error });
  res.status(202).json({ ok: true, status: inv.status });
  result.done.then(() => { icase.schema.aiInvestigation = inv.state(); persistInvestigationReport(inv); }).catch(() => {});
});

// Reconstruction report export (built from the same twin, evidence ledger and memory; signed like the investigation report).
app.get('/api/cases/:id/ai-investigation/reconstruction-report', (req, res) => {
  const icase = findCase(req, res);
  const inv = icase?._aiInvestigator;
  if (!inv) return res.status(404).json({ error: 'No AI investigation for this case.' });
  const built = buildReconstructionReport(inv);
  const format = req.query.format === 'markdown' ? 'markdown' : 'json';
  res.setHeader('Content-Disposition', `attachment; filename="trustlayer-reconstruction-${inv.id}.${format === 'markdown' ? 'md' : 'json'}"`);
  if (format === 'markdown') return res.type('text/markdown').send(reconstructionMarkdown(built));
  let signed = null;
  try { signed = signReport(JSON.parse(JSON.stringify(built)), loadSigningKey()); } catch {}
  res.json(signed || { report: built, integrity: null });
});

app.post('/api/cases/:id/ai-investigation/pause', (req, res) => {
  const icase = findCase(req, res);
  if (!icase?._aiInvestigator) return res.status(404).json({ error: 'No AI investigation for this case.' });
  if (icase._aiInvestigator.phase === 'REPORTING') return res.status(409).json({ error: 'Pause is not available while the report is being written.' });
  icase._aiInvestigator.pause();
  syncExecution(icase);
  res.json({ ok: true, note: 'The investigator pauses after the current bounded action.' });
});
app.post('/api/cases/:id/ai-investigation/resume', (req, res) => {
  const icase = findCase(req, res);
  if (!icase?._aiInvestigator) return res.status(404).json({ error: 'No AI investigation for this case.' });
  if (icase.schema.execution?.state === EXECUTION_STATE.MANUAL_HANDOVER) return res.status(409).json({ error: 'You hold the browser. Use Return control, and confirm it.', errorCode: 'NOT_IN_CONTROL' });
  icase._aiInvestigator.resume();
  syncExecution(icase);
  res.json({ ok: true });
});

// Evidence inspector: one ledger record with the experiment and confirmed browser actions that produced it.
app.get('/api/cases/:id/ai-investigation/evidence/:evidenceId', (req, res) => {
  const icase = findCase(req, res);
  const inv = icase?._aiInvestigator;
  if (!inv) return res.status(404).json({ error: 'No AI investigation for this case.' });
  const id = String(req.params.evidenceId);
  const record = inv.ledger.get(id);
  const hypothesis = inv.board.byId(id);
  const step = inv.steps.find(st => (st.evidenceRefs || []).includes(id) || `STEP-${st.n}` === id);
  const node = inv.world.graph.nodes.get(id);
  if (!record && !hypothesis && !step && !node) return res.status(404).json({ error: 'Unknown reference.' });
  const state = record?.data?.stateId ? inv.world.states.get(record.data.stateId) : [...inv.world.states.values()].find(x => (x.evidenceRefs || []).includes(id) || x.stateId === id);
  res.json({ record: record || null, hypothesis: hypothesis || null, node: node || null,
    step: step ? { n: step.n, kind: step.kind, origin: step.origin || 'AUTONOMOUS', experiment: step.experiment, status: step.status, outcome: step.outcome, at: step.at, completedAt: step.completedAt || null,
      browserActions: (step.actions || []).map(n => inv.actionLog.find(a => a.n === n)).filter(Boolean) } : null,
    state: state ? { stateId: state.stateId, title: state.title, screenshots: state.screenshots || [], revisits: state.revisits || [] } : null });
});

// Conversational assistant (streams tokens over SSE when the configured model supports it).
app.post('/api/cases/:id/ai-investigation/chat', express.json({ limit: '16kb' }), async (req, res) => {
  const icase = findCase(req, res);
  // A named earlier investigation of this case can be asked about; otherwise the latest one.
  const wanted = req.body?.investigationId;
  const inv = typeof wanted === 'string' ? (icase?._aiInvestigations || []).find(item => item.id === wanted) : icase?._aiInvestigator;
  if (!inv) return res.status(404).json({ error: wanted ? 'That investigation does not belong to this case.' : 'Start an AI investigation for this case first.' });
  const message = req.body?.message;
  if (typeof message !== 'string' || !message.trim() || message.length > 4000) return res.status(400).json({ error: 'Send a message of 1 to 4000 characters.' });
  const conversationId = typeof req.body?.conversationId === 'string' && /^C-[a-f0-9]{8}$/.test(req.body.conversationId) ? req.body.conversationId : null;
  // Optional focus on one finding ("explain / challenge / evidence for this") — validated, never free-form.
  const focus = req.body?.focus && typeof req.body.focus === 'object' && /^[A-Z_]{3,20}$/.test(String(req.body.focus.kind || '')) &&
    (req.body.focus.ref === undefined || /^[A-Za-z]{1,8}[-:][A-Za-z0-9:._/-]{1,80}$/.test(String(req.body.focus.ref))) ? { kind: req.body.focus.kind, ref: req.body.focus.ref } : null;
  // A local model can think for longer than the server's 30 s idle timeout; the adapter has its own limits.
  req.socket.setTimeout(MODEL_ANSWER_TIMEOUT_MS);
  // Stop generation: when the client aborts, the model request is cancelled.
  const abort = new AbortController();
  res.on('close', () => { if (!res.writableEnded) abort.abort(); });
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive' });
  const send = (event, data) => { try { res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); } catch {} };
  try {
    const result = await conversations.ask(inv, { conversationId, message, focus, signal: abort.signal, caseSchema: icase.schema, onToken: t => send('token', { t }) });
    send('done', result);
  } catch (error) { send('error', { error: 'The assistant could not answer.' }); }
  res.end();
});
app.get('/api/cases/:id/ai-investigation/conversations', (req, res) => {
  const icase = findCase(req, res);
  if (!icase) return res.status(404).json({ error: 'Case not found' });
  res.json({ conversations: investigatorMemory.listConversations({ caseId: icase.id }) });
});
app.get('/api/cases/:id/ai-investigation/conversations/:conversationId', (req, res) => {
  const icase = findCase(req, res);
  const conv = icase ? investigatorMemory.getConversation(req.params.conversationId) : null;
  if (!conv || conv.caseId !== icase.id) return res.status(404).json({ error: 'Conversation not found.' });
  res.json(conv);
});

// A proposal from the conversation runs only when the user explicitly authorises it, and still passes the policy gateway.
app.post('/api/cases/:id/ai-investigation/proposals/:proposalId/authorise', express.json({ limit: '2kb' }), async (req, res) => {
  const icase = findCase(req, res);
  const inv = icase?._aiInvestigator;
  const proposal = inv?.pendingProposals.get(req.params.proposalId);
  if (!proposal) return res.status(404).json({ error: 'Proposal not found or already used.' });
  if (req.body?.consentConfirmed !== true) return res.status(400).json({ error: 'Explicit authorisation is required.' });
  inv.pendingProposals.delete(proposal.id);
  if (proposal.type === 'STOP') { inv.cancel(); return res.json({ ok: true, executed: 'STOP' }); }
  if (proposal.type === 'PAUSE') { inv.pause(); return res.json({ ok: true, executed: 'PAUSE' }); }
  if (proposal.type === 'RESUME') { inv.resume(); return res.json({ ok: true, executed: 'RESUME' }); }
  if (!icase.schema.interactiveSession?.enabled || icase.schema.interactiveSession.status !== 'RUNNING') return res.status(409).json({ error: 'The isolated browser session is no longer running.' });
  const wasRunning = inv.status === INVESTIGATION_STATUS.RUNNING;
  if (wasRunning) { inv.pause(); await new Promise(resolve => setTimeout(resolve, 50)); }
  res.status(202).json({ ok: true, accepted: proposal.type, note: 'Submitted to the policy gateway; progress appears in the reasoning timeline.' });
  inv.runAdditional({ type: proposal.type, target: proposal.target || {}, rationale: `User-authorised: ${proposal.summary}` }, { requestedBy: 'USER_AUTHORISED' })
    .then(result => { icase.schema.aiInvestigation = inv.state(); icase.emit?.('ai_investigation', { type: 'user_action_result', result }); if (!wasRunning) persistInvestigationReport(inv); })
    .catch(() => {}).finally(() => { if (wasRunning) inv.resume(); });
});

// Historical AI investigations (local index) and their persisted signed reports.
app.get('/api/ai-investigations', (req, res) => {
  res.json({ investigations: investigatorMemory.listInvestigations().slice(0, 100) });
});
// Questions about a saved, finished investigation: reopened from its verified signed report, with no browser.
const reopened = new Map();
function reopenSaved(id) {
  let inv = reopened.get(id);
  if (inv) return { inv };
  const file = path.resolve(rootDir, 'data', 'investigator_reports', `${id}.json`);
  if (!fs.existsSync(file)) return { status: 404, error: 'Report not stored.' };
  try { inv = restoreInvestigation(JSON.parse(fs.readFileSync(file, 'utf8')), investigatorMemory); }
  catch { return { status: 409, error: 'The saved report could not be verified, so it is not used.' }; }
  reopened.set(id, inv);
  while (reopened.size > 8) reopened.delete(reopened.keys().next().value);
  return { inv };
}
// Opening the analyst loads the local model and lets it read the facts, so the first question is not the slowest.
app.post('/api/ai-investigations/:investigationId/warm', (req, res) => {
  const id = String(req.params.investigationId);
  if (!/^AI-[a-f0-9]{8}$/.test(id)) return res.status(400).json({ error: 'Invalid investigation id.' });
  const saved = reopenSaved(id);
  if (!saved.inv) return res.status(saved.status).json({ error: saved.error });
  conversations.warm(saved.inv).catch(() => {});
  res.status(202).json({ ok: true });
});
app.post('/api/cases/:id/ai-investigation/warm', express.json({ limit: '1kb' }), (req, res) => {
  const icase = findCase(req, res);
  const wanted = req.body?.investigationId;
  const inv = typeof wanted === 'string' ? (icase?._aiInvestigations || []).find(item => item.id === wanted) : icase?._aiInvestigator;
  if (!inv || icase.schema.execution?.mode === EXECUTION_MODE.MANUAL) return res.status(404).json({ error: 'No such investigation for this case.' });
  // A run still collecting evidence would be re-read anyway, and the CPU belongs to it.
  if (inv.status !== INVESTIGATION_STATUS.RUNNING) conversations.warm(inv, { caseSchema: icase.schema }).catch(() => {});
  res.status(202).json({ ok: true });
});
app.post('/api/ai-investigations/:investigationId/chat', express.json({ limit: '16kb' }), async (req, res) => {
  const id = String(req.params.investigationId);
  if (!/^AI-[a-f0-9]{8}$/.test(id)) return res.status(400).json({ error: 'Invalid investigation id.' });
  const message = req.body?.message;
  if (typeof message !== 'string' || !message.trim() || message.length > 4000) return res.status(400).json({ error: 'Send a message of 1 to 4000 characters.' });
  const saved = reopenSaved(id);
  if (!saved.inv) return res.status(saved.status).json({ error: saved.error });
  const inv = saved.inv;
  const conversationId = typeof req.body?.conversationId === 'string' && /^C-[a-f0-9]{8}$/.test(req.body.conversationId) ? req.body.conversationId : null;
  req.socket.setTimeout(MODEL_ANSWER_TIMEOUT_MS);
  const abort = new AbortController();
  res.on('close', () => { if (!res.writableEnded) abort.abort(); });
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive' });
  const send = (event, data) => { try { res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); } catch {} };
  try {
    const result = await conversations.ask(inv, { conversationId, message, signal: abort.signal });
    // A saved investigation cannot act, so no action is ever proposed from it.
    if (result.message.proposal) { inv.pendingProposals.delete(result.message.proposal.id); delete result.message.proposal; }
    send('done', result);
  } catch { send('error', { error: 'The assistant could not answer.' }); }
  res.end();
});

app.get('/api/ai-investigations/:investigationId/conversations', (req, res) => {
  res.json({ conversations: investigatorMemory.listConversations({}).filter(c => c.investigationId === req.params.investigationId) });
});
app.get('/api/ai-investigations/:investigationId/conversations/:conversationId', (req, res) => {
  const conv = investigatorMemory.getConversation(req.params.conversationId);
  if (!conv || conv.investigationId !== req.params.investigationId) return res.status(404).json({ error: 'Conversation not found.' });
  res.json(conv);
});

app.get('/api/ai-investigations/:investigationId/report', (req, res) => {
  const id = String(req.params.investigationId);
  if (!/^AI-[a-f0-9]{8}$/.test(id)) return res.status(400).json({ error: 'Invalid investigation id.' });
  const file = path.resolve(rootDir, 'data', 'investigator_reports', `${id}.json`);
  if (!fs.existsSync(file)) return res.status(404).json({ error: 'Report not stored.' });
  res.type('json').send(fs.readFileSync(file, 'utf8'));
});

// Behavioural twin, workflows, unknowns, discovery and historical intelligence (live during a run).
app.get('/api/cases/:id/ai-investigation/reconstruction', (req, res) => {
  const icase = findCase(req, res);
  if (!icase) return res.status(404).json({ error: 'Case not found.' });
  const investigator = icase._aiInvestigator;
  // The Reverse Engineer panel polls this for every case; a case without an investigation is not an error.
  if (!investigator) return res.json({ available: false, executionMode: icase.schema.execution?.mode || null });
  const running = investigator.status === INVESTIGATION_STATUS.RUNNING;
  if (!running && investigator.mapState?.status === 'FAILED') return res.json({ available: false, mapStatus: investigator.mapState, investigationId: investigator.id });
  const map = !running && investigator.applicationMap ? investigator.applicationMap : buildApplicationMap(investigator);
  res.json(running ? { ...map, mapStatus: { status: 'GENERATING', reason: 'The investigation is still running; this view updates as it observes.' } } : map);
});

// A saved investigation keeps its map. It is shown only if it matches the hash in that investigation's signed report.
app.get('/api/ai-investigations/:investigationId/reconstruction', (req, res) => {
  const id = String(req.params.investigationId);
  if (!/^AI-[a-f0-9]{8}$/.test(id)) return res.status(400).json({ error: 'Invalid investigation id.' });
  const mapFile = path.resolve(rootDir, 'data', 'investigator_maps', `${id}.json`);
  const reportFile = path.resolve(rootDir, 'data', 'investigator_reports', `${id}.json`);
  if (!fs.existsSync(mapFile) || !fs.existsSync(reportFile)) return res.status(404).json({ error: 'No application map was saved with this investigation.' });
  const text = fs.readFileSync(mapFile, 'utf8');
  const expected = JSON.parse(fs.readFileSync(reportFile, 'utf8'))?.report?.applicationMap?.sha256;
  if (!expected || createHash('sha256').update(text).digest('hex') !== expected) return res.status(409).json({ error: 'The saved map does not match its investigation report, so it is not shown.' });
  res.type('json').send(text);
});

app.post('/api/cases/:id/ai-investigation/ask', express.json({ limit: '4kb' }), async (req, res) => {
  const icase = findCase(req, res);
  const investigator = icase?._aiInvestigator;
  if (!investigator) return res.status(404).json({ error: 'No AI investigation for this case.' });
  if (typeof req.body?.question !== 'string' || !req.body.question.trim() || req.body.question.length > 400) return res.status(400).json({ error: 'Ask a question of 1 to 400 characters.' });
  res.json(await investigator.answer(req.body.question));
});

app.use('/api', (req, res) => res.status(404).json({ error: 'API endpoint not found.' }));
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'Request body exceeds the 64 KiB limit.' });
  if (err instanceof SyntaxError && err.status === 400) return res.status(400).json({ error: 'Malformed JSON request body.' });
  if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON request body.' });
  return res.status(500).json({ error: 'Request could not be completed.' });
});

  return app;
}

const isMainModule = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMainModule) {
  try {
    const localEnvironment = initializeLocalDevelopmentEnvironment({ envFile: path.join(rootDir, '.env') });
    const localDevelopmentAuth = process.env.NODE_ENV !== 'production';
    // Durable Trust Memory for the running service (tests keep the in-memory default).
    const memoryDir = process.env.TRUSTLAYER_MEMORY_DIR || path.join(rootDir, 'data', 'trust_memory');
    if (!globalTrustMemoryStore.enablePersistence(memoryDir)) console.warn('Trust Memory persistence unavailable; history will not survive a restart.');
    const investigatorMemory = new InvestigatorMemory({ directory: process.env.TRUSTLAYER_INVESTIGATOR_MEMORY_DIR || path.join(rootDir, 'data', 'investigator_memory') });
    const app = createApp({ localDevelopmentAuth, investigatorMemory });
    // data/investigator_reports holds signed AI investigation reports (local, owner-only).
    const server = createServer({ maxHeaderSize: 16 * 1024, requestTimeout: 30_000, headersTimeout: 15_000 }, app);
    server.timeout = 30_000;
    const port = process.env.PORT || 3000;
    const host = localDevelopmentAuth ? '127.0.0.1' : '0.0.0.0';
    server.listen(port, host, () => {
      console.log('Trust Layer API server started.');
      console.log(`   Authentication: ${localDevelopmentAuth ? 'automatic same-origin session, loopback only' : 'configured API token required'}`);
      console.log(`   API token configuration source: ${localEnvironment.tokenSource} (secret value suppressed)`);
      console.log(`   Server listening at http://localhost:${port}`);
      console.log(`   Unified SPA:     http://localhost:${port}/`);
    });
    // Without this, Ctrl+C or closing the console ended the process before any job's
    // cleanup ran: attached browser workers exited (INPUT_CLOSED / 130) but their detached
    // egress proxies kept running until Docker stopped (recorded as exit 255).
    let shuttingDown = false;
    const shutdown = signal => {
      if (shuttingDown) return;
      shuttingDown = true;
      console.log(`Received ${signal}; cleaning up active isolated browser jobs before exit…`);
      server.close();
      globalJobController.shutdownActiveJobs({ timeoutMs: 8000 })
        .then(result => { if (result.remaining.length) console.warn(`Cleanup incomplete for ${result.remaining.length} job(s); their egress proxies stop at their lifetime limit.`); })
        .catch(() => {})
        .finally(() => process.exit(signal === 'SIGINT' ? 130 : 143));
    };
    for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.once(signal, () => shutdown(signal));
  } catch {
    console.error('Trust Layer refused startup: configure TRUSTLAYER_API_TOKEN with 32 to 1024 random bytes.');
    process.exitCode = 1;
  }
}
