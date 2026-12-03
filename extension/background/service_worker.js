// Start-up timing, kept for diagnostics only: how long the engine took to load on this wake of the worker.
globalThis.__trustLayerStartup = { loadStartedAt: typeof performance !== 'undefined' ? performance.now() : 0, engineLoadedAt: null };
if (typeof importScripts === 'function') {
  importScripts('../shared/url_intelligence_v2.js', '../shared/analysis.js', '../shared/guard_core.js', '../shared/oracle_lexicon.js', '../shared/oracle_playbooks.js', '../shared/oracle_core.js', '../shared/oracle_command.js', '../shared/oracle_discovery.js', 'pattern_memory.js');
}
globalThis.__trustLayerStartup.engineLoadedAt = typeof performance !== 'undefined' ? performance.now() : 0;

const MESSAGE_TYPES = new Set([
  'TRUST_LAYER_ANALYZE_URL',
  'TRUST_LAYER_ANALYZE_ACTION',
  'TRUST_LAYER_OPEN_INVESTIGATION',
  'TRUST_LAYER_GET_PREFERENCES',
  'TRUST_LAYER_SET_ENABLED',
  'TRUST_LAYER_GET_TAB_ASSESSMENT',
  'TRUST_LAYER_RETRY_TAB_ASSESSMENT',
  'TRUST_LAYER_CLEAR_BACKOFF',
  'TRUST_LAYER_PAGE_MUTATION_ASSESSMENT',
  'TRUST_LAYER_START_INVESTIGATION'
]);

const DEFAULT_CONSOLE = 'http://127.0.0.1:3000';
const MAX_CACHED_URLS = 128;
const MAX_CACHED_ACTIONS = 128;
const MAX_TRACKED_TABS = 64;
const URL_CACHE_TTL_MS = 5 * 60_000;
const ACTION_CACHE_TTL_MS = 30_000;
const HANDOFF_FRESHNESS_MS = 5 * 60_000;

const recent = new Map();
const requests = new Map();
const recentActions = new Map();
const actionRequests = new Map();
const handoffRequests = new Map();
const backendRetryState = new Map(); // origin -> { retryAfter, failures }

// Navigation assessment tracking (mirrored to chrome.storage.session for MV3 restart resilience)
const tabAssessments = new Map(); // tabId -> { url, status, source, assessment, evidence, updatedAt, epoch, mutationReassessed }
const tabEpochs = new Map(); // tabId -> number
const tabAbortControllers = new Map(); // tabId -> AbortController

let hydrationPromise = null;
let persistTimer = null;

function safeOrigin(value) {
  try {
    const url = new URL(value || DEFAULT_CONSOLE);
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password ? url.origin : DEFAULT_CONSOLE;
  } catch {
    return DEFAULT_CONSOLE;
  }
}

async function preferences() {
  // enabled = protection (automatic URL checks). hoverCards = the optional on-page hover cards, off unless chosen.
  return await chrome.storage.local.get({ enabled: true, hoverCards: false, consoleUrl: DEFAULT_CONSOLE, extensionToken: '', tokenExpiresAt: 0 });
}

function validSender(sender) {
  return sender.id === chrome.runtime.id && (!sender.url || sender.url.startsWith(chrome.runtime.getURL('')) || /^https?:\/\//i.test(sender.url));
}

function pruneMap(map, maxSize) {
  while (map.size > maxSize) {
    const firstKey = map.keys().next().value;
    map.delete(firstKey);
  }
}

async function ensureHydrated() {
  if (!chrome.storage?.session) return;
  if (!hydrationPromise) {
    hydrationPromise = (async () => {
      try {
        const stored = await chrome.storage.session.get({
          tlTabAssessments: {},
          tlTabEpochs: {},
          tlUrlCache: [],
          tlBackendState: {}
        });
        const now = Date.now();
        if (stored.tlTabEpochs && typeof stored.tlTabEpochs === 'object') {
          for (const [k, v] of Object.entries(stored.tlTabEpochs)) {
            const tabId = Number(k);
            if (Number.isInteger(tabId) && Number.isFinite(v) && !tabEpochs.has(tabId)) {
              tabEpochs.set(tabId, v);
            }
          }
        }
        if (stored.tlTabAssessments && typeof stored.tlTabAssessments === 'object') {
          for (const [k, v] of Object.entries(stored.tlTabAssessments)) {
            const tabId = Number(k);
            if (Number.isInteger(tabId) && v && typeof v === 'object' && !tabAssessments.has(tabId)) {
              // If SW suspended mid-ANALYZING, mark as INSUFFICIENT_INFORMATION so popup never hangs
              if (v.status === 'ANALYZING' && now - (v.updatedAt || 0) > 10_000) {
                v.status = 'INSUFFICIENT_INFORMATION';
                v.source = 'LOCAL_DEGRADED';
              }
              tabAssessments.set(tabId, v);
            }
          }
        }
        if (Array.isArray(stored.tlUrlCache)) {
          for (const entry of stored.tlUrlCache) {
            if (entry && typeof entry.key === 'string' && entry.value && entry.value.expiresAt > now && !recent.has(entry.key)) {
              recent.set(entry.key, entry.value);
            }
          }
        }
        if (stored.tlBackendState && typeof stored.tlBackendState === 'object') {
          for (const [origin, state] of Object.entries(stored.tlBackendState)) {
            if (state && state.retryAfter > now && !backendRetryState.has(origin)) {
              backendRetryState.set(origin, state);
            }
          }
        }
      } catch {
        // Ignore session storage errors; in-memory state remains operational
      }
    })();
  }
  await hydrationPromise;
}

function scheduleSessionPersist() {
  if (!chrome.storage?.session) return;
  clearTimeout(persistTimer);
  persistTimer = setTimeout(() => {
    persistTimer = null;
    persistSessionNow().catch(() => {});
  }, 50);
}

async function persistSessionNow() {
  if (!chrome.storage?.session) return;
  try {
    pruneMap(tabAssessments, MAX_TRACKED_TABS);
    pruneMap(tabEpochs, MAX_TRACKED_TABS);
    pruneMap(recent, MAX_CACHED_URLS);

    const now = Date.now();
    const assessmentsObj = {};
    for (const [k, v] of tabAssessments.entries()) assessmentsObj[String(k)] = v;

    const epochsObj = {};
    for (const [k, v] of tabEpochs.entries()) epochsObj[String(k)] = v;

    const urlCacheArr = [];
    for (const [k, v] of recent.entries()) {
      if (v.expiresAt > now) urlCacheArr.push({ key: k, value: v });
    }

    const backendObj = {};
    for (const [origin, state] of backendRetryState.entries()) {
      if (state.retryAfter > now) backendObj[origin] = state;
    }

    await chrome.storage.session.set({
      tlTabAssessments: assessmentsObj,
      tlTabEpochs: epochsObj,
      tlUrlCache: urlCacheArr.slice(-64),
      tlBackendState: backendObj
    });
  } catch {
    // Non-fatal
  }
}

function recordBackendFailure(origin) {
  const prev = backendRetryState.get(origin) || { failures: 0, retryAfter: 0 };
  const failures = prev.failures + 1;
  const backoffMs = Math.min(30_000, 5000 * Math.pow(2, Math.min(failures - 1, 3)));
  backendRetryState.set(origin, { failures, retryAfter: Date.now() + backoffMs });
  scheduleSessionPersist();
}

function clearBackendFailure(origin) {
  backendRetryState.delete(origin);
  // Immediately flush cleared backoff to session storage so a re-hydrating SW
  // does not restore the now-cleared entry.  We do NOT wait for the debounced
  // timer here because a racing re-hydration could win the race.
  if (chrome.storage?.session) {
    chrome.storage.session.get({ tlBackendState: {} }).then(stored => {
      const obj = stored.tlBackendState || {};
      if (obj[origin]) {
        delete obj[origin];
        chrome.storage.session.set({ tlBackendState: obj }).catch(() => {});
      }
    }).catch(() => {});
  }
}

function boundedObservation(value) {
  return value && typeof value === 'object' && ['link', 'button', 'field'].includes(value.kind) &&
    typeof value.label === 'string' && value.label.length <= 180 && typeof value.accessibleName === 'string' && value.accessibleName.length <= 180 &&
    typeof value.pageUrl === 'string' && value.pageUrl.length <= 4096 && (!value.href || typeof value.href === 'string' && value.href.length <= 4096) &&
    (!value.context || typeof value.context === 'string' && value.context.length <= 180);
}

function boundedActionObservation(value) {
  if (!value || typeof value !== 'object' || !['link', 'button', 'field'].includes(value.kind) ||
      typeof value.label !== 'string' || value.label.length > 180 || typeof value.accessibleName !== 'string' || value.accessibleName.length > 180 ||
      typeof value.pageOrigin !== 'string' || value.pageOrigin.length > 256 || typeof value.elementType !== 'string' || value.elementType.length > 32 ||
      value.context !== undefined && (typeof value.context !== 'string' || value.context.length > 180) ||
      value.download !== undefined && typeof value.download !== 'boolean' ||
      value.destinationOrigin !== undefined && value.destinationOrigin !== null && (typeof value.destinationOrigin !== 'string' || value.destinationOrigin.length > 256)) return null;
  let pageOrigin;
  try { pageOrigin = new URL(value.pageOrigin).origin; if (!['http:', 'https:'].includes(new URL(value.pageOrigin).protocol)) return null; } catch { return null; }
  const safe = { kind: value.kind, label: value.label, accessibleName: value.accessibleName, elementType: value.elementType,
    enabled: value.enabled === true, pageOrigin, context: typeof value.context === 'string' ? value.context : '', download: value.download === true };
  if (value.destinationOrigin) {
    try { const url = new URL(value.destinationOrigin); if (!['http:', 'https:'].includes(url.protocol) || url.origin !== value.destinationOrigin) return null; safe.destinationOrigin = url.origin; }
    catch { return null; }
  }
  if (value.form !== undefined && value.form !== null) {
    const form = value.form;
    if (typeof form !== 'object' || Array.isArray(form) || typeof form.actionConfigured !== 'boolean' ||
        typeof form.method !== 'string' || form.method.length > 12 || !Array.isArray(form.fields) || form.fields.length > 24) return null;
    let actionOrigin = null;
    if (form.actionOrigin) {
      try { const url = new URL(form.actionOrigin); if (!['http:', 'https:'].includes(url.protocol) || url.origin !== form.actionOrigin) return null; actionOrigin = url.origin; }
      catch { return null; }
    }
    safe.form = { actionConfigured: form.actionConfigured, method: form.method, actionOrigin,
      fields: form.fields.map(field => {
        if (!field || typeof field !== 'object' || typeof field.type !== 'string' || field.type.length > 24 ||
            typeof field.label !== 'string' || field.label.length > 180) return null;
        return { type: field.type, label: field.label, required: field.required === true, disabled: field.disabled === true };
      }) };
    if (safe.form.fields.some(field => !field)) return null;
  }
  return safe;
}

async function requestJson(path, body, { timeoutMs = 2500, signal = null, bypassBackoff = false } = {}) {
  const pref = await preferences();
  if (!pref.extensionToken || pref.tokenExpiresAt && pref.tokenExpiresAt <= Date.now()) {
    // Not paired — do not record a backend failure; this is a client configuration state.
    return { ok: false, paired: false };
  }
  const origin = safeOrigin(pref.consoleUrl);
  const retryInfo = backendRetryState.get(origin);
  if (!bypassBackoff && retryInfo && Date.now() < retryInfo.retryAfter) {
    return { ok: false, unavailable: true, error: 'Backend temporarily in backoff; using local protection.' };
  }

  const controller = new AbortController();
  const onExternalAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) return { ok: false, aborted: true };
    signal.addEventListener('abort', onExternalAbort, { once: true });
  }
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(`${origin}${path}`, {
      method: 'POST', mode: 'cors', credentials: 'omit', cache: 'no-store', redirect: 'error', signal: controller.signal,
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${pref.extensionToken}` }, body: JSON.stringify(body)
    });
    const reader = response.body?.getReader();
    if (!reader) return { ok: false, unavailable: true };
    const chunks = []; let length = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > 512 * 1024) { await reader.cancel().catch(() => {}); return { ok: false, unavailable: true, error: 'Response exceeded size limit.' }; }
      chunks.push(value);
    }
    const bytes = new Uint8Array(length); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    const raw = new TextDecoder().decode(bytes);
    let json; try { json = JSON.parse(raw); } catch { return { ok: false, unavailable: true }; }
    if (response.status === 401) {
      await chrome.storage.local.set({ extensionToken: '', tokenExpiresAt: 0 });
      return { ok: false, paired: false, error: 'Extension pairing expired. Please reconnect.' };
    }
    if (response.ok) {
      clearBackendFailure(origin);
      return { ok: true, ...json };
    }
    const unavailable = response.status >= 500 || response.status === 429;
    if (unavailable) recordBackendFailure(origin);
    return { ok: false, unavailable, status: response.status, error: json.error || `HTTP ${response.status}` };
  } catch (err) {
    if (signal?.aborted) return { ok: false, aborted: true };
    // Only record backend failure if we actually had a token and the network failed —
    // not if the request was aborted deliberately (stale navigation cancellation).
    if (err?.name !== 'AbortError') recordBackendFailure(origin);
    return { ok: false, unavailable: true, error: err?.name === 'AbortError' ? 'Backend request timed out.' : 'Backend is unreachable.' };
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onExternalAbort);
  }
}

function normalizeQuickProtectionToAnalysis(response) {
  if (!response || !response.assessment) return null;
  const assessment = response.assessment;
  const taskUrl = response.taskResults?.task_url?.output || response.taskResults?.task_url || {};
  const urlAssessment = response.urlAssessment || taskUrl.urlAssessment || {};
  const classification = taskUrl.classification || urlAssessment.classification ||
    (assessment.riskLevel === 'MALICIOUS' ? 'PHISHING' : assessment.riskLevel === 'BENIGN' ? 'SAFE-looking' : assessment.riskLevel === 'SUSPICIOUS' ? 'UNDER_REVIEW' : 'UNKNOWN');
  return {
    status: 'COMPLETED',
    classification,
    ...(Number.isFinite(taskUrl.riskScore) ? { riskScore: taskUrl.riskScore } : {}),
    reasons: (Array.isArray(assessment.reasons) && assessment.reasons.length > 0) ? assessment.reasons.slice(0, 8) : (taskUrl.reasons || []),
    model: {
      prediction: urlAssessment.ml?.prediction || taskUrl.modelPrediction || classification,
      probabilityPhishing: Number.isFinite(urlAssessment.ml?.probabilityPhishing) ? urlAssessment.ml.probabilityPhishing : (Number.isFinite(taskUrl.probabilityPhishing) ? taskUrl.probabilityPhishing : null),
      abstained: urlAssessment.ml?.abstain === true
    },
    rules: {
      classification: urlAssessment.rules?.classification || taskUrl.ruleClassification || classification,
      ruleScore: Number.isFinite(urlAssessment.rules?.ruleScore) ? urlAssessment.rules.ruleScore : (Number.isFinite(taskUrl.ruleScore) ? taskUrl.ruleScore : 0)
    },
    agreement: urlAssessment.agreement || taskUrl.agreement || 'UNKNOWN',
    limitations: (Array.isArray(assessment.limitations) && assessment.limitations.length > 0) ? assessment.limitations.slice(0, 8) : (taskUrl.limitations || ['Lightweight Quick Protection evaluation.']),
    assessment: {
      state: assessment.state,
      riskLevel: assessment.riskLevel,
      confidence: assessment.confidence,
      headline: assessment.headline,
      summary: assessment.summary,
      reasons: (assessment.reasons || []).slice(0, 8),
      urlAssessment: assessment.urlAssessment ? { riskCategory: assessment.urlAssessment.riskCategory || null, ml: { modelVersion: assessment.urlAssessment.ml?.modelVersion || null } } : null
    }
  };
}

function normalizeQuickProtectionToActionAnalysis(response, observation) {
  if (!response) return null;
  const taskPage = response.taskResults?.task_page?.output || response.taskResults?.task_page || {};
  const taskInfo = response.taskResults?.task_info?.output || response.taskResults?.task_info || {};
  const taskBehaviour = response.taskResults?.task_behaviour?.output || response.taskResults?.task_behaviour || {};
  const assessment = response.assessment || {};
  return {
    version: 1,
    pagePurpose: taskPage.pagePurpose || (observation?.kind === 'button' ? { primary: 'INTERACTIVE_CONTROL' } : { primary: 'CONTENT_NAVIGATION' }),
    requestedActions: taskPage.requestedActions || [],
    requestedInformation: taskInfo.requestedFields || taskPage.requestedInformation || [],
    actionTrace: taskBehaviour.actionTrace || {
      steps: [
        {
          title: 'Passive Observation',
          explanation: `Observed ${observation?.kind || 'element'} on page.`,
          knowledge: 'OBSERVED'
        }
      ]
    },
    limitations: assessment.limitations || ['Passive DOM inspection only; no mutating actions performed.'],
    assessment: {
      state: assessment.state,
      riskLevel: assessment.riskLevel,
      confidence: assessment.confidence,
      headline: assessment.headline,
      summary: assessment.summary
    }
  };
}

function validateIntelligence(value) {
  const classes = new Set(['PHISHING', 'UNDER_REVIEW', 'SAFE-looking', 'UNKNOWN']);
  if (!value || value.status !== 'COMPLETED' || !classes.has(value.classification) ||
      !Array.isArray(value.reasons) || value.reasons.length > 8 || value.reasons.some(reason => typeof reason !== 'string' || reason.length > 320) ||
      value.riskScore !== undefined && (!Number.isFinite(value.riskScore) || value.riskScore < 0 || value.riskScore > 100) ||
      !value.model || typeof value.model.prediction !== 'string' || !value.rules || typeof value.rules.classification !== 'string' ||
      !Array.isArray(value.limitations) || value.limitations.length > 8 || value.limitations.some(item => typeof item !== 'string' || item.length > 320)) return null;
  return value;
}

function validateActionIntelligence(value) {
  if (!value || value.version !== 1 || !value.pagePurpose || !Array.isArray(value.requestedActions) || value.requestedActions.length > 8 ||
      !Array.isArray(value.requestedInformation) || value.requestedInformation.length > 24 || !value.actionTrace || !Array.isArray(value.actionTrace.steps) ||
      value.actionTrace.steps.length > 8 || value.actionTrace.steps.some(step => !step || typeof step.title !== 'string' || typeof step.explanation !== 'string' ||
        !['OBSERVED', 'INFERRED', 'PREDICTED', 'UNKNOWN'].includes(step.knowledge)) || !Array.isArray(value.limitations) || value.limitations.length > 8) return null;
  return value;
}

// ── Toolbar badge: quiet by default ──
// Only a finding earns a mark on the icon. "Checking", "no verdict" and "could not be checked" are neutral: nothing on the icon, an
// explanatory tooltip, and the full detail in the side panel. No verdict is never presented as safe or as risk. A mark from the page
// guard (credential and link findings) and the page's URL result are merged by severity, so a later check cannot erase a stronger one.
const NEUTRAL = text => ({ text: '', color: '#6b7280', rank: 0, title: text });
const BADGES = {
  ANALYZING: NEUTRAL('Trust Layer: checking this page'),
  LOW_CONCERN: NEUTRAL('Trust Layer: no major indicators found. This is not a guarantee of safety.'),
  INSUFFICIENT_INFORMATION: NEUTRAL('Trust Layer: no verdict for this page. Open the panel for details.'),
  ANALYSIS_FAILED: NEUTRAL('Trust Layer: this page could not be checked. Open the panel for details.'),
  UNKNOWN: NEUTRAL('Trust Layer: no verdict for this page. Open the panel for details.'),
  OFF: NEUTRAL('Trust Layer: protection is off'),
  CAUTION: { text: 'WARN', color: '#f59e0b', rank: 1, title: 'Trust Layer: caution. Open the panel for the reasons.' },
  HIGH_RISK: { text: 'RISK', color: '#ef4444', rank: 2, title: 'Trust Layer: high risk. Open the panel for the reasons.' }
};
const GUARD_BADGES = [null, { text: '•', color: '#d97706', title: 'Trust Layer: a link or form on this page needs a closer look' }, { text: '!', color: '#ea580c', title: 'Trust Layer: warning on this page' }, { text: '!!', color: '#dc2626', title: 'Trust Layer: critical warning on this page' }];
const navBadgeState = new Map();   // tabId -> the page's URL state, kept so the guard can re-merge its own mark
function updateTabBadge(tabId, state) {
  if (!chrome.action?.setBadgeText || !tabId || tabId < 0) return;
  if (state !== undefined) { navBadgeState.set(tabId, state); while (navBadgeState.size > MAX_TRACKED_TABS * 2) navBadgeState.delete(navBadgeState.keys().next().value); }
  const nav = BADGES[navBadgeState.get(tabId)] || BADGES.UNKNOWN;
  const guardRank = Math.min(3, globalThis.__trustLayerGuardBackground?.guardSeverity?.(tabId) || 0);
  // The stronger of the two wins; on a tie the page's own result keeps the icon.
  const shown = guardRank > nav.rank ? GUARD_BADGES[guardRank] : nav;
  try {
    chrome.action.setBadgeText({ tabId, text: shown.text });
    if (chrome.action.setBadgeBackgroundColor) chrome.action.setBadgeBackgroundColor({ tabId, color: shown.color });
    chrome.action.setTitle?.({ tabId, title: shown.title });
  } catch {}
}
globalThis.trustLayerRefreshBadge = tabId => updateTabBadge(tabId);

/** The person's own Console gets no automatic assessment and no toolbar mark. */
async function isOwnConsoleTab(tabId, url) {
  if (!globalThis.TrustLayerGuard?.isOwnConsole(url, (await preferences()).consoleUrl)) return false;
  tabAbortControllers.get(tabId)?.abort(); tabAbortControllers.delete(tabId); tabAssessments.delete(tabId); tabEpochs.set(tabId, (tabEpochs.get(tabId) || 0) + 1);
  updateTabBadge(tabId, 'UNKNOWN'); scheduleSessionPersist(); return true;
}

function buildCompactEvidence(evidenceList) {
  if (!Array.isArray(evidenceList)) return [];
  return evidenceList.slice(0, 16).map(ev => ({
    id: String(ev.id || ''),
    type: String(ev.type || ''),
    category: String(ev.category || ''),
    title: String(ev.title || '').slice(0, 140),
    detail: String(ev.detail || '').slice(0, 280),
    timestamp: Number.isFinite(ev.timestamp) ? ev.timestamp : Date.now(),
    epistemicTier: String(ev.epistemicTier || 'UNKNOWN'),
    source: 'quick_protection_handoff'
  }));
}

async function analyzeUrl(value, { bypassBackoff = false } = {}) {
  await ensureHydrated();
  let safe;
  try { safe = TrustLayerAnalysis.sanitizeTarget(value); } catch { return { ok: false, error: 'Invalid destination.' }; }
  const key = safe;
  const cached = recent.get(key);
  if (cached && cached.expiresAt > Date.now()) {
    return { ok: true, analysis: { ...cached.analysis, cache: 'EXTENSION' } };
  }
  if (requests.has(key)) {
    try { return { ok: true, analysis: await requests.get(key) }; }
    catch (err) {
      const localAnalysis = TrustLayerAnalysis.assessUrlLocally(safe, { degraded: true });
      return { ok: false, unavailable: true, error: err.message, localAnalysis };
    }
  }

  const pending = requestJson('/api/orchestrator/quick-protection', { url: safe, targetType: 'URL' }, { bypassBackoff }).then(response => {
    if (!response.ok) {
      const err = new Error(response.error || (response.paired === false ? 'not_paired' : 'unavailable'));
      err.paired = response.paired;
      err.unavailable = response.unavailable;
      throw err;
    }
    const normalized = normalizeQuickProtectionToAnalysis(response);
    const analysis = validateIntelligence(normalized) || validateIntelligence(response);
    if (!analysis) throw new Error('invalid server response');
    recent.set(key, { analysis, evidence: buildCompactEvidence(response.evidence), expiresAt: Date.now() + URL_CACHE_TTL_MS });
    pruneMap(recent, MAX_CACHED_URLS);
    scheduleSessionPersist();
    return analysis;
  });

  requests.set(key, pending);
  try {
    return { ok: true, analysis: await pending };
  } catch (error) {
    const localAnalysis = TrustLayerAnalysis.assessUrlLocally(safe, { degraded: true });
    return {
      ok: false,
      unavailable: error.unavailable !== false,
      paired: error.paired,
      error: error.message,
      localAnalysis
    };
  } finally {
    requests.delete(key);
  }
}

async function analyzeAction(value) {
  await ensureHydrated();
  const observation = boundedActionObservation(value);
  if (!observation) return { ok: false, error: 'Invalid passive action metadata.' };
  const key = JSON.stringify(observation), cached = recentActions.get(key);
  if (cached && cached.expiresAt > Date.now()) return { ok: true, analysis: cached.analysis };
  if (actionRequests.has(key)) return actionRequests.get(key);

  const pending = (async () => {
    const response = await requestJson('/api/orchestrator/quick-protection', {
      url: observation.pageOrigin,
      passiveObservation: observation,
      targetType: 'URL'
    });
    if (!response.ok) return { ok: false, unavailable: response.unavailable === true, paired: response.paired, error: response.error || 'Quick protection is unavailable.' };
    const normalized = normalizeQuickProtectionToActionAnalysis(response, observation);
    const analysis = validateActionIntelligence(normalized) || validateActionIntelligence(response);
    if (!analysis) return { ok: false, unavailable: true, error: 'Quick protection action response was invalid.' };
    recentActions.set(key, { analysis, expiresAt: Date.now() + ACTION_CACHE_TTL_MS });
    pruneMap(recentActions, MAX_CACHED_ACTIONS);
    return { ok: true, analysis };
  })();

  actionRequests.set(key, pending);
  try { return await pending; } finally { actionRequests.delete(key); }
}

async function assessNavigation(tabId, safeUrl, epoch, signal, { bypassBackoff = false } = {}) {
  // The estimate made on this device. It stays with the entry whatever the server answers, fails to answer, or has cached.
  const offline = TrustLayerAnalysis.assessUrlLocally(safeUrl, { degraded: true });
  const cached = recent.get(safeUrl);
  if (!bypassBackoff && cached && cached.expiresAt > Date.now()) {
    if (tabEpochs.get(tabId) !== epoch) return;
    const state = cached.analysis.assessment?.state || 'INSUFFICIENT_INFORMATION';
    tabAssessments.set(tabId, {
      url: safeUrl,
      status: state,
      source: 'BACKEND',
      cached: true,
      assessment: cached.analysis.assessment,
      offline,
      evidence: cached.evidence || [],
      updatedAt: Date.now(),
      epoch
    });
    updateTabBadge(tabId, state);
    scheduleSessionPersist();
    return;
  }

  const response = await requestJson('/api/orchestrator/quick-protection', { url: safeUrl, targetType: 'URL' }, { timeoutMs: 3000, signal, bypassBackoff });
  if (response?.aborted || tabEpochs.get(tabId) !== epoch) return;

  if (response?.ok && response.assessment) {
    const state = response.assessment.state || 'INSUFFICIENT_INFORMATION';
    const normalized = normalizeQuickProtectionToAnalysis(response);
    const evidence = buildCompactEvidence(response.evidence);
    if (normalized) {
      recent.set(safeUrl, { analysis: normalized, evidence, expiresAt: Date.now() + URL_CACHE_TTL_MS });
      pruneMap(recent, MAX_CACHED_URLS);
    }
    tabAssessments.set(tabId, {
      url: safeUrl,
      status: state,
      source: 'BACKEND',
      assessment: response.assessment,
      offline,
      evidence,
      updatedAt: Date.now(),
      epoch
    });
    updateTabBadge(tabId, state);
    scheduleSessionPersist();
    return;
  }

  // Degraded mode: run canonical local URL Intelligence V2 (never reports LOW_CONCERN or SAFE)
  const localDegraded = TrustLayerAnalysis.assessUrlLocally(safeUrl, { degraded: true });
  const fallbackState = localDegraded?.status || (response?.unavailable ? 'ANALYSIS_FAILED' : 'INSUFFICIENT_INFORMATION');
  const source = response?.paired === false ? 'LOCAL_NOT_PAIRED' : 'LOCAL_DEGRADED';

  tabAssessments.set(tabId, {
    url: safeUrl,
    status: fallbackState,
    source,
    assessment: localDegraded,
    offline,
    evidence: [],
    error: response?.error || (response?.paired === false ? 'Extension not paired with Console.' : 'Backend unavailable; local protection active.'),
    updatedAt: Date.now(),
    epoch
  });
  updateTabBadge(tabId, offlineBadge(offline) || fallbackState);
  scheduleSessionPersist();
}

/** The badge for an offline estimate: a warning is shown as one; a quiet estimate shows no badge, which says nothing about safety. */
function offlineBadge(offline) {
  return { HIGH_RISK: 'HIGH_RISK', SUSPICIOUS: 'CAUTION', CAUTION: 'CAUTION', NO_MAJOR_INDICATORS: 'LOW_CONCERN' }[offline?.riskCategory] || null;
}

function startTabNavigation(tabId, rawUrl, { bypassBackoff = false } = {}) {
  let safe;
  try {
    const urlObj = new URL(rawUrl);
    if (!['http:', 'https:'].includes(urlObj.protocol)) return null;
    safe = TrustLayerAnalysis.sanitizeTarget(rawUrl);
  } catch {
    return null;
  }

  // Cancel any in-flight work for this tab
  const prevController = tabAbortControllers.get(tabId);
  if (prevController) {
    prevController.abort();
    tabAbortControllers.delete(tabId);
  }

  const epoch = (tabEpochs.get(tabId) || 0) + 1;
  tabEpochs.set(tabId, epoch);

  // Immediate early local assessment while backend check runs
  const earlyLocal = TrustLayerAnalysis.assessUrlLocally(safe, { degraded: false });
  const initialStatus = earlyLocal?.status === 'HIGH_RISK' || earlyLocal?.status === 'CAUTION'
    ? 'ANALYZING' // Show ANALYZING while refining, keeping early signals visible in popup
    : (earlyLocal?.status === 'ANALYSIS_FAILED' ? 'ANALYSIS_FAILED' : 'ANALYZING');

  tabAssessments.set(tabId, {
    url: safe,
    status: initialStatus,
    source: 'LOCAL_EARLY',
    assessment: earlyLocal,
    offline: earlyLocal,
    evidence: [],
    updatedAt: Date.now(),
    epoch
  });
  updateTabBadge(tabId, initialStatus);
  scheduleSessionPersist();

  if (initialStatus === 'ANALYSIS_FAILED') return { safe, epoch };

  const controller = new AbortController();
  tabAbortControllers.set(tabId, controller);
  assessNavigation(tabId, safe, epoch, controller.signal, { bypassBackoff })
    .finally(() => {
      if (tabAbortControllers.get(tabId) === controller) {
        tabAbortControllers.delete(tabId);
      }
    });

  return { safe, epoch };
}

async function handlePageMutation(sender, observation) {
  await ensureHydrated();
  if (!sender.tab?.id) return { ok: false };
  const tabId = sender.tab.id;
  const current = tabAssessments.get(tabId);
  const rawPageUrl = sender.url || current?.url;
  if (!rawPageUrl) return { ok: false };

  let pageUrl;
  try { pageUrl = TrustLayerAnalysis.sanitizeTarget(rawPageUrl); } catch { return { ok: false }; }

  const safeObs = boundedActionObservation(observation);
  if (!safeObs) return { ok: false, error: 'Invalid mutation observation.' };

  const epoch = tabEpochs.get(tabId) || 0;
  const response = await requestJson('/api/orchestrator/quick-protection', {
    url: pageUrl,
    passiveObservation: safeObs,
    targetType: 'URL'
  }, { timeoutMs: 2500 });

  // Stale navigation check
  if ((tabEpochs.get(tabId) || 0) !== epoch) return { ok: false, stale: true };

  if (response?.ok && response.assessment) {
    const state = response.assessment.state;
    tabAssessments.set(tabId, {
      url: pageUrl,
      status: state,
      source: 'BACKEND',
      assessment: response.assessment,
      evidence: buildCompactEvidence(response.evidence),
      mutationReassessed: true,
      updatedAt: Date.now(),
      epoch
    });
    updateTabBadge(tabId, state);
    scheduleSessionPersist();
    return { ok: true, assessment: response.assessment };
  }

  // Degraded mode reassessment for dynamic form/overlay injection
  const localDegraded = TrustLayerAnalysis.assessUrlLocally(pageUrl, {
    degraded: true,
    reasonPrefix: safeObs.form?.actionOrigin && safeObs.form.actionOrigin !== safeObs.pageOrigin
      ? `Dynamic form targets external origin ${safeObs.form.actionOrigin}.`
      : 'Dynamic form or overlay detected on page.'
  });
  const hasExternalForm = Boolean(safeObs.form?.actionOrigin && safeObs.form.actionOrigin !== safeObs.pageOrigin);
  const hasPassword = Boolean(safeObs.form?.fields?.some(f => f.type === 'password'));
  if (localDegraded && hasExternalForm && hasPassword && localDegraded.status === 'INSUFFICIENT_INFORMATION') {
    localDegraded.status = 'CAUTION';
    localDegraded.state = 'CAUTION';
    localDegraded.headline = 'Caution: dynamic credential form submits externally';
  }
  const state = localDegraded?.status || 'INSUFFICIENT_INFORMATION';
  tabAssessments.set(tabId, {
    url: pageUrl,
    status: state,
    source: response?.paired === false ? 'LOCAL_NOT_PAIRED' : 'LOCAL_DEGRADED',
    assessment: localDegraded,
    evidence: [],
    mutationReassessed: true,
    updatedAt: Date.now(),
    epoch
  });
  updateTabBadge(tabId, state);
  scheduleSessionPersist();
  return { ok: false, degraded: true, assessment: localDegraded };
}

async function openInvestigation(message, senderTabId = null) {
  await ensureHydrated();
  let target;
  try { target = TrustLayerAnalysis.sanitizeTarget(message.url); } catch { return { ok: false, error: 'Invalid investigation URL.' }; }

  // Prevent duplicate case creation from rapid repeated clicks
  if (handoffRequests.has(target)) {
    return await handoffRequests.get(target);
  }

  const pending = (async () => {
    const tabId = message.tabId || senderTabId;
    const tabEntry = tabId ? tabAssessments.get(tabId) : null;
    let quickProtectionHandoff = null;
    if (
      tabEntry &&
      tabEntry.url === target &&
      tabEntry.source === 'BACKEND' &&
      tabEntry.assessment &&
      Date.now() - (tabEntry.updatedAt || 0) <= HANDOFF_FRESHNESS_MS
    ) {
      quickProtectionHandoff = {
        version: 1,
        targetUrl: target,
        generatedAt: tabEntry.updatedAt,
        assessmentSnapshot: {
          state: tabEntry.assessment.state || tabEntry.status,
          riskLevel: tabEntry.assessment.riskLevel,
          confidence: tabEntry.assessment.confidence,
          headline: tabEntry.assessment.headline,
          summary: tabEntry.assessment.summary,
          reasons: (tabEntry.assessment.reasons || []).slice(0, 8)
        },
        reusableEvidence: (tabEntry.evidence || []).slice(0, 16)
      };
    }

    const created = await requestJson('/api/extension/cases', {
      url: target,
      sourceObservation: message.sourceObservation || null,
      quickProtectionHandoff
    }, { bypassBackoff: true, timeoutMs: 4000 });

    if (!created.ok || !created.caseId || !created.caseAccessToken) {
      return {
        ok: false,
        unavailable: created.unavailable,
        paired: created.paired,
        error: created.error || (created.paired === false ? 'Pair Trust Layer with the Console first.' : 'Could not create the investigation.')
      };
    }

    await rememberCase(target, created);
    const pref = await preferences();
    const consoleBase = safeOrigin(pref.consoleUrl);
    const handoff = new URL(created.consolePath || `/investigation.html?caseId=${encodeURIComponent(created.caseId)}`, consoleBase);
    if (message.peek === true) handoff.searchParams.set('peek', '1');
    handoff.hash = new URLSearchParams({ trustLayerCaseAccess: created.caseAccessToken }).toString();
    try {
      await chrome.tabs.create({ url: handoff.href });
      return { ok: true, caseId: created.caseId, reused: created.reused === true };
    } catch {
      return { ok: false, error: 'The investigation was created, but the Console tab could not be opened.' };
    }
  })();

  handoffRequests.set(target, pending);
  try { return await pending; } finally { handoffRequests.delete(target); }
}

// ── Investigation cases created from this browser ──
async function panelCases() {
  if (!chrome.storage?.session) return {};
  const stored = await chrome.storage.session.get({ tlPanelCases: {} });
  return stored.tlPanelCases || {};
}

async function rememberCase(target, created) {
  if (!chrome.storage?.session) return;
  const all = await panelCases();
  delete all[target];
  all[target] = { caseId: created.caseId, caseAccessToken: created.caseAccessToken, createdAt: Date.now() };
  const keys = Object.keys(all);
  for (const key of keys.slice(0, Math.max(0, keys.length - 20))) delete all[key];
  await chrome.storage.session.set({ tlPanelCases: all });
}

/** Open the existing case for this URL if the server still has it; otherwise create one. Never a second case. */
async function startInvestigation(message) {
  let target;
  try { target = TrustLayerAnalysis.sanitizeTarget(message.url); } catch { return { ok: false, error: 'This page cannot be investigated.' }; }
  const known = (await panelCases())[target];
  if (known) {
    const status = await requestJson(`/api/extension/cases/${encodeURIComponent(known.caseId)}/panel-status`, { caseAccessToken: known.caseAccessToken }, { bypassBackoff: true, timeoutMs: 4000 });
    if (status.ok) {
      const pref = await preferences();
      const url = new URL(`/investigation.html?caseId=${encodeURIComponent(status.activeCaseId)}`, safeOrigin(pref.consoleUrl));
      if (message.peek === true) url.searchParams.set('peek', '1');
      url.hash = new URLSearchParams({ trustLayerCaseAccess: known.caseAccessToken }).toString();
      await chrome.tabs.create({ url: url.href });
      return { ok: true, caseId: known.caseId, reused: true };
    }
    if (status.status !== 404) return { ok: false, paired: status.paired, unavailable: status.unavailable, error: status.error || 'The Console could not be reached.' };
  }
  return await openInvestigation(message);
}

// ── Protection switch ──
async function isProtectionOn() {
  return (await preferences()).enabled !== false;
}

function forgetTab(tabId) {
  tabAbortControllers.get(tabId)?.abort();
  tabAbortControllers.delete(tabId);
  tabAssessments.delete(tabId);
  tabEpochs.set(tabId, (tabEpochs.get(tabId) || 0) + 1);
  updateTabBadge(tabId, 'OFF');
  scheduleSessionPersist();
}

// Hover cards are injected into pages only while the user has chosen them and protection is on.
let hoverSync = Promise.resolve();
function syncHoverScripts() {
  if (!chrome.scripting?.registerContentScripts) return hoverSync;
  hoverSync = hoverSync.then(async () => {
    const pref = await preferences();
    const wanted = pref.enabled !== false && pref.hoverCards === true;
    const registered = (await chrome.scripting.getRegisteredContentScripts({ ids: ['tl-hover'] })).length > 0;
    if (wanted && !registered) {
      await chrome.scripting.registerContentScripts([{ id: 'tl-hover', matches: ['http://*/*', 'https://*/*'], js: ['shared/analysis.js', 'content/content.js'], runAt: 'document_idle', allFrames: false }]);
    } else if (!wanted && registered) await chrome.scripting.unregisterContentScripts({ ids: ['tl-hover'] });
  }).catch(() => {});
  return hoverSync;
}

// ── Side panel: toolbar icon and keyboard shortcut ──
const openPanels = new Map(); // windowId -> port of the panel open in that window
chrome.sidePanel?.setPanelBehavior?.({ openPanelOnActionClick: true })?.catch?.(() => {});
chrome.runtime?.onConnect?.addListener(port => {
  if (port.name !== 'trust-layer-panel' || port.sender?.id !== chrome.runtime.id || port.sender?.tab) return;
  let windowId = null;
  port.onMessage.addListener(message => {
    if (Number.isInteger(message?.windowId)) { windowId = message.windowId; openPanels.set(windowId, port); }
  });
  port.onDisconnect.addListener(() => { if (windowId !== null && openPanels.get(windowId) === port) openPanels.delete(windowId); });
});
chrome.commands?.onCommand?.addListener((command, tab) => {
  if (command !== 'toggle-side-panel' || !Number.isInteger(tab?.windowId)) return;
  const panel = openPanels.get(tab.windowId);
  if (panel) { openPanels.delete(tab.windowId); panel.postMessage({ type: 'close' }); return; }
  // Must be called before any await: Chrome only allows it while the key press is being handled.
  chrome.sidePanel?.open({ windowId: tab.windowId })?.catch?.(() => {});
});
syncHoverScripts();
chrome.runtime?.onInstalled?.addListener(() => { syncHoverScripts(); });
chrome.runtime?.onStartup?.addListener(() => { syncHoverScripts(); });

// ── Navigation Listeners (Automatic Navigation Assessment) ──
if (typeof chrome !== 'undefined' && chrome.webNavigation?.onCommitted) {
  chrome.webNavigation.onCommitted.addListener(async details => {
    if (details.frameId !== 0) return;
    await ensureHydrated();
    if (!await isProtectionOn()) return forgetTab(details.tabId);
    if (await isOwnConsoleTab(details.tabId, details.url)) return;
    startTabNavigation(details.tabId, details.url);
  });
}

if (typeof chrome !== 'undefined' && chrome.webNavigation?.onHistoryStateUpdated) {
  chrome.webNavigation.onHistoryStateUpdated.addListener(async details => {
    if (details.frameId !== 0) return;
    await ensureHydrated();
    let safe;
    try {
      const urlObj = new URL(details.url);
      if (!['http:', 'https:'].includes(urlObj.protocol)) return;
      safe = TrustLayerAnalysis.sanitizeTarget(details.url);
    } catch {
      return;
    }

    const tabId = details.tabId;
    if (!await isProtectionOn()) return forgetTab(tabId);
    const current = tabAssessments.get(tabId);
    if (current && current.url === safe && current.status !== 'ANALYZING') return;
    if (await isOwnConsoleTab(tabId, details.url)) return;

    startTabNavigation(tabId, details.url);
    if (chrome.tabs?.sendMessage) {
      chrome.tabs.sendMessage(tabId, { type: 'TRUST_LAYER_SPA_NAVIGATED', url: safe }).catch(() => {});
    }
  });
}

if (typeof chrome !== 'undefined' && chrome.tabs?.onRemoved) {
  chrome.tabs.onRemoved.addListener(async tabId => {
    await ensureHydrated();
    const controller = tabAbortControllers.get(tabId);
    if (controller) {
      controller.abort();
      tabAbortControllers.delete(tabId);
    }
    tabAssessments.delete(tabId);
    tabEpochs.delete(tabId);
    navBadgeState.delete(tabId);
    scheduleSessionPersist();
  });
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (!message || typeof message !== 'object' || !MESSAGE_TYPES.has(message.type) || !validSender(sender)) return false;

    const fromPage = Boolean(sender.url && /^https?:\/\//i.test(sender.url));
    const handle = async () => {
      await ensureHydrated();
      // Web pages' content scripts may not change protection or start the panel's investigations.
      if (fromPage && ['TRUST_LAYER_SET_ENABLED', 'TRUST_LAYER_START_INVESTIGATION'].includes(message.type)) return { ok: false };
      if (message.type === 'TRUST_LAYER_START_INVESTIGATION') {
        if (typeof message.url !== 'string' || message.url.length > 4096) return { ok: false, error: 'This page cannot be investigated.' };
        return await startInvestigation({ url: message.url, tabId: Number.isInteger(message.tabId) ? message.tabId : null });
      }
      if (message.type === 'TRUST_LAYER_GET_PREFERENCES') {
        return await preferences();
      }
      if (message.type === 'TRUST_LAYER_SET_ENABLED') {
        if (typeof message.enabled !== 'boolean') return { ok: false };
        await chrome.storage.local.set({ enabled: message.enabled });
        return { ok: true };
      }
      if (message.type === 'TRUST_LAYER_ANALYZE_URL') {
        if (sender.tab && (!sender.url || (!/^https?:\/\//i.test(sender.url) && !sender.url.startsWith(chrome.runtime.getURL('')))) ||
            typeof message.url !== 'string' || message.url.length > 4096) {
          return { ok: false };
        }
        return await analyzeUrl(message.url, { bypassBackoff: message.bypassBackoff === true });
      }
      if (message.type === 'TRUST_LAYER_ANALYZE_ACTION') {
        if (sender.tab && (!sender.url || (!/^https?:\/\//i.test(sender.url) && !sender.url.startsWith(chrome.runtime.getURL('')))) || !boundedActionObservation(message.observation)) {
          return { ok: false };
        }
        return await analyzeAction(message.observation);
      }
      if (message.type === 'TRUST_LAYER_GET_TAB_ASSESSMENT') {
        const tabId = message.tabId || sender.tab?.id;
        let item = tabAssessments.get(tabId) || null;
        if (message.url && await isProtectionOn()) {
          let safe = null;
          try { safe = TrustLayerAnalysis.sanitizeTarget(message.url); } catch {}
          const stale = item && message.refresh === true && item.status !== 'ANALYZING' && (item.url !== safe || Date.now() - (item.updatedAt || 0) > URL_CACHE_TTL_MS);
          if (!item || stale) {
            startTabNavigation(tabId, message.url);
            item = tabAssessments.get(tabId) || null;
          }
        }
        return { ok: true, data: item };
      }
      if (message.type === 'TRUST_LAYER_RETRY_TAB_ASSESSMENT') {
        const tabId = message.tabId || sender.tab?.id;
        if (!tabId || !message.url) return { ok: false };
        // Also clear backoff so the first retry always reaches the backend
        const pref = await preferences();
        clearBackendFailure(safeOrigin(pref.consoleUrl));
        startTabNavigation(tabId, message.url, { bypassBackoff: true });
        return { ok: true, data: tabAssessments.get(tabId) || null };
      }
      if (message.type === 'TRUST_LAYER_CLEAR_BACKOFF') {
        // Clear in-memory backoff for all origins
        backendRetryState.clear();
        // Immediately clear session storage so a re-hydrating SW won't restore stale backoff
        if (chrome.storage?.session) {
          await chrome.storage.session.set({ tlBackendState: {} }).catch(() => {});
        }
        return { ok: true };
      }
      if (message.type === 'TRUST_LAYER_PAGE_MUTATION_ASSESSMENT') {
        if (!await isProtectionOn()) return { ok: false, paused: true };
        return await handlePageMutation(sender, message.observation);
      }
      if (message.type === 'TRUST_LAYER_OPEN_INVESTIGATION') {
        if (typeof message.url !== 'string' || message.url.length > 4096 || message.sourceObservation && !boundedObservation({ ...message.sourceObservation, pageUrl: 'https://source.invalid/', accessibleName: message.sourceObservation.accessibleName || '' })) {
          return { ok: false, error: 'Investigation metadata was invalid.' };
        }
        return await openInvestigation(message, sender.tab?.id || null);
      }
      return { ok: false };
    };

    handle()
      .then(res => respond(res))
      .catch(err => respond({ ok: false, error: err?.message || 'Internal extension error.' }));
    return true;
  });
}

// When a new extension token is stored (after pairing), clear any stale backoff for
// the configured console origin so the first post-pairing request goes through immediately.
if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener(async (changes, area) => {
    if (area !== 'local') return;
    if (changes.enabled || changes.hoverCards) syncHoverScripts();
    if (changes.enabled) {
      await ensureHydrated();
      if (changes.enabled.newValue === false) for (const tabId of [...tabAssessments.keys()]) forgetTab(tabId);
      else {
        const [tab] = await chrome.tabs?.query?.({ active: true, lastFocusedWindow: true }).catch(() => []) || [];
        if (tab?.id && tab.url) startTabNavigation(tab.id, tab.url);
      }
    }
    if (changes.extensionToken?.newValue) {
      try {
        const pref = await preferences();
        const origin = safeOrigin(pref.consoleUrl);
        clearBackendFailure(origin);
        // Also clear any dangling ANALYZING state for open tabs so they retry
        for (const [tabId, entry] of tabAssessments.entries()) {
          if (entry.status === 'ANALYZING' || entry.source === 'LOCAL_DEGRADED') {
            // Will be reassessed on next navigation or manual retry
            entry.source = 'LOCAL_DEGRADED';
          }
        }
        scheduleSessionPersist();
      } catch {}
    }
  });
}

if (typeof globalThis !== 'undefined') {
  globalThis.__trustLayerSW = {
    updateTabBadge,
    startTabNavigation,
    assessNavigation,
    analyzeUrl,
    analyzeAction,
    handlePageMutation,
    openInvestigation,
    tabAssessments,
    tabEpochs,
    tabAbortControllers,
    recent,
    backendRetryState,
    ensureHydrated
  };
}

// Quiet-by-default guard (Link Lens, Credential Guard, My Sites Guard, Peek Safely). Loaded last: it uses the definitions above.
if (typeof importScripts === 'function') importScripts('guard_background.js', 'oracle_background.js');
