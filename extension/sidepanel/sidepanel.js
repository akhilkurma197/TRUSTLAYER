import { describeUrl, findings, offlineFindings, quickView } from '../shared/panel_view.js';
import { QRGuardian } from '../core/qr_guardian.js';

const DEFAULT_CONSOLE = 'http://127.0.0.1:3000';
const byId = id => document.getElementById(id);
const make = (tag, text = null, className = null) => {
  const node = document.createElement(tag);
  if (text !== null) node.textContent = text;
  if (className) node.className = className;
  return node;
};
const send = message => new Promise(resolve => chrome.runtime.sendMessage(message, response => resolve(chrome.runtime.lastError ? null : response)));
const preferences = () => chrome.storage.local.get({ enabled: true, hoverCards: false, consoleUrl: DEFAULT_CONSOLE, extensionToken: '', tokenExpiresAt: 0 });

let windowId = null;
let tab = null;          // active tab of this window
let safeUrl = null;      // its URL as the extension sends it
let caseRef = null;      // { caseId, caseAccessToken } for that URL, if one was created from this browser
let caseStatus = null;
let renderSequence = 0;
let shownFor = null;     // the URL the assessment area is currently showing
let onConsole = false;   // the active tab is the Trust Layer Console: keep showing the investigated website

// ── open / close ─────────────────────────────────────────────────────────────
function connect() {
  const port = chrome.runtime.connect({ name: 'trust-layer-panel' });
  port.postMessage({ windowId });
  port.onMessage.addListener(message => { if (message?.type === 'close') window.close(); });
  // The service worker can be restarted by Chrome; reconnecting keeps the shortcut able to close the panel.
  port.onDisconnect.addListener(() => setTimeout(connect, 500));
}
byId('close-panel').addEventListener('click', () => window.close());
document.addEventListener('keydown', event => { if (event.key === 'Escape') { event.preventDefault(); window.close(); } });

// ── current page and URL assessment ──────────────────────────────────────────
async function currentTab() {
  const [active] = await chrome.tabs.query({ active: true, windowId });
  return active || null;
}

async function refresh() {
  const sequence = ++renderSequence;
  const active = await currentTab();
  const prefs = await preferences();
  if (sequence !== renderSequence) return;
  let site = describeUrl(active?.url);
  let safe = null;
  if (site.supported) { try { safe = TrustLayerAnalysis.sanitizeTarget(active.url); } catch {} }
  // In the Console, "this website" is the one being investigated, not the Console itself.
  const investigated = safe ? await investigatedSite(active.url, prefs) : null;
  if (sequence !== renderSequence) return;
  onConsole = Boolean(investigated);
  if (investigated) { safe = investigated; site = describeUrl(investigated); }
  if (safe !== safeUrl || (!onConsole && active?.id !== tab?.id)) {
    // A different page: nothing from the previous one stays on screen.
    caseRef = null; caseStatus = null;
  }
  if (!onConsole) tab = active;
  safeUrl = safe;

  byId('protection-enabled').checked = prefs.enabled !== false;
  byId('protection-text').textContent = prefs.enabled !== false ? 'Protection ON' : 'Protection OFF';
  byId('protection-badge').classList.toggle('off', prefs.enabled === false);
  byId('site-host').textContent = site.supported ? site.host : 'This browser page cannot be checked.';
  byId('site-title').textContent = onConsole ? 'Website under investigation' : 'Current website';
  if (!onConsole && safe && shownFor !== safe) { renderAssessment(prefs.enabled !== false ? { url: safe, status: 'ANALYZING', source: 'LOCAL_EARLY' } : null, prefs, safe); shownFor = safe; }
  if (onConsole) {
    renderAssessment(null, prefs, null, 'You are in the Trust Layer Console. Return to the website\'s tab for its URL check.');
    await loadCase();
    return;
  }

  let entry = null;
  if (safe) entry = (await send({ type: 'TRUST_LAYER_GET_TAB_ASSESSMENT', tabId: active.id, url: active.url, refresh: true }))?.data || null;
  if (sequence !== renderSequence) return;
  renderAssessment(entry, prefs, safe);
  shownFor = safe;
  await loadCase();
}

/** The on-device URL engine's index for the current address, at the top of the panel. It is a score from the address alone, not a probability. */
function renderScore(safe) {
  const card = byId('score-card'); const engine = globalThis.TrustLayerUrlIntelligenceV2, guard = globalThis.TrustLayerGuard;
  const result = safe && engine && guard ? guard.assessUrl(engine, safe) : null; card.hidden = !result; if (!result) return;
  const category = String(result.riskCategory || 'INSUFFICIENT_EVIDENCE'); card.dataset.category = category;
  const scored = Number.isFinite(result.riskIndex);
  byId('score-value').textContent = scored ? `${result.riskIndex} / 100` : 'Not scored';
  byId('score-category').textContent = category.replace(/_/g, ' ').toLowerCase();
  byId('score-detail').textContent = `Rule score ${Number.isFinite(result.ruleScore) ? result.ruleScore : 0} / 100. Worked out on this device from the web address only. It is not a probability, and a low score is not proof of safety.`;
}

function renderAssessment(entry, prefs, safe, message = 'Only http and https pages can be checked.') {
  const own = Boolean(safe && globalThis.TrustLayerGuard?.isOwnConsole(safe, prefs.consoleUrl));
  if (own) { entry = null; safe = null; message = 'This is your own Trust Layer Console. It is not assessed.'; }
  renderScore(safe);
  const view = safe ? quickView(entry, { protectionOn: prefs.enabled !== false, safeUrl: safe })
    : { decision: 'ANALYSIS_FAILED', label: 'Not available', headline: message, summary: '', canRetry: false, checkedAt: null };
  const label = byId('assessment-label');
  label.textContent = view.label;
  label.dataset.decision = view.decision;
  // Where the result comes from is always stated: this device, or the Trust Layer server.
  const source = byId('assessment-source');
  source.dataset.source = view.source || '';
  source.textContent = view.source === 'SERVER' ? `Source: Trust Layer server${view.cached ? ' (earlier answer, kept for a few minutes)' : ''} · URL model ${view.modelVersion || 'version not reported'}`
    : view.source === 'OFFLINE' ? `Source: offline estimate on this device · URL model ${view.modelVersion || 'version not reported'}` : '';
  byId('assessment-time').textContent = view.checkedAt ? `${view.checking ? 'Started' : view.modeA ? 'Checked' : 'Last attempt'} ${new Date(view.checkedAt).toLocaleTimeString()}${view.stale ? ' · refreshing' : ''}` : '';
  const line = (id, text) => { const node = byId(id); node.textContent = text || ''; node.hidden = !text; };
  line('assessment-offline', view.source === 'SERVER' && view.offline ? `Offline estimate on this device: ${view.offline.label} (URL model ${view.offline.modelVersion || 'version not reported'}).` : '');
  line('assessment-comparison', view.comparison);
  line('assessment-limits', view.source === 'OFFLINE' ? view.offline?.limits : '');
  line('assessment-server-note', view.serverNote);
  byId('assessment-headline').textContent = view.headline;
  byId('assessment-summary').textContent = view.summary;
  byId('assessment-loading').hidden = !view.checking;
  byId('check-url').hidden = !view.canRetry || !safe;

  const list = [...findings(entry, safe), ...offlineFindings(entry, safe)];
  const item = f => {
    const node = make('div', null, 'ua-item');
    const tag = make('span', f.basis, 'ua-tag'); tag.dataset.tier = f.tier;
    node.append(tag, make('b', f.title), make('span', f.line, 'ua-sub'));
    if (f.ref) node.append(make('span', `Evidence ${f.ref} · Trust Layer URL checks`, 'ua-sub'));
    return node;
  };
  byId('findings-card').hidden = !list.length;
  byId('findings').replaceChildren(...list.slice(0, 3).map(item));
  byId('findings-rest').replaceChildren(...list.slice(3).map(item));
  byId('more-findings').hidden = list.length <= 3;
}

byId('check-url').addEventListener('click', async () => {
  if (!tab || !safeUrl) return;
  byId('check-url').disabled = true;
  await send({ type: 'TRUST_LAYER_RETRY_TAB_ASSESSMENT', tabId: tab.id, url: tab.url });
  byId('check-url').disabled = false;
  refresh();
});

/** The website whose case the Console tab is showing (or the latest one), when the active tab is the Console. */
async function investigatedSite(url, prefs) {
  let page;
  try { page = new URL(url); if (page.origin !== new URL(prefs.consoleUrl).origin || !/^\/(?:investigation(?:\.html)?|console|investigate)$/.test(page.pathname)) return null; } catch { return null; }
  const cases = Object.entries((await chrome.storage.session.get({ tlPanelCases: {} })).tlPanelCases);
  const shown = cases.find(([, c]) => c.caseId === page.searchParams.get('caseId')) || cases.sort((a, b) => b[1].createdAt - a[1].createdAt)[0];
  return shown ? shown[0] : null;
}

// ── deeper investigation ─────────────────────────────────────────────────────
async function panelRequest() {
  const prefs = await preferences();
  if (!prefs.extensionToken || !caseRef) return { status: 0, body: null };
  const response = await fetch(`${new URL(prefs.consoleUrl).origin}/api/extension/cases/${encodeURIComponent(caseRef.caseId)}/panel-status`, {
    method: 'POST', mode: 'cors', credentials: 'omit', cache: 'no-store', redirect: 'error',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${prefs.extensionToken}` },
    body: JSON.stringify({ caseAccessToken: caseRef.caseAccessToken })
  });
  return { status: response.status, body: await response.json().catch(() => null) };
}

async function loadCase() {
  const stored = safeUrl ? (await chrome.storage.session.get({ tlPanelCases: {} })).tlPanelCases[safeUrl] : null;
  caseRef = stored || null;
  if (!caseRef) { caseStatus = null; renderCase(); return; }
  const url = safeUrl;
  try {
    const { status, body } = await panelRequest();
    if (url !== safeUrl) return;
    if (status === 200) caseStatus = body;
    else caseStatus = { error: status === 404 ? 'The server no longer has this investigation.' : status === 0 ? 'Not connected to the Console.' : body?.error || 'Progress is unavailable.' };
  } catch {
    if (url !== safeUrl) return;
    // Keep what was last known, marked as disconnected, rather than pretending nothing happened.
    caseStatus = { ...(caseStatus || {}), error: 'Disconnected: the Trust Layer server could not be reached. What is shown may be out of date.' };
    renderCase(true);
    return;
  }
  renderCase();
}

const STAGE_TEXT = { NOT_STARTED: 'Not started', RUNNING: 'Running', COMPLETED: 'Completed', BLOCKED: 'Blocked', FAILED: 'Failed', STOPPED: 'Stopped', INTERRUPTED: 'Interrupted' };
const TIER_OF = { COMPLETED: 'DIRECTLY_OBSERVED', RUNNING: 'PREDICTED', FAILED: 'INFERRED', BLOCKED: 'INFERRED', STOPPED: 'INFERRED', INTERRUPTED: 'INFERRED' };
const words = value => String(value || '').replace(/_/g, ' ').toLowerCase();
const tagFor = state => { const tag = make('span', STAGE_TEXT[state] || words(state), 'ua-tag'); tag.dataset.tier = TIER_OF[state] || 'UNKNOWN'; return tag; };

function renderCase(disconnected = false) {
  const stages = caseStatus?.stages || [['url', 'URL analysis'], ['http', 'HTTP reconnaissance'], ['browser', 'Isolated browser inspection'], ['ai', 'AI investigation']].map(([key, label]) => ({ key, label, state: 'NOT_STARTED' }));
  byId('stages').replaceChildren(...stages.map(stage => {
    const node = make('li');
    const label = make('span', stage.label);
    if (stage.detail) label.append(make('span', stage.detail, 'ua-sub'));
    // While the server cannot be reached nothing is known to be still running.
    node.append(label, tagFor(disconnected && stage.state === 'RUNNING' ? 'DISCONNECTED' : stage.state));
    return node;
  }));
  const has = Boolean(caseStatus?.caseId);
  byId('start-investigation').textContent = has ? 'Open investigation in Console' : 'Start deeper investigation';
  byId('start-investigation').disabled = !safeUrl;
  byId('open-report').hidden = !caseStatus?.report;
  byId('investigation-note').textContent = caseStatus?.error ? caseStatus.error
    : has ? `Case ${caseStatus.activeCaseId}. Deeper checks start only after you choose and consent to them in the Console.`
      : 'Opens a case for this URL in the Console. You choose and consent to any deeper checks there.';
  const report = byId('report-summary');
  report.hidden = !caseStatus?.report;
  if (caseStatus?.report) {
    report.replaceChildren(make('div', `Last finished report ${caseStatus.report.investigationId}: ${words(caseStatus.report.concernLevel)}`, 'signal-label'),
      make('p', caseStatus.report.summary), make('p', caseStatus.report.concernLevelNote || '', 'ua-sub'));
  }
  byId('open-analyst').disabled = !caseStatus?.analyst;
  byId('analyst-note').textContent = caseStatus?.analyst ? `Opens investigation ${caseStatus.analyst.investigationId} (case ${caseStatus.analyst.caseId}).` : 'Available once an AI investigation has run for this website.';
  const history = caseStatus?.history || [];
  byId('history-card').hidden = !history.length;
  byId('history').replaceChildren(...history.map(entry => {
    const node = make('li');
    const open = make('button', `${entry.investigationId} · ${entry.caseId.slice(-12)}`, 'btn link');
    open.type = 'button';
    open.addEventListener('click', () => openCase(entry.caseId, entry.investigationId));
    node.append(open, tagFor(entry.state));
    return node;
  }));
}

/** Open a case of this chain in the website; the case token travels in the URL fragment, which is never sent over HTTP. */
async function openCase(caseId, investigationId = null) {
  if (!caseRef) return;
  const url = new URL('/investigation.html', new URL((await preferences()).consoleUrl).origin);
  url.searchParams.set('caseId', caseId);
  url.searchParams.set('view', 'autonomous');
  if (investigationId) url.searchParams.set('investigationId', investigationId);
  url.hash = new URLSearchParams({ trustLayerCaseAccess: caseRef.caseAccessToken }).toString();
  await chrome.tabs.create({ url: url.href });
}
byId('open-analyst').addEventListener('click', () => { if (caseStatus?.analyst) openCase(caseStatus.analyst.caseId, caseStatus.analyst.investigationId); });

async function openInvestigation(button) {
  if (!safeUrl) return;
  button.disabled = true;
  const result = await send({ type: 'TRUST_LAYER_START_INVESTIGATION', url: onConsole ? safeUrl : tab.url, tabId: onConsole ? null : tab.id });
  button.disabled = false;
  await loadCase();
  if (!result?.ok) {
    byId('investigation-note').textContent = result?.paired === false ? 'Not paired. Connect the extension to the Console under Settings, then try again.'
      : result?.unavailable ? 'The Trust Layer server could not be reached. Nothing was started.' : result?.error || 'The investigation could not be opened.';
  }
}
byId('start-investigation').addEventListener('click', event => openInvestigation(event.currentTarget));
byId('open-report').addEventListener('click', () => { if (caseStatus?.report) openCase(caseStatus.report.caseId, caseStatus.report.investigationId); });

// ── protection and settings ──────────────────────────────────────────────────
byId('protection-enabled').addEventListener('change', async event => {
  await send({ type: 'TRUST_LAYER_SET_ENABLED', enabled: event.currentTarget.checked });
  refresh();
});
byId('hover-cards').addEventListener('change', event => chrome.storage.local.set({ hoverCards: event.currentTarget.checked }));

const note = text => { byId('settings-message').textContent = text; };
async function loadSettings() {
  const prefs = await preferences();
  byId('hover-cards').checked = prefs.hoverCards === true;
  byId('console-url').value = prefs.consoleUrl;
  const connected = prefs.extensionToken && (!prefs.tokenExpiresAt || prefs.tokenExpiresAt > Date.now());
  byId('connection-state').textContent = connected ? 'Connected with a scoped extension grant.' : 'Not connected. Pair to get server analysis.';
  if (!connected) byId('settings').open = true;
  const command = (await chrome.commands.getAll()).find(c => c.name === 'toggle-side-panel');
  byId('shortcut-state').textContent = command?.shortcut ? `Keyboard shortcut: ${command.shortcut}`
    : 'No keyboard shortcut is assigned (it may be taken by another extension or Chrome). Choose one below, or use the toolbar icon.';
}
byId('shortcut-settings').addEventListener('click', () => chrome.tabs.create({ url: 'chrome://extensions/shortcuts' }));
byId('console-form').addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const url = new URL(byId('console-url').value.trim());
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new Error('invalid');
    await chrome.storage.local.set({ consoleUrl: url.origin, extensionToken: '', tokenExpiresAt: 0 });
    await loadSettings();
    note('Console address saved. Pair the extension again.');
  } catch { note('Enter a valid HTTP or HTTPS Console address.'); }
});
byId('pair-console').addEventListener('click', async () => {
  const pairing = new URL('/investigation.html', new URL((await preferences()).consoleUrl).origin);
  pairing.searchParams.set('trustLayerPairExtension', chrome.runtime.id);
  await chrome.tabs.create({ url: pairing.href });
  note('The Console will show a one-time code. Paste it here.');
});
byId('pair-form').addEventListener('submit', async event => {
  event.preventDefault();
  const code = byId('pair-code').value.trim();
  if (!code) { note('Paste the one-time code shown in the Console.'); return; }
  try {
    const origin = new URL((await preferences()).consoleUrl).origin;
    const response = await fetch(`${origin}/api/extension/exchange`, { method: 'POST', mode: 'cors', credentials: 'omit', cache: 'no-store', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
    const result = await response.json();
    if (!response.ok || typeof result.token !== 'string') throw new Error(result.error || 'Pairing failed.');
    await chrome.storage.local.set({ extensionToken: result.token, tokenExpiresAt: result.expiresAt });
    byId('pair-code').value = '';
    await send({ type: 'TRUST_LAYER_CLEAR_BACKOFF' });
    await loadSettings();
    note('Secure extension connection established.');
    if (tab && safeUrl) await send({ type: 'TRUST_LAYER_RETRY_TAB_ASSESSMENT', tabId: tab.id, url: tab.url });
    refresh();
  } catch (error) {
    const origin = await preferences().then(p => new URL(p.consoleUrl).origin).catch(() => 'the Console address');
    // A network failure is not a pairing refusal: say which, and what to check.
    note(error instanceof TypeError ? `Could not reach the Console at ${origin}. Start Trust Layer there (npm start) and check the address under Settings. Offline URL checks keep working.` : error.message || 'Pairing failed.');
  }
});
byId('qr-file').addEventListener('change', async event => {
  const file = event.currentTarget.files?.[0];
  const root = byId('qr-result');
  root.replaceChildren();
  if (!file || file.size > 8 * 1024 * 1024) { root.textContent = 'Choose an image smaller than 8 MB.'; return; }
  const result = await QRGuardian.scanAndAnalyzeQR(file);
  root.append(make('p', result.success ? result.explanation : result.error));
  if (result.urlTarget) {
    const button = make('button', 'Investigate decoded URL', 'btn');
    button.type = 'button';
    button.addEventListener('click', async () => {
      button.disabled = true;
      const response = await send({ type: 'TRUST_LAYER_START_INVESTIGATION', url: result.urlTarget });
      button.disabled = false;
      if (!response?.ok) root.append(make('p', response?.error || 'Could not open an investigation for the QR URL.'));
    });
    root.append(button);
  }
});

// ── start ────────────────────────────────────────────────────────────────────
(async () => {
  windowId = (await chrome.windows.getCurrent()).id;
  connect();
  chrome.tabs.onActivated.addListener(info => { if (info.windowId === windowId) refresh(); });
  chrome.tabs.onUpdated.addListener((tabId, change, updated) => { if (updated.windowId === windowId && updated.active && (change.url || change.status === 'complete')) refresh(); });
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'session' && (changes.tlTabAssessments || changes.tlPanelCases)) refresh();
    if (area === 'local' && (changes.enabled || changes.extensionToken)) { refresh(); loadSettings(); }
  });
  await loadSettings();
  await refresh();
  // Progress while the panel is open and visible; staleness is re-checked every half minute.
  setInterval(() => { if (!document.hidden && caseRef) loadCase(); }, 4000);
  setInterval(() => { if (!document.hidden) refresh(); }, 30_000);
})();
