import { QRGuardian } from '../core/qr_guardian.js';

const DEFAULT_CONSOLE = 'http://127.0.0.1:3000';
const byId = id => document.getElementById(id);
const message = text => { byId('message').textContent = text; };

const STATE_LABELS = {
  LOW_CONCERN: 'LOW_CONCERN',
  CAUTION: 'CAUTION',
  HIGH_RISK: 'HIGH_RISK',
  ANALYZING: 'ANALYZING',
  INSUFFICIENT_INFORMATION: 'INSUFFICIENT_INFORMATION',
  ANALYSIS_FAILED: 'ANALYSIS_FAILED',
  UNKNOWN: 'UNKNOWN'
};

const SOURCE_LABELS = {
  BACKEND: 'Backend-assisted',
  LOCAL_EARLY: 'Local only (checking server…)',
  LOCAL_DEGRADED: 'Local only (backend unavailable)',
  LOCAL_NOT_PAIRED: 'Local only (not connected)'
};

function sanitizeDestinationDisplay(rawUrl) {
  try {
    const u = new URL(rawUrl);
    u.username = '';
    u.password = '';
    u.hash = '';
    const path = u.pathname === '/' && !u.search ? '' : `${u.pathname}${u.search ? '?…' : ''}`;
    return `${u.hostname}${path}`.slice(0, 120);
  } catch {
    return 'Unsupported page';
  }
}

function formatTime(ts) {
  if (!Number.isFinite(ts)) return '';
  try {
    return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return '';
  }
}

function renderTabAssessment(data) {
  const pill = byId('quick-assessment-pill');
  const meta = byId('quick-assessment-meta');
  const detail = byId('quick-assessment-detail');
  const headline = byId('quick-headline');
  const summary = byId('quick-summary');
  const signalsList = byId('quick-signals');
  const retryBtn = byId('retry-assessment');
  if (!pill || !detail || !data) return;

  const state = STATE_LABELS[data.status] || 'UNKNOWN';
  pill.textContent = state;
  pill.className = `badge ${state}`;

  const sourceLabel = SOURCE_LABELS[data.source] || 'Local only';
  const timeStr = formatTime(data.updatedAt);
  meta.textContent = `${sourceLabel}${data.cached ? ' · cached' : ''}${timeStr ? ` · ${timeStr}` : ''}`;
  meta.hidden = false;

  const defaultHeadlines = {
    LOW_CONCERN: 'Low concern — no strong risk signals observed (not a guarantee of safety)',
    CAUTION: 'Caution — suspicious indicators observed',
    HIGH_RISK: 'High risk — strong threat indicators detected',
    ANALYZING: 'Analyzing destination…',
    INSUFFICIENT_INFORMATION: 'Insufficient information to verify safety',
    ANALYSIS_FAILED: 'Analysis failed for this destination'
  };

  detail.hidden = false;
  const assessment = data.assessment || {};
  headline.textContent = state === 'LOW_CONCERN'
    ? (assessment.headline && !/safe/i.test(assessment.headline) ? `${assessment.headline} (not a guarantee of safety)` : defaultHeadlines.LOW_CONCERN)
    : (assessment.headline || defaultHeadlines[state] || 'Quick Protection Assessment');

  const prefix = data.mutationReassessed ? '[Page updated] ' : '';
  const summaryText = assessment.summary || data.error || (assessment.reasons || [])[0] || defaultHeadlines[state] || '';
  summary.textContent = `${prefix}${summaryText}`.trim();

  const signals = [];
  if (Array.isArray(assessment.reasons)) {
    for (const r of assessment.reasons) {
      if (r && r !== assessment.summary && !signals.includes(r)) signals.push(r);
    }
  }
  if (Array.isArray(assessment.rulesTriggered)) {
    for (const rule of assessment.rulesTriggered) {
      const label = `Rule: ${rule}`;
      if (!signals.includes(label)) signals.push(label);
    }
  }
  signalsList.replaceChildren();
  if (signals.length > 0) {
    for (const sig of signals.slice(0, 4)) {
      const li = document.createElement('li');
      li.textContent = sig;
      signalsList.append(li);
    }
    signalsList.hidden = false;
  } else {
    signalsList.hidden = true;
  }

  retryBtn.hidden = !(data.source === 'LOCAL_DEGRADED' || state === 'ANALYSIS_FAILED');
}

async function load() {
  const prefs = await chrome.storage.local.get({ enabled: true, consoleUrl: DEFAULT_CONSOLE, extensionToken: '', tokenExpiresAt: 0 });
  byId('enabled').checked = prefs.enabled !== false;
  byId('console-url').value = prefs.consoleUrl;
  byId('connection-state').textContent = prefs.extensionToken && (!prefs.tokenExpiresAt || prefs.tokenExpiresAt > Date.now())
    ? 'Connected with a scoped extension grant.'
    : 'Not connected. Pair before server intelligence or investigations.';
  byId('status').textContent = prefs.enabled === false ? 'PAUSED' : 'ACTIVE';

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let url;
  try { url = new URL(tab?.url); } catch {}
  const supported = url && ['http:', 'https:'].includes(url.protocol);
  byId('current-site').textContent = supported
    ? `Domain: ${url.hostname} · Destination: ${sanitizeDestinationDisplay(tab.url)}`
    : 'This browser page cannot be inspected.';
  byId('analyze-current').disabled = !supported;

  if (supported && tab?.id) {
    chrome.runtime.sendMessage({ type: 'TRUST_LAYER_GET_TAB_ASSESSMENT', tabId: tab.id, url: tab.url }, response => {
      if (chrome.runtime.lastError || !response?.ok || !response?.data) return;
      renderTabAssessment(response.data);
    });
  }

  let handoffInFlight = false;
  byId('analyze-current').addEventListener('click', () => {
    if (!supported || handoffInFlight) return;
    handoffInFlight = true;
    const btn = byId('analyze-current');
    const handoffMsg = byId('handoff-message');
    btn.disabled = true;
    btn.textContent = 'Opening investigation…';
    handoffMsg.className = 'handoff-message';
    handoffMsg.textContent = '';

    chrome.runtime.sendMessage({ type: 'TRUST_LAYER_OPEN_INVESTIGATION', url: tab.url, tabId: tab.id }, result => {
      handoffInFlight = false;
      btn.disabled = false;
      btn.textContent = 'Investigate current website';
      if (chrome.runtime.lastError || !result?.ok) {
        handoffMsg.className = 'handoff-message error';
        if (result?.paired === false) {
          handoffMsg.textContent = 'Not paired: connect extension with Console below, then retry.';
        } else if (result?.unavailable) {
          handoffMsg.textContent = 'Console unreachable. Local protection remains active; start Console and retry.';
        } else {
          handoffMsg.textContent = result?.error || 'Could not open the Trust Layer Console.';
        }
      } else {
        handoffMsg.className = 'handoff-message';
        handoffMsg.textContent = result.reused ? 'Reused active investigation in Console.' : 'Investigation opened in a new tab.';
      }
    });
  });

  byId('retry-assessment').addEventListener('click', () => {
    if (!supported || !tab?.id) return;
    byId('retry-assessment').disabled = true;
    chrome.runtime.sendMessage({ type: 'TRUST_LAYER_RETRY_TAB_ASSESSMENT', tabId: tab.id, url: tab.url }, response => {
      if (response?.ok && response?.data) renderTabAssessment(response.data);
      setTimeout(() => {
        chrome.runtime.sendMessage({ type: 'TRUST_LAYER_GET_TAB_ASSESSMENT', tabId: tab.id, url: tab.url }, res2 => {
          byId('retry-assessment').disabled = false;
          if (res2?.ok && res2?.data) renderTabAssessment(res2.data);
        });
      }, 600);
    });
  });
}

byId('enabled').addEventListener('change', event => {
  const enabled = event.currentTarget.checked;
  chrome.runtime.sendMessage({ type: 'TRUST_LAYER_SET_ENABLED', enabled }, () => {
    byId('status').textContent = enabled ? 'ACTIVE' : 'PAUSED';
    message(enabled ? 'Hover intelligence enabled.' : 'Hover intelligence paused.');
  });
});

byId('save-console').addEventListener('click', async () => {
  try {
    const url = new URL(byId('console-url').value.trim());
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new Error();
    await chrome.storage.local.set({ consoleUrl: url.origin, extensionToken: '', tokenExpiresAt: 0 });
    byId('connection-state').textContent = 'Console address changed. Pair the extension again.';
    message('Console address saved.');
  } catch { message('Enter a valid HTTP or HTTPS Console origin.'); }
});

byId('pair-console').addEventListener('click', async () => {
  const prefs = await chrome.storage.local.get({ consoleUrl: DEFAULT_CONSOLE });
  const origin = new URL(prefs.consoleUrl).origin;
  const pairing = new URL('/investigation.html', origin);
  pairing.searchParams.set('trustLayerPairExtension', chrome.runtime.id);
  await chrome.tabs.create({ url: pairing.href });
  message('The Console will show a one-time pairing code. Paste it here.');
});

byId('exchange-code').addEventListener('click', async () => {
  const code = byId('pair-code').value.trim();
  if (!code) { message('Paste the one-time code shown in the Trust Layer Console.'); return; }
  try {
    const prefs = await chrome.storage.local.get({ consoleUrl: DEFAULT_CONSOLE });
    const origin = new URL(prefs.consoleUrl).origin;
    const response = await fetch(`${origin}/api/extension/exchange`, { method: 'POST', mode: 'cors', credentials: 'omit', cache: 'no-store',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
    const result = await response.json();
    if (!response.ok || typeof result.token !== 'string') throw new Error(result.error || 'Pairing failed.');
    await chrome.storage.local.set({ extensionToken: result.token, tokenExpiresAt: result.expiresAt });
    byId('pair-code').value = '';
    byId('connection-state').textContent = 'Connected with a scoped extension grant.';
    message('Secure extension connection established.');
  } catch (error) {
    byId('connection-state').textContent = 'Not connected.';
    message(error.message || 'Could not reach the Trust Layer Console.');
  }
});

byId('qr-file-input').addEventListener('change', async event => {
  const file = event.currentTarget.files?.[0];
  if (!file || file.size > 8 * 1024 * 1024) { byId('qr-report-container').textContent = 'Choose an image smaller than 8 MB.'; return; }
  const result = await QRGuardian.scanAndAnalyzeQR(file);
  const root = byId('qr-report-container'); root.replaceChildren();
  const summary = document.createElement('p'); summary.textContent = result.success ? result.explanation : result.error; root.append(summary);
  if (result.urlTarget) {
    const link = document.createElement('button'); link.className = 'secondary'; link.textContent = 'Investigate decoded URL';
    link.addEventListener('click', () => {
      link.disabled = true;
      chrome.runtime.sendMessage({ type: 'TRUST_LAYER_OPEN_INVESTIGATION', url: result.urlTarget }, res => {
        link.disabled = false;
        if (chrome.runtime.lastError || !res?.ok) {
          summary.textContent = res?.error || 'Could not open investigation for QR URL.';
        }
      });
    });
    root.append(link);
  } else if (result.success) summary.textContent += ` (${result.payloadType})`;
});

load().catch(() => { byId('status').textContent = 'UNAVAILABLE'; message('Extension settings could not be loaded.'); });
