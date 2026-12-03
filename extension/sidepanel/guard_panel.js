// Guard controls in the side panel: today's counters, per-site mute, My Sites pinning (with explicit approval), and Peek Safely.
// Text only, via textContent. No AI, no network of its own: it talks to the service worker, which owns every request.
const send = message => new Promise(resolve => { try { chrome.runtime.sendMessage(message, r => resolve(chrome.runtime.lastError ? null : r)); } catch { resolve(null); } });
const $ = id => document.getElementById(id);
const make = (tag, text = null, cls = null) => { const n = document.createElement(tag); if (text !== null) n.textContent = text; if (cls) n.className = cls; return n; };
const G = globalThis.TrustLayerGuard;

async function activeTab() { const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []); return tab || null; }
const registrableOf = url => { try { const p = globalThis.TrustLayerUrlIntelligenceV2.CanonicalUrlParser.parse(url); return p.isValid ? p.registrableDomain || p.hostname : null; } catch { return null; } };
const isWeb = url => /^https?:\/\//i.test(url || '');
const when = ms => { try { return new Date(ms).toLocaleDateString(); } catch { return ''; } };

function button(label, onClick, cls = 'btn') { const b = make('button', label, cls); b.type = 'button'; b.addEventListener('click', onClick); return b; }

// ── Guard today, features and mute ─────────────────────────────────────────────────────────────────────────────────────
async function renderGuard() {
  const host = $('guard-body'); if (!host) return;
  const state = await send({ type: 'TL_GUARD_GET_STATE' }); if (!state?.ok) { host.replaceChildren(make('p', 'Guard settings are unavailable.', 'ua-sub')); return; }
  const tab = await activeTab(); const domain = tab && isWeb(tab.url) ? registrableOf(tab.url) : null; const muted = new Set(state.mutes);
  const d = state.daily;
  const rows = [make('div', null, 'guard-counters')];
  for (const [label, value] of [['URLs checked', d.urlsChecked], ['Links flagged', d.linksFlagged], ['Credential warnings', d.credentialWarnings]]) { const c = make('div', null, 'guard-counter'); c.append(make('b', String(value || 0)), make('span', label)); rows[0].append(c); }
  rows.push(make('p', `Today only. Counts, not a history: no sites or addresses are kept.${d.criticalWarnings ? ` ${d.criticalWarnings} of the warnings were critical.` : ''}`, 'ua-sub'));
  for (const [key, label] of [['lens', 'Link Lens (on hover or keyboard focus)'], ['credential', 'Credential Guard (password, code and payment fields)'], ['sites', 'My Sites Guard (pinned sites and look-alikes)'], ['oracle', 'Scam Oracle (multi-stage scam patterns, copied commands, Puppet Alarm)'], ['moments', 'Top warnings while you type or reach for a download']]) {
    const l = make('label', null, 'toggle'); const i = make('input'); i.type = 'checkbox'; i.checked = state.features[key] !== false;
    i.addEventListener('change', () => send({ type: 'TL_GUARD_SET_FEATURES', features: { [key]: i.checked } })); l.append(i, make('span', label)); rows.push(l);
  }
  if (domain) {
    const l = make('label', null, 'toggle'); const i = make('input'); i.type = 'checkbox'; i.checked = muted.has(domain);
    i.addEventListener('change', async () => { await send({ type: 'TL_GUARD_MUTE', domain, muted: i.checked }); renderGuard(); });
    l.append(i, make('span', `Mute ordinary alerts on ${domain}`)); rows.push(l);
  }
  if (state.features.lensSuppressed) rows.push(make('p', 'Link Lens is paused while the optional hover cards are on (Settings).', 'ua-sub'));
  rows.push(make('p', 'Critical warnings are never muted. A mute only quietens ordinary caution and warning notices.', 'ua-sub'));
  if (state.mutes.length) {
    const ul = make('ul', null, 'stages');
    for (const m of state.mutes) { const li = make('li', `Muted: ${m} `); li.append(button('Unmute', async () => { await send({ type: 'TL_GUARD_MUTE', domain: m, muted: false }); renderGuard(); })); ul.append(li); }
    rows.push(ul);
  }
  host.replaceChildren(...rows);
}

// ── My Sites ────────────────────────────────────────────────────────────────────────────────────────────────────────────
async function renderSites(message = '') {
  const host = $('sites-body'); if (!host) return;
  const state = await send({ type: 'TL_GUARD_GET_STATE' }); if (!state?.ok) return;
  const tab = await activeTab(); const out = [];
  const domain = tab && isWeb(tab.url) ? registrableOf(tab.url) : null; const pinned = state.pins.find(p => p.domain === domain);
  if (domain) out.push(button(pinned ? `Review and update baseline for ${domain}` : `Pin ${domain}…`, () => beginPin(tab)));
  else out.push(make('p', 'Open a website to pin it.', 'ua-sub'));
  if (message) out.push(make('p', message, 'ua-sub'));
  out.push(make('div', null, 'sites-preview')); host.replaceChildren(...out);
  const list = make('ul', null, 'stages');
  for (const p of state.pins) {
    const li = make('li', null, 'pin'); li.append(make('b', p.domain), make('span', ` · approved ${when(p.approvedAt)} · ${p.forms} login form${p.forms === 1 ? '' : 's'} · sends to ${p.approvedActionOrigins.length ? p.approvedActionOrigins.map(o => o.replace(/^https?:\/\//, '')).join(', ') : 'this site only'} `));
    li.append(button('Remove', async () => { await send({ type: 'TL_GUARD_PIN_REMOVE', domain: p.domain }); renderSites('Removed. The site is no longer watched.'); }));
    list.append(li);
  }
  host.append(state.pins.length ? list : make('p', 'No pinned sites. Pinning records where a site’s login forms send data, so a later change can be flagged. It never marks a site safe.', 'ua-sub'));
}
async function beginPin(tab) {
  const box = document.querySelector('.sites-preview'); box.replaceChildren(make('p', 'Reading the page’s login forms…', 'ua-sub'));
  const res = await send({ type: 'TL_GUARD_PIN_BEGIN', tabId: tab.id });
  if (!res?.ok) { box.replaceChildren(make('p', res?.error || 'This page could not be read.', 'ua-sub')); return; }
  const p = res.preview; const parts = [make('h4', p.existing ? `Update the approved baseline for ${p.domain}?` : `Approve this baseline for ${p.domain}?`)];
  parts.push(make('p', p.forms.length ? `${p.forms.length} login form${p.forms.length === 1 ? '' : 's'} found. Each is recorded by its method, where it sends data, and the kinds of its fields. No values are read.` : 'No login form is on this page right now. Only the site address will be pinned, and form checks will start when you update the baseline on a page with a login form.', 'ua-sub'));
  const ul = make('ul', null, 'stages'); for (const f of p.forms) ul.append(make('li', `${f.method} → ${f.actionOrigin ? f.actionOrigin.replace(/^https?:\/\//, '') : 'this same site'} · fields: ${f.fieldKinds.join(', ')}`)); parts.push(ul);
  parts.push(make('p', `Approved destinations: ${p.approvedActionOrigins.length ? p.approvedActionOrigins.map(o => o.replace(/^https?:\/\//, '')).join(', ') : 'this site only'}.`, 'ua-sub'));
  if (p.diff) parts.push(make('p', `Changes from the current baseline: ${p.diff.addedOrigins.length ? `new destinations ${p.diff.addedOrigins.join(', ')}` : 'no new destinations'}; ${p.diff.removedOrigins.length ? `no longer used ${p.diff.removedOrigins.join(', ')}` : 'none removed'}.`, 'ua-sub'));
  parts.push(make('p', 'You are saying you trust this site as it is now. Trust Layer will warn if a login form later sends data somewhere you did not approve. This does not guarantee the site is safe.', 'ua-sub'));
  parts.push(button(p.existing ? 'Approve and update' : 'Approve and pin', async () => { const r = await send({ type: 'TL_GUARD_PIN_CONFIRM', token: res.token }); renderSites(r?.ok ? `Pinned ${r.domain}.` : (r?.error || 'Could not save.')); }, 'btn primary-glow'), button('Cancel', () => renderSites()));
  box.replaceChildren(...parts);
}

// ── Peek Safely ─────────────────────────────────────────────────────────────────────────────────────────────────────────
let peekTimer = null, peekUrl = null;
async function renderPeek() {
  const host = $('peek-body'); if (!host) return; const tab = await activeTab();
  const input = make('input'); input.type = 'url'; input.id = 'peek-url'; input.placeholder = 'https://…'; input.setAttribute('aria-label', 'Address to inspect'); input.value = peekUrl || (tab && isWeb(tab.url) ? tab.url : '');
  const form = make('form', null, 'url-form'); form.append(input, button('Peek…', () => {}, 'btn')); form.lastChild.type = 'submit';
  const out = make('div', null, 'peek-out'); host.replaceChildren(make('p', 'See a link in a sealed browser without visiting it yourself. You confirm the exact address first; the Console then asks for consent before it starts.', 'ua-sub'), form, out);
  form.addEventListener('submit', async event => {
    event.preventDefault(); const pre = await send({ type: 'TL_GUARD_PEEK_PREVIEW', url: input.value.trim() });
    if (!pre?.ok) { out.replaceChildren(make('p', pre?.error || 'Enter an http or https address.', 'ua-sub')); return; }
    peekUrl = pre.target; const code = make('code', pre.target); code.className = 'peek-target';
    const parts = [make('p', 'This exact address will be sent to your Console:', 'ua-sub'), code];
    if (pre.trimmed) parts.push(make('p', 'Credentials, fragments and sensitive query values were removed first.', 'ua-sub'));
    if (!pre.paired) parts.push(make('p', 'Pair with the Console under Settings first.', 'ua-sub'));
    else parts.push(button('Continue to Console', async () => { const r = await send({ type: 'TL_GUARD_PEEK_CONFIRM', url: pre.target });
      if (!r?.ok) { out.replaceChildren(make('p', r?.error || 'Could not hand off to the Console.', 'ua-sub')); return; }
      out.replaceChildren(make('p', 'Opened in the Console. Confirm there to start the isolated session. Results appear here.', 'ua-sub'), make('div', null, 'peek-result')); pollPeek(pre.target); }, 'btn primary-glow'), button('Cancel', () => out.replaceChildren()));
    out.replaceChildren(...parts);
  });
}
function pollPeek(url) {
  clearTimeout(peekTimer); let n = 0;
  const tick = async () => {
    const res = await send({ type: 'TL_GUARD_PEEK_STATUS', url }); const box = document.querySelector('.peek-result'); if (!box) return;
    if (res?.ok && res.known && res.peek) { renderPeekResult(box, res, url); if (['COMPLETED', 'FAILED', 'BLOCKED', 'STOPPED'].includes(res.peek.state)) return; }
    else if (res?.ok && res.known) box.replaceChildren(make('p', 'Waiting for you to confirm in the Console…', 'ua-sub'));
    if (++n < 60) peekTimer = setTimeout(tick, 4000);
  };
  tick();
}
function renderPeekResult(box, res, url) {
  const p = res.peek; const rows = [make('h4', `Isolated inspection: ${String(p.state).toLowerCase().replace(/_/g, ' ')}`)];
  const line = t => rows.push(make('p', t, 'ua-sub'));
  line(`Screenshot: ${p.screenshot.available ? 'captured (view it in the Console)' : (p.screenshot.status ? p.screenshot.status.toLowerCase().replace(/_/g, ' ') : 'not captured yet')}.`);
  line(`HTTP health: ${p.http.statusCode ? `HTTP ${p.http.statusCode}` : 'no status yet'} · ${p.http.requests} request(s) · ${p.http.externalHosts} other site(s) contacted · ${p.http.blocked} blocked by policy${p.http.failureCategory ? ` · ${p.http.failureCategory.toLowerCase().replace(/_/g, ' ')}` : ''}.`);
  if (p.content) { line(`Page content: ${p.content.headline || p.content.outcome || p.content.riskLevel || 'assessed'}.`); for (const s of p.content.signals) line(`• ${s.description || s.code}`); }
  line(p.reconstruction.state === 'AVAILABLE' ? `Reconstruction: ${p.reconstruction.headline || p.reconstruction.kind}.` : p.reconstruction.note);
  rows.push(button('Open this case in the Console', () => send({ type: 'TRUST_LAYER_START_INVESTIGATION', url })));
  box.replaceChildren(...rows);
}

// ── False-alarm report: a local file, built only when asked, shown in full before it can be saved ───────────────────────────
async function renderFalseAlarm() {
  const host = $('fa-body'); if (!host) return; const tab = await activeTab();
  const intro = make('p', 'If Trust Layer warned about something that turned out fine, you can save a small report to a file on this computer. Nothing is sent anywhere: you see the exact contents first, and saving is your choice.', 'ua-sub');
  if (!tab || !isWeb(tab.url)) { host.replaceChildren(intro, make('p', 'Open the page that raised the warning first.', 'ua-sub')); return; }
  const res = await send({ type: 'TL_GUARD_FINDINGS', tabId: tab.id }); const findings = res?.findings || [];
  if (!findings.length) { host.replaceChildren(intro, make('p', 'No warning has been raised on this tab\u2019s current page.', 'ua-sub')); return; }
  const select = make('select'); select.setAttribute('aria-label', 'Finding to report');
  for (const f of findings) { const o = make('option', `${f.severity.toLowerCase()} · ${f.kind.toLowerCase().replace(/_/g, ' ')} · ${f.headline.slice(0, 70)}`); o.value = f.id; select.append(o); }
  const address = make('input'); address.type = 'checkbox'; const addressLabel = make('label', null, 'toggle'); addressLabel.append(address, make('span', 'Also include the page path (never the query or anything after #)'));
  const note = make('textarea'); note.rows = 2; note.maxLength = 500; note.placeholder = 'Optional note: what was fine about it?'; note.setAttribute('aria-label', 'Optional note');
  const out = make('div', null, 'fa-out');
  const preview = button('Show exactly what would be saved', async () => {
    const r = await send({ type: 'TL_GUARD_EXPORT_PREVIEW', tabId: tab.id, findingId: select.value, includeAddress: address.checked, note: note.value });
    if (!r?.ok) { out.replaceChildren(make('p', r?.error || 'Could not build the report.', 'ua-sub')); return; }
    const pre = make('pre', r.json); pre.className = 'fa-json'; pre.setAttribute('aria-label', 'Report contents');
    const save = button('Save this file', () => { const blob = new Blob([r.json], { type: 'application/json' }); const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
      a.download = `trustlayer-false-alarm-${new Date().toISOString().slice(0, 10)}.json`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); out.replaceChildren(make('p', 'Saved to your downloads folder. Nothing was uploaded.', 'ua-sub')); }, 'btn primary-glow');
    out.replaceChildren(make('p', 'This is the whole file. Read it, then save or cancel.', 'ua-sub'), pre, save, button('Cancel', () => out.replaceChildren()));
  });
  host.replaceChildren(intro, select, addressLabel, note, preview, out);
}

async function renderAll() { await Promise.all([renderGuard(), renderSites(), renderPeek(), renderFalseAlarm()]); }
renderAll();
chrome.tabs.onActivated.addListener(() => { renderGuard(); renderSites(); renderFalseAlarm(); });
chrome.tabs.onUpdated.addListener((id, change) => { if (change.status === 'complete') { renderGuard(); renderSites(); renderFalseAlarm(); } });
