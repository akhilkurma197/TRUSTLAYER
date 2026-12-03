// Scam Oracle in the side panel: what pattern was recognised on this tab, which stage has been OBSERVED, the evidence and where each piece came from,
// what is only a PREDICTION, and what the clipboard watcher does and does not cover. Text only, via textContent. No AI, no network of its own.
const send = message => new Promise(resolve => { try { chrome.runtime.sendMessage(message, r => resolve(chrome.runtime.lastError ? null : r)); } catch { resolve(null); } });
const make = (tag, text = null, cls = null) => { const n = document.createElement(tag); if (text !== null) n.textContent = text; if (cls) n.className = cls; return n; };
const LEVEL = { 1: ['Informational match', 'oracle-info'], 2: ['Suspicious pattern', 'oracle-susp'], 3: ['High-confidence scam sequence', 'oracle-high'], 4: ['Immediate dangerous action', 'oracle-now'] };
const time = ms => { try { return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); } catch { return ''; } };
const mins = ms => `${Math.max(1, Math.round(ms / 60000))} min`;

async function render() {
  const host = document.getElementById('oracle-body'); if (!host) return;
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []);
  const state = tab && /^https?:\/\//i.test(tab.url || '') ? await send({ type: 'TL_ORACLE_STATE', tabId: tab.id }) : null;
  if (!state?.ok) { host.replaceChildren(make('p', 'Open a website to see what Scam Oracle has recognised.', 'ua-sub')); return; }
  const out = [];
  if (!state.findings.length) out.push(make('p', state.evidenceCount ? 'No scam pattern is recognised on this tab. Some evidence has been noted, but not enough to say anything.' : 'No scam pattern is recognised on this tab.', 'ua-sub'));
  for (const f of state.findings) {
    const [label, cls] = LEVEL[f.level] || LEVEL[1]; const box = make('div', null, `oracle-finding ${cls}`);
    box.append(make('div', `${label} · ${f.title}`, 'oracle-head'));
    const observed = make('div', null, 'oracle-row'); observed.append(make('span', 'Observed', 'oracle-tag oracle-tag-obs'), make('b', f.observed.current || 'Pattern recognised')); box.append(observed);
    const stages = make('ol', null, 'oracle-stages');
    const seen = new Set(f.observed.stages.map(s => s.id));
    for (const s of f.observed.stages) stages.append(make('li', `✓ ${s.label}`, 'oracle-stage-seen'));
    for (const m of f.observed.mentioned) stages.append(make('li', `○ ${m.label} (${m.note})`, 'oracle-stage-mention'));
    if (stages.children.length) box.append(stages);
    box.append(make('div', f.inferences[0].text + ' ' + f.inferences[0].basis, 'ua-sub'));
    const ev = make('details', null, 'oracle-details'); ev.append(make('summary', `Evidence (${f.evidence.length}) and where it came from`));
    const table = make('table', null, 're-table oracle-table'); const head = make('tr'); for (const h of ['Evidence', 'Kind', 'Source', 'First seen']) head.append(make('th', h)); table.append(head);
    for (const e of f.evidence) { const tr = make('tr'); for (const v of [e.label, e.type.toLowerCase(), e.sources.join(', '), time(e.firstAt)]) tr.append(make('td', v)); table.append(tr); }
    ev.append(table, make('div', f.support ? f.support : `Pattern match score: ${Math.round(f.confidence * 100)} out of 100 (a rule-based score, not a probability), from ${f.model.independentKinds} independent kind${f.model.independentKinds === 1 ? '' : 's'} of evidence${f.contradictions.length ? `; lowered by ${f.contradictions.map(c => c.label.toLowerCase()).join(', ')}` : ''}. Repeats of the same wording count once.`, 'ua-sub'));
    box.append(ev);
    for (const p of f.predictions) { const n = make('div', null, 'oracle-row oracle-next'); n.append(make('span', 'Possible next step', 'oracle-tag oracle-tag-next'), document.createTextNode(` ${p.text} `), make('span', `Predicted, not observed. ${p.why}`, 'ua-sub')); box.append(n); }
    const act = make('div', null, 'oracle-row'); act.append(make('span', 'Recommended', 'oracle-tag'), document.createTextNode(` ${f.action}`)); box.append(act);
    const buttons = make('div', null, 'oracle-actions');
    const dismiss = make('button', 'Dismiss for this tab', 'btn'); dismiss.type = 'button'; dismiss.addEventListener('click', async () => { await send({ type: 'TL_ORACLE_PANEL_DISMISS', tabId: tab.id, id: f.playbookId }); render(); });
    buttons.append(dismiss);
    if (f.level >= 3) { const peek = make('button', 'Peek safely…', 'btn'); peek.type = 'button'; peek.title = 'Opens the Peek Safely form below with this page’s address. You confirm before anything is sent.'; peek.addEventListener('click', () => { const input = document.getElementById('peek-url'); if (input) { input.value = tab.url; input.scrollIntoView({ block: 'center' }); input.focus(); } }); buttons.append(peek); }
    box.append(buttons); out.push(box);
  }
  const p = state.puppet;
  out.push(make('p', p.kinds.length ? `Puppet Alarm context: ${p.kinds.length} short-lived signal${p.kinds.length === 1 ? '' : 's'} (${p.kinds.map(k => k.replace(/_/g, ' ')).join(', ')}), expiring in ${p.expiresAt ? mins(p.expiresAt - Date.now()) : 'a few minutes'}${p.dismissed ? '; dismissed' : ''}. No site names or addresses are kept.` : 'Puppet Alarm: no cross-site context is held.', 'ua-sub'));
  const clear = make('button', 'Clear Scam Oracle context', 'btn'); clear.type = 'button'; clear.addEventListener('click', async () => { await send({ type: 'TL_ORACLE_CLEAR', tabId: tab.id }); render(); });
  const cov = make('details', null, 'oracle-details'); cov.append(make('summary', 'What is and is not covered'), make('p', `Clipboard: ${state.coverage.clipboard}`, 'ua-sub'), make('p', `Page: ${state.coverage.wording}`, 'ua-sub'),
    make('p', 'Predictions are possibilities drawn from how similar scams often continue. They never count as evidence. Fake-balance detection is not offered: it cannot be done without reading financial content.', 'ua-sub'));
  const m = state.patternMemory; const mem = make('div', null, 'oracle-row');
  if (m) { mem.append(make('span', `Pattern memory: ${m.patterns} remembered combination${m.patterns === 1 ? '' : 's'} (${m.recurring} recurring across sites). Observation kinds only: no addresses or page text.`, 'ua-sub')); const forget = make('button', 'Forget remembered patterns', 'btn'); forget.type = 'button'; forget.addEventListener('click', async () => { await send({ type: 'TL_ORACLE_FORGET_PATTERNS' }); render(); }); mem.append(forget); }
  host.replaceChildren(...out, mem, clear, cov);
}
render();
chrome.tabs.onActivated.addListener(render);
chrome.tabs.onUpdated.addListener((id, change) => { if (change.status === 'complete') setTimeout(render, 800); });
