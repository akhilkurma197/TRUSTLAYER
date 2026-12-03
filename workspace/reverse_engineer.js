// Trust Layer — Reverse Engineer workspace (Website Intelligence).
// Every view is a projection of the investigator's behavioural twin, read through the reconstruction
// endpoint. This file holds no data of its own. Page-derived text is only ever set via textContent.
(() => {
  const $ = id => document.getElementById(id);
  if (!$('re-card')) return;
  const api = (u, o) => window.trustLayerApiFetch(u, o);
  // Only a case the server issued (it stamps createdAt) can have an investigation to ask about.
  const caseId = () => window.activeCase?.schema?.createdAt ? (window.activeCase.schema.id || window.activeCase.id || null) : null;
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined && text !== null) n.textContent = text; if (cls) n.className = cls; return n; };
  const svg = (tag, attrs = {}, text) => { const n = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); if (text !== undefined) n.textContent = text; return n; };
  const time = t => (t ? new Date(t).toLocaleString() : '—');
  const TIER = { DIRECTLY_OBSERVED: ['#39ff14', ''], PREDICTED: ['#38bdf8', '5 3'], INFERRED: ['#f59e0b', '2 2'], CORRELATED: ['#a3e635', ''], UNKNOWN: ['#6b7280', '3 3'], UNATTRIBUTED: ['#6b7280', '1 3'] };
  const nice = s => String(s || '').toLowerCase().replace(/_/g, ' ');
  let R = null, tab = 'map', revision = -1, caseOfData = null;
  const ui = { open: new Set(), shut: new Set(), edge: null, selected: [], search: '', type: '', tier: '', view: null, stateA: null, stateB: null, stateSel: null, stateQuery: '', wfSel: null, vmode: 'side', va: null, vb: null, flowSel: null, flowQuery: '', version: null, httpSub: 'requests', httpQuery: '' };

  const style = document.createElement('style');
  style.textContent = `
    .re-cov{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px;margin:8px 0}
    .re-cov>div{border:1px solid var(--field-border,var(--border));border-radius:8px;padding:7px 10px;background:var(--field-bg,#070b09)}
    .re-cov b{display:block;font:600 15px var(--font-mono);color:#d1fae5}.re-cov span{font-size:9.5px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px}
    .re-cov small{display:block;font-size:10px;color:var(--text-secondary)}
    .re-banner{border:1px solid rgba(251,191,36,.4);background:rgba(251,191,36,.06);border-radius:8px;padding:9px 11px;margin:6px 0;font-size:11.5px;line-height:1.55}
    .re-banner.ok{border-color:rgba(74,222,128,.35);background:rgba(74,222,128,.05)}
    .re-tools{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:8px}.re-tools input{min-width:160px}
    .re-split{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(240px,1fr);gap:10px}@media(max-width:1000px){.re-split{grid-template-columns:1fr}}
    .re-canvas{position:relative;border:1px solid var(--field-border,var(--border));border-radius:8px;background:#05080c;height:520px;overflow:hidden;cursor:grab}
    .re-canvas > svg:not(.re-mini){width:100%;height:100%;user-select:none}.re-canvas > svg.re-mini{position:absolute;right:8px;bottom:8px;width:150px;height:100px;border:1px solid var(--field-border,var(--border));background:rgba(5,8,12,.92);border-radius:6px;cursor:pointer}
    .re-side{border:1px solid var(--field-border,var(--border));border-radius:8px;padding:9px 11px;max-height:520px;overflow:auto;font-size:11px;line-height:1.55}
    .re-side h4{margin:0 0 4px;font-size:12px;color:#d1fae5}.re-list{max-height:480px;overflow:auto;display:flex;flex-direction:column;gap:4px}
    .re-item{text-align:left;border:1px solid var(--field-border,var(--border));background:transparent;color:var(--text-primary);border-radius:7px;padding:6px 8px;font:11px var(--font-sans);cursor:pointer}
    .re-item.sel{border-color:#4ade80;background:rgba(74,222,128,.07)}.re-item small{display:block;color:var(--text-muted);font-size:9.5px}
    .re-tag{display:inline-block;font:9px var(--font-mono);border:1px solid var(--field-border,var(--border));border-radius:999px;padding:1px 6px;margin-right:4px;color:var(--text-secondary)}
    .re-table{border-collapse:collapse;width:100%;font-size:10.5px}.re-table th,.re-table td{border-bottom:1px solid var(--field-border,var(--border));padding:4px 5px;text-align:left;vertical-align:top}
    details.re-grp{border:1px solid var(--field-border,var(--border));border-radius:8px;padding:6px 9px;margin-bottom:6px}details.re-grp>summary{cursor:pointer;color:#d1fae5}
    .re-img{max-width:100%;border:1px solid var(--field-border,var(--border));border-radius:6px;display:block}
    .re-st{display:inline-block;font:9px var(--font-mono);border-radius:999px;padding:1px 6px;margin-right:4px;border:1px solid}
    .re-st-ok{color:#4ade80;border-color:#166534}.re-st-failed{color:#f87171;border-color:#991b1b}.re-st-blocked{color:#fbbf24;border-color:#92400e}.re-st-cancelled{color:#94a3b8;border-color:#475569}.re-st-unknown{color:#94a3b8;border-color:#475569;border-style:dashed}.re-st-external{color:#38bdf8;border-color:#075985}.re-st-priv{color:#f59e0b;border-color:#92400e;border-style:dashed}
    .re-cmp{display:grid;grid-template-columns:1fr 1fr;gap:10px}@media(max-width:900px){.re-cmp{grid-template-columns:1fr}}`;
  document.head.append(style);

  const refs = list => { const w = el('span'); for (const r of (list || []).slice(0, 8)) { const b = el('button', r, 'aiw-ref'); b.type = 'button'; b.dataset.ref = r; w.append(b); } return w; };
  const line = (label, value) => { const d = el('div'); d.append(el('span', `${label}: `, 're-muted'), typeof value === 'string' || typeof value === 'number' ? document.createTextNode(String(value)) : value); return d; };
  const ask = question => { if (typeof window.tlAsk === 'function') { switchView('autonomous'); window.tlAsk(question); } };
  const askButton = (label, question) => { const b = el('button', label, 'aiw-chip'); b.type = 'button'; b.addEventListener('click', () => ask(question)); return b; };
  const shot = (artifactId, alt) => { const i = el('img', null, 're-img'); i.alt = alt; i.loading = 'lazy'; i.src = `/api/cases/${caseId()}/interactive-artifacts/${artifactId}`; return i; };
  const empty = text => el('div', text, 're-muted');
  const node = id => R.graph.nodes.find(n => n.id === id);
  const stateById = id => R.states.find(s => s.stateId === id);

  // ── data ──────────────────────────────────────────────────────────────────
  // A saved investigation's map is shown until a different case is opened.
  let savedFor = null;
  let noMapNote = false;
  async function load(force = false) {
    const id = caseId();
    if (savedFor !== null) { if (savedFor === (id || '')) return; savedFor = null; R = null; caseOfData = null; }
    if (!id) { if (R) { R = null; caseOfData = null; renderAll(); } return; }
    // Another case's map is removed at once, before anything new arrives.
    if (caseOfData && caseOfData !== id) { R = null; caseOfData = id; revision = -1; ui.open.clear(); ui.shut.clear(); ui.selected = []; ui.view = null; lastViewKey = ''; renderAll(); }
    const res = await api(`/api/cases/${id}/ai-investigation/reconstruction`).catch(() => null);
    if (caseId() !== id) return;
    if (!res?.ok) { if (caseOfData !== id) { R = null; renderAll(); } return; }
    const data = await res.json();
    if (data.available === false) {
      noMapNote = true;
      if (R || caseOfData !== id) { R = null; caseOfData = id; lastViewKey = ''; renderAll(); }
      $('re-msg').textContent = data.mapStatus ? `Application map: ${nice(data.mapStatus.status)}. ${data.mapStatus.reason || ''}` : data.executionMode === 'MANUAL' ? 'Manual browser interaction mode: no application map is built because no investigation runs.' : '';
      return;
    }
    if (noMapNote) { noMapNote = false; $('re-msg').textContent = ''; }
    if (!force && data.revision === revision && caseOfData === id && data.status !== 'RUNNING') return;
    if (caseOfData !== id) { ui.open.clear(); ui.selected = []; ui.view = null; ui.stateA = ui.stateB = ui.stateSel = ui.va = ui.vb = null; }
    R = data; revision = data.revision; caseOfData = id;
    renderAll();
  }

  function renderStatus() {
    const badge = $('re-status'), msg = $('re-completion'), cov = $('re-coverage');
    badge.textContent = R ? `${R.completion.execution} · ${nice(R.completion.reconstruction)}` : 'NO RECONSTRUCTION';
    badge.className = 'badge ' + (R?.status === 'RUNNING' ? 'MODEL' : R?.completion.reconstruction === 'COMPLETED_WITH_COVERAGE' ? 'OBSERVED' : 'UNKNOWN');
    msg.replaceChildren(); cov.replaceChildren();
    $('re-continue').hidden = !R?.completion.canContinue;
    if (!R) return;
    const c = R.completion, v = R.coverage;
    if (R.mapStatus) { const m = el('div', null, `re-banner${R.mapStatus.status === 'COMPLETED' ? ' ok' : ''}`); m.append(el('strong', `Application map: ${nice(R.mapStatus.status)}${savedFor !== null ? ' (saved investigation ' + R.investigationId + ')' : ''}`), el('div', R.mapStatus.reason || '')); const left = R.graph.droppedWithoutEvidence; if (left && (left.nodes || left.edges)) m.append(el('div', `${left.nodes} item(s) and ${left.edges} relationship(s) without supporting records are not shown.`, 're-muted')); msg.append(m); }
    if (R.reconstruction && (R.reconstruction.kind !== 'OBSERVED' || R.reconstruction.mapPossibility !== 'COMPLETE')) {
      const o = R.reconstruction, box = el('div', null, 're-banner');
      const STAGES = { HTTP_ACCESS: 'The browser could not get a page from the address', BROWSER_RENDERING: 'The page loaded but nothing could be observed in it', EXPLORATION: 'Exploration met failures', RECONSTRUCTION: 'Reconstruction is incomplete' };
      box.append(el('strong', o.headline), o.stage ? el('div', `Where it stopped: ${STAGES[o.stage] || nice(o.stage)}.`, 're-muted') : el('span'));
      for (const [title, items] of [['Observed', o.observed], ['What failed', o.failed], ['Still unknown', o.unknown]]) if (items?.length) { const d = el('details', null, 're-grp'); d.open = title !== 'Still unknown'; d.append(el('summary', `${title} (${items.length})`)); items.forEach(x => d.append(el('div', x))); box.append(d); }
      box.append(el('div', 'A failed or broken website is not the same as a suspicious one: this describes what could be observed, not whether the address is safe.', 're-muted'));
      msg.append(box);
    }
    const banner = el('div', null, `re-banner${c.reconstruction === 'COMPLETED_WITH_COVERAGE' ? ' ok' : ''}`);
    banner.append(el('strong', `Investigation execution: ${nice(c.execution)} · Reconstruction: ${nice(c.reconstruction)}`), el('div', c.explanation), el('div', v.scope, 're-muted'));
    msg.append(banner);
    const tile = (label, main, sub) => { const d = el('div'); d.append(el('span', label), el('b', main), el('small', sub || '')); return d; };
    const grid = el('div', null, 're-cov');
    grid.append(tile('Pages visited', `${v.pages.visited}/${v.pages.discovered}`, 'discovered pages'), tile('States explored', `${v.states.explored}/${v.states.discovered}`, 'discovered states'),
      tile('Controls explored', `${v.controls.explored}/${v.controls.safeRelevant}`, `${v.controls.discovered} discovered`), tile('Queued', String(v.controls.queued), 'not yet explored'),
      tile('Deferred', String(v.controls.deferred), 'near-duplicate, external, form'), tile('Blocked by policy', String(v.controls.blockedByPolicy), 'never activated'),
      tile('Failed attempts', String(v.controls.failed), 'after retry'), tile('Navigation links', `${v.navigationLinks.explored}/${v.navigationLinks.discovered}`, `${v.navigationLinks.external} external`),
      tile('Workflow branches', `${v.branches.explored}/${v.branches.discovered}`, 'observed / known'), tile('Workflows', String(v.workflows.discovered), `${v.workflows.multiStep} multi-step`),
      tile('Replays', `${v.replays.succeeded}/${v.replays.attempted}`, 'succeeded'), tile('Dependencies', String(v.dependencies), 'third-party origins'),
      tile('Info-flow links', String(v.informationFlows), 'configured or observed'), tile('Forms inspected', String(v.forms.inspected), 'never submitted'),
      tile('Pagination', `${v.pagination.explored}/${v.pagination.discovered}`, 'controls'), tile('Visual regions', String(v.visualRegions), 'landmarks'),
      tile('Visitor variants', String(v.visitorVariants), 'fresh sessions'), tile('Unobservable', String(v.unobservableBoundaries), 'boundaries'));
    const n = R.counts;
    if (n) grid.prepend(tile('Pages observed', String(n.pagesObserved), `${n.pagesLinkedOnly} more only linked`), ...(n.failedPages ? [tile('Failed pages', String(n.failedPages), 'answered with an error or never rendered')] : []), tile('Unique routes', String(n.uniqueRoutes), 'discovered shapes'), tile('Route templates', String(n.routeTemplates), 'seen with 2+ paths'),
      tile('Page states', String(n.pageStates), 'observed'), tile('Forms', String(n.forms), `${n.formFields} fields`), tile('Controls', String(n.controls), 'on observed states'),
      tile('External', String(n.externalDependencies), 'dependencies'), tile('Redirects', String(n.redirects), 'observed'), tile('Unresolved', String(n.unresolved), 'observations'), tile('Inaccessible', String(n.inaccessible), 'behind barriers'));
    cov.append(grid);
  }

  // ── A: application map ────────────────────────────────────────────────────
  const clean = value => { const s = String(value ?? '').trim(); return !s || /^(undefined|null|\[object Object\])$/.test(s) ? 'Unnamed (not captured)' : s; };
  const shownRoute = page => (page?.props?.templateUnknown ? page.props.observedPaths?.[0] : page?.props?.routeShape) || page?.props?.routeShape || '';
  const CONTAINS = ['HAS_PAGE', 'PAGE_HAS_STATE', 'PAGE_HAS_COMPONENT', 'STATE_CONTAINS'];

  function buildTree() {
    const edges = R.graph.edges;
    const children = new Map();
    const add = (p, c) => { if (!children.has(p)) children.set(p, []); if (!children.get(p).includes(c)) children.get(p).push(c); };
    const site = R.graph.nodes.find(n => n.type === 'SITE' && !n.props?.historical);
    const routes = new Map();
    // Pages hang from the path they actually share: /products → :id → details.
    const placePage = pageId => {
      const page = node(pageId);
      const segments = String(shownRoute(page)).split('/').filter(Boolean);
      let parent = site.id, prefix = page?.props?.origin || '';
      if (page?.props?.origin && !String(page.props.site || '').length) parent = site.id;
      for (const segment of segments.slice(0, -1)) {
        prefix += `/${segment}`;
        const id = `route:${prefix}`;
        if (!routes.has(id)) routes.set(id, { id, type: 'ROUTE', label: `/${segment}`, epistemic: 'DERIVED_GROUP', props: { routeShape: prefix.replace(/^https?:\/\/[^/]+/, '') || '/', template: segment.startsWith(':') } });
        add(parent, id); parent = id;
      }
      add(parent, pageId);
    };
    for (const e of edges) {
      if (e.type === 'HAS_PAGE') placePage(e.to);
      else if (e.type === 'PAGE_HAS_STATE') add(e.from, e.to);
      else if (e.type === 'PAGE_HAS_COMPONENT') add(e.from, e.to);
      else if (e.type === 'STATE_CONTAINS') add(e.from, e.to);
    }
    for (const p of R.graph.nodes.filter(n => n.type === 'PAGE')) if (site && ![...children.values()].some(l => l.includes(p.id))) placePage(p.id);
    const external = R.graph.nodes.filter(n => ['DESTINATION', 'RESOURCE_ORIGIN'].includes(n.type) && n.props?.relation === 'THIRD_PARTY');
    const workflows = R.graph.nodes.filter(n => n.type === 'WORKFLOW');
    const groups = [];
    if (external.length) {
      // Third parties are grouped by the site that owns them, so hundreds of origins stay readable.
      const bySite = new Map();
      for (const n of external) { const key = n.props?.site || n.label; (bySite.get(key) || bySite.set(key, []).get(key)).push(n.id); }
      const owners = [...bySite].sort((a, b) => b[1].length - a[1].length).map(([name, ids]) => ids.length === 1 ? ids[0] : { id: `grp:site:${name}`, type: 'GROUP', label: `${name} (${ids.length})`, epistemic: 'DIRECTLY_OBSERVED', kids: ids });
      for (const o of owners.filter(x => typeof x === 'object')) { routes.set(o.id, o); for (const k of o.kids) add(o.id, k); }
      groups.push({ id: 'grp:external', label: `Third parties (${bySite.size} sites, ${external.length} origins)`, type: 'GROUP', epistemic: 'DIRECTLY_OBSERVED', kids: owners.map(o => (typeof o === 'object' ? o.id : o)) });
    }
    if (workflows.length) groups.push({ id: 'grp:workflows', label: `Workflows (${workflows.length})`, type: 'GROUP', epistemic: 'DIRECTLY_OBSERVED', kids: workflows.map(n => n.id) });
    for (const g of groups) { add(site.id, g.id); for (const k of g.kids) add(g.id, k); }
    return { root: site, children, extra: new Map([...groups.map(g => [g.id, g]), ...routes]) };
  }

  const LARGE_GROUP = 8, DENSE = 12;
  const searchText = n => `${n.label} ${n.props?.observedPaths?.join(' ') || ''} ${n.type}`.toLowerCase();
  function layout(tree) {
    const items = new Map(); let row = 0;
    const getNode = id => node(id) || tree.extra.get(id);
    const allow = id => { const n = getNode(id); return n && (!ui.type || n.type === ui.type || ['SITE', 'PAGE', 'STATE', 'GROUP', 'ROUTE'].includes(n.type)) && (!ui.tier || n.epistemic === ui.tier || ['SITE', 'GROUP', 'ROUTE'].includes(n.type)); };
    const holdsMatch = (id, depth = 0) => { const n = getNode(id); return Boolean(n) && (searchText(n).includes(ui.search.toLowerCase()) || depth < 4 && (tree.children.get(id) || []).some(k => holdsMatch(k, depth + 1))); };
    const walk = (id, depth, parent, seen) => {
      if (seen.has(id) || !allow(id)) return null;
      seen.add(id);
      const kids = (tree.children.get(id) || []).filter(allow);
      const open = ui.open.has(id) || depth === 0 || (getNode(id)?.type === 'ROUTE' && !ui.shut.has(id) && (kids.length <= LARGE_GROUP || Boolean(ui.search) && kids.some(holdsMatch)));
      const placed = open ? kids.slice(0, 40).map(k => walk(k, depth + 1, id, new Set(seen))).filter(Boolean) : [];
      const y = placed.length ? (placed[0].y + placed.at(-1).y) / 2 : row++ * 30;
      const item = { id, depth, parent, x: depth * 215, y, hidden: kids.length - placed.length, kids: kids.length, open };
      items.set(id, item); return item;
    };
    walk(tree.root.id, 0, null, new Set());
    return items;
  }

  function viewMap(host) {
    if (R.mapStatus?.status === 'EMPTY' && R.reconstruction) {
      const o = R.reconstruction, card = el('div', null, 're-banner');
      card.append(el('strong', 'No application map can be built'), el('div', o.headline), el('div', o.explanation, 're-muted'));
      for (const [title, items] of [['What failed', o.failed], ['Still unknown', o.unknown]]) if (items?.length) { const d = el('details', null, 're-grp'); d.open = true; d.append(el('summary', title)); items.forEach(x => d.append(el('div', x))); card.append(d); }
      return host.append(card);
    }
    if (!R.graph.nodes.some(n => n.type === 'SITE')) return host.append(empty('Nothing observed yet.'));
    const tree = buildTree();
    if (!ui.open.size) ui.open.add(tree.root.id);
    const tools = el('div', null, 're-tools');
    const search = el('input'); search.type = 'search'; search.placeholder = 'Search nodes…'; search.value = ui.search;
    const types = el('select'); for (const t of ['', 'PAGE', 'STATE', 'ROUTE', 'COMPONENT', 'ELEMENT', 'FORM', 'DESTINATION', 'RESOURCE_ORIGIN', 'WORKFLOW']) { const o = el('option', t ? nice(t) : 'All categories'); o.value = t; types.append(o); } types.value = ui.type;
    const tiers = el('select'); for (const t of ['', ...Object.keys(TIER)]) { const o = el('option', t ? nice(t) : 'All classifications'); o.value = t; tiers.append(o); } tiers.value = ui.tier;
    const btn = (label, fn) => { const b = el('button', label, 'btn'); b.type = 'button'; b.addEventListener('click', fn); return b; };
    const wrap = el('div', null, 're-split'); const canvas = el('div', null, 're-canvas'); const side = el('div', null, 're-side'); wrap.append(canvas, side);
    const root = svg('svg'); const layer = svg('g'); root.append(layer); canvas.append(root);
    const mini = svg('svg', { class: 're-mini', preserveAspectRatio: 'xMidYMid meet' }); canvas.append(mini);
    let items = layout(tree), bounds = { w: 600, h: 400 };
    const linkNote = el('span', '', 're-muted');
    const linkButton = btn('All links', () => { ui.allLinks = !ui.allLinks; draw(); });
    const vb = () => ui.view || (ui.view = { x: -20, y: -20, w: Math.max(900, bounds.w + 60), h: Math.max(500, bounds.h + 60) });
    const apply = () => { const v = vb(); root.setAttribute('viewBox', `${v.x} ${v.y} ${v.w} ${v.h}`); const frame = mini.querySelector('.frame'); if (frame) { frame.setAttribute('x', v.x); frame.setAttribute('y', v.y); frame.setAttribute('width', v.w); frame.setAttribute('height', v.h); } };
    const getNode = id => node(id) || tree.extra.get(id);
    const matches = n => ui.search && searchText(n).includes(ui.search.toLowerCase());
    function pathIds() {
      if (ui.selected.length !== 2) return new Set();
      const [a, b] = ui.selected; const adj = new Map();
      for (const e of R.graph.edges) { for (const [f, t] of [[e.from, e.to], [e.to, e.from]]) { if (!adj.has(f)) adj.set(f, []); adj.get(f).push(t); } }
      const q = [[a]], seen = new Set([a]);
      while (q.length) { const p = q.shift(); if (p.at(-1) === b) return new Set(p); for (const n of adj.get(p.at(-1)) || []) if (!seen.has(n)) { seen.add(n); q.push([...p, n]); } }
      return new Set();
    }
    function draw() {
      items = layout(tree); layer.replaceChildren(); mini.replaceChildren();
      bounds = { w: Math.max(0, ...[...items.values()].map(i => i.x + 195)), h: Math.max(0, ...[...items.values()].map(i => i.y + 24)) };
      const sel = new Set(ui.selected), path = pathIds(), related = new Set();
      for (const e of R.graph.edges) { if (sel.has(e.from)) related.add(e.to); if (sel.has(e.to)) related.add(e.from); }
      for (const i of items.values()) if (i.parent) { const p = items.get(i.parent); const hot = (path.has(i.id) && path.has(i.parent)) || sel.has(i.id) || sel.has(i.parent);
        layer.append(svg('path', { d: `M${p.x + 190},${p.y + 11} C${p.x + 202},${p.y + 11} ${i.x - 12},${i.y + 11} ${i.x},${i.y + 11}`, fill: 'none', stroke: hot ? '#4ade80' : '#1f3a2c', 'stroke-width': hot ? 2 : 1 })); }
      for (const i of items.values()) {
        const n = getNode(i.id); const [c, dash] = TIER[n.epistemic] || TIER.UNKNOWN;
        const g = svg('g', { transform: `translate(${i.x},${i.y})`, style: 'cursor:pointer' });
        g.append(svg('rect', { width: 190, height: 23, rx: 5, fill: sel.has(i.id) ? '#10291c' : matches(n) ? '#2a2408' : '#0b1118', stroke: sel.has(i.id) || path.has(i.id) ? '#ffffff' : n.props?.outcome === 'FAILED' ? '#f43f5e' : c, 'stroke-dasharray': n.props?.outcome === 'FAILED' ? '3 2' : dash, 'stroke-width': related.has(i.id) ? 2 : 1, opacity: ui.search && !matches(n) && !sel.has(i.id) ? .45 : 1 }));
        const glyph = { ROUTE: '▸', SITE: '◎', PAGE: '▢', STATE: '◦', COMPONENT: '▣', ELEMENT: '·', FORM: '▤', DESTINATION: '→', RESOURCE_ORIGIN: '⇣', WORKFLOW: '⇉', GROUP: '＋' }[n.type] || '·';
        // Under a template group each page shows the path actually seen, so two pages of one template stay distinct.
        const exact = n.type === 'PAGE' && /\/:[a-z]+/.test(n.props?.routeShape || '') ? n.props.observedPaths?.[0] : null; // each page keeps the path seen
        const failure = n.props?.outcome === 'FAILED' ? ` ✕${n.props.failure?.httpStatus ? ' ' + n.props.failure.httpStatus : ''}` : '';
        const label = clean(exact || n.label).replace(/^https?:\/\//, ''); g.append(svg('text', { x: 7, y: 15.5, fill: n.props?.outcome === 'FAILED' ? '#fda4af' : '#d1d5db', 'font-size': 10, 'font-family': 'monospace' }, `${glyph} ${(label + failure).length > 27 ? `${label.slice(0, 26 - failure.length)}…${failure}` : label + failure}`));
        g.append(svg('title', {}, `${n.type}: ${n.label} [${n.epistemic}]`));
        g.addEventListener('click', ev => { ev.stopPropagation(); if (ev.shiftKey && ui.selected.length) ui.selected = [ui.selected[0], i.id]; else ui.selected = [i.id]; draw(); inspect(i.id); });
        if (i.kids) { const t = svg('g', { transform: 'translate(176,4)' }); t.append(svg('rect', { width: 20, height: 15, rx: 4, fill: '#132a1e', stroke: '#245c3b' }), svg('text', { x: 10, y: 11, fill: '#86efac', 'font-size': 9.5, 'text-anchor': 'middle' }, i.open ? '–' : `+${Math.min(99, i.kids)}`));
          t.addEventListener('click', ev => { ev.stopPropagation(); if (i.open) { ui.open.delete(i.id); ui.shut.add(i.id); } else { ui.open.add(i.id); ui.shut.delete(i.id); } draw(); }); g.append(t); }
        layer.append(g);
        mini.append(svg('rect', { x: i.x, y: i.y, width: 190, height: 22, fill: sel.has(i.id) ? '#fff' : c }));
      }
      const LINKS = { LINKS_TO_PAGE: '#38bdf8', TRANSITIONS_TO: '#39ff14', ELEMENT_TRIGGERS: '#38bdf8', LOADS_RESOURCE_FROM: '#6b7280', REDIRECTS_TO: '#f59e0b', SUBMITS_TO: '#f59e0b' };
      let drawn = 0, hidden = 0;
      const dense = R.graph.edges.filter(e => items.get(e.from) && items.get(e.to) && !CONTAINS.includes(e.type) && e.from !== e.to).length > DENSE;
      for (const e of R.graph.edges) {
        const a = items.get(e.from), b = items.get(e.to);
        if (!a || !b || CONTAINS.includes(e.type) || e.from === e.to || drawn >= 120) continue;
        if (dense && !ui.allLinks && !(sel.has(e.from) || sel.has(e.to) || ui.edge === e.key || path.has(e.from) && path.has(e.to))) { hidden++; continue; }
        const colour = LINKS[e.type] || '#a3e635', chosen = ui.edge === e.key || sel.has(e.from) || sel.has(e.to);
        const bend = Math.max(a.x, b.x) + 205 + (drawn % 8) * 6;
        const line = svg('path', { d: `M${a.x + 190},${a.y + 14} C${bend},${a.y + 14} ${bend},${b.y + 8} ${b.x + 190},${b.y + 8}`, fill: 'none', stroke: colour, 'stroke-width': ui.edge === e.key ? 2.5 : 1, 'stroke-dasharray': e.epistemic === 'DIRECTLY_OBSERVED' ? '' : '4 3', opacity: chosen ? .95 : .28, style: 'cursor:pointer' });
        line.append(svg('title', {}, `${nice(e.type)} (${nice(e.epistemic)})`));
        line.addEventListener('click', ev => { ev.stopPropagation(); ui.edge = e.key; draw(); inspectEdge(e); });
        // Relationships are drawn beneath the boxes so that they never cover a label.
        layer.prepend(line); drawn++;
      }
      linkNote.textContent = dense && !ui.allLinks ? `${hidden} relationship line(s) hidden. Select a box to see its links.` : '';
      linkButton.hidden = !dense; linkButton.textContent = ui.allLinks ? 'Hide links' : 'All links';
      mini.setAttribute('viewBox', `-20 -20 ${Math.max(600, bounds.w + 40)} ${Math.max(400, bounds.h + 40)}`);
      mini.append(svg('rect', { class: 'frame', fill: 'none', stroke: '#fff', 'stroke-width': Math.max(2, bounds.w / 200) }));
      apply();
    }
    function inspectEdge(e) {
      side.replaceChildren(el('h4', nice(e.type)), el('span', nice(e.epistemic), 're-tag'),
        line('From', clean(getNode(e.from)?.label || e.from)), line('To', clean(getNode(e.to)?.label || e.to)),
        line('Basis', e.epistemic === 'DIRECTLY_OBSERVED' ? 'directly observed' : e.props?.basis || 'inferred or predicted, not observed happening'),
        line('Times seen', e.count || 1), line('Observation', Object.entries(e.props || {}).filter(([, v]) => v !== null && typeof v !== 'object').map(([k, v]) => `${nice(k)}: ${v}`).join('; ') || 'no further detail'), line('Evidence', e.evidenceRefs?.length ? refs(e.evidenceRefs) : 'none recorded'));
    }
    function inspect(id) {
      side.replaceChildren();
      const n = getNode(id); if (!n) return side.append(empty('Select a node to inspect it. Shift-click a second node to highlight a path.'));
      side.append(el('h4', clean(n.label)), el('span', nice(n.type), 're-tag'), el('span', nice(n.epistemic), 're-tag'));
      if (n.type === 'ROUTE') side.append(line('Route group', n.props.routeShape), el('div', 'A grouping of paths that share this part. It is not itself an observed page.', 're-muted'));
      if (n.type === 'PAGE') {
        side.append(line('Route template', n.props?.routeShape || 'unresolved (not a web address)'), line('Origin', n.props?.origin || '—'));
        const paths = n.props?.observedPaths || [];
        side.append(line(paths.length === 1 ? 'Observed path' : 'Observed paths', paths.length ? paths.join('  ') : 'none retained'));
        if (/:[a-z]+/.test(n.props?.routeShape || '')) side.append(el('div', ':id, :date are values that vary; :token, :user, :email, :value are withheld.', 're-muted'));
        if (n.props?.outcome === 'FAILED') side.append(el('div', `This page failed: ${n.props.failure?.httpStatus ? `the server answered HTTP ${n.props.failure.httpStatus}` : n.props.failure?.error ? `the browser reported ${n.props.failure.error}` : `it showed ${String(n.props.failure?.kind || 'nothing usable').toLowerCase().replace(/_/g, ' ')}`}. It is an observed attempt, not a page that was mapped.`, 're-banner'));
        side.append(line('Template', n.props?.templateConfirmed ? 'established from two or more paths' : n.props?.templateUnknown ? 'unknown: only one path seen' : 'fixed path'));
        side.append(line('Page title', n.props?.title || 'not captured'), line('Exact address', n.props?.origin && n.props.observedPaths?.[0] ? n.props.origin + n.props.observedPaths[0] : 'not retained'), line('Discovery source', n.props?.discoverySource || nice(n.epistemic)));
        const inside = R.graph.edges.filter(e => e.from === id && ['PAGE_HAS_STATE', 'PAGE_HAS_COMPONENT'].includes(e.type)).map(e => e.to);
        const forms = inside.filter(k => getNode(k)?.props?.kind === 'FORM').map(k => clean(getNode(k).label));
        const controls = inside.flatMap(k => R.graph.edges.filter(e => e.from === k && e.type === 'STATE_CONTAINS').map(e => getNode(e.to))).filter(x => x?.type === 'ELEMENT').map(x => clean(x.label));
        side.append(line('Forms', forms.length ? [...new Set(forms)].join('; ') : 'none observed'), line('Controls', controls.length ? `${new Set(controls).size}: ${[...new Set(controls)].slice(0, 12).join(', ')}` : 'none observed'));
        httpSection(n, side);
      }
      const parents = [...items.values()].filter(i => i.id === id).map(i => i.parent).filter(Boolean);
      if (parents.length) side.append(line('Parent', getNode(parents[0])?.label || parents[0]));
      const kids = tree.children.get(id) || []; if (kids.length) side.append(line('Children', `${kids.length} (${[...new Set(kids.map(k => nice(getNode(k)?.type)))].join(', ')})`));
      if (n.firstSeenAt) side.append(line('First observed', time(n.firstSeenAt)), line('Latest observed', time(n.lastSeenAt)));
      const props = Object.entries(n.props || {}).filter(([k, v]) => v !== null && typeof v !== 'object' && !['routeShape', 'origin', 'template'].includes(k)).slice(0, 8);
      for (const [k, v] of props) side.append(line(nice(k), String(v)));
      const st = stateById(id); if (st?.screenshots?.[0]) side.append(shot(st.screenshots[0].artifactId, st.title));
      if (n.type === 'PAGE') { const p = R.pages.find(x => x.pageId === id); if (p) side.append(line('Visited', p.visited ? 'yes' : 'no (linked only)'), line('Controls', `${p.controls.verified}/${p.controls.safeRelevant} explored · ${p.controls.queued} queued · ${p.controls.blocked} blocked`)); }
      if (n.type === 'ELEMENT') { const item = R.inventory.find(i => i.label === n.label && i.seenIn?.includes(id.split(':')[1])); if (item) side.append(line('Purpose', `${item.purpose} (${nice(item.purposeBasis)})`), line('Exploration', nice({ UNEXPLORED: 'QUEUED', EXPLORED: 'VERIFIED', BLOCKED: 'BLOCKED_BY_POLICY', SKIPPED: 'SKIPPED_AS_DUPLICATE' }[item.status] || item.status)), item.reason ? line('Why', item.reason) : el('span')); }
      for (const [title, rel] of [['Outgoing', R.graph.edges.filter(e => e.from === id)], ['Incoming', R.graph.edges.filter(e => e.to === id)]]) {
        if (!rel.length) continue;
        const d = el('details', null, 're-grp'); d.open = rel.length <= 8; d.append(el('summary', `${title} relationships (${rel.length})`));
        for (const e of rel.slice(0, 40)) { const other = title === 'Outgoing' ? e.to : e.from; const row = el('div', `${title === 'Outgoing' ? '→' : '←'} ${nice(e.type)} ${clean(getNode(other)?.label || other)} `); row.append(el('span', nice(e.epistemic), 're-tag'), refs(e.evidenceRefs)); d.append(row); }
        side.append(d);
      }
      const flows = (R.workflows || []).filter(wf => wf.steps.some(s => s.stateId === id || stateById(s.stateId)?.pageId === id));
      if (flows.length) side.append(line('Workflows', flows.map(f => f.name).join(', ')));
      if (n.evidenceRefs?.length) side.append(line('Evidence', refs(n.evidenceRefs)));
      side.append(askButton('Ask AI about this', `What did you observe about "${n.label}" (${nice(n.type)})? What remains unknown about it?`));
      if (['PAGE', 'ELEMENT', 'DESTINATION'].includes(n.type)) side.append(askButton('Ask AI to investigate', n.type === 'PAGE' ? `Explore the ${n.label} page further.` : n.type === 'DESTINATION' ? `Investigate the destination ${n.label}.` : `Click ${n.label}`));
    }
    let drag = null;
    canvas.addEventListener('pointerdown', e => { if (e.target.closest('.re-mini')) return; drag = { x: e.clientX, y: e.clientY, v: { ...vb() } }; canvas.style.cursor = 'grabbing'; });
    window.addEventListener('pointerup', () => { drag = null; canvas.style.cursor = 'grab'; });
    canvas.addEventListener('pointermove', e => { if (!drag) return; const v = vb(); const k = v.w / canvas.clientWidth; v.x = drag.v.x - (e.clientX - drag.x) * k; v.y = drag.v.y - (e.clientY - drag.y) * k; apply(); });
    canvas.addEventListener('wheel', e => { e.preventDefault(); zoom(e.deltaY > 0 ? 1.12 : 0.89); }, { passive: false });
    const zoom = f => { const v = vb(); const cx = v.x + v.w / 2, cy = v.y + v.h / 2; v.w = Math.min(20000, Math.max(300, v.w * f)); v.h = Math.min(14000, Math.max(200, v.h * f)); v.x = cx - v.w / 2; v.y = cy - v.h / 2; apply(); };
    const fit = () => { ui.view = { x: -20, y: -20, w: Math.max(600, bounds.w + 40), h: Math.max(400, bounds.h + 40) }; apply(); };
    mini.addEventListener('click', e => { const r = mini.getBoundingClientRect(); const box = mini.viewBox.baseVal; const v = vb(); v.x = box.x + (e.clientX - r.left) / r.width * box.width - v.w / 2; v.y = box.y + (e.clientY - r.top) / r.height * box.height - v.h / 2; apply(); });
    search.addEventListener('input', () => { ui.search = search.value; if (ui.search) { for (const n of R.graph.nodes.filter(matches).slice(0, 12)) for (const e of R.graph.edges.filter(x => x.to === n.id && ['HAS_PAGE', 'PAGE_HAS_STATE', 'PAGE_HAS_COMPONENT', 'STATE_CONTAINS'].includes(x.type))) { ui.open.add(e.from); const pe = R.graph.edges.find(x => x.to === e.from); if (pe) ui.open.add(pe.from); } } draw(); });
    types.addEventListener('change', () => { ui.type = types.value; draw(); });
    tiers.addEventListener('change', () => { ui.tier = tiers.value; draw(); });
    tools.append(search, types, tiers, btn('+', () => zoom(0.8)), btn('−', () => zoom(1.25)), btn('Fit', fit),
      btn('Expand pages', () => { ui.open.add(tree.root.id); draw(); }), btn('Collapse', () => { ui.open = new Set([tree.root.id]); draw(); fit(); }), linkButton, linkNote);
    host.append(tools, wrap, el('div', 'Drag to pan · scroll to zoom · +N expands a branch · Shift-click a second node to highlight the path between two nodes.', 're-muted'));
    draw(); inspect(ui.selected[0]);
  }

  // ── B: state explorer ─────────────────────────────────────────────────────
  const key = e => `${e.tag}|${e.name}`;
  function compareStates(a, b) {
    const A = new Map(a.elements.map(e => [key(e), e])), B = new Map(b.elements.map(e => [key(e), e]));
    const added = [...B.keys()].filter(k => !A.has(k)), removed = [...A.keys()].filter(k => !B.has(k));
    const moved = [...B.keys()].filter(k => A.has(k) && A.get(k).ref !== B.get(k).ref);
    const requests = sid => (R.informationRequests || []).filter(r => r.stateId === sid).map(r => r.infoType);
    const wf = sid => R.workflows.filter(w => w.steps.some(s => s.stateId === sid)).map(w => w.name);
    return { added, removed, moved, resourcesAdded: b.resourceOrigins.filter(o => !a.resourceOrigins.includes(o)), resourcesRemoved: a.resourceOrigins.filter(o => !b.resourceOrigins.includes(o)),
      requestsA: requests(a.stateId), requestsB: requests(b.stateId), workflowsA: wf(a.stateId), workflowsB: wf(b.stateId),
      transition: a.outgoing.find(t => t.to === b.stateId) || null, reverse: b.outgoing.find(t => t.to === a.stateId) || null };
  }
  const chips = list => (list.length ? el('div', list.map(k => k.replace('|', ' · ')).slice(0, 14).join(', ') + (list.length > 14 ? ` (+${list.length - 14})` : '')) : el('div', 'none', 're-muted'));

  function viewStates(host) {
    if (!R.states.length) return host.append(empty('No states observed yet.'));
    ui.stateSel = stateById(ui.stateSel) ? ui.stateSel : R.states[0].stateId;
    const split = el('div', null, 're-split'); split.style.gridTemplateColumns = 'minmax(210px,300px) 1fr';
    const left = el('div'); const search = el('input'); search.type = 'search'; search.placeholder = 'Search states…'; search.value = ui.stateQuery; const list = el('div', null, 're-list'); left.append(search, list);
    const detail = el('div', null, 're-side'); detail.style.maxHeight = '620px'; split.append(left, detail);
    const fill = () => { list.replaceChildren(); for (const s of R.states.filter(x => `${x.title} ${x.route}`.toLowerCase().includes(ui.stateQuery.toLowerCase()))) {
      const b = el('button', null, `re-item${s.stateId === ui.stateSel ? ' sel' : ''}`); b.type = 'button'; b.append(document.createTextNode(`${s.stateId === R.currentStateId ? '● ' : ''}${s.title}`), el('small', `${s.route || ''} · ${s.outgoing.length} transition(s) · ${s.unexplored.length} unexplored${s.source !== 'PRIMARY' ? ` · ${nice(s.source)}` : ''}`));
      b.addEventListener('click', () => { ui.stateSel = s.stateId; fill(); show(); }); list.append(b); } };
    const show = () => {
      const s = stateById(ui.stateSel); detail.replaceChildren(); if (!s) return;
      detail.append(el('h4', s.title), line('State id', s.stateId), line('Page / route', s.route || '—'), line('First observed', time(s.firstSeenAt)), line('Latest observed', time(s.latestSeenAt)),
        line('Status', `${nice(s.source)}${s.openDialogs ? ' · dialog open' : ''}${s.barrier ? ` · ${nice(s.barrier)}` : ''}${s.stateId === R.startStateId ? ' · entry state' : ''}`), line('Evidence', refs(s.evidenceRefs)));
      for (const sh of s.screenshots) detail.append(shot(sh.artifactId, s.title));
      const items = R.inventory.filter(i => i.seenIn?.includes(s.stateId));
      const explored = items.filter(i => i.status === 'EXPLORED').length;
      detail.append(line('Controls', `${items.length} discovered · ${explored} explored`));
      const entry = stateById(R.startStateId);
      if (entry && entry.stateId !== s.stateId) { const d = compareStates(entry, s); const box = el('details', null, 're-grp'); box.append(el('summary', `Compared with entry state: +${d.added.length} / −${d.removed.length} / moved ${d.moved.length}`), el('strong', 'Added'), chips(d.added), el('strong', 'Removed'), chips(d.removed), el('strong', 'Moved'), chips(d.moved)); detail.append(box); }
      const t = el('details', null, 're-grp'); t.open = true; t.append(el('summary', `Transitions (${s.outgoing.length})`));
      for (const o of s.outgoing) { const row = el('div', `${o.type === 'BLOCKED_BY_POLICY' ? '⊘' : '→'} "${o.label || 'action'}" → ${o.type === 'BLOCKED_BY_POLICY' ? 'policy boundary (unobservable)' : stateById(o.to)?.title || o.to}${o.replayed ? ' (replayed)' : ''} `); row.append(refs(o.evidenceRefs)); t.append(row); }
      detail.append(t);
      const grouped = new Map(); for (const i of items) { const g = { UNEXPLORED: 'Queued', EXPLORED: 'Verified', BLOCKED: 'Blocked by policy', DEFERRED: 'Deferred', FAILED: 'Failed', SKIPPED: 'Skipped duplicates' }[i.status] || i.status; (grouped.get(g) || grouped.set(g, []).get(g)).push(i); }
      for (const [g, group] of grouped) { const d = el('details', null, 're-grp'); d.append(el('summary', `${g} (${group.length})`)); for (const i of group.slice(0, 80)) d.append(el('div', `${i.label || nice(i.category)} — ${nice(i.category)}${i.reason ? `: ${i.reason}` : ''}`)); if (g === 'Queued') d.append(askButton('Ask AI to explore these', `Explore ${group[0].label || 'the remaining controls'} from the state "${s.title}".`)); detail.append(d); }
      for (const r of R.replays.filter(x => x.targetStateId === s.stateId)) detail.append(el('div', `Replay ${r.id}: ${nice(r.result)}${r.reason ? ` — ${r.reason}` : ''} (${r.steps.map(x => `${x.label}: ${nice(x.outcome)}`).join(' → ') || 'start page'})`, 're-muted'));
      for (const rv of s.revisits) detail.append(el('div', rv.unchanged ? `Revisited ${time(rv.at)}: unchanged.` : `Revisited ${time(rv.at)}: +${rv.diff.elementsAdded.length}/−${rv.diff.elementsRemoved.length} elements.`, 're-muted'));
      const hyps = (R.discovery?.anomalies || []);
      if (hyps.length) detail.append(el('div', `Discovery hypotheses in this investigation: ${hyps.map(a => a.hypothesisId).join(', ')}`, 're-muted'));
      const cmp = el('div', null, 're-grp'); const pick = el('select'); const none = el('option', 'Compare with…'); none.value = ''; pick.append(none); for (const o of R.states.filter(x => x.stateId !== s.stateId)) { const opt = el('option', o.title); opt.value = o.stateId; pick.append(opt); }
      const out = el('div'); pick.addEventListener('change', () => { out.replaceChildren(); const other = stateById(pick.value); if (!other) return; const d = compareStates(s, other);
        const imgs = el('div', null, 're-cmp'); for (const x of [s, other]) { const c = el('div'); c.append(el('div', x.title)); if (x.screenshots[0]) c.append(shot(x.screenshots[0].artifactId, x.title)); imgs.append(c); }
        const rows = [['Visual difference', 'See the Visual explorer for a region heatmap of these two screenshots.'], ['Structural: added', chips(d.added)], ['Structural: removed', chips(d.removed)], ['Structural: moved', chips(d.moved)],
          ['Interaction', d.transition ? `"${d.transition.label}" led from the first to the second` : d.reverse ? `"${d.reverse.label}" led from the second to the first` : 'No recorded transition links them (separate observations; no causality implied).'],
          ['Workflows', `${d.workflowsA.join(', ') || 'none'}  vs  ${d.workflowsB.join(', ') || 'none'}`], ['Information requested', `${d.requestsA.join(', ') || 'none'}  vs  ${d.requestsB.join(', ') || 'none'}`],
          ['Resource origins added', d.resourcesAdded.join(', ') || 'none'], ['Resource origins removed', d.resourcesRemoved.join(', ') || 'none'], ['Evidence', refs([...(s.evidenceRefs || []).slice(0, 2), ...(other.evidenceRefs || []).slice(0, 2)])]];
        const table = el('table', null, 're-table'); for (const [k, v] of rows) { const tr = el('tr'); const td = el('td'); td.append(typeof v === 'string' ? document.createTextNode(v) : v); tr.append(el('th', k), td); table.append(tr); } out.append(imgs, table); });
      cmp.append(pick, out); detail.append(cmp, askButton('Ask AI about this state', `Explain the state "${s.title}": what is different about it and what could be explored from it?`));
    };
    search.addEventListener('input', () => { ui.stateQuery = search.value; fill(); });
    host.append(split); fill(); show();
  }

  // ── C: workflows ──────────────────────────────────────────────────────────
  function workflowDiagram(w, onState, onEdge) {
    const positions = new Map(); w.steps.forEach((s, i) => positions.set(s.stateId, { x: i * 190 + 10, y: 20 }));
    const branchRows = (w.unexploredBranches || []).slice(0, 6);
    const width = Math.max(500, (w.steps.length + (w.endsAt.length ? 1 : 0)) * 190 + 30), height = 90 + branchRows.length * 26;
    const root = svg('svg', { viewBox: `0 0 ${width} ${height}`, width: '100%', height: Math.min(260, height) });
    w.steps.forEach((s, i) => {
      const { x, y } = positions.get(s.stateId);
      if (i) { const t = w.transitions?.[i - 1]; const line_ = svg('line', { x1: x - 30, y1: y + 18, x2: x, y2: y + 18, stroke: '#39ff14', 'stroke-width': 1.6, style: 'cursor:pointer' }); line_.addEventListener('click', () => onEdge(t)); root.append(line_);
        const lbl = svg('text', { x: x - 28, y: y + 10, fill: '#86efac', 'font-size': 9, style: 'cursor:pointer' }, String(s.via || '').slice(0, 14)); lbl.addEventListener('click', () => onEdge(t)); root.append(lbl); }
      const g = svg('g', { style: 'cursor:pointer' }); g.append(svg('rect', { x, y, width: 158, height: 36, rx: 6, fill: '#0b1118', stroke: '#39ff14' }), svg('text', { x: x + 7, y: y + 15, fill: '#e5e7eb', 'font-size': 10 }, `${i + 1}. ${String(s.label || '').slice(0, 24)}`), svg('text', { x: x + 7, y: y + 29, fill: '#9ca3af', 'font-size': 9 }, (s.information || []).join(', ').toLowerCase().slice(0, 28))); g.addEventListener('click', () => onState(s.stateId)); root.append(g);
    });
    if (w.endsAt.length) { const x = w.steps.length * 190 + 10; root.append(svg('line', { x1: x - 30, y1: 38, x2: x, y2: 38, stroke: '#6b7280', 'stroke-dasharray': '4 3' }), svg('rect', { x, y: 20, width: 150, height: 36, rx: 6, fill: '#0b1118', stroke: '#6b7280', 'stroke-dasharray': '4 3' }), svg('text', { x: x + 7, y: 36, fill: '#9ca3af', 'font-size': 10 }, '⊘ unobservable'), svg('text', { x: x + 7, y: 49, fill: '#6b7280', 'font-size': 9 }, 'not crossed')); }
    branchRows.forEach((b, i) => { const p = positions.get(b.stateId) || positions.get(w.steps[0].stateId); const y = 82 + i * 26; root.append(svg('path', { d: `M${p.x + 80},56 L${p.x + 80},${y + 10} L${p.x + 96},${y + 10}`, fill: 'none', stroke: '#38bdf8', 'stroke-dasharray': '4 3' }), svg('text', { x: p.x + 100, y: y + 14, fill: '#7dd3fc', 'font-size': 9.5 }, `unexplored: ${String(b.label || b.kind).slice(0, 26)}`)); });
    return root;
  }
  function viewWorkflows(host) {
    if (!R.workflows.length) return host.append(empty('No workflow reconstructed yet.'));
    ui.wfSel = R.workflows.some(w => w.id === ui.wfSel) ? ui.wfSel : R.workflows[0].id;
    const split = el('div', null, 're-split'); split.style.gridTemplateColumns = 'minmax(200px,260px) 1fr';
    const list = el('div', null, 're-list'), detail = el('div', null, 're-side'); detail.style.maxHeight = '620px'; split.append(list, detail);
    const show = () => {
      const w = R.workflows.find(x => x.id === ui.wfSel); detail.replaceChildren(); if (!w) return;
      const edgeBox = el('div', null, 're-muted');
      detail.append(el('h4', w.name), el('span', nice(w.epistemic), 're-tag'), el('span', `${w.occurrences}× observed`, 're-tag'), line('Name basis', w.nameBasis), line('Start', stateById(w.startStateId)?.title || w.startStateId), line('End', w.endsAt.length ? `policy boundary: ${w.endsAt.map(e => e.unobservable).join('; ')}` : stateById(w.endStateId)?.title || w.endStateId));
      detail.append(workflowDiagram(w, sid => { ui.stateSel = sid; selectTab('states'); }, t => { edgeBox.replaceChildren(); if (!t) return; edgeBox.append(el('span', `"${t.via}" — ${nice(t.epistemic)}${t.replayed ? ' (replayed)' : ''} · evidence `), refs(t.evidenceRefs)); }), edgeBox);
      const impact = (R.http?.workflowImpacts || []).find(x => x.workflowId === w.id || x.name === w.name); if (impact) { detail.append(el('div', impact.note, 're-banner')); for (const a of impact.affected.slice(0, 5)) { const r = el('div'); r.append(stateTag(a.category, a.statuses), document.createTextNode(` ${a.request} on ${a.route} — ${a.meaning}`)); detail.append(r); } }
      if (w.informationRequested.length) detail.append(line('Information requested', w.informationRequested.join(', ').toLowerCase()));
      if (w.alternativePaths?.length) detail.append(line('Other observed routes to the same journey', w.alternativePaths.map(p => p.join(' → ')).join(' | ')));
      if (w.branches.length) detail.append(line('Branch points', w.branches.map(b => `${b.label} (${b.alternatives})`).join(', ')));
      for (const [title, items, fmt] of [['Unexplored branches', w.unexploredBranches, b => `${b.label || b.kind}`], ['Failed transitions', w.failedTransitions, b => `${b.label}: ${b.reason}`]]) if (items?.length) { const d = el('details', null, 're-grp'); d.append(el('summary', `${title} (${items.length})`)); items.forEach(i => d.append(el('div', fmt(i)))); detail.append(d); }
      detail.append(line('Directly observed', `${w.observedPortion} transition(s)`), line('Inferred', w.inferredPortion), line('Evidence', refs(w.evidenceRefs)), w.note ? el('div', w.note, 're-muted') : el('span'));
      const shots = el('div', null, 're-cmp'); for (const s of w.steps.filter(x => x.screenshot).slice(0, 4)) { const c = el('div'); c.append(el('div', s.label), shot(s.screenshot, s.label)); shots.append(c); } detail.append(shots);
      detail.append(askButton('Ask AI about this workflow', `Explain the ${w.name} workflow, what is directly observed in it and what remains unexplored.`), askButton('Ask AI to replay it', `Revisit the ${nice(w.kind)} workflow.`));
    };
    for (const w of R.workflows) { const b = el('button', null, `re-item${w.id === ui.wfSel ? ' sel' : ''}`); b.type = 'button'; b.append(document.createTextNode(w.name), el('small', `${w.steps.length} step(s) · ${nice(w.epistemic)} · ${w.unexploredBranches?.length || 0} unexplored`)); b.addEventListener('click', () => { ui.wfSel = w.id; [...list.children].forEach(c => c.classList.toggle('sel', c === b)); show(); }); list.append(b); }
    host.append(split); show();
  }

  // ── D: visual explorer ────────────────────────────────────────────────────
  const loadImg = id => new Promise((resolve, reject) => { const i = new Image(); i.onload = () => resolve(i); i.onerror = reject; i.src = `/api/cases/${caseId()}/interactive-artifacts/${id}`; });
  // Block-level pixel comparison of two screenshots. Small rendering differences are filtered by a threshold.
  async function heatmap(idA, idB) {
    const [a, b] = await Promise.all([loadImg(idA), loadImg(idB)]);
    if (a.naturalWidth !== b.naturalWidth || a.naturalHeight !== b.naturalHeight) return { note: 'The screenshots have different viewport sizes, so pixel differences would be meaningless.' };
    const W = a.naturalWidth, H = a.naturalHeight, block = 16;
    const read = img => { const c = document.createElement('canvas'); c.width = W; c.height = H; const x = c.getContext('2d', { willReadFrequently: true }); x.drawImage(img, 0, 0); return x.getImageData(0, 0, W, H).data; };
    const da = read(a), db = read(b), out = document.createElement('canvas'); out.width = W; out.height = H; const o = out.getContext('2d'); o.drawImage(b, 0, 0);
    let changed = 0, total = 0; const cells = [];
    for (let y = 0; y < H; y += block) for (let x = 0; x < W; x += block) {
      let sum = 0, n = 0, strong = 0;
      for (let yy = y; yy < Math.min(H, y + block); yy += 2) for (let xx = x; xx < Math.min(W, x + block); xx += 2) { const i = (yy * W + xx) * 4; const d = (Math.abs(da[i] - db[i]) + Math.abs(da[i + 1] - db[i + 1]) + Math.abs(da[i + 2] - db[i + 2])) / 3; sum += d; n++; if (d > 40) strong++; }
      total++; const mean = sum / n;
      if (mean > 14 && strong / n > 0.08) { changed++; cells.push({ x, y, mean }); }
    }
    for (const c of cells) { o.fillStyle = `rgba(244,63,94,${Math.min(0.55, 0.18 + c.mean / 200)})`; o.fillRect(c.x, c.y, block, block); }
    out.className = 're-img'; out.style.width = '100%';
    const share = changed / total; const rows = new Set(cells.map(c => (c.y / H < 0.33 ? 'top' : c.y / H < 0.66 ? 'middle' : 'bottom')));
    return { canvas: out, share, note: changed ? `${changed} of ${total} blocks changed (${Math.round(share * 100)}% of the frame), in the ${[...rows].join(' / ')} of the page. ${share < 0.02 ? 'Small changes such as cursors, animation or rendering variation are likely.' : share > 0.6 ? 'Most of the frame differs — likely a different page or layout.' : 'Localised change.'}` : 'No block differs beyond the rendering-variation threshold.' };
  }
  function viewVisual(host) {
    const shots = R.states.flatMap(s => s.screenshots.map((x, i) => ({ id: `${s.stateId}|${x.artifactId}`, state: s, artifactId: x.artifactId, at: x.at, ref: x.evidenceRef, label: `${s.title}${s.screenshots.length > 1 ? ` (#${i + 1})` : ''}` })));
    if (!shots.length) return host.append(empty('No state screenshots captured yet.'));
    ui.va = shots.some(s => s.id === ui.va) ? ui.va : shots[0].id; ui.vb = shots.some(s => s.id === ui.vb) ? ui.vb : (shots[1] || shots[0]).id;
    const tools = el('div', null, 're-tools');
    const select = (value, onChange) => { const s = el('select'); for (const x of shots) { const o = el('option', x.label); o.value = x.id; s.append(o); } s.value = value; s.addEventListener('change', () => onChange(s.value)); return s; };
    const mode = el('select'); for (const [v, t] of [['side', 'Side by side'], ['heat', 'Difference heatmap'], ['structure', 'Structural comparison'], ['behaviour', 'Behavioural comparison']]) { const o = el('option', t); o.value = v; mode.append(o); } mode.value = ui.vmode;
    const out = el('div');
    const meta = x => el('div', `${x.state.route || ''} · ${time(x.at)} · primary isolated session · screenshot of state ${x.state.stateId}`, 're-muted');
    const draw = async () => {
      out.replaceChildren(); const a = shots.find(s => s.id === ui.va), b = shots.find(s => s.id === ui.vb);
      const connected = a.state.outgoing.find(t => t.to === b.state.stateId) || b.state.outgoing.find(t => t.to === a.state.stateId);
      out.append(el('div', connected ? `Connected by an observed transition ("${connected.label}").` : a.state.stateId === b.state.stateId ? 'Two observations of the same state.' : 'Separate observations — no transition links them, so no causality is implied.', 're-muted'));
      if (ui.vmode === 'side') { const g = el('div', null, 're-cmp'); for (const x of [a, b]) { const c = el('div'); c.append(el('strong', x.label), meta(x), shot(x.artifactId, x.label), refs([x.ref])); g.append(c); } out.append(g); }
      if (ui.vmode === 'heat') { out.append(el('div', 'Comparing…', 're-muted')); try { const r = await heatmap(a.artifactId, b.artifactId); out.lastChild.remove(); out.append(el('div', r.note), r.canvas || el('span'), el('div', 'Red blocks mark pixel differences on the second screenshot. A difference is not necessarily a meaningful website change.', 're-muted')); } catch { out.lastChild.textContent = 'The screenshots could not be read for comparison.'; } }
      if (ui.vmode === 'structure') { const d = compareStates(a.state, b.state); const table = el('table', null, 're-table'); for (const [k, v] of [['Elements added', chips(d.added)], ['Elements removed', chips(d.removed)], ['Elements moved (path changed)', chips(d.moved)], ['Resource origins added', d.resourcesAdded.join(', ') || 'none'], ['Resource origins removed', d.resourcesRemoved.join(', ') || 'none'], ['Information requested', `${d.requestsA.join(', ') || 'none'} → ${d.requestsB.join(', ') || 'none'}`], ['Forms', `${a.state.elements.filter(e => e.tag === 'input').length} → ${b.state.elements.filter(e => e.tag === 'input').length} input(s)`], ['Evidence', refs([a.ref, b.ref])]]) { const tr = el('tr'), td = el('td'); td.append(typeof v === 'string' ? document.createTextNode(v) : v); tr.append(el('th', k), td); table.append(tr); } out.append(table); }
      if (ui.vmode === 'behaviour') {
        if (!connected) out.append(el('div', 'No recorded action connects these observations, so there is no behaviour to compare.', 're-banner'));
        else { const table = el('table', null, 're-table'); const initiator = connected.replayed ? 'AI investigator (replay)' : 'AI investigator';
          for (const [k, v] of [['Action', `"${connected.label}"`], ['Initiated by', initiator], ['Before', a.state.title], ['After', b.state.title], ['Visual regions changed', connected.visualDiff?.changedRegions?.join(', ') || 'none recorded'], ['Evidence confirming the change', refs(connected.evidenceRefs)], ['Network metadata', 'Resource origins of both states are compared in Structural comparison.'], ['Unknown', 'Server-side effects of the action are not observable.']]) { const tr = el('tr'), td = el('td'); td.append(typeof v === 'string' ? document.createTextNode(v) : v); tr.append(el('th', k), td); table.append(tr); } out.append(table); }
      }
    };
    mode.addEventListener('change', () => { ui.vmode = mode.value; draw(); });
    tools.append(mode, select(ui.va, v => { ui.va = v; draw(); }), el('span', 'vs'), select(ui.vb, v => { ui.vb = v; draw(); }));
    host.append(tools, out, el('div', 'Visual interpretation by a vision model is not configured: these comparisons use pixels, DOM structure and recorded transitions, not semantic understanding of the images.', 're-muted'));
    const regions = R.graph.nodes.filter(n => n.props?.kind === 'VISUAL_REGION'), only = R.graph.nodes.filter(n => n.props?.visualOnly);
    host.append(el('div', `Visual regions grounded in page landmarks: ${regions.map(r => r.label).slice(0, 12).join(', ') || 'none'}. Elements that look clickable without control semantics (inferred): ${only.map(v => v.label).slice(0, 8).join(', ') || 'none'}.`, 're-muted'));
    draw();
  }

  // ── E: information flow & dependencies ────────────────────────────────────
  const CLASSES = {
    LOADS_RESOURCE_FROM: ['Resource loaded from origin', 'The browser loaded a resource from this origin.'],
    FORM_CONFIGURED_TO_SUBMIT_TO: ['Form configured to submit', 'Configuration only: nothing was submitted or transmitted.'],
    LINKS_TO_SITE: ['Navigation configured', 'A link points there; it was not necessarily followed.'],
    TYPED_DATA_OBSERVED_SENT_TO: ['Request attempted — blocked by Trust Layer', 'The browser attempted to send the synthetic value; Trust Layer stopped it, so delivery is not established.'],
    TYPED_DATA_NOT_OBSERVED_LEAVING: ['No outgoing request observed', 'Only within the observation window and encodings checked.'],
    NAVIGATES_TO_SITE: ['Navigation observed', 'The browser navigated there (request allowed to leave the browser). Receiving-side behaviour is unknown.'],
    REDIRECTS_TO: ['Redirect observed', 'An HTTP or browser redirect was observed.'],
    STRUCTURALLY_RELATED_TO: ['Inferred relationship', 'Structural similarity only; not common ownership.'],
    PARTIALLY_SIMILAR_TO: ['Inferred relationship', 'Partial similarity only; not common ownership.'],
    CONTACTS: ['Contact observed', 'A request to this origin was observed.']
  };
  function viewFlows(host) {
    const rows = R.graph.edges.filter(e => CLASSES[e.type]);
    if (!rows.length) return host.append(empty('No information-flow or dependency relationship observed yet.'));
    const tools = el('div', null, 're-tools'); const search = el('input'); search.type = 'search'; search.placeholder = 'Filter by origin or source…'; search.value = ui.flowQuery;
    const kind = el('select'); for (const [v, t] of [['', 'All relationship types'], ...[...new Set(rows.map(e => e.type))].map(t => [t, CLASSES[t][0]])]) { const o = el('option', t); o.value = v; kind.append(o); }
    tools.append(search, kind); const body = el('div'); host.append(tools, body, el('div', 'Confidence values are not shown: no calibration data exists. Receiving-side confirmation is never claimed, because Trust Layer has no receiving-side observation.', 're-muted'));
    const label = id => node(id)?.label || id;
    const draw = () => {
      body.replaceChildren();
      const list = rows.filter(e => (!kind.value || e.type === kind.value) && `${label(e.from)} ${label(e.to)}`.toLowerCase().includes(ui.flowQuery.toLowerCase())).slice(0, 150);
      for (const e of list) {
        const d = el('details', null, 're-grp'); const s = el('summary', `${label(e.from)} → ${label(e.to)} `); s.append(el('span', CLASSES[e.type][0], 're-tag'), el('span', nice(e.epistemic), 're-tag')); d.append(s);
        const origin = node(e.to)?.label;
        d.append(line('Relationship', CLASSES[e.type][0]), line('Meaning', CLASSES[e.type][1]), line('First observed', time(e.firstSeenAt)), line('Latest observed', time(e.lastSeenAt)), line('Occurrences', e.count || 1), line('Actor', 'AI investigator (isolated session)'), line('Evidence', refs(e.evidenceRefs)));
        for (const [k, v] of Object.entries(e.props || {})) if (v && typeof v !== 'object') d.append(line(nice(k), String(v))); else if (Array.isArray(v)) d.append(line(nice(k), v.join(', ')));
        if (origin && /^https?:/.test(origin)) {
          const pages = R.graph.edges.filter(x => x.to === e.to && x.type === 'LOADS_RESOURCE_FROM').map(x => label(x.from));
          const earlier = (R.history || []).filter(h => !h.current && h.snapshot && [...(h.snapshot.resourceOrigins || []), ...(h.snapshot.destinations || [])].includes(origin)).map(h => `v${h.version}`);
          d.append(line('Pages using it', [...new Set(pages)].join(', ') || '—'), line('Seen in earlier investigations', earlier.join(', ') || 'no earlier record'), askButton('Ask AI about this relationship', `Explain the relationship ${label(e.from)} → ${origin} (${CLASSES[e.type][0]}). What does the evidence establish?`));
        }
        d.append(el('div', 'Unknown: what the receiving system does with any request. Shared hosting, CDN or certificates do not imply common ownership.', 're-muted'));
        body.append(d);
      }
      if (!list.length) body.append(empty('Nothing matches.'));
    };
    search.addEventListener('input', () => { ui.flowQuery = search.value; draw(); }); kind.addEventListener('change', draw); draw();
  }

  // ── F: historical intelligence ────────────────────────────────────────────
  function viewHistory(host) {
    const prior = (R.history || []).filter(h => !h.current && h.snapshot).sort((a, b) => b.version - a.version);
    const all = (R.history || []).slice().sort((a, b) => a.version - b.version);
    if (all.length) { const d = el('details', null, 're-grp'); d.open = true; d.append(el('summary', `Versions of this site (${all.length})`)); for (const h of all) d.append(el('div', `v${h.version}${h.current ? ' (this investigation)' : ''} · ${time(h.recordedAt)} · ${h.investigationId} · ${h.atoms.length} behaviour(s)${h.snapshot ? ` · ${h.snapshot.pagesVisited.length} page(s) visited` : ' · no structural snapshot'}`)); host.append(d); }
    if (!prior.length) host.append(el('div', 'No earlier investigation of this site has a structural snapshot, so there is nothing to compare yet. This investigation is recorded as a new version when it finishes.', 're-banner'));
    else {
      ui.version = prior.some(h => h.version === ui.version) ? ui.version : prior[0].version;
      const pick = el('select'); for (const h of prior) { const o = el('option', `Compare with v${h.version} (${time(h.recordedAt)})`); o.value = h.version; pick.append(o); } pick.value = ui.version;
      const out = el('div'); pick.addEventListener('change', () => { ui.version = Number(pick.value); draw(); }); host.append(pick, out);
      const draw = () => {
        out.replaceChildren();
        const old = prior.find(h => h.version === ui.version).snapshot, now = R.currentSnapshot;
        const unexploredNow = now.unexplored > 0 || !now.complete;
        const rows = [['Pages', old.pagesVisited, now.pagesVisited, now.pagesLinkedOnly], ['States', old.states, now.states], ['Components', old.components, now.components], ['Forms', old.forms, now.forms], ['Navigation links', old.navigation, now.navigation],
          ['Workflows', old.workflows, now.workflows], ['Information requested', old.informationRequested, now.informationRequested], ['Third-party resource origins', old.resourceOrigins, now.resourceOrigins], ['Third-party destinations', old.destinations, now.destinations], ['Visitor variants', old.variants, now.variants]];
        for (const [name, before, after, linkedOnly = []] of rows) {
          const added = after.filter(x => !before.includes(x)), missing = before.filter(x => !after.includes(x)), kept = after.filter(x => before.includes(x));
          if (!added.length && !missing.length && !kept.length) continue;
          const d = el('details', null, 're-grp'); d.append(el('summary', `${name}: ${kept.length} still observed · ${added.length} new · ${missing.length} not observed this time`));
          if (added.length) d.append(line('New', added.join(', ')));
          if (kept.length) d.append(line('Previously and currently observed', kept.slice(0, 20).join(', ')));
          for (const m of missing.slice(0, 30)) d.append(el('div', `${m} — ${linkedOnly.includes(m) ? 'not explored this time (still linked)' : unexploredNow ? 'previously observed, not observed this time (exploration was incomplete)' : 'previously observed, not observed this time (removal not confirmed)'}`));
          out.append(d);
        }
        out.append(el('div', 'An item missing from a later investigation is never reported as removed: Trust Layer cannot confirm absence, only that it did not observe it.', 're-muted'), askButton('Ask AI what changed', 'What changed since my last investigation of this site?'));
      };
      draw();
    }
    const intel = R.intelligence || {};
    for (const p of intel.predictionsNotMaterialised || []) host.append(el('div', `Prediction from ${p.familyId} tested and not observed: ${p.predicted.join(', ')}`, 're-muted'));
    for (const f of R.discovery?.patternsInMemory || []) host.append(el('div', `Learned pattern ${f.id} — ${nice(f.status)} on ${f.siteCount || 0} site(s): ${(f.distinguishingAtoms || []).join(', ')}`, 're-muted'));
  }


  // ── HTTP intelligence: the requests the pages made, grouped, with what each outcome means ────────────────────────────────
  const FAILED_CATS = new Set(['NOT_FOUND', 'GONE', 'ACCESS_DENIED', 'CLIENT_ERROR', 'SERVER_ERROR', 'DNS_FAILURE', 'CONNECTION_FAILURE', 'TLS_FAILURE', 'TIMEOUT', 'REDIRECT_LOOP', 'NETWORK_ERROR']);
  const stateClass = (category, relation) => FAILED_CATS.has(category) ? 're-st-failed' : category === 'POLICY_BLOCKED' || category === 'CORS_BLOCKED' ? 're-st-blocked' : category === 'CANCELLED' ? 're-st-cancelled' : category === 'UNKNOWN' ? 're-st-unknown' : relation === 'THIRD_PARTY' ? 're-st-external' : 're-st-ok';
  const stateTag = (category, statuses, relation) => el('span', `${nice(category)}${statuses?.length ? ' ' + statuses.join('/') : ''}`, `re-st ${stateClass(category, relation)}`);
  const initiatorText = list => (list || []).map(i => i.origin ? `${i.origin.replace(/^https?:\/\//, '')}${i.route || ''}` : i.type === 'unknown' ? 'initiator not reported' : i.type).slice(0, 3).join(', ') || 'initiator not reported';
  const pageHttp = routeShape => R.http?.pages?.find(p => p.route === routeShape) || null;

  function httpSection(n, side) {
    const h = pageHttp(n.props?.routeShape);
    if (!R.http?.observed) return side.append(line('HTTP', 'No request inventory was recorded for this map.'));
    if (!h) return side.append(line('HTTP', 'No requests were recorded for this page: it was linked or inferred, not loaded in the browser.'));
    const c = h.counts; const d = el('details', null, 're-grp'); d.open = true; d.append(el('summary', `HTTP activity: ${c.requests} request(s), ${c.failed} failed, ${c.thirdParty} to other sites`));
    d.append(line('By type', Object.entries(c.byType).map(([k, v]) => `${k} ${v}`).join(', ') || 'none'));
    d.append(line('Loaded', Object.entries(h.loaded || {}).map(([k, v]) => `${k}: ${v.ok} ok${v.failed ? `, ${v.failed} failed` : ''}`).join('; ') || 'none'));
    d.append(line('Blocked by Trust Layer policy', String(c.blocked)), line('Cancelled', String(c.cancelled)), line('No outcome observed', String(c.unknown)));
    if (h.failures.length) { const f = el('div'); f.append(el('div', 'Failed resources', 're-muted')); for (const x of h.failures.slice(0, 8)) { const r = el('div'); r.append(stateTag(x.category, x.statuses), document.createTextNode(` ${x.request} (${x.count}×) — ${x.meaning}`)); f.append(r); } d.append(f); }
    if (h.apis.length) d.append(line('API endpoints', h.apis.map(a => `${a.request} ${a.statuses.join('/') || '?'}`).join('; ')));
    if (h.external.length) d.append(line('External origins', h.external.map(e => `${e.host} (${e.count})`).join(', ')));
    if (h.redirects.length) d.append(line('Redirects', h.redirects.map(r => `${r.from} → ${r.to} (${r.status})`).join('; ')));
    if (h.truncated) d.append(el('div', `${h.truncated} further request(s) were not recorded (limit reached).`, 're-muted'));
    side.append(d);
  }

  function viewHttp(host) {
    const http = R.http;
    if (!http?.observed) return host.append(empty('No HTTP requests were recorded. Requests are those the isolated browser made while it observed pages; nothing is requested separately.'));
    const subs = [['requests', 'HTTP requests'], ['failed', 'Failed resources'], ['api', 'API endpoints'], ['external', 'External dependencies'], ['redirects', 'Redirect and request flow'], ['privacy', 'Privacy and data flow'], ['health', 'HTTP health']];
    const bar = el('div', null, 're-tools'); const body = el('div');
    for (const [id, text] of subs) { const b = el('button', text, 'aiw-tab' + (ui.httpSub === id ? ' active' : '')); b.type = 'button'; b.addEventListener('click', () => { ui.httpSub = id; lastViewKey = ''; renderAll(); }); bar.append(b); }
    host.append(bar, body);
    const table = (heads, rows) => { const t = el('table', null, 're-table'); const tr = el('tr'); heads.forEach(x => tr.append(el('th', x))); t.append(tr); for (const r of rows) { const row = el('tr'); for (const cell of r) { const td = el('td'); td.append(typeof cell === 'object' && cell?.nodeType ? cell : document.createTextNode(String(cell ?? ''))); row.append(td); } t.append(row); } return t; };
    const note = text => el('div', text, 're-muted');
    const t = http.totals;
    if (ui.httpSub === 'requests') {
      const q = el('input'); q.type = 'search'; q.placeholder = 'Filter by route or origin…'; q.value = ui.httpQuery; const list = el('div');
      const draw = () => { list.replaceChildren(); for (const page of http.pages) { const rows = page.resources.filter(r => `${r.request} ${r.origin}`.toLowerCase().includes(ui.httpQuery.toLowerCase())); if (!rows.length) continue;
        const d = el('details', null, 're-grp'); d.open = http.pages.length <= 3; d.append(el('summary', `${page.route} · ${page.counts.requests} request(s), ${page.counts.failed} failed`));
        d.append(table(['Request', 'Type', 'Origin', 'Outcome', 'Count', 'Started by'], rows.map(r => [r.request, r.type, `${r.origin?.replace(/^https?:\/\//, '') || '—'}${r.relation === 'THIRD_PARTY' ? ' (other site)' : ''}`, stateTag(r.category, r.statuses, r.relation), r.count, initiatorText(r.initiators)]))); list.append(d); }
        if (!list.children.length) list.append(empty('No request matches.')); };
      q.addEventListener('input', () => { ui.httpQuery = q.value; draw(); }); bar.append(q); body.append(note(`${t.requests} request(s) over ${http.pages.length} page(s). Repeated requests to the same resource are one row with a count. Query values and bodies are never kept.`), list); draw();
    } else if (ui.httpSub === 'failed') {
      if (!http.failures.length) body.append(empty('No failed resource was observed.'));
      else body.append(note('A failed resource is not by itself a security finding. It says the site is incomplete, misconfigured or changed.'), table(['Request', 'Outcome', 'Seen', 'On pages', 'Meaning', 'Started by'], http.failures.map(f => [f.request, stateTag(f.category, f.statuses, f.relation), `${f.count}×`, (f.pages || [f.page]).join(', '), f.meaning, initiatorText(f.initiators)])));
    } else if (ui.httpSub === 'api') {
      if (!http.apis.length) body.append(empty('No fetch or XHR request was observed.'));
      else body.append(note('Observed from requests the pages made, not discovered by probing. An endpoint is listed only if a page called it.'), table(['Endpoint', 'Origin', 'Outcome', 'Seen', 'Pages'], http.apis.map(a => [a.request, `${a.origin?.replace(/^https?:\/\//, '') || '—'}${a.relation === 'THIRD_PARTY' ? ' (other site)' : ''}`, stateTag(a.category, a.statuses, a.relation), `${a.count}×`, (a.pages || [a.page]).join(', ')])));
    } else if (ui.httpSub === 'external') {
      if (!http.external.length) body.append(empty('No request to another site was observed.'));
      else body.append(note('These are services the pages use. A dependency says nothing about what it receives.'), table(['Origin', 'Requests', 'Types', 'Pages', 'Started by', 'Parameter names that look personal'], http.external.map(e => [e.host, e.count, e.types.join(', '), (e.pages || [e.page]).join(', '), (e.initiators || []).slice(0, 3).join(', ') || 'not reported', e.sensitiveParams?.length ? e.sensitiveParams.join(', ') : 'none seen'])));
    } else if (ui.httpSub === 'redirects') {
      if (!http.redirects.length) body.append(empty('No redirect was observed.')); else body.append(table(['From', 'To', 'Status', 'Across sites', 'Page'], http.redirects.map(r => [r.from, r.to, r.status, r.crossOrigin ? 'yes' : 'no', r.page])));
      if (http.modeB) body.append(el('h4', 'Mode B reconnaissance'), note(http.modeB.available ? `HTTP ${http.modeB.statusCode}; ${http.modeB.redirects.length} redirect(s) recorded before the browser started${http.modeB.missingSecurityHeaders?.length ? `; response did not include: ${http.modeB.missingSecurityHeaders.join(', ')}` : ''}.` : http.modeB.reason || 'Mode B did not run.'));
    } else if (ui.httpSub === 'privacy') {
      const g = R.privacyGraph; if (!g) return body.append(empty('No data-flow observations.'));
      body.append(note(g.note), el('div', `Level 1: ${g.levels[1]} · Level 2: ${g.levels[2]} · Level 3: ${g.levels[3]} · Level 4: ${g.levels[4]} · Level 5: ${g.levels[5]} (a confirmed incident cannot be established from here)`, 're-tag'));
      if (!g.findings.length) body.append(empty('No external destination or personal-looking parameter name was observed.'));
      else body.append(table(['Level', 'Destination', 'Page', 'Data', 'Evidence', 'Explanation'], g.findings.map(f => [f.level, f.destinationHost, f.page || '—', f.synthetic ? 'synthetic value (typed by Trust Layer)' : f.parameter ? `parameter name: ${f.parameter}` : 'none observed', el('span', f.synthetic ? 'observed, blocked' : f.parameter ? 'suspected' : 'observed', `re-st ${f.parameter ? 're-st-priv' : 're-st-external'}`), f.explanation])));
    } else {
      const hh = http.health; const tiles = el('div', null, 're-tools');
      for (const [k, v] of [['Requests', t.requests], ['Failed', t.failed], ['Other-site', t.thirdPartyRequests], ['Blocked by policy', t.blocked], ['Cancelled', t.cancelled], ['No outcome', t.unknown]]) tiles.append(el('span', `${k}: ${v}`, 're-tag'));
      body.append(el('h4', `Health: ${nice(hh.level)}`), tiles, ...hh.reasons.map(r => el('div', r)), note(hh.meaning));
      if (http.workflowImpacts?.length) { body.append(el('h4', 'Journeys that could not be fully verified')); for (const w of http.workflowImpacts) body.append(el('div', `${w.name}: ${w.note}`)); }
      body.append(note(http.limits.join(' ')));
    }
  }
  const VIEWS = { map: viewMap, states: viewStates, workflows: viewWorkflows, visual: viewVisual, flows: viewFlows, http: viewHttp, history: viewHistory };
  function renderView() { const host = $('re-view'); host.replaceChildren(); if (!R) return host.append(empty('Start a reconstruction or an AI investigation on an isolated interactive session to populate these views.')); try { VIEWS[tab](host); } catch (error) { host.replaceChildren(el('div', `This view could not be rendered: ${error.message}`, 're-banner')); } }
  let lastViewKey = '';
  function renderAll() {
    renderStatus();
    // Re-render the open view only when the underlying data changed (keeps pan, zoom and scroll stable).
    const key_ = `${caseOfData}|${revision}|${tab}|${R ? R.status : ''}`;
    if (key_ !== lastViewKey) { lastViewKey = key_; renderView(); }
  }
  function selectTab(name) { tab = name; document.querySelectorAll('[data-re-tab]').forEach(b => b.classList.toggle('active', b.dataset.reTab === name)); lastViewKey = ''; renderAll(); }
  document.querySelectorAll('[data-re-tab]').forEach(b => b.addEventListener('click', () => selectTab(b.dataset.reTab)));
  $('re-refresh').addEventListener('click', () => load(true));
  $('re-start').addEventListener('click', async () => {
    const id = caseId(), session = window.activeCase?.schema?.interactiveSession;
    if (!id || session?.status !== 'RUNNING') { $('re-msg').textContent = 'Start an isolated interactive Mode C session for this case first.'; return; }
    if (!window.confirm('Run a reconstruction inside the isolated session? The AI explores with policy-permitted, reversible actions only; forms are never submitted.')) return;
    const res = await api(`/api/cases/${id}/ai-investigation`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ consentConfirmed: true, mode: 'RECONSTRUCT' }) });
    const body = await res.json().catch(() => ({})); $('re-msg').textContent = res.ok ? 'Reconstruction running — watch it live in the Autonomous AI tab. These views update as it observes.' : (body.error || 'Could not start.'); revision = -1; load(true);
  });
  $('re-continue').addEventListener('click', async () => {
    if (!window.confirm('Continue exploring from the retained frontier in the same isolated session?')) return;
    const res = await api(`/api/cases/${caseId()}/ai-investigation/continue`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ consentConfirmed: true }) });
    const body = await res.json().catch(() => ({})); $('re-msg').textContent = res.ok ? 'Continuing — nothing already collected is discarded.' : (body.error || 'Could not continue.'); load(true);
  });
  for (const [button, format] of [['re-export-md', 'markdown'], ['re-export-json', 'json']]) $(button).addEventListener('click', async () => {
    const res = await api(`/api/cases/${caseId()}/ai-investigation/reconstruction-report?format=${format}`).catch(() => null);
    if (!res?.ok) { $('re-msg').textContent = 'No reconstruction to export yet.'; return; }
    const a = el('a'); a.href = URL.createObjectURL(await res.blob()); a.download = `trustlayer-reconstruction-${caseId()}.${format === 'markdown' ? 'md' : 'json'}`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  });
  // Live updates: poll the same endpoint while this view (or the AI workspace) is open and an investigation runs.
  setInterval(() => { if (typeof currentView !== 'undefined' && currentView === 'website' && document.visibilityState === 'visible') load(); }, 2500);
  const originalSwitch = window.switchView;
  window.switchView = name => { originalSwitch(name); if (name === 'website') load(); };
  window.tlRefreshMap = () => load(true);
  window.tlShowSavedMap = async investigationId => {
    switchView('website');
    const res = await api(`/api/ai-investigations/${investigationId}/reconstruction`).catch(() => null);
    savedFor = caseId() || '';
    R = res?.ok ? await res.json() : null; caseOfData = R ? `saved:${investigationId}` : null; revision = R?.revision ?? -1; ui.open.clear(); ui.selected = []; ui.view = null; lastViewKey = '';
    renderAll();
    $('re-msg').textContent = R ? '' : (await res?.json().catch(() => ({})))?.error || 'No application map was saved with this investigation.';
    $('re-card').scrollIntoView({ block: 'start' });
  };
  window.tlOpenReconstruction = (name, stateId) => { switchView('website'); if (stateId) ui.stateSel = stateId; selectTab(name || 'map'); load(true); };
})();
