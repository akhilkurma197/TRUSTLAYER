/**
 * Trust Layer — HTTP intelligence: what a website's pages requested, what came back, and what that means.
 *
 * It reads only the request facts the isolated browser recorded while it observed each page (origin, route shape,
 * method, type, status, a coarse failure reason, the initiator the browser reported). It issues no request of its own,
 * never crawls a discovered address, and holds no body, cookie, token or query value: a sensitive-looking query
 * parameter is recorded by its NAME only. Where the browser did not say what started a request, the initiator is
 * "unknown", never guessed. Failure outcomes are kept apart because they mean different things: a 404 is not a 500, a
 * DNS failure is not an HTTP error, a CORS refusal is not a server failure, a request blocked by Trust Layer's own
 * policy says nothing about the destination, and a request that was cancelled or never seen finish is not a failure.
 */

export const CATEGORY = Object.freeze({
  SUCCESS: 'SUCCESS', REDIRECT: 'REDIRECT', NOT_FOUND: 'NOT_FOUND', GONE: 'GONE', ACCESS_DENIED: 'ACCESS_DENIED', CLIENT_ERROR: 'CLIENT_ERROR', SERVER_ERROR: 'SERVER_ERROR',
  DNS_FAILURE: 'DNS_FAILURE', CONNECTION_FAILURE: 'CONNECTION_FAILURE', TLS_FAILURE: 'TLS_FAILURE', TIMEOUT: 'TIMEOUT', REDIRECT_LOOP: 'REDIRECT_LOOP',
  CORS_BLOCKED: 'CORS_BLOCKED', POLICY_BLOCKED: 'POLICY_BLOCKED', CANCELLED: 'CANCELLED', NETWORK_ERROR: 'NETWORK_ERROR', UNKNOWN: 'UNKNOWN'
});
/** Categories that count as a failed resource. Blocked, cancelled and unknown are reported apart: they are not failures of the site. */
export const FAILED = new Set(['NOT_FOUND', 'GONE', 'ACCESS_DENIED', 'CLIENT_ERROR', 'SERVER_ERROR', 'DNS_FAILURE', 'CONNECTION_FAILURE', 'TLS_FAILURE', 'TIMEOUT', 'REDIRECT_LOOP', 'NETWORK_ERROR']);
export const MEANING = Object.freeze({
  SUCCESS: 'The request succeeded.',
  REDIRECT: 'The server redirected the request elsewhere.',
  NOT_FOUND: 'HTTP 404: the resource was not found at that address.',
  GONE: 'HTTP 410: the resource was removed on purpose.',
  ACCESS_DENIED: 'HTTP 401 or 403: access was refused. This is a boundary, and nothing was done to pass it.',
  CLIENT_ERROR: 'The server rejected the request as invalid (another HTTP 4xx).',
  SERVER_ERROR: 'The server reported an internal error or was unavailable (HTTP 5xx).',
  DNS_FAILURE: 'The host name could not be resolved. This is a DNS failure, not an HTTP error.',
  CONNECTION_FAILURE: 'The connection was refused, reset or unreachable. No HTTP response exists.',
  TLS_FAILURE: 'The secure connection could not be established. No HTTP response exists.',
  TIMEOUT: 'No answer arrived in time.',
  REDIRECT_LOOP: 'The address redirects in a loop.',
  CORS_BLOCKED: 'The browser refused to expose the response because of cross-origin rules. The server did not necessarily fail.',
  POLICY_BLOCKED: 'Trust Layer\'s isolation policy blocked this request. That says nothing about the destination.',
  CANCELLED: 'The request was cancelled before it finished (for example the page moved on). It is not a server failure.',
  NETWORK_ERROR: 'The request failed in the network; the reason is not more specific than that.',
  UNKNOWN: 'No outcome was observed, so the resource is not claimed to exist or to be missing.'
});

/** @returns {{ category: string, status: number|null }} */
export function classifyEntry(entry) {
  const status = Number.isInteger(entry.status) ? entry.status : null;
  if (entry.policyBlocked) return { category: CATEGORY.POLICY_BLOCKED, status };
  if (entry.corsBlocked) return { category: CATEGORY.CORS_BLOCKED, status };
  // A server answer outranks an abort: the browser often cancels the body of an error response, and the answer is what matters.
  if (entry.cancelled && !(status !== null && status >= 400)) return { category: CATEGORY.CANCELLED, status };
  const upstream = { DNS: CATEGORY.DNS_FAILURE, CONNECTION: CATEGORY.CONNECTION_FAILURE, TLS: CATEGORY.TLS_FAILURE, TIMEOUT: CATEGORY.TIMEOUT, OTHER: CATEGORY.NETWORK_ERROR }[entry.upstreamError];
  if (upstream) return { category: upstream, status };
  const error = status !== null && status >= 400 && entry.cancelled ? '' : String(entry.error || '');
  if (error) {
    const category = /NAME_NOT_RESOLVED|NAME_RESOLUTION/i.test(error) ? CATEGORY.DNS_FAILURE : /TOO_MANY_REDIRECTS/i.test(error) ? CATEGORY.REDIRECT_LOOP : /CERT|SSL|TLS/i.test(error) ? CATEGORY.TLS_FAILURE
      : /TIMED_OUT|TIMEOUT/i.test(error) ? CATEGORY.TIMEOUT : /CONNECTION|ADDRESS_UNREACHABLE|NETWORK_CHANGED|TUNNEL/i.test(error) ? CATEGORY.CONNECTION_FAILURE : /BLOCKED_BY_(CLIENT|ORB)/i.test(error) ? CATEGORY.POLICY_BLOCKED : CATEGORY.NETWORK_ERROR;
    return { category, status };
  }
  if (status === null) return { category: CATEGORY.UNKNOWN, status };
  if (status >= 500) return { category: CATEGORY.SERVER_ERROR, status };
  if (status === 404) return { category: CATEGORY.NOT_FOUND, status };
  if (status === 410) return { category: CATEGORY.GONE, status };
  if (status === 401 || status === 403) return { category: CATEGORY.ACCESS_DENIED, status };
  if (status >= 400) return { category: CATEGORY.CLIENT_ERROR, status };
  if (status >= 300) return { category: CATEGORY.REDIRECT, status };
  return { category: CATEGORY.SUCCESS, status };
}

const API_TYPES = new Set(['fetch', 'xhr', 'websocket', 'eventsource', 'ping']);
const SCRIPT_TYPES = new Set(['script']);
/** What a query parameter NAME suggests about the kind of data, without its value. */
const DATA_CATEGORY = [
  ['EMAIL', /^(e-?mail|mail)$/i], ['CREDENTIAL_OR_TOKEN', /^(token|access_?token|id_?token|auth|jwt|bearer|password|passwd|pwd|pass|otp|code|key|api_?key)$/i],
  ['SESSION_IDENTIFIER', /^(session(id)?|sid|sess)$/i], ['PERSONAL_IDENTITY', /^(user(name)?|login|name|phone|mobile|tel|dob|address|ssn|account)$/i], ['PAYMENT', /^(card|cc)$/i]
];
const dataCategoryOf = key => DATA_CATEGORY.find(([, re]) => re.test(key))?.[0] || 'OTHER_PERSONAL';
export const PRIVACY_LEVEL = Object.freeze({ 1: 'EXTERNAL_DEPENDENCY_OBSERVED', 2: 'CROSS_ORIGIN_REQUEST_OBSERVED', 3: 'POTENTIAL_PRIVACY_EXPOSURE', 4: 'SENSITIVE_DATA_TRANSMISSION_EVIDENCED', 5: 'CONFIRMED_PRIVACY_INCIDENT' });
const LEVEL_TEXT = {
  1: 'An external service is used by the page. This is a dependency, and says nothing about what it receives.',
  2: 'The page\'s own script talked to another origin. Requests like this are common; what they carried is not shown by this alone.',
  3: 'A request address carried a parameter whose name suggests personal or secret data. Parameters in addresses are visible to the destination, to logs and to referrers. Only the name was recorded.',
  4: 'A synthetic value that Trust Layer typed was seen in an outgoing request. The value was synthetic and the request was blocked inside the isolated browser, so receipt by any server is not established.',
  5: 'Not assigned by this system: confirming an incident needs evidence that the data arrived and was kept, and Trust Layer has no view of the receiving side.'
};

const label = e => `${e.method} ${e.route || e.path || '/'}`;
const originHost = origin => { try { return new URL(origin).host; } catch { return String(origin || 'unknown'); } };

export class HttpIntelligence {
  /** @param {{ relation: (origin: string) => string }} options relation(origin) is FIRST_PARTY or THIRD_PARTY for the investigated site */
  constructor({ relation = () => 'THIRD_PARTY', maxEntries = 600 } = {}) {
    this.relation = relation;
    this.maxEntries = maxEntries;
    this.pages = new Map();       // route shape -> { route, states, documents, entries: Map(key -> merged entry) }
    this.typedFlows = [];         // synthetic typed values seen leaving the page, from the investigator's own probes
    this.dropped = 0;
    this.observations = 0;
  }

  /** Takes the request facts of one observed page. Repeated observations of the same page merge; nothing is counted twice. */
  ingest(perception, { stateId = null, evidenceRef = null } = {}) {
    const network = perception?.network;
    if (!network || !Array.isArray(network.entries)) return false;
    this.observations++;
    const route = perception.route?.routeShape || network.documentUrl || '/';
    const page = this.pages.get(route) || this.pages.set(route, { route, states: new Set(), documents: 0, entries: new Map(), dropped: 0 }).get(route);
    if (stateId) page.states.add(stateId);
    page.documents++;
    page.dropped = Math.max(page.dropped, network.dropped || 0);
    for (const raw of network.entries) {
      const key = `${raw.method} ${raw.type} ${raw.origin}${raw.route || raw.path || ''}`;
      const { category, status } = classifyEntry(raw);
      let item = page.entries.get(key);
      if (!item) {
        if ([...this.pages.values()].reduce((n, p) => n + p.entries.size, 0) >= this.maxEntries) { this.dropped++; continue; }
        item = { key, method: raw.method, type: raw.type, origin: raw.origin, route: raw.route || null, relation: raw.origin ? this.relation(raw.origin) : 'UNKNOWN', count: 0, categories: {}, statuses: new Set(), contentTypes: new Set(),
          initiators: new Map(), sensitiveParams: new Set(), redirectsTo: new Map(), durationMs: [], evidenceRefs: new Set(), main: Boolean(raw.main), policyReasons: new Set() };
        page.entries.set(key, item);
      }
      item.count++;
      item.categories[category] = (item.categories[category] || 0) + 1;
      if (status !== null) item.statuses.add(status);
      if (raw.contentType) item.contentTypes.add(raw.contentType);
      if (raw.policyReason) item.policyReasons.add(raw.policyReason);
      for (const k of raw.sensitiveParams || []) item.sensitiveParams.add(k);
      if (Number.isFinite(raw.durationMs)) item.durationMs.push(raw.durationMs);
      if (raw.location) item.redirectsTo.set(`${raw.location.origin}${raw.location.route || ''}`, { origin: raw.location.origin, route: raw.location.route, status });
      const initiatorKey = raw.initiator ? (raw.initiator.type === 'parser' && !raw.initiator.origin ? 'document markup' : raw.initiator.origin ? `${raw.initiator.origin}${raw.initiator.route || ''}` : raw.initiator.type) : 'unknown';
      item.initiators.set(initiatorKey, { type: raw.initiator?.type || 'unknown', origin: raw.initiator?.origin || null, route: raw.initiator?.route || null });
      if (evidenceRef) item.evidenceRefs.add(evidenceRef);
    }
    return true;
  }

  /** Typed synthetic values the investigator's own probes saw in outgoing requests: [{ field, destinationOrigin, blocked, evidenceRef, route }]. */
  addTypedFlows(flows) { for (const f of flows || []) if (f?.destinationOrigin) this.typedFlows.push(f); }

  _rows(page) {
    return [...page.entries.values()].map(item => {
      const categories = item.categories;
      const dominant = Object.entries(categories).sort((a, b) => (FAILED.has(b[0]) - FAILED.has(a[0])) || b[1] - a[1])[0]?.[0] || CATEGORY.UNKNOWN;
      return { ...item, category: dominant, statuses: [...item.statuses].sort(), contentTypes: [...item.contentTypes], initiators: [...item.initiators.values()], sensitiveParams: [...item.sensitiveParams],
        redirectsTo: [...item.redirectsTo.values()], evidenceRefs: [...item.evidenceRefs], policyReasons: [...item.policyReasons], medianMs: item.durationMs.length ? [...item.durationMs].sort((a, b) => a - b)[Math.floor(item.durationMs.length / 2)] : null, durationMs: undefined };
    });
  }

  /** Everything the investigation observed, grouped for people and bounded in size. */
  summarize() {
    const siteTotals = { requests: 0, byCategory: {}, byType: {}, thirdPartyRequests: 0, failed: 0, blocked: 0, cancelled: 0, unknown: 0 };
    const failures = new Map(), apis = new Map(), external = new Map(), redirects = [], findings = new Map();
    for (const page of this.pages.values()) {
      const rows = this._rows(page);
      const counts = { requests: 0, byType: {}, byCategory: {}, failed: 0, blocked: 0, cancelled: 0, unknown: 0, thirdParty: 0 };
      const loaded = {};
      for (const row of rows) {
        counts.requests += row.count; siteTotals.requests += row.count;
        counts.byType[row.type] = (counts.byType[row.type] || 0) + row.count; siteTotals.byType[row.type] = (siteTotals.byType[row.type] || 0) + row.count;
        for (const [c, n] of Object.entries(row.categories)) {
          counts.byCategory[c] = (counts.byCategory[c] || 0) + n; siteTotals.byCategory[c] = (siteTotals.byCategory[c] || 0) + n;
          if (FAILED.has(c)) { counts.failed += n; siteTotals.failed += n; } else if (c === 'POLICY_BLOCKED') { counts.blocked += n; siteTotals.blocked += n; } else if (c === 'CANCELLED') { counts.cancelled += n; siteTotals.cancelled += n; } else if (c === 'UNKNOWN') { counts.unknown += n; siteTotals.unknown += n; }
          const bucket = loaded[row.type] || (loaded[row.type] = { ok: 0, failed: 0 });
          if (FAILED.has(c)) bucket.failed += n; else if (c === 'SUCCESS' || c === 'REDIRECT') bucket.ok += n;
        }
        if (row.relation === 'THIRD_PARTY') { counts.thirdParty += row.count; siteTotals.thirdPartyRequests += row.count; }
      }
      const pageFailures = rows.filter(r => FAILED.has(r.category) || Object.keys(r.categories).some(c => FAILED.has(c))).map(r => ({ request: label(r), type: r.type, origin: r.origin, relation: r.relation, category: r.category, statuses: r.statuses, count: r.count, meaning: MEANING[r.category], initiators: r.initiators, evidenceRefs: r.evidenceRefs, page: page.route }));
      const pageApis = rows.filter(r => API_TYPES.has(r.type) || (r.type === 'fetch' || r.type === 'xhr')).map(r => ({ request: label(r), method: r.method, route: r.route, origin: r.origin, relation: r.relation, type: r.type, category: r.category, statuses: r.statuses, count: r.count, page: page.route, evidenceRefs: r.evidenceRefs }));
      const pageExternal = new Map();
      for (const r of rows.filter(x => x.relation === 'THIRD_PARTY' && x.origin)) {
        const e = pageExternal.get(r.origin) || { origin: r.origin, host: originHost(r.origin), count: 0, types: new Set(), categories: {}, sensitiveParams: new Set(), initiators: new Set(), page: page.route, evidenceRefs: new Set() };
        e.count += r.count; e.types.add(r.type); for (const [c, n] of Object.entries(r.categories)) e.categories[c] = (e.categories[c] || 0) + n;
        for (const k of r.sensitiveParams) e.sensitiveParams.add(k); for (const i of r.initiators) e.initiators.add(i.origin ? `${i.origin}${i.route || ''}` : i.type); for (const x of r.evidenceRefs) e.evidenceRefs.add(x);
        pageExternal.set(r.origin, e);
      }
      const pageRedirects = rows.filter(r => r.redirectsTo.length).flatMap(r => r.redirectsTo.map(t => ({ from: `${originHost(r.origin)}${r.route || ''}`, to: `${originHost(t.origin)}${t.route || ''}`, status: t.status, crossOrigin: t.origin !== r.origin, page: page.route, type: r.type })));
      redirects.push(...pageRedirects);
      for (const f of pageFailures) { const k = `${f.request}|${f.origin}|${f.category}`; const had = failures.get(k); failures.set(k, had ? { ...had, count: had.count + f.count, pages: [...new Set([...had.pages, f.page])] } : { ...f, pages: [f.page] }); }
      for (const a of pageApis) { const k = `${a.request}|${a.origin}`; const had = apis.get(k); apis.set(k, had ? { ...had, count: had.count + a.count, pages: [...new Set([...had.pages, a.page])] } : { ...a, pages: [a.page] }); }
      for (const e of pageExternal.values()) { const k = e.origin; const had = external.get(k); const merged = { ...e, types: [...e.types], sensitiveParams: [...e.sensitiveParams], initiators: [...e.initiators], evidenceRefs: [...e.evidenceRefs] };
        external.set(k, had ? { ...had, count: had.count + merged.count, types: [...new Set([...had.types, ...merged.types])], pages: [...new Set([...had.pages, page.route])], sensitiveParams: [...new Set([...had.sensitiveParams, ...merged.sensitiveParams])] } : { ...merged, pages: [page.route] }); }
      // Privacy findings, by level; each is grouped so a repeated request is one finding.
      for (const row of rows) {
        const dest = row.origin, third = row.relation === 'THIRD_PARTY';
        const add = (level, dataCategory, extra = {}) => { const k = `${page.route}|${dest}|${level}|${dataCategory}`; if (findings.has(k)) { findings.get(k).count += row.count; return; }
          findings.set(k, { level, levelName: PRIVACY_LEVEL[level], page: page.route, destination: dest, destinationHost: originHost(dest), relation: row.relation, dataCategory, initiators: row.initiators, count: row.count, explanation: LEVEL_TEXT[level], evidenceRefs: row.evidenceRefs, redacted: true, ...extra }); };
        if (third) add(1, 'NONE_OBSERVED');
        if (third && (API_TYPES.has(row.type) || row.method !== 'GET')) add(2, 'NONE_OBSERVED');
        for (const key of row.sensitiveParams) add(3, dataCategoryOf(key), { parameter: key });
      }
    }
    for (const flow of this.typedFlows) {
      const k = `typed|${flow.destinationOrigin}|${flow.field}`;
      findings.set(k, { level: 4, levelName: PRIVACY_LEVEL[4], page: flow.route || null, destination: flow.destinationOrigin, destinationHost: originHost(flow.destinationOrigin), relation: this.relation(flow.destinationOrigin), dataCategory: String(flow.field || 'typed').toUpperCase(),
        initiators: [], count: 1, explanation: LEVEL_TEXT[4], evidenceRefs: flow.evidenceRef ? [flow.evidenceRef] : [], redacted: true, synthetic: true, blocked: flow.blocked !== false });
    }
    const privacy = [...findings.values()].sort((a, b) => b.level - a.level || b.count - a.count).slice(0, 80);
    const failureList = [...failures.values()].sort((a, b) => b.count - a.count).slice(0, 60);
    const health = this._health(siteTotals, failureList);
    return { observed: this.observations > 0, pages: [...this.pages.values()].map(p => this._pageSummary(p)), totals: siteTotals, failures: failureList, apis: [...apis.values()].slice(0, 60), external: [...external.values()].sort((a, b) => b.count - a.count).slice(0, 40),
      redirects: redirects.slice(0, 40), privacy, privacyLevels: Object.fromEntries([1, 2, 3, 4, 5].map(l => [l, privacy.filter(f => f.level === l).length])), health, dropped: this.dropped,
      limits: ['Requests are those the isolated browser made while it observed pages; nothing was requested on its own.', 'Where the browser did not report what started a request, the initiator is unknown.', 'Query values and request bodies are never kept.', 'Level 5 (confirmed incident) is not assigned: Trust Layer cannot see the receiving side.'] };
  }

  _pageSummary(page) {
    const rows = this._rows(page);
    const counts = { requests: 0, byType: {}, byCategory: {}, failed: 0, blocked: 0, cancelled: 0, unknown: 0, thirdParty: 0 };
    const loaded = {};
    for (const row of rows) {
      counts.requests += row.count; counts.byType[row.type] = (counts.byType[row.type] || 0) + row.count;
      if (row.relation === 'THIRD_PARTY') counts.thirdParty += row.count;
      for (const [c, n] of Object.entries(row.categories)) {
        counts.byCategory[c] = (counts.byCategory[c] || 0) + n;
        if (FAILED.has(c)) counts.failed += n; else if (c === 'POLICY_BLOCKED') counts.blocked += n; else if (c === 'CANCELLED') counts.cancelled += n; else if (c === 'UNKNOWN') counts.unknown += n;
        const b = loaded[row.type] || (loaded[row.type] = { ok: 0, failed: 0 }); if (FAILED.has(c)) b.failed += n; else if (c === 'SUCCESS' || c === 'REDIRECT') b.ok += n;
      }
    }
    const ext = rows.filter(r => r.relation === 'THIRD_PARTY' && r.origin);
    return { route: page.route, states: page.states.size, counts, loaded,
      resources: rows.map(r => ({ request: label(r), method: r.method, type: r.type, origin: r.origin, relation: r.relation, category: r.category, statuses: r.statuses, count: r.count, contentTypes: r.contentTypes, initiators: r.initiators, sensitiveParams: r.sensitiveParams, medianMs: r.medianMs, evidenceRefs: r.evidenceRefs })).sort((a, b) => (FAILED.has(b.category) - FAILED.has(a.category)) || b.count - a.count).slice(0, 80),
      failures: rows.filter(r => FAILED.has(r.category)).map(r => ({ request: label(r), type: r.type, origin: r.origin, category: r.category, statuses: r.statuses, count: r.count, meaning: MEANING[r.category] })).slice(0, 30),
      apis: rows.filter(r => API_TYPES.has(r.type)).map(r => ({ request: label(r), origin: r.origin, relation: r.relation, category: r.category, statuses: r.statuses, count: r.count })).slice(0, 30),
      external: [...new Set(ext.map(r => r.origin))].map(origin => ({ origin, host: originHost(origin), count: ext.filter(r => r.origin === origin).reduce((n, r) => n + r.count, 0) })).slice(0, 20),
      redirects: rows.filter(r => r.redirectsTo.length).flatMap(r => r.redirectsTo.map(t => ({ from: `${originHost(r.origin)}${r.route || ''}`, to: `${originHost(t.origin)}${t.route || ''}`, status: t.status }))).slice(0, 12),
      scripts: rows.filter(r => SCRIPT_TYPES.has(r.type)).length, truncated: page.dropped || 0 };
  }

  _health(totals, failures) {
    const reasons = [];
    const serverErrors = (totals.byCategory.SERVER_ERROR || 0), network = ['DNS_FAILURE', 'CONNECTION_FAILURE', 'TLS_FAILURE', 'TIMEOUT'].reduce((n, c) => n + (totals.byCategory[c] || 0), 0), missing = (totals.byCategory.NOT_FOUND || 0) + (totals.byCategory.GONE || 0);
    if (serverErrors) reasons.push(`${serverErrors} request(s) got a server error.`);
    if (network) reasons.push(`${network} request(s) failed before any HTTP answer (DNS, connection, TLS or timeout).`);
    if (missing) reasons.push(`${missing} request(s) asked for resources that are not there.`);
    const level = !totals.requests ? 'UNKNOWN' : !totals.failed ? 'HEALTHY' : totals.failed / totals.requests >= 0.25 || serverErrors >= 3 ? 'BROKEN' : 'DEGRADED';
    return { level, reasons, failedShare: totals.requests ? Number((totals.failed / totals.requests).toFixed(2)) : null, meaning: 'Failed requests describe the website\'s reliability and completeness. They are not, by themselves, a privacy or security finding.' };
  }

  /** page → script → destination → data category. Observed requests and suspected exposure are different kinds of edge. */
  privacyGraph() {
    const summary = this.summarize();
    const nodes = new Map(), edges = new Map();
    const node = (id, type, labelText, extra = {}) => { if (!nodes.has(id)) nodes.set(id, { id, type, label: labelText, ...extra }); return id; };
    const edge = (from, to, kind, extra = {}) => { const key = `${from}|${to}|${kind}`; if (!edges.has(key)) edges.set(key, { from, to, kind, ...extra }); };
    for (const page of this.pages.values()) {
      const pageId = node(`page:${page.route}`, 'PAGE', page.route);
      for (const row of this._rows(page)) {
        if (row.relation !== 'THIRD_PARTY' && !row.sensitiveParams.length) continue;
        const destId = node(`dest:${row.origin}`, 'DESTINATION', originHost(row.origin), { relation: row.relation });
        const ini = row.initiators[0];
        const scriptId = ini && (ini.origin || ini.type !== 'unknown') ? node(`script:${ini.origin || ''}${ini.route || ini.type}`, 'SCRIPT', ini.origin ? `${originHost(ini.origin)}${ini.route || ''}` : ini.type === 'parser' ? 'document markup' : ini.type) : node(`script:unknown:${page.route}`, 'SCRIPT', 'initiator not reported', { unknown: true });
        edge(pageId, scriptId, ini?.type === 'script' || ini?.origin ? 'RUNS' : 'REFERENCES', { evidence: 'OBSERVED' });
        edge(scriptId, destId, 'REQUESTS', { evidence: 'OBSERVED', count: row.count, evidenceRefs: row.evidenceRefs });
        for (const key of row.sensitiveParams) { const cat = dataCategoryOf(key); const dataId = node(`data:${cat}`, 'DATA', cat.replace(/_/g, ' ').toLowerCase()); edge(destId, dataId, 'ADDRESS_NAMES_PARAMETER', { evidence: 'SUSPECTED', parameter: key, note: 'The parameter name suggests this kind of data; its value was not kept.', evidenceRefs: row.evidenceRefs }); }
      }
    }
    for (const f of this.typedFlows) {
      const destId = node(`dest:${f.destinationOrigin}`, 'DESTINATION', originHost(f.destinationOrigin), { relation: this.relation(f.destinationOrigin) });
      const dataId = node(`data:TYPED_${String(f.field).toUpperCase()}`, 'DATA', `typed ${f.field} (synthetic)`);
      edge(destId, dataId, 'SYNTHETIC_VALUE_SEEN_IN_REQUEST', { evidence: 'OBSERVED', note: 'A synthetic value typed by Trust Layer was seen in the request. It was blocked in the isolated browser; receipt is not established.', evidenceRefs: f.evidenceRef ? [f.evidenceRef] : [] });
    }
    return { nodes: [...nodes.values()].slice(0, 120), edges: [...edges.values()].slice(0, 200), levels: summary.privacyLevels, findings: summary.privacy.slice(0, 40), note: 'An observed edge was seen in a recorded request. A suspected edge is a parameter name that suggests a kind of data; no value was kept and nothing is claimed to have been received.' };
  }

  /** Workflows whose pages made a request that failed: the route was reached, but the journey could not be fully verified. */
  workflowImpacts(workflows, stateRoute) {
    const impacts = [];
    for (const workflow of workflows || []) {
      const routes = [...new Set((workflow.steps || []).map(s => stateRoute(s.stateId)).filter(Boolean))];
      const affected = [];
      for (const route of routes) {
        const page = this.pages.get(route); if (!page) continue;
        for (const row of this._rows(page)) {
          const bad = Object.keys(row.categories).find(c => FAILED.has(c));
          if (bad && (API_TYPES.has(row.type) || row.type === 'script' || row.type === 'document')) affected.push({ route, request: label(row), type: row.type, category: bad, statuses: row.statuses, meaning: MEANING[bad], evidenceRefs: row.evidenceRefs });
        }
      }
      if (affected.length) impacts.push({ workflowId: workflow.id || workflow.name, name: workflow.name, verified: false, affected: affected.slice(0, 10),
        note: `The route${routes.length > 1 ? 's were' : ' was'} reached, but ${affected.length} request(s) on ${affected.length > 1 ? 'them' : 'it'} failed (${[...new Set(affected.map(a => a.category))].join(', ').toLowerCase().replace(/_/g, ' ')}), so this journey could not be fully verified.` });
    }
    return impacts;
  }
}
