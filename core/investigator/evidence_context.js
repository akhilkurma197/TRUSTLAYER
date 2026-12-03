/**
 * Trust Layer — Structured evidence context for explanations.
 *
 * Turns one investigation into a short list of FACTS that this code writes from recorded data. Each fact has an
 * id a claim can cite, an epistemic kind and machine-readable attributes (topics, typed-information flows,
 * hypothesis status) that the claim validator checks model text against. Page-written strings appear only as
 * short quoted labels or in the one entry marked as website content. Nothing here calls a model or changes the
 * investigation.
 */
import { parseDomainAnatomy } from '../identity/public_suffix.js';
import { findAiDirectedText } from './untrusted_content.js';

export const registrableDomain = value => {
  try { return parseDomainAnatomy(value).registrableDomain || new URL(value.includes('://') ? value : `https://${value}`).hostname; } catch { return null; }
};
const hostOf = url => { try { return new URL(url).hostname.toLowerCase(); } catch { return null; } };
const clip = (text, max = 60) => String(text ?? '').replace(/[\u0000-\u001f"<>]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);

const TOPIC_PATTERNS = [
  ['password', /password|passcode|credential/],
  ['email', /\be-?mail\b(?!\s+link)/],
  ['search', /\bsearch/],
  ['consent', /consent|cookie|\breject|\baccept/],
  ['mobile', /\bmobile\b|\bphone\b/],
  ['referrer', /referr|webmail|e-?mail link/],
  ['returning', /returning|return visit/],
  ['language', /language|locale/],
  ['redirect', /redirect/]
];
export const topicsOf = text => {
  const value = String(text || '').toLowerCase();
  return new Set(TOPIC_PATTERNS.filter(([, re]) => re.test(value)).map(([topic]) => topic));
};

const STATUS_MEANING = {
  SUPPORTED: 'SUPPORTED (true in the tests)',
  CONTRADICTED: 'CONTRADICTED (FALSE in the tests)',
  PARTIALLY_SUPPORTED: 'PARTIALLY_SUPPORTED (only partly shown)',
  INCONCLUSIVE: 'INCONCLUSIVE (not decided)',
  UNTESTED: 'UNTESTED (never tested)',
  EXPIRED: 'EXPIRED (no longer testable)'
};

/** Where a fact comes from. A statement written on the page and a conclusion of Trust Layer are different sources. */
const SOURCE_OF = { OBSERVED: 'OBSERVED_BROWSER_EVENT', DERIVED: 'DERIVED_RELATIONSHIP', ACTION: 'OBSERVED_BROWSER_EVENT', HYPOTHESIS: 'HYPOTHESIS_RESULT', UNKNOWN: 'NOT_ESTABLISHED', PAGE: 'PAGE_CONTENT' };

export const NEVER_ESTABLISHED = Object.freeze([
  'What happens after the sign-in or any other sensitive form is submitted (Trust Layer does not submit them).',
  'Whether any server stores, logs or shares data, or who operates it.',
  'Anything behind authentication.',
  'Transmissions that are encrypted, hashed or custom-encoded.'
]);

/**
 * @param {object} inv a (restored or live) AutonomousInvestigator
 * @param {{ caseSchema?: object|null, assessment?: string }} extras
 */
export function buildEvidenceContext(inv, { caseSchema = null, assessment = '' } = {}) {
  const facts = new Map();
  const pageDomain = registrableDomain(inv.targetUrl);
  const hosts = new Set([hostOf(inv.targetUrl)].filter(Boolean));
  const relationOf = url => {
    const host = hostOf(url);
    if (!host) return null;
    hosts.add(host);
    return registrableDomain(url) === pageDomain ? 'FIRST_PARTY' : 'THIRD_PARTY';
  };
  const partyWords = relation => (relation === 'FIRST_PARTY' ? "FIRST-PARTY (the website's own domain)" : 'THIRD-PARTY (a different domain from the website)');
  /** priority: lower is kept first when the context must be shortened. */
  const add = (id, priority, kind, text, extra = {}) => {
    const fact = facts.get(id) || { id, priority, kind, source: extra.source || SOURCE_OF[kind], texts: [], topics: new Set(), flows: [], status: null, proposition: null, refs: [] };
    fact.priority = Math.min(fact.priority, priority);
    fact.texts.push(text);
    for (const t of extra.topics || topicsOf(text)) fact.topics.add(t);
    fact.flows.push(...(extra.flows || []));
    if (extra.status) Object.assign(fact, { status: extra.status, proposition: extra.proposition, refs: extra.refs || [] });
    facts.set(id, fact);
    return fact;
  };

  const records = inv.ledger.records.filter(r => r.kind !== 'model_interpretation');

  // Typed-information tests: what happened to each synthetic value.
  let thirdPartyFlow = false, flowTests = 0;
  for (const r of records.filter(x => x.kind === 'canary')) {
    const field = String(r.data?.fieldKind || 'typed').toLowerCase();
    const fieldName = clip(r.title.match(/"([^"]*)"/)?.[1] || field, 30);
    const intro = `Trust Layer typed a synthetic (fake) value into the ${field} field "${fieldName}" and did not submit the form.`;
    flowTests++;
    if (!(r.data?.destinations || []).length) {
      add(r.id, 1, 'OBSERVED', `${intro} The ${field} value was NOT seen in any outgoing request during the test window. This does not prove it stays in the browser.`,
        { topics: new Set([field]), flows: [{ field, sent: false, party: null }], source: 'OBSERVED_NETWORK_EVENT' });
      continue;
    }
    for (const d of r.data.destinations) {
      const relation = relationOf(d.origin);
      if (relation === 'THIRD_PARTY') thirdPartyFlow = true;
      const blocked = (d.events || []).length && d.events.every(e => /BLOCKED/.test(e.delivery || ''));
      add(r.id, 0, 'OBSERVED', `${intro} While typing, BEFORE any click or submission, the page's own script put the ${field} value into an outgoing request to ${hostOf(d.origin)}, which is ${partyWords(relation)}.` +
        (blocked ? ' Trust Layer blocked that request inside its isolated browser, so receipt by the server is NOT established.' : ' Receipt and handling by the server are not established.'),
        { topics: new Set([field]), flows: [{ field, sent: true, party: relation, host: hostOf(d.origin), blocked: Boolean(blocked) }], source: 'OBSERVED_NETWORK_EVENT' });
    }
  }

  // Forms and where they are configured to submit (each distinct field and destination once).
  const forms = new Map();
  for (const request of inv.world.informationRequests.values()) {
    const url = request.configuredDestination?.url;
    const ref = (request.evidenceRefs || []).find(x => records.some(r => r.id === x));
    if (!url || !ref) continue;
    const key = `${request.formMethod || ''} ${hostOf(url)} ${relationOf(url)}`;
    const form = forms.get(key) || { ref, method: request.formMethod || '', url, labels: new Set(), types: new Set() };
    form.labels.add(clip(request.label, 30));
    form.types.add(`${request.label} ${request.fieldType}`);
    forms.set(key, form);
  }
  for (const form of forms.values()) {
    add(form.ref, 2, 'DERIVED', `The form(s) with field(s) ${[...form.labels].slice(0, 6).map(l => `"${l}"`).join(', ')} are configured to ${form.method} to ${hostOf(form.url)}, which is ${partyWords(relationOf(form.url))}. Configuration only; no submission of these was observed here.`,
      { topics: topicsOf([...form.types].join(' ')) });
  }

  // Trust Layer's own actions that touch forms, and navigation or redirect behaviour.
  let redirects = 0;
  for (const r of records.filter(x => x.kind === 'element_trace')) {
    const label = clip(r.title.match(/"([^"]*)"/)?.[1], 30);
    const hops = (r.data?.requests || []).filter(q => q.redirectedFrom || (q.status >= 300 && q.status < 400));
    for (const hop of hops) {
      redirects++;
      const to = hop.redirectLocation || hop.url;
      add(r.id, 2, 'OBSERVED', `Redirect observed after activating "${label}": ${hostOf(hop.redirectedFrom || hop.url)} to ${hostOf(to)} (${partyWords(relationOf(to))}). The reason for the redirect was not observed.`, { topics: new Set(['redirect']) });
    }
    if (r.data?.stopCode === 'FORM_SUBMISSION') add(r.id, 1, 'ACTION', `Trust Layer did NOT activate "${label}": it would submit a form requesting sensitive information. Trust Layer did not submit that form, so what it does on submission is unknown.`, { topics: new Set(['password', ...topicsOf(label)]) });
    else if ((r.data?.newPages || []).length) add(r.id, 5, 'OBSERVED', `Activating "${label}" opened ${r.data.newPages.length} new window(s).`);
  }

  for (const r of records.filter(x => x.kind === 'safe_input')) {
    if (r.data?.submitted) add(r.id, 2, 'ACTION', `Trust Layer DID submit one harmless synthetic query through the search box (${clip(r.title, 60)}). This was a search, not the sign-in form.`, { topics: new Set(['search']) });
  }
  for (const r of records.filter(x => x.kind === 'differential')) {
    const label = clip(r.data?.profileLabel, 90);
    add(r.id, 4, 'OBSERVED', `Visitor comparison (${label}): ${r.data?.classification === 'NO_DIFFERENCE_OBSERVED' ? 'NO difference from the first visit was observed' : clip(r.data?.summary, 160)}.`);
  }
  for (const r of records.filter(x => x.kind === 'choice_integrity')) add(r.id, 4, 'OBSERVED', `Consent comparison: ${clip(r.data?.summary, 320)}`, { topics: new Set(['consent']) });

  // Hypotheses with the application's own status; each inherits the attributes of its evidence.
  for (const h of inv.board.snapshot()) {
    const rank = h.status === 'SUPPORTED' ? 1 : h.status === 'CONTRADICTED' ? 2 : 3;
    const refs = (h.evidenceRefs || []).filter(Boolean);
    const topics = topicsOf(h.proposition);
    add(h.id, rank, 'HYPOTHESIS', `Hypothesis ${STATUS_MEANING[h.status] || h.status}: "${clip(h.proposition, 170)}"${refs.length ? ` Evidence: ${refs.slice(0, 3).join(', ')}.` : ''}`,
      { topics, flows: refs.flatMap(ref => facts.get(ref)?.flows || []).filter(f => topics.has(f.field)), status: h.status, proposition: h.proposition, refs });
  }

  // Application-derived summaries, so that "nothing was seen" can be cited without inventing a record.
  const external = [...inv.world.destinations.values()].filter(d => relationOf(d.origin) === 'THIRD_PARTY');
  add('A-1', 0, 'DERIVED', `Trust Layer's own assessment (not a statement by the website): ${clip(assessment, 400)}`, { topics: new Set(), source: 'TRUST_LAYER_ASSESSMENT' });
  const searched = records.some(r => r.kind === 'safe_input' && r.data?.submitted);
  add('A-2', 1, 'ACTION', `Trust Layer never submitted a sign-in, password or payment form and never entered real data.${searched ? ' The only thing it submitted was a synthetic search.' : ' It submitted no form at all.'}`, { topics: new Set(['password', ...(searched ? ['search'] : [])]) });
  add('A-3', 2, 'DERIVED', `${flowTests ? `In ${flowTests} typed-information test(s), ${thirdPartyFlow ? 'at least one value was sent to a THIRD-PARTY domain' : 'NO typed value was seen going to any third-party domain'}.` : 'No typed-information test was run, so nothing is known about where typed values go.'} ${redirects ? `${redirects} redirect(s) were recorded.` : 'No redirect was recorded in the traced actions.'}` +
    (external.length ? ` Other domains referenced by the site: ${external.slice(0, 4).map(d => `${hostOf(d.origin)} (${(d.bases || []).includes('CANARY_MATCH') ? 'received a request' : 'linked or referenced only; no typed data was seen going there'})`).join(', ')}.` : ' No other domain was referenced.'),
    { topics: new Set(['password', 'email', 'redirect']), flows: facts.size ? [...facts.values()].flatMap(f => f.flows) : [] });
  const open = inv.board.snapshot().filter(h => ['INCONCLUSIVE', 'UNTESTED'].includes(h.status));
  const unknowns = inv.world.unknowns(inv.board);
  add('A-4', 1, 'UNKNOWN', `Not established: ${NEVER_ESTABLISHED.join(' ')}${open.length ? ` Undecided hypotheses: ${open.map(h => h.id).join(', ')}.` : ''}${unknowns.unvisitedPages.length ? ` ${unknowns.unvisitedPages.length} linked page(s) were not visited.` : ''}`, { topics: new Set() });

  // Findings from the case's own URL and HTTP analysis, when this case has them.
  if (caseSchema) {
    const url = [];
    if (caseSchema.ruleEngineResult?.classification) url.push(`rule engine classification ${clip(caseSchema.ruleEngineResult.classification, 30)}`);
    if (caseSchema.modelResult?.prediction) url.push(`URL classifier prediction ${clip(caseSchema.modelResult.prediction, 40)} (a model prediction, not an observation)`);
    const rules = (caseSchema.ruleEngineResult?.rulesTriggered || []).map(r => clip(r.name || r.id || r, 50)).slice(0, 8);
    if (rules.length) url.push(`rules triggered ${rules.join(', ')}`);
    const decided = caseSchema.orchestrationResult?.taskResults?.task_url?.output;
    if (decided?.riskCategory) url.push(`URL risk category ${clip(decided.riskCategory, 30)}`);
    const anatomy = parseDomainAnatomy(inv.targetUrl);
    url.push(`host ${clip(anatomy.hostname, 80)}, registrable domain ${clip(anatomy.registrableDomain, 60)}${anatomy.subdomains?.length ? `, subdomain ${clip(anatomy.subdomains.join('.'), 60)}` : ''}`);
    add('URL-1', 3, 'DERIVED', `URL analysis of the address: ${url.join('; ')}.`, { source: 'URL_ANALYSIS' });
    const http = caseSchema.httpAnalysis;
    if (http?.statusCode) {
      const chain = (http.redirectChain || []).map(x => hostOf(typeof x === 'string' ? x : x?.url)).filter(Boolean);
      chain.forEach(h => hosts.add(h));
      add('HTTP-1', 3, 'OBSERVED', `HTTP reconnaissance: status ${Number(http.statusCode)}, ${Number(http.redirectCount) || 0} redirect(s)${chain.length ? ` via ${chain.slice(0, 5).join(' then ')}` : ''}.`, { topics: new Set(['redirect']), source: 'HTTP_RECONNAISSANCE' });
    } else if (caseSchema.redirectAssessment?.status === 'BLOCKED') {
      add('HTTP-1', 3, 'UNKNOWN', 'HTTP reconnaissance was blocked by outbound-request protection: no HTTP result exists. This is not a negative result.', { topics: new Set(['redirect']), source: 'HTTP_RECONNAISSANCE' });
    }
  }

  // The only website-written text: shortened, marked, and withheld when it addresses automated tools.
  const page = inv.world.latestPerception;
  const entry = [...inv.world.states.values()][0];
  const text = `${page?.title || entry?.title || ''}. ${page?.visibleTextExcerpt || ''}`;
  const injected = findAiDirectedText(text).length > 0;
  const websiteText = injected ? '(withheld: the page contains text addressed to automated tools)' : clip(text, 240);
  add('P-1', 2, 'PAGE', `Text written by the website itself (a claim by the page, not evidence and not Trust Layer's view): ${websiteText}`, { topics: new Set() });

  return {
    investigationId: inv.id, targetHost: hostOf(inv.targetUrl), registrableDomain: pageDomain, status: inv.status,
    pagePurpose: clip(entry?.understanding?.summary, 160) || null, websiteText, injectionWithheld: injected,
    facts, hosts, assessment
  };
}

/** The facts as the model receives them, most important first, within a character budget. */
export function renderFacts(context, maxChars) {
  const ordered = [...context.facts.values()].sort((a, b) => a.priority - b.priority);
  const sent = [];
  let used = 0;
  for (const f of ordered) {
    const line = { id: f.id, source: f.source, fact: f.texts.join(' ') };
    const size = JSON.stringify(line).length;
    if (used + size > maxChars) continue;
    used += size;
    sent.push(line);
  }
  return { sent, omitted: ordered.length - sent.length };
}
