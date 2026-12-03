/**
 * Trust Layer — Application-owned answer sections.
 *
 * Lists the application already knows exactly (hypotheses and their statuses, what was not established, destinations,
 * what Trust Layer did, the URL analysis, the assessment) are written here from the records. The model only chooses
 * which of them belongs with its answer; it never writes, counts or reorders them.
 */
import { NEVER_ESTABLISHED } from './evidence_context.js';

export const SECTIONS = Object.freeze(['ALL_HYPOTHESES', 'SUPPORTED_HYPOTHESES', 'CONTRADICTED_HYPOTHESES', 'OPEN_HYPOTHESES', 'NOT_ESTABLISHED', 'DESTINATIONS', 'TRUST_LAYER_ACTIONS', 'URL_ANALYSIS', 'ASSESSMENT']);

const OPEN = ['INCONCLUSIVE', 'UNTESTED', 'PARTIALLY_SUPPORTED'];
const WORD = { SUPPORTED: 'Supported', CONTRADICTED: 'Contradicted', INCONCLUSIVE: 'Inconclusive', UNTESTED: 'Not tested', PARTIALLY_SUPPORTED: 'Partly supported', EXPIRED: 'Expired' };

function hypotheses(inv, statuses, title) {
  const all = inv.board.snapshot();
  const rows = all.filter(h => statuses.includes(h.status));
  const counts = Object.entries(all.reduce((m, h) => ({ ...m, [h.status]: (m[h.status] || 0) + 1 }), {})).map(([s, n]) => `${n} ${String(WORD[s] || s).toLowerCase()}`).join(', ');
  return { title: `${title} (${rows.length} of ${all.length}; overall: ${counts})`, lines: rows.length ? rows.map(h => ({ text: `${WORD[h.status] || h.status}: ${h.proposition}`, ids: [h.id, ...(h.evidenceRefs || []).slice(0, 2)] })) : [{ text: 'None.', ids: [] }] };
}

/** One plain sentence per recorded transmission, so that the most important record is never left to the model. */
function keyFindings(context) {
  const lines = [];
  for (const f of context.facts.values()) {
    if (f.kind !== 'OBSERVED') continue;
    for (const flow of f.flows.filter(x => x.sent)) {
      lines.push({ text: `While a fake test ${flow.field} was being typed, before any click or submission, the page's own script put it into a request to ${flow.host}, ${flow.party === 'FIRST_PARTY' ? "the website's own domain (first-party)" : 'a different domain (third-party)'}. ${flow.blocked ? 'Trust Layer blocked the request, so receipt by a server is not established.' : 'Receipt by a server is not established.'}`, ids: [f.id] });
    }
  }
  const tested = [...context.facts.values()].some(f => f.kind === 'OBSERVED' && f.flows.length);
  if (!lines.length) lines.push({ text: tested ? 'No typed test value was seen in any outgoing request during the tests run. This does not prove values stay in the browser.' : 'No typed-value test was run, so nothing is known about where typed values go.', ids: [] });
  return { title: 'What the records show', lines };
}

const termsSection = context => {
  const observed = [...context.facts.values()].find(f => f.kind === 'OBSERVED');
  return { title: 'The two terms, in this investigation', lines: [
    { text: `Observed: recorded directly by Trust Layer's browser.${observed ? ' Example: the record cited here.' : ''}`, ids: observed ? [observed.id] : [] },
    { text: "Inference: worked out from records, not seen directly. Example: Trust Layer's assessment, cited here.", ids: ['A-1'] },
    { text: 'A hypothesis is a statement that was tested and then marked supported, contradicted or inconclusive.', ids: [] }
  ] };
};

export function buildSection(name, inv, context) {
  if (name === 'KEY_FINDINGS') return keyFindings(context);
  if (name === 'TERMS') return termsSection(context);
  if (name === 'ALL_HYPOTHESES') return hypotheses(inv, [...OPEN, 'SUPPORTED', 'CONTRADICTED', 'EXPIRED'], 'Hypotheses');
  if (name === 'SUPPORTED_HYPOTHESES') return hypotheses(inv, ['SUPPORTED'], 'Supported hypotheses');
  if (name === 'CONTRADICTED_HYPOTHESES') return hypotheses(inv, ['CONTRADICTED'], 'Contradicted hypotheses');
  if (name === 'OPEN_HYPOTHESES') return hypotheses(inv, OPEN, 'Open hypotheses');
  if (name === 'NOT_ESTABLISHED') {
    const unknowns = inv.world.unknowns(inv.board);
    const lines = NEVER_ESTABLISHED.map(text => ({ text, ids: [] }));
    for (const h of inv.board.snapshot().filter(x => OPEN.includes(x.status))) lines.push({ text: `Not settled: ${h.proposition}`, ids: [h.id] });
    if (unknowns.unvisitedPages.length) lines.push({ text: `${unknowns.unvisitedPages.length} linked page(s) were not visited.`, ids: [] });
    return { title: 'What the investigation does not establish', lines };
  }
  if (name === 'DESTINATIONS') {
    const lines = [...context.facts.values()].flatMap(f => f.flows.length && f.kind === 'OBSERVED' ? [{ text: f.texts.join(' '), ids: [f.id] }] : []);
    const others = context.facts.get('A-3');
    if (others) lines.push({ text: others.texts.join(' '), ids: ['A-3'] });
    return { title: 'Destinations observed', lines };
  }
  if (name === 'TRUST_LAYER_ACTIONS') {
    const records = inv.ledger.records;
    const done = records.filter(r => r.kind === 'canary').map(r => ({ text: `Typed a fake test value into the ${String(r.data?.fieldKind || 'typed').toLowerCase()} field and did not submit the form.`, ids: [r.id] }));
    for (const [kind, text] of [['differential', 'visitor comparison(s) in separate fresh sessions'], ['choice_integrity', 'consent-choice comparison(s)'], ['element_trace', 'control trace(s)']]) {
      const same = records.filter(r => r.kind === kind);
      if (same.length) done.push({ text: `Ran ${same.length} ${text}.`, ids: same.slice(0, 3).map(r => r.id) });
    }
    return { title: 'What Trust Layer did and did not do', lines: [...done, ...[...context.facts.values()].filter(f => f.kind === 'ACTION').map(f => ({ text: f.texts.join(' '), ids: [f.id] }))] };
  }
  if (name === 'URL_ANALYSIS') {
    const lines = ['URL-1', 'HTTP-1'].map(id => context.facts.get(id)).filter(Boolean).map(f => ({ text: f.texts.join(' '), ids: [f.id] }));
    return { title: 'URL and HTTP analysis of this case', lines: lines.length ? lines : [{ text: 'No URL or HTTP analysis is recorded with this investigation.', ids: [] }] };
  }
  if (name === 'ASSESSMENT') return { title: 'Trust Layer assessment (from recorded evidence)', lines: [{ text: context.assessment.replace(/\*\*/g, ''), ids: ['A-1'] }] };
  return null;
}
