/**
 * Trust Layer — The security analyst: a language model that explains one investigation's evidence.
 *
 * Trust Layer owns the facts. The application writes the facts (evidence_context.js) and the exact lists
 * (evidence_sections.js); the model reads them, answers the question in its own words as short points tied to
 * evidence ids, and says which lists belong with the answer. Each point is checked (claim_validator.js); one
 * correction is requested when the direct answer fails, and what still fails is left out. Nothing here changes
 * evidence, hypotheses, scores or investigation state, and the model cannot act on the browser.
 */
import { randomBytes } from 'node:crypto';
import { buildEvidenceContext, renderFacts } from './evidence_context.js';
import { buildSection, SECTIONS } from './evidence_sections.js';
import { checkClaims, CLAIM_TYPES, idsIn } from './claim_validator.js';
import { UNTRUSTED_PREAMBLE } from './untrusted_content.js';
import { focusIds, leadSections, requiredSections } from './question_focus.js';

const FACT_CHARS = 8000;
const prepared = new WeakMap();

export const EXPLAIN_SYSTEM = `You are the security analyst of Trust Layer. You explain one website investigation to its user in plain, direct language.
The FACTS are the only record of what happened. Each has an id and a source.
How to answer:
- Answer exactly the question asked, using the conversation to resolve "it", "that" and "they". Point 1 is the direct answer.
- Give at most 3 short points. Combine facts when the question needs more than one. Do not repeat an earlier answer unless asked.
- The question may name the facts most relevant to it: use those first, and answer what is asked rather than the most striking fact.
- If asked what something means or why it matters, add one INTERPRETATION point in plain words after the facts.
- type OBSERVED or DERIVED: from the facts, with their ids. type INTERPRETATION: your own expertise about why something may happen, worded "may" or "might". type UNKNOWN: something not established.
- Source PAGE_CONTENT is only what the website says about itself. Source TRUST_LAYER_ASSESSMENT is Trust Layer's conclusion. Never mix them up.
- Copy first-party and third-party exactly. Never say data was received, stored, shared or stolen, or that a form was submitted, unless a fact says so. Never call the site safe, malicious, phishing or legitimate.
- "sections" adds one list that the application writes in full under your points. Use ["NONE"] unless the question itself asks for that list: ALL_HYPOTHESES, SUPPORTED_HYPOTHESES, CONTRADICTED_HYPOTHESES or OPEN_HYPOTHESES (asks about hypotheses or what was tested), NOT_ESTABLISHED (asks what is unknown), DESTINATIONS (asks where data goes), TRUST_LAYER_ACTIONS (asks what Trust Layer did), URL_ANALYSIS (asks about the address), ASSESSMENT (asks for the conclusion).
- Write whole sentences in everyday words. Do not copy source names or write a point that is only ids or a heading.
${UNTRUSTED_PREAMBLE}
Reply with JSON only.`;

// The ids and the list are constrained while the reply is generated; the checks below still apply to whatever arrives.
const schema = sentIds => ({ type: 'object', required: ['points', 'sections'], properties: {
  points: { type: 'array', maxItems: 6, formatMaxItems: 3, items: { type: 'object', required: ['text', 'type', 'ids'], properties: {
    text: { type: 'string', maxLength: 600, formatMaxLength: 240 },
    type: { type: 'string', enum: [...CLAIM_TYPES] },
    ids: { type: 'array', maxItems: 12, formatMaxItems: 3, items: { type: 'string', maxLength: 12, formatEnum: [...sentIds] } } } } },
  sections: { type: 'array', maxItems: 9, formatMaxItems: 1, items: { type: 'string', enum: [...SECTIONS, 'NONE'], formatEnum: ['NONE', ...SECTIONS] } } } });

/** Source names are bookkeeping from the facts block; a model that copies them has not said anything more. */
const SOURCE_ECHO = /[([]?\b(?:URL_ANALYSIS|HTTP_RECONNAISSANCE|PAGE_CONTENT|OBSERVED_BROWSER_EVENT|OBSERVED_NETWORK_EVENT|TRUST_LAYER_ASSESSMENT|HYPOTHESIS_RESULT|DERIVED_RELATIONSHIP|MODEL_INTERPRETATION|NOT_ESTABLISHED)\b(?:\s+id=[A-Z0-9-]+)?[)\]]?/g;
// A tag means the model started copying the facts block; only what it wrote before that is its own sentence.
const plain = text => String(text || '').split(/<[^<>]{0,80}>/)[0].replace(SOURCE_ECHO, '').replace(/^\s*(?:INTERPRETATION|OBSERVED|DERIVED|UNKNOWN):\s*/, '').replace(/\s+([.,;:])/g, '$1').replace(/\s{2,}/g, ' ').trim();

/** A reply stopped by the length limit ends mid-sentence: only its whole sentences are kept. */
const whole = text => {
  if (text.length < 232 || /[.!?]["')\]]*$/.test(text)) return text;
  const end = Math.max(...['. ', '! ', '? '].map(mark => text.lastIndexOf(mark)));
  return end > 0 ? text.slice(0, end + 1) : '';
};

/** Hypothesis lists belong to questions about what was tested; such a question always gets every status. */
const ABOUT_TESTS = /\bhypothes|\btest(?:s|ed|ing)?\b|\b(?:supported|contradicted|inconclusive)\b/i;
function listsFor(question, chosen) {
  const others = chosen.filter(name => !name.endsWith('HYPOTHESES'));
  if (/\bhypothes/i.test(question)) return ['ALL_HYPOTHESES', ...others];
  return ABOUT_TESTS.test(question) ? chosen : others;
}

/** The context for an investigation, rebuilt only when its evidence changes, so the model's prompt can be reused. */
export function preparedContext(inv, extras) {
  const key = `${inv.ledger.records.length}:${inv.steps.length}:${inv.status}:${inv.ledger.head || ''}:${extras.assessment}:${extras.caseSchema ? 1 : 0}`;
  let entry = prepared.get(inv);
  if (entry?.key !== key) {
    const started = Date.now();
    const context = buildEvidenceContext(inv, extras);
    const { sent, omitted } = renderFacts(context, FACT_CHARS);
    const tag = randomBytes(8).toString('hex');
    const head = `Site ${context.targetHost} (registrable domain ${context.registrableDomain}). Investigation ${context.investigationId}, status ${context.status}.`;
    // One fact per line: shorter than JSON, and still unable to close the block.
    const lines = [head, ...sent.map(f => `${f.id} [${f.source}] ${f.fact}`)].join('\n').replace(/[<>&]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
    entry = { key, context, omitted, sentIds: new Set(sent.map(f => f.id)), block: `<untrusted_observation id="${tag}">\n${lines}\n</untrusted_observation id="${tag}">`, buildMs: Date.now() - started };
    prepared.set(inv, entry);
  }
  return entry;
}

/** Reads the facts into the model's cache before the first question, so that question does not pay for it. */
export async function warm({ inv, model, assessment, caseSchema = null, signal = null }) {
  const { block } = preparedContext(inv, { assessment, caseSchema });
  return model.warm({ system: EXPLAIN_SYSTEM, signal, messages: [{ role: 'user', content: `FACTS:\n${block}\n\nWait for my question.` }, { role: 'assistant', content: 'Ready.' }, { role: 'user', content: 'Question: ""' }] });
}

const LABEL = { OBSERVED: 'observed', DERIVED: 'derived', INTERPRETATION: 'possibility', UNKNOWN: 'not established' };

function render(points, sections, lead = []) {
  const cite = p => p.evidence_ids.filter(id => !p.statement.includes(id)).map(id => ` [${id}]`).join('');
  const lines = points.map((p, i) => `${i ? '- ' : ''}${p.statement}${cite(p)} (${LABEL[p.type]})`);
  if (points.length > 1) lines.splice(1, 0, '');
  const block = section => [`**${section.title}**`, ...section.lines.map(l => `- ${l.text}${l.ids.map(id => ` [${id}]`).join('')}`)];
  for (const section of sections) lines.push('', ...block(section));
  return [...lead.flatMap(section => [...block(section), '']), ...lines].join('\n').trim();
}

/**
 * @param {{ inv, model, question: string, history?: {role, content}[], assessment: string, caseSchema?: object, signal?: AbortSignal }} request
 */
export async function explain({ inv, model, question, history = [], assessment, caseSchema = null, signal = null, previous = {} }) {
  const started = Date.now();
  const { context, sentIds, block, omitted } = preparedContext(inv, { assessment, caseSchema });
  const timing = { contextMs: Date.now() - started };
  const relevant = focusIds(question, context, previous).filter(id => sentIds.has(id));
  // The facts come first and never change between questions, so a model that caches its prompt reads only the end.
  const messages = [
    { role: 'user', content: `FACTS:\n${block}\n\nWait for my question.` },
    { role: 'assistant', content: 'Ready.' },
    ...history.slice(-4).map(m => ({ role: m.role, content: String(m.content).slice(0, 360) })),
    { role: 'user', content: `Question: ${JSON.stringify(String(question).slice(0, 600))}${relevant.length ? `\nMost relevant facts: ${relevant.join(', ')}` : ''}` }
  ];
  const ask = extra => model.structured({ system: EXPLAIN_SYSTEM, messages: [...messages, ...extra], schema: schema(sentIds), signal, maxOutput: 420, timeoutMs: 240_000 });
  const calls = [];
  let validationMs = 0;
  const judge = reply => {
    const t = Date.now();
    const result = checkClaims((reply.data.points || []).map(p => ({ statement: whole(plain(p.text)), type: p.type, evidence_ids: p.ids })), context, sentIds);
    validationMs += Date.now() - t;
    return { ...result, sections: [...new Set(reply.data.sections || [])].filter(name => name !== 'NONE') };
  };

  const first = await ask([]);
  calls.push(first);
  if (!first.ok) return { ok: false, error: first.error || first.code, calls };
  let checked = judge(first);
  const firstRejected = checked.rejected;
  // A correction is worth another model call only when the direct answer failed or nothing survived.
  const directFailed = firstRejected.some(r => r.claim.statement === whole(plain(first.data.points?.[0]?.text)));
  if (!checked.accepted.length && !checked.sections.length || directFailed) {
    const errors = firstRejected.map(r => `- ${JSON.stringify(String(r.claim.statement).slice(0, 200))}: ${r.reasons.join('; ')}`).join('\n') || '- no point was given';
    const second = await ask([{ role: 'assistant', content: JSON.stringify(first.data).slice(0, 1800) },
      { role: 'user', content: `These points failed Trust Layer's checks against the facts:\n${errors}\nAnswer the same question again with corrected points. Leave out what the facts cannot support.` }]);
    calls.push(second);
    if (signal?.aborted) return { ok: false, error: 'CANCELLED', calls };
    if (second.ok) {
      const retried = judge(second);
      if (retried.accepted.length || retried.sections.length) checked = retried;
    }
  }
  if (signal?.aborted) return { ok: false, error: 'CANCELLED', calls };

  // Lists the question calls for are attached whether or not the model asked for them.
  const sectionNames = [...new Set([...requiredSections(question), ...listsFor(question, checked.sections)])]
    .filter((name, _i, all) => name === 'ALL_HYPOTHESES' || !name.endsWith('HYPOTHESES') || !all.includes('ALL_HYPOTHESES')).slice(0, 2);
  const sections = sectionNames.map(name => buildSection(name, inv, context)).filter(Boolean);
  // The destinations list already states every transmission, so the short form is not repeated above it.
  const lead = leadSections(question).filter(name => name !== 'KEY_FINDINGS' || !sectionNames.includes('DESTINATIONS')).map(name => buildSection(name, inv, context));
  if (!checked.accepted.length && !sections.length) {
    return { ok: false, error: 'NO_VERIFIABLE_CLAIM', lead: lead.length ? render([], [], lead) : '', rejected: [...firstRejected, ...checked.rejected], calls,
      // The records this question is about, so that a discarded reply still leaves something to read.
      records: relevant.slice(0, 3).map(id => ({ id, text: context.facts.get(id).texts.join(' ') })) };
  }

  const sectionIds = [...lead, ...sections].flatMap(s => s.lines.flatMap(l => l.ids));
  const known = id => sentIds.has(id) || context.facts.has(id) || Boolean(inv.ledger.get(id)) || Boolean(inv.board.byId(id));
  const ids = [...new Set([...checked.accepted.flatMap(c => [...c.evidence_ids, ...idsIn(c.statement)]), ...sectionIds])].filter(known);
  let content = checked.accepted.length ? render(checked.accepted, sections, lead) : `The model's own wording could not be verified, so only Trust Layer's records are shown.\n${render([], sections, lead)}`;
  const left = checked.rejected.length;
  if (left) content += `\n\n> ${left} statement(s) from the model failed the evidence checks and were left out.`;
  if (omitted) content += `\n\n> ${omitted} lower-priority fact(s) did not fit and were not given to the model.`;
  timing.promptS = Math.round(calls.reduce((n, c) => n + (c.usage?.promptS || 0), 0) * 10) / 10;
  timing.generationS = Math.round(calls.reduce((n, c) => n + (c.usage?.outputS || 0), 0) * 10) / 10;
  timing.validationMs = validationMs;
  timing.totalMs = Date.now() - started;
  return { ok: true, content, claims: checked.accepted, sections: [...lead, ...sections].map(s => s.title), sectionNames, citedIds: ids, rejected: checked.rejected, firstRejected,
    attempts: calls.length, model: first.model, context, calls, timing };
}
