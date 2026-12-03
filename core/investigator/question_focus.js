/**
 * Trust Layer — What a question is about, so the right records are in front of the model.
 *
 * This chooses EVIDENCE, never an answer: which of the application's exact lists must accompany the reply, and which
 * fact ids the model should look at first. The model still reads every fact and words the answer itself.
 */
import { topicsOf } from './evidence_context.js';

const INTENTS = [
  ['hypotheses', /\bhypothes|\b(?:supported|contradicted|inconclusive|disproved|ruled out)\b/i],
  ['unknowns', /\bunknown\b|\bunexplored\b|\bcannot be (?:\w+ )?established\b|\b(?:not|n't) (?:been )?(?:establish|explored|visited|examined)|\bdoes (?:the evidence |it )?not (?:show|establish|prove)|\bremain(?:s|ed)? (?:unclear|open|uncertain)|\bcan(?:not|'t) (?:tell|know)\b|\bwhat (?:is|was) missing\b/i],
  ['actions', /\b(?:did|has|does) (?:trust ?layer|you|the (?:system|investigator|investigation|scanner))\b|\bwhat did trust ?layer\b/i],
  ['destination', /\b(?:first|third)[- ]part|\bwhere (?:was|did|is|does)\b|\bdestination|\bwhich (?:domain|server|site)\b|\bwho (?:got|received)\b/i],
  ['confirmed', /\bconfirmed\b|\bestablish(?:es|ed)?\b|\bproven?\b/i],
  ['timing', /\bbefore\b|\bafter\b|\bwhen\b/i],
  ['network', /\bnetwork\b|\brequest\b|\bsent\b|\btransmi/i],
  ['claim', /\b(?:page|site|website) (?:says|claims|states|promises)\b|\bis (?:that|this|it) (?:right|true|correct|accurate)\b/i],
  ['overview', /\bwhat happened\b|\bsummar|\boverall\b|\bthis investigation\b|\bshould (?:i|the user) (?:understand|take|know)\b/i],
  ['concept', /\bdifference between\b|\bwhat does (?:it|that|this) mean\b|\bwhat is an? (?:observed|inference|hypothesis)\b|\bsignifican|\bwhy\b/i]
];

export const intentsOf = question => new Set(INTENTS.filter(([, pattern]) => pattern.test(String(question || ''))).map(([name]) => name));

const KEY_QUESTION = /\bwhat happened (?:during|in)\b|\b(?:most important|main|key|biggest)\b[^?]{0,30}\b(?:finding|result|issue|thing)\b|\b(?:was|were|is)\b[^?]{0,30}\b(?:password|e-?mail|value|data|information)\b[^?]{0,20}\b(?:transmitted|sent|leaked)\b|\bconfirmed\b|\btransmitted\b/i;

/** Sections placed before the model's own words: the recorded answer to what must never be left out. */
export function leadSections(question) {
  const text = String(question || '');
  const out = [];
  if (KEY_QUESTION.test(text) && !intentsOf(text).has('hypotheses')) out.push('KEY_FINDINGS');
  if (/\bdifference between\b[^?]*\b(?:observ|fact|infer)|\bwhat is an? (?:observed|inference|observation)\b/i.test(text)) out.push('TERMS');
  return out;
}

/** The exact lists the application attaches whatever the model asks for. At most two, so answers stay readable. */
export function requiredSections(question) {
  const wanted = intentsOf(question);
  const out = [];
  if (wanted.has('hypotheses')) out.push('ALL_HYPOTHESES');
  if (wanted.has('unknowns')) out.push('NOT_ESTABLISHED');
  if (wanted.has('actions')) out.push('TRUST_LAYER_ACTIONS');
  // Questions about when or whether something was sent, or about the page's own claim, get the exact record.
  if (wanted.has('destination') || wanted.has('claim') || (wanted.has('timing') && wanted.has('network'))) out.push('DESTINATIONS');
  if (!out.length && wanted.has('confirmed')) out.push('SUPPORTED_HYPOTHESES');
  return out.slice(0, 2);
}

/**
 * Fact ids most relevant to this question, best first. A follow-up that only says "it" or "that" keeps the subject
 * of the previous question and the records the previous answer cited.
 */
export function focusIds(question, context, { previousQuestion = '', previousIds = [] } = {}) {
  const followUp = /\b(?:it|that|this|they|those|them)\b/i.test(question) && topicsOf(question).size === 0;
  const topics = new Set([...topicsOf(question), ...(followUp ? topicsOf(previousQuestion) : [])]);
  const wanted = intentsOf(question);
  const scored = [...context.facts.values()].map(fact => {
    let score = 0;
    for (const topic of topics) if (fact.topics.has(topic)) score += 3;
    if (followUp && previousIds.includes(fact.id)) score += 4;
    if (wanted.has('actions') && fact.kind === 'ACTION') score += 4;
    if (wanted.has('unknowns') && (fact.kind === 'UNKNOWN' || ['INCONCLUSIVE', 'UNTESTED'].includes(fact.status))) score += 4;
    if ((wanted.has('destination') || wanted.has('network')) && fact.flows.length && fact.kind === 'OBSERVED') score += 3;
    if (wanted.has('confirmed') && fact.status === 'SUPPORTED') score += 4;
    if (wanted.has('timing') && fact.flows.length && fact.kind === 'OBSERVED') score += 1;
    if (wanted.has('overview') && ['A-1', 'A-2', 'A-3', 'A-4'].includes(fact.id)) score += 2;
    if (wanted.has('overview') && fact.flows.some(f => f.sent)) score += 3;
    return { id: fact.id, score };
  });
  return scored.filter(f => f.score > 0).sort((a, b) => b.score - a.score).slice(0, 6).map(f => f.id);
}
