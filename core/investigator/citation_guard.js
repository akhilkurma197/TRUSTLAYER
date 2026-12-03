/**
 * Trust Layer — Evidence-reference checks for model-written text.
 *
 * A reference is accepted only if its id was SUPPLIED to the model for this request. The
 * relatedness check is lexical: it rejects a citation that shares no subject word with the
 * sentence it is attached to. It cannot tell whether the cited record actually proves the
 * sentence, so model text remains unverified interpretation even when every check passes.
 */

// The two forms Trust Layer itself writes into redacted URLs. Nothing else is exempt from citation checks.
const PLACEHOLDER = /^path-redacted(?:-[0-9a-f]{16})?$/;
export const isRedactionPlaceholder = id => PLACEHOLDER.test(id);

const BRACKETED = /\[([A-Za-z]{1,8}[-:][A-Za-z0-9:._/-]{1,80}|UNKNOWNS)\]/g;
const BARE = /\b(?:H-\d{3,}|IV-\d{3,}|STEP-\d+|HIST-\d+)\b/g;

// Words too common in this product's own output to show that a record is about the same thing.
const GENERIC = new Set(('the a an is are was were be been being of to in on for and or not but with without this that these those it its as at by from into than then there their ' +
  'has have had does did can could would should will may might also only any all some one two more most other such so if no yes we you they i he she his her our your ' +
  'site website page pages application evidence observed observation observations recorded record records investigation investigated trust layer information found shows showed ' +
  'appears result results status supported contradicted untested inconclusive hypothesis hypotheses experiment experiments model claim claims finding findings was see seen').split(' '));

const stem = word => word.slice(0, 5);

export function subjectTerms(text) {
  const clean = String(text || '').replace(BRACKETED, ' ').replace(BARE, ' ').toLowerCase();
  return new Set(clean.split(/[^a-z0-9]+/).filter(w => w.length > 2 && !GENERIC.has(w)).map(stem));
}

export function referencesIn(text) {
  const value = String(text || '');
  return [...new Set([...[...value.matchAll(BRACKETED)].map(m => m[1]).filter(id => !isRedactionPlaceholder(id)), ...(value.match(BARE) || [])])];
}

const sentencesOf = text => String(text || '').split(/\n+|(?<=[.!?])\s+(?=[A-Z*_\[(-])/).map(s => s.trim())
  .filter(s => s && !/^#{1,6}\s/.test(s) && !/^\|?\s*:?-{3,}/.test(s));

/** A citation is unrelated when the claim names enough subject words and the record shares none of them. */
const unrelatedTo = (terms, recordText) => terms.size >= 3 && ![...subjectTerms(recordText)].some(t => terms.has(t));

/**
 * Provenance: a statement that a hypothesis is supported or contradicted by evidence is checked against what the
 * APPLICATION recorded for that hypothesis, never against a relationship the model asserts. Only this fixed
 * sentence form is read as such a statement; anything else is judged by the direct rules above.
 */
const EVIDENCE_REF = String.raw`(?:evidence\s+)?\[?IV-\d{3,}\]?`;
const LINK = new RegExp(String.raw`^(?:hypothesis\s+)?\[?(H-\d{3,})\]?\s+(?:is|was)\s+(partially\s+supported|supported|contradicted)\s+by\s+(${EVIDENCE_REF}(?:\s*(?:,\s*and|,|\band\b)\s*${EVIDENCE_REF})*)(?:\s*,?\s*(?:showing|which shows|which showed)\s+(?:that\s+)?(.+?))?\s*[.!]?$`, 'i');
const ROLE = { supported: ['SUPPORTED', 'supporting'], 'partially supported': ['PARTIALLY_SUPPORTED', 'supporting'], contradicted: ['CONTRADICTED', 'contradicting'] };
const NEGATION = /\b(?:not|no|never|none|nothing|without|cannot)\b|n't\b/i;

/** The application's own record of which evidence bears on which hypothesis, and in which direction. */
export function provenanceFrom(hypotheses) {
  const role = notes => {
    const byRef = new Map();
    for (const n of notes || []) if (n.evidenceRef) byRef.set(n.evidenceRef, `${byRef.get(n.evidenceRef) || ''} ${n.note || ''}`);
    return byRef;
  };
  return new Map((hypotheses || []).map(h => [h.id, { status: h.status, supporting: role(h.supporting), contradicting: role(h.contradicting),
    basis: (h.history || []).map(x => x.basis || '').join(' ') }]));
}

export function readLink(sentence) {
  const m = LINK.exec(String(sentence).replace(/\*/g, '').replace(/^\s*(?:[-+]|\d+\.)\s+/, '').trim());
  if (!m) return null;
  return { hypothesis: m[1].toUpperCase(), relation: m[2].toLowerCase().replace(/\s+/g, ' '), evidence: (m[3].match(/IV-\d{3,}/gi) || []).map(x => x.toUpperCase()), detail: m[4] || null };
}

/** The cited records that are NOT recorded for this hypothesis in the stated direction (all of them if the relation is wrong). */
function unrecorded(link, provenance, supplied) {
  const record = supplied.has(link.hypothesis) ? provenance.get(link.hypothesis) : null;
  const [status, role] = ROLE[link.relation];
  if (!record || record.status !== status) return link.evidence;
  return link.evidence.filter(id => !record[role].has(id));
}

/**
 * Text after "showing" is a claim of its own. A recorded link may carry it only if every subject word comes from
 * the application's record of that link or the cited records, and it adds no negation the record does not contain.
 */
function detailRecorded(link, provenance, supplied) {
  if (!link.detail) return true;
  const record = provenance.get(link.hypothesis);
  const role = ROLE[link.relation][1];
  const notes = link.evidence.map(id => record[role].get(id)).join(' ');
  const cited = link.evidence.map(id => supplied.get(id)).join(' ');
  const negated = NEGATION.test(link.detail);
  if (negated && !NEGATION.test(notes)) return false;
  // Words the record only denies ("not an observed submission") cannot be used to assert them.
  const recorded = `${notes} . ${record.basis} . ${cited}`;
  const vocabulary = subjectTerms(negated ? recorded : recorded.replace(/\b(?:not|never|no|without|cannot)\b[^,.;()]*/gi, ' '));
  return [...subjectTerms(link.detail)].every(term => vocabulary.has(term));
}

/**
 * @param {string} text model-written text
 * @param {Map<string,string>} supplied id -> record text, for exactly what the model was given
 * @param {string[]} declared ids the model listed separately from the text
 * @param {Map|null} provenance from provenanceFrom(), for the hypotheses of the current investigation
 */
export function checkGrounding(text, supplied, declared = [], provenance = null) {
  const inline = referencesIn(text);
  const all = [...new Set([...declared, ...inline])];
  const unknown = all.filter(id => !supplied.has(id));
  const unrelated = new Set();
  const uncited = [];
  const unlinked = new Set();
  for (const sentence of sentencesOf(text)) {
    const ids = referencesIn(sentence).filter(id => supplied.has(id));
    const terms = subjectTerms(sentence);
    // Even a very short claim ("they are criminals") counts as unsupported when it cites nothing.
    if (!ids.length) { if (terms.size >= 1) uncited.push(sentence); continue; }
    const link = provenance && readLink(sentence);
    if (link) {
      const wrong = unrecorded(link, provenance, supplied);
      // A link the application did not record is refused even if the words happen to match.
      if (wrong.length) { for (const id of wrong.filter(x => supplied.has(x))) { unlinked.add(id); unrelated.add(id); } continue; }
      // A recorded link, with nothing added beyond the record, needs no shared words.
      if (detailRecorded(link, provenance, supplied) && ids.every(id => id === link.hypothesis || link.evidence.includes(id))) continue;
    }
    for (const id of ids) if (unrelatedTo(terms, supplied.get(id))) unrelated.add(id);
  }
  const whole = subjectTerms(text);
  for (const id of declared) if (supplied.has(id) && !inline.includes(id) && unrelatedTo(whole, supplied.get(id))) unrelated.add(id);
  return { unknown, unrelated: [...unrelated], unlinked: [...unlinked], uncited, valid: all.filter(id => supplied.has(id) && !unrelated.has(id)) };
}

/**
 * Acceptance rule for structured model output: at least one declared reference, and none unknown or unrelated.
 * @returns {{ ok: boolean, reason: string|null, qualification: string, uncited: string[] }}
 */
export function judgeStructured(text, declared, supplied, provenance = null) {
  const g = checkGrounding(text, supplied, declared, provenance);
  const reason = !declared.length ? 'no evidence reference was given'
    : g.unknown.length ? `unknown reference(s): ${g.unknown.slice(0, 5).join(', ')}`
      : g.unlinked.length ? `reference(s) not recorded as evidence for that hypothesis: ${g.unlinked.slice(0, 5).join(', ')}`
      : g.unrelated.length ? `reference(s) unrelated to the text: ${g.unrelated.slice(0, 5).join(', ')}` : null;
  const qualification = `Model-written interpretation, not a verified finding.${g.uncited.length ? ` ${g.uncited.length} statement(s) cite no evidence.` : ''}`;
  return { ok: !reason, reason, qualification, uncited: g.uncited };
}
