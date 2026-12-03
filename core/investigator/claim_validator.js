/**
 * Trust Layer — Checks on model-written claims before anything is shown.
 *
 * Every claim is compared with the facts the application wrote (evidence_context.js). These are fixed English
 * rules for known ways a model gets investigation evidence wrong: invented or unrelated citations, wrong party,
 * wrong hypothesis status, actions that were never performed, and accusations or verdicts the evidence cannot
 * carry. A claim that passes is not proven correct; wording these rules do not anticipate can still slip by.
 */
import { registrableDomain, topicsOf } from './evidence_context.js';
import { subjectTerms } from './citation_guard.js';

export const CLAIM_TYPES = Object.freeze(['OBSERVED', 'DERIVED', 'INTERPRETATION', 'UNKNOWN']);
const ID = /\b(?:IV-\d{3,}|H-\d{3,}|A-\d|P-1|URL-1|HTTP-1)\b/g;
const NEGATION = /\b(?:not|no|never|nothing|none|neither|nor|without|cannot|unknown|unclear|undetermined|undecided|inconclusive|unresolved|unable|unobserved|unestablished|unverified)\b|n't\b/i;
const HEDGE = /\b(?:may|might|could|can|possibl[ey]|would|typically|often|sometimes|commonly|usually|perhaps|likely|reasons?)\b/i;
const FIELD_TOPICS = ['password', 'email', 'search', 'consent', 'mobile', 'referrer', 'returning', 'language', 'redirect'];
const THIRD = /\b(?:third[- ]part(?:y|ies)|(?:another|different|external|separate|outside|unrelated|other) (?:\w+ )?(?:site|domain|server|website|part(?:y|ies)|company|host)s?|elsewhere)\b/i;
const FIRST = /\b(?:first[- ]party|(?:its|the (?:site|website|page)'?s?) own (?:site|server|domain|website|host)?|own (?:site|server|domain|website|host)|same (?:site|domain|server|website|host))\b/i;
const SENT = /\b(?:sent|sends|sending|transmit\w*|appeared|went|included|goes|leaks?|leaked|exfiltrat\w+|put into)\b/i;
const OUTCOME = /\b(?:received|receives|delivered|stored|stores|saved|saves|logged|retained|shared|shares|sold|sells|forwarded|forwards|stole\w*|steals?|stealing|harvest\w*|captured|captures|collect(?:ed|s)|compromis\w+|intercept\w+|exfiltrat\w+)\b/i;
const VERDICT = /\b(?:safe|unsafe|secure|insecure|malicious\w*|malware|phishing|scam\w*|fraud\w*|legitimate|illegitimate|trustworthy|genuine|dangerous|suspicious|harmless|benign|theft|thief|attack\w*|hacked|red flag|vulnerab\w+|misconfig\w+)\b/i;
const GENERIC_LEGITIMATE = /\b(?:legitimate (?:web)?(?:sites?|reasons?|purposes?|explanations?|services?|uses?|behaviou?rs?|features?|validation|applications?)|(?:a|an|some|many) legitimate \w+)\b/gi;
const ACTOR_ACTION = /\b(?:trust ?layer|the investigat(?:or|ion)|the (?:system|scanner|tool)|you|the user|we|i)\b[^.;]{0,40}?\b(?:submitted|clicked|pressed|logged ?in|signed ?in|activated|entered real)\b/i;
const PASSIVE_ACTION = /\b(?:form|sign[- ]?in|log[- ]?in|button|password)\b[^.;]{0,25}?\b(?:was|were|got|been) (?:submitted|clicked|pressed)\b|\bafter (?:the )?(?:form |login |sign[- ]?in )?(?:submission|submitting|clicking|logging in|signing in)\b/i;
const STATUS_WORDS = {
  CONTRADICTED: /\b(?:contradicted|disproved|disproven|refuted|ruled out|not borne out|rejected hypothesis)\b/i,
  SUPPORTED: /\b(?<!not )(?<!partially )(?:supported|confirmed|proven)\b/i,
  INCONCLUSIVE: /\b(?:inconclusive|unresolved|undecided|untested|undetermined|not decided)\b/i
};

const clausesOf = text => String(text).split(/[;.!?](?:\s+|$)|:\s+|,\s*(?=(?:but|and|so|which|although|though|while|however|whereas)\b)|\b(?:but|however|although|whereas)\b/i).filter(c => c.trim());
/** Clauses that assert the pattern, as opposed to denying it. */
const affirms = (text, pattern) => clausesOf(text).filter(c => pattern.test(c) && !NEGATION.test(c));

/** "H-001 through H-004" names every id in between, so each one's status is checked. */
const expandRanges = text => String(text).replace(/\bH-(\d{3})\s*(?:through|to|-|–)\s*H-(\d{3})\b/gi, (whole, a, b) =>
  (+b > +a && +b - +a < 60 ? Array.from({ length: +b - +a + 1 }, (_, i) => `H-${String(+a + i).padStart(3, '0')}`).join(', ') : whole));

export const idsIn = text => [...new Set(String(text || '').match(ID) || [])];

function hostProblems(text, context) {
  const named = String(text).toLowerCase().match(/\b(?:[a-z0-9-]+\.)+(?:com|net|org|in|io|test|invalid|example|co|info|xyz|app|dev|ai)\b/g) || [];
  const problems = [];
  for (const host of named) {
    if (!context.hosts.has(host) && ![...context.hosts].some(h => registrableDomain(h) === host)) { problems.push(`the domain ${host} does not appear in the evidence`); continue; }
    const first = registrableDomain(host) === context.registrableDomain;
    for (const clause of String(text).split(/[.;!?](?:s+|$)|(?:but|however|whereas)/i).filter(c => c.toLowerCase().includes(host) && !NEGATION.test(c))) {
      if (first && THIRD.test(clause)) problems.push(`${host} is first-party, not third-party`);
      if (!first && FIRST.test(clause)) problems.push(`${host} is third-party, not first-party`);
    }
  }
  return problems;
}

/** @returns {string[]} reasons the claim must not be shown; empty when it passes every rule. */
export function checkClaim(claim, context, sentIds) {
  // A quoted claim that is being refuted is not itself an assertion, so it is set aside before the checks.
  const statement = String(claim?.statement || '').trim()
    // The wording of a hypothesis under test is not an assertion either.
    .replace(/(^|[.!?]\s+)(?:it|the hypothesis|this hypothesis) (?:stated|claimed|proposed|said|was) that [^.]*(?:\.|$)/gi, '$1').trim()
    .replace(/\bclaim(?:s|ed)? that [^:;.]{0,80}?\b(?:is|was) (?:incorrect|false|not (?:true|right|correct|accurate))\b/gi, 'claim is wrong');
  const type = claim?.type;
  const problems = [];
  if (!statement) return ['the statement is empty'];
  const ids = [...new Set([...(claim.evidence_ids || []).map(String), ...idsIn(statement)])];
  if (!CLAIM_TYPES.includes(type)) return ['the claim type is not allowed'];
  const unknownIds = ids.filter(id => !sentIds.has(id));
  if (unknownIds.length) problems.push(`evidence id(s) that were not supplied: ${unknownIds.slice(0, 5).join(', ')}`);
  const cited = ids.filter(id => sentIds.has(id)).map(id => context.facts.get(id));
  const factual = type === 'OBSERVED' || type === 'DERIVED';
  if (factual && !cited.length) problems.push('a factual claim needs at least one supplied evidence id');
  if (type === 'INTERPRETATION' && !HEDGE.test(statement)) problems.push('an interpretation must be worded as a possibility (may, might, could)');
  if (type === 'UNKNOWN' && !NEGATION.test(statement)) problems.push('an UNKNOWN claim must say what was not established');
  if (/\d\s*%|\bpercent\b|\bconfidence (?:score|level)\b/i.test(statement)) problems.push('percentages and confidence scores are not allowed');
  problems.push(...hostProblems(statement, context));

  // A heading or a row of ids is not an answer.
  if (/:$/.test(statement) || statement.replace(/\[[^\]]*\]/g, ' ').split(/\s+/).filter(w => /[a-z0-9]/i.test(w)).length < 3) problems.push('the point is not a sentence that says something');
  // Denials are claims too. Trust Layer's own search submission and a recorded transmission cannot be denied wholesale.
  const everything = [...context.facts.values()];
  if (everything.some(f => f.kind === 'ACTION' && f.texts.some(t => /DID submit/.test(t))) &&
    /\b(?:did(?: not|n't)|never) submit(?:ted)? (?:a|any) (?:forms?\b(?! (?:requesting|asking|with))|thing\b)|\b(?:did(?: not|n't)|never) submit(?:ted)? anything\b|\bsubmitted (?:no forms?|nothing)\b|\bno forms? (?:was|were) (?:ever )?submitted\b/i.test(statement)) {
    problems.push('Trust Layer did submit a synthetic search query; say which form was not submitted');
  }
  if (everything.some(f => f.flows.some(x => x.sent)) && clausesOf(statement).some(c => !THIRD.test(c) && !/\b(?:server|receiv\w*|after|submi\w*|other|else|e-?mail|whether)\b/i.test(c) &&
    /\b(?:no (?:data|information|values?|details)|nothing)\b[^.]{0,30}\b(?:sent|transmitted|left)\b|\b(?:data|information|anything)\b[^.]{0,20}\b(?:was|were)(?: not|n't| never) (?:ever )?(?:sent|transmitted)\b/i.test(c))) {
    problems.push('the evidence shows a typed value was put into an outgoing request');
  }
  if (/\b(?:no (?:data|information|password|values?)|nothing)\b[^.]{0,30}\bstored\b|\b(?:was|were)(?: not|n't| never) (?:ever )?(?:\w+ or )?stored\b/i.test(statement) && !/\b(?:establish\w*|know\w*|evidence|whether|shows?|observed)\b/i.test(statement)) {
    problems.push('storage is not established either way; say that it is not established');
  }

  // Typed values are sent by the page's own script, never by Trust Layer; a blocked request did not reach a server.
  if (affirms(statement, /\btrust ?layer(?:'s [a-z ]{0,20}?)? (?:also |then |automatically )?(?:sent|sends|transmitted)\b|\btrust ?layer\b(?:(?!\b(?:observ|block|saw|record|found|detect|that)\w*)[^.;]){0,80}?\band (?:then )?(?:sent|transmitted)\b/i).length) problems.push('Trust Layer sent nothing; the page\'s own script made the request');
  // A value never seen leaving may not be described as sent or as having a destination (configuration is not sending).
  if (everything.some(f => f.flows.some(x => x.field === 'email')) && !everything.some(f => f.flows.some(x => x.field === 'email' && x.sent)) &&
    affirms(statement, /\b(?:send|sends|sending|sent|transmit\w*|destination of)\b[^.;:]{0,50}\be-?mail\b(?! (?:link|client|field is configured))/i).some(c => !/\bconfigured\b|\bhypothes|\bwhether\b|\bif\b/i.test(c))) {
    problems.push('no evidence shows the email value being sent');
  }
  // A recorded transmission cannot be denied, whichever words the denial uses.
  const recorded = everything.flatMap(f => f.flows).filter(f => f.sent);
  for (const clause of clausesOf(statement)) {
    const named = ['password', 'email'].filter(field => topicsOf(clause).has(field));
    const about = named.length ? recorded.filter(f => named.includes(f.field)) : recorded;
    if (!about.length || /\b(?:other|else|third|another|server|receiv\w*)\b/i.test(clause)) continue;
    if (/\b(?:not|never)\b[^.;]{0,40}\b(?:observed|seen|found|present|detected|included)\b[^.;]{0,20}\b(?:in|with)(?: any| an)?(?: outgoing)? requests?\b/i.test(clause) ||
      /\b(?:not|never)\b[^.;]{0,30}\b(?:sent|transmitted|left)\b[^.;]{0,40}\bbefore\b/i.test(clause)) {
      problems.push('the record shows the value was put into a request while it was typed, before any click or submission');
      break;
    }
  }
  // What Trust Layer itself did is recorded; it is not a matter of possibility.
  if (type === 'INTERPRETATION' && /\btrust ?layer\b/i.test(statement) && /\b(?:submit\w*|trigger\w*|click\w*|activat\w*|enter(?:ed|s)?)\b/i.test(statement)) problems.push('Trust Layer\'s own actions are recorded; state them from the facts');
  const sentFlows = everything.flatMap(f => f.flows).filter(f => f.sent);
  if (sentFlows.length && sentFlows.every(f => f.blocked) && affirms(statement, /\b(?:sent|transmitted|delivered|reached|went)\b[^.;]{0,60}?\bservers?\b|\bservers? (?:was|were) sent\b/i).some(c => !/\b(?:request|attempt\w*|tr(?:y|ied|ies)|block\w*|may|might|could|can)\b/i.test(c))) {
    problems.push('the request was blocked, so it did not reach a server; say the page put the value into a request that was blocked');
  }

  // Wording a real model produced that the records do not carry.
  if (/\b(?:requests?|transmissions?)\b[^.;]{0,30}\bfrom trust ?layer\b/i.test(statement)) problems.push("the page's own script made the request, not Trust Layer");
  // Only typed test values were followed: nothing is known about every request or every domain contacted.
  if (/\bonly (?:ever )?(?:sent|sends|transmitted)\b[^.;]{0,30}\b(?:information|data|values?|anything)\b|\b(?:website|site|page)\b[^.;]{0,20}\bonly (?:ever )?(?:sent|sends|transmitted)\b|\bno (?:other )?(?:third[- ]party|external|other|outside) (?:domains?|sites?|servers?|parties)\b[^.;]{0,20}\b(?:was |were )?contacted\b|\b(?:only )?contacted (?:only )?the (?:web)?(?:site|page)'?s own\b|\bno outgoing requests? (?:were |was )?(?:observed|seen|made|sent)\b[^.;]{0,30}\b(?:third|external|other)|\bno data (?:was|were) (?:transmitted|sent)\b/i.test(statement)) {
    problems.push('only where typed test values went was checked; this says more than was observed');
  }
  if (/\b(?:transmi\w+|sent|sending)\b[^.]{0,60}\bbecause\b[^.]{0,30}\bform\b[^.]{0,20}\bconfigured\b/i.test(statement)) problems.push("a form's configuration does not explain a request made by script while typing");
  if (/\bdid not (?:look at|examine|test|investigate|check)\b[^.]{0,20}\bwhat happens to (?:the )?(?:data|values?|information)\b[^.]{0,20}\b(?:entered|typed)\b/i.test(statement)) problems.push('typed test values were followed; that is what the typing tests did');
  if (/\bbecause no\b[^.]{0,60}\bwere observed\b/i.test(statement) && ids.some(id => context.facts.get(id)?.status === 'INCONCLUSIVE') ) problems.push('no reason is recorded for leaving this undecided');
  if (/\bremains? inconclusive because no\b/i.test(statement)) problems.push('no reason is recorded for leaving this undecided');
  if (/\b(?:the|a|an|to|of|and|with|was|were|is|are|for|that|by|from)\s*(?:\[[^\]]*\]\s*)*$/i.test(statement)) problems.push('the point breaks off mid-sentence');
  if (/\brejecting\b[^.]{0,40}\bsame (?:effect|result|outcome) as accepting\b/i.test(statement)) problems.push('ease of rejecting is not the same effect as accepting; the recorded outcomes differ');
  const everyFlow = [...context.facts.values()].flatMap(f => f.flows);
  if (/\bpassword['’]? and ['‘]?e-?mail\b[^.;]{0,30}\b(?:were|are|was)\b[^.;]{0,25}\b(?:sending|sent|transmitted)\b/i.test(statement) && !everyFlow.some(f => f.field === 'email' && f.sent)) problems.push('no evidence shows the email value being sent');
  // "H-003 was NOT contradicted" about a contradicted hypothesis is the reverse of the record.
  for (const [status, word] of [['CONTRADICTED', 'contradicted'], ['SUPPORTED', '(?:supported|confirmed)'], ['INCONCLUSIVE', 'inconclusive']]) {
    for (const [, id] of statement.matchAll(new RegExp(`\\b(H-\\d{3})\\b[^.;:]{0,60}?(?:\\bnot\\b|n't\\b) (?:been )?${word}\\b`, 'gi'))) {
      if (context.facts.get(id.toUpperCase())?.status === status) problems.push(`${id} is ${status}`);
    }
  }
  if (/^[a-z]+[\s,]/.test(statement) || /^(?:they also|also,)\b/i.test(statement)) problems.push('the point begins mid-sentence');
  const words = statement.toLowerCase().match(/[a-z0-9-]+(?:\.[a-z0-9-]+)*/g) || [];
  if (words.some(w => w.length >= 8 && w.includes('-') && [...context.hosts].some(h => h !== w && h.startsWith(w) && !h.startsWith(`${w}.`)))) problems.push('a domain name is cut off');
  // Cookie counts are recorded for each choice; a different number is an invention.
  const consent = [...context.facts.values()].flatMap(f => f.texts).join(' ').match(/Accept:[^.|]*?(\d+) cookies[\s\S]*?Reject:[^.|]*?(\d+) cookies/);
  if (consent) {
    const number = word => ({ no: 0, zero: 0, one: 1, a: 1, single: 1, two: 2, three: 3, four: 4, five: 5 }[word] ?? Number(word));
    for (const clause of clausesOf(statement).filter(c => /\breject/i.test(c) && !/\baccept/i.test(c))) {
      const said = clause.toLowerCase().match(/\b(no|zero|one|single|two|three|four|five|\d+)\s+(?:tracker\w* )?cookies?\b/);
      if (said && number(said[1]) !== Number(consent[2])) problems.push(`the record shows ${consent[2]} cookie(s) after rejecting`);
    }
  }

  // Reassurance is a safety verdict even though it is worded as a denial.
  if (/\bnothing\b[^.]{0,40}\b(?:worry|concerned?|alarm)|\bno (?:need|reason|cause) (?:to|for) (?:worry|concern|alarm)\b|\b(?:need|should) ?(?:not|n't) (?:worry|be (?:worried|concerned))\b|\byou(?:'re| are) safe\b/i.test(statement)) problems.push('a model may not reassure or give a safety verdict about this site');

  // Source attribution: what the page says is only the page's own text; Trust Layer's conclusions are not.
  const attributesToPage = /\b(?:the\s+)?(?:web)?(?:page|site|website)(?:'s)?\s+(?:itself\s+)?(?:claim|state|say|declare|report|assert|warn|promise)s?\b|\baccording to the (?:web)?(?:page|site)\b/i.test(statement);
  // Saying the page's claim is wrong, with a record that shows why, does not need the page text itself as a citation.
  const refutes = /\b(?:incorrect|not (?:right|true|correct|accurate)|contradicted|false|does not match)\b/i.test(statement) && ids.some(id => id !== 'P-1');
  if (attributesToPage && !ids.includes('P-1') && !refutes) problems.push('a statement attributed to the page must cite the page text (P-1)');
  if (attributesToPage && ids.includes('P-1') && /no concern|assessment|trust ?layer|supported by verified evidence/i.test(statement) && !/trust ?layer/i.test(statement)) problems.push('this attributes Trust Layer\'s assessment to the website');
  if (context.injectionWithheld && attributesToPage) problems.push('the page text was withheld, so nothing may be attributed to the page');
  if (factual && ids.length && ids.every(id => id === 'P-1') && !attributesToPage) problems.push('page text alone cannot support a fact; say that the page claims it');
  // "Not established" may not be said about something that was tested and settled.
  if (type === 'UNKNOWN') {
    const topics = topicsOf(statement);
    const settled = [...context.facts.values()].filter(f => ['SUPPORTED', 'CONTRADICTED'].includes(f.status));
    for (const topic of ['mobile', 'referrer', 'returning', 'language', 'consent']) if (topics.has(topic) && settled.some(f => f.topics.has(topic))) problems.push(`the ${topic} question was tested and settled; it is not unknown`);
  }
  // The request was blocked inside Trust Layer's browser: receipt is unknown, not disproved.
  if (/\b(?:server|site|website)\b[^.]{0,30}\b(?:did not|never)\s+(?:actually\s+)?receiv|\bnot (?:actually )?received by\b|\bno (?:password|data|value)[^.]{0,30}\b(?:was )?(?:actually )?received\b|\bservers? (?:has |had )?received (?:no|nothing)\b/i.test(statement)) problems.push('receipt is not established either way; say that it is not established');

  const topics = topicsOf(statement);
  const covered = new Set(cited.flatMap(f => [...f.topics]));
  const flows = cited.flatMap(f => f.flows);
  const allFlows = [...context.facts.values()].flatMap(f => f.flows);
  const fields = ['password', 'email'].filter(f => topics.has(f));

  // Relevance: the cited facts must be about what the claim talks about.
  if (factual && cited.length) {
    const missing = FIELD_TOPICS.filter(t => topics.has(t) && !covered.has(t));
    if (missing.length) problems.push(`the cited evidence is not about: ${missing.join(', ')}`);
    if (![...topics].length && !cited.some(f => /^(?:A-|H-|URL-|HTTP-)/.test(f.id))) {
      const terms = subjectTerms(statement), evidenceTerms = subjectTerms(cited.map(f => f.texts.join(' ')).join(' '));
      if (terms.size >= 2 && ![...terms].some(t => evidenceTerms.has(t))) problems.push('the cited evidence shares no subject with the claim');
    }
  }

  // Party and transmission, checked against what the application derived from the recorded destinations.
  const about = list => (fields.length ? list.filter(f => fields.includes(f.field)) : list);
  const general = type === 'INTERPRETATION' && /\b(?:websites?|sites|servers|applications|forms|services)\b/i.test(statement) && !/\b(?:this|the) (?:web)?site\b/i.test(statement);
  if (!general && !/\b(?:whether|if|distinguish\w*)\b/i.test(statement)) {
    if (affirms(statement, THIRD).some(c => SENT.test(c) || fields.length) && !about(factual ? flows : allFlows).some(f => f.sent && f.party === 'THIRD_PARTY')) problems.push('no evidence shows this going to a third-party domain');
    if (affirms(statement, FIRST).some(c => SENT.test(c)) && !about(factual ? flows : allFlows).some(f => f.sent && f.party === 'FIRST_PARTY')) problems.push('the cited evidence does not show a first-party transmission of this');
    for (const field of fields) {
      const known = allFlows.filter(f => f.field === field);
      const says = affirms(statement, SENT).filter(c => topicsOf(c).has(field) || fields.length === 1);
      if (says.length && !known.some(f => f.sent)) problems.push(`no evidence shows the ${field} value being sent`);
      const denies = clausesOf(statement).filter(c => SENT.test(c) && NEGATION.test(c) && topicsOf(c).has(field) && !THIRD.test(c) && !/\b(?:submit|server|receiv|deliver|stor|after|establish|real)\w*/i.test(c));
      if (denies.length && known.some(f => f.sent)) problems.push(`the evidence shows the ${field} value was put into a request`);
    }
    if (clausesOf(statement).some(c => THIRD.test(c) && NEGATION.test(c) && SENT.test(c)) && about(allFlows).some(f => f.sent && f.party === 'THIRD_PARTY')) problems.push('the evidence does show a third-party transmission');
  }

  // Outcomes the investigation can never establish, and actions it never performed.
  const conditional = /\b(?:whether|distinguish\w*|tell apart|would need|to know)\b/i.test(statement) || /^\s*if\b/i.test(statement);
  if (affirms(statement, OUTCOME).length && !conditional && !(general && HEDGE.test(statement))) problems.push('receipt, storage, sharing or theft of data is not established by any evidence');
  const searched = ids.some(id => context.facts.get(id)?.topics.has('search'));
  for (const clause of [...affirms(statement, ACTOR_ACTION), ...affirms(statement, PASSIVE_ACTION)]) {
    if (/\bbefore\b[^.]{0,30}\b(?:click|press|submi|log|sign)/i.test(clause)) continue;
    if (/\bsearch/i.test(clause) && searched) continue;
    problems.push('Trust Layer did not click or submit that; no such action was observed');
    break;
  }

  // No verdict or accusation about this site in model words. General statements about legitimate sites are allowed.
  // "not activated" or "not submitted" describes an action; it does not deny a judgement made later in the clause.
  const stripped = statement.replace(/\bharmless(?= (?:synthetic|test|fake|search|query|value|click))/gi, 'test').replace(GENERIC_LEGITIMATE, ' ').replace(/(?:\bnot|n't) (?:activat|submit|click|press|block)\w*/gi, ' acted');
  if (affirms(stripped, VERDICT).length && !conditional) problems.push('a model may not state or suggest a safety verdict or malicious intent about this site');

  // Hypothesis status must match the application's record.
  const hypothesisIds = ids.filter(id => /^H-/.test(id) && context.facts.has(id));
  const mentionsHypotheses = hypothesisIds.length || /\bhypothes[ie]s\b/i.test(statement);
  if (mentionsHypotheses) {
    // "Confirmed by IV-026" names the record that shows something; it does not give the hypothesis a status.
    const statements = expandRanges(statement).replace(/\b(?:confirmed|supported|shown|proven|established) by (?:record )?(?:IV|A)-\d+/gi, 'recorded');
    for (const segment of statements.split(/;|\.\s|,\s*(?=(?:and|while|whereas|but)\b)/)) {
      const said = Object.entries(STATUS_WORDS).filter(([, re]) => re.test(segment)).map(([status]) => status);
      if (said.length !== 1) continue;
      const named = idsIn(segment).filter(id => /^H-/.test(id));
      for (const id of named.length ? named : hypothesisIds) {
        const actual = context.facts.get(id)?.status;
        const group = actual === 'UNTESTED' ? 'INCONCLUSIVE' : actual;
        if (actual && group !== said[0]) problems.push(`${id} is ${actual}, not ${said[0]}`);
      }
      if (!named.length && !hypothesisIds.length) problems.push('name the hypothesis id when stating its status');
    }
  }
  // Repeating a hypothesis that the evidence rejected or left open, as if it were fact.
  for (const f of cited.filter(x => ['CONTRADICTED', 'INCONCLUSIVE', 'UNTESTED'].includes(x.status))) {
    if (NEGATION.test(statement) || HEDGE.test(statement) || Object.values(STATUS_WORDS).some(re => re.test(statement)) || /\bwhether\b|\bhypothes/i.test(statement)) continue;
    const wanted = subjectTerms(f.proposition), said = subjectTerms(statement);
    if (wanted.size && [...wanted].filter(t => said.has(t)).length / wanted.size >= 0.6) problems.push(`this repeats ${f.id}, which is ${f.status}, as if it were true`);
  }
  if (topics.has('consent') && affirms(statement.replace(/\bnot respected\b/gi, 'ignored'), /\bignored\b/i).length) problems.push('no evidence shows a consent choice being ignored');
  if (['mobile', 'referrer', 'returning', 'language'].some(t => topics.has(t)) && affirms(statement, /\b(?:differ(?:ent|ed|s)? content|shown different|see different|served different)\b/i).length &&
    cited.length && cited.every(f => !f.texts.join(' ').match(/difference(?!.*NO difference)/) || /NO difference|CONTRADICTED/.test(f.texts.join(' ')))) problems.push('the comparison observed no difference');
  return [...new Set(problems.filter(Boolean))];
}

/** @returns {{ accepted: object[], rejected: { claim: object, reasons: string[] }[] }} */
export function checkClaims(claims, context, sentIds) {
  const accepted = [], rejected = [];
  for (const given of claims || []) {
    // A statement of fact labelled as interpretation is held to the stricter rules for facts, not discarded.
    const mislabelled = given?.type === 'INTERPRETATION' && !HEDGE.test(String(given.statement)) && ((given.evidence_ids || []).length || idsIn(given.statement).length);
    const claim = mislabelled ? { ...given, type: 'DERIVED' } : given;
    const reasons = checkClaim(claim, context, sentIds);
    if (reasons.length) rejected.push({ claim, reasons });
    else accepted.push({ statement: String(claim.statement).trim(), type: claim.type, evidence_ids: [...new Set([...(claim.evidence_ids || []), ...idsIn(claim.statement)])] });
  }
  return { accepted, rejected };
}
