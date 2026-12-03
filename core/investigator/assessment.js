/**
 * Trust Layer — Which questions ask for a verdict.
 *
 * A question that asks Trust Layer to JUDGE this site (is it safe, is it phishing, can I trust it, how risky) is
 * answered only from the deterministic assessment of recorded evidence: no language model is asked. A question
 * that asks WHY or HOW something happened, what was observed, or what the evidence establishes is explanatory
 * and may be explained by a model, whose claims are checked and may not state a verdict. English only.
 */
const ADJECTIVE = '(?:safe|unsafe|secure|insecure|legit|legitimate|illegitimate|malicious|dangerous|phishing|scam|fraud|fraudulent|fake|genuine|trustworthy|suspicious|risky|harmful|harmless|reliable|real|ok|okay|compromised|hacked|benign|innocent)';
const SUBJECT = '(?:this|that|it|these|the (?:web)?site|the (?:web)?page|the domain|the link|the url|my (?:password|data|information|details)|\\S+\\.\\S+)';
const PATTERNS = [
  // "Is this website safe?", "Could it be harmless?", "is it a phishing page"
  new RegExp('\\b(?:is|are|was|were)\\s+' + SUBJECT + '(?:\\s+(?:web)?(?:site|page))?[^?.!,]{0,30}?\\b' + ADJECTIVE + '\\b', 'i'),
  new RegExp('\\b(?:could|might|would)\\s+' + SUBJECT + '(?:\\s+(?:web)?(?:site|page))?\\s+be\\b[^?.!,]{0,30}?\\b' + ADJECTIVE + '\\b', 'i'),
  new RegExp('^\\W*' + ADJECTIVE + '(?:\\s+or\\s+' + ADJECTIVE + ')?\\W*$', 'i'),
  /\b(?:can|should|could|may)\s+(?:i|we)\s+(?:safely\s+)?(?:trust|use|enter|log ?in|sign ?in|pay|give|click|type|visit|share|download|continue)\b/i,
  /\b(?:verdict|how (?:safe|risky|dangerous|trustworthy|secure)|risk (?:level|score|rating|assessment))\b/i,
  /\bwhat(?:'s| is| are)\s+(?:the |your )(?:overall |final )?(?:risks?|concerns?|threats?|assessment|conclusion|judge?ment)\b/i,
  /\b(?:are there|is there|do you have|have you found)\b[^?.!]{0,20}\b(?:any )?(?:concerns?|risks?|threats?|red flags|dangers?)\b/i,
  /\bdoes\s+(?:this|that|it|the (?:web)?(?:site|page))(?:\s+(?:web)?(?:site|page))?\s+(?:steal|harvest|phish|infect|scam|defraud)/i,
  new RegExp('\\b(?:do you think|would you say|tell me (?:if|whether))\\b[^?.!]{0,40}\\b' + ADJECTIVE + '\\b', 'i')
];

export function isAssessmentQuestion(text) {
  const question = String(text || '').replace(/trust ?layer/gi, 'the tool');
  return PATTERNS.some(pattern => pattern.test(question));
}

/** Topics where a model explanation is always followed by the authoritative assessment. */
export const SENSITIVE_TOPIC = /\b(?:safe\w*|secur\w*|legit\w*|phish\w*|scam\w*|fraud\w*|malicious|malware|danger\w*|harm\w*|risk\w*|trust(?!\s?layer)\w*|suspicious|threat\w*|theft|steal\w*|stolen|harvest\w*|compromis\w*)\b/i;

/** Words that read as a verdict when they appear in model-written text. */
export const VERDICT_WORDING = /\b(?:safe|unsafe|secure|insecure|malicious|phishing|scam|legitimate|fraudulent|harmless|dangerous|trustworthy|genuine|benign)\b/i;
