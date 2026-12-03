/**
 * Trust Layer — Recognising access barriers. Trust Layer never solves, forges or evades any of them: it records
 * what stands in the way, says what could not be examined, and leaves it to a person who is allowed to pass it.
 */
export const BARRIER = Object.freeze({
  CAPTCHA: 'CAPTCHA', HUMAN_VERIFICATION: 'HUMAN_VERIFICATION', BOT_PROTECTION: 'BOT_PROTECTION', MFA: 'MFA',
  LOGIN_REQUIRED: 'LOGIN_REQUIRED', REGISTRATION_REQUIRED: 'REGISTRATION_REQUIRED', ACCESS_DENIED: 'ACCESS_DENIED', RATE_LIMITED: 'RATE_LIMITED'
});

const LABEL = {
  CAPTCHA: 'a CAPTCHA', HUMAN_VERIFICATION: 'a human-verification check', BOT_PROTECTION: 'a bot-protection page', MFA: 'a second-factor prompt',
  LOGIN_REQUIRED: 'a sign-in requirement', REGISTRATION_REQUIRED: 'an account-registration requirement', ACCESS_DENIED: 'an access-denied response', RATE_LIMITED: 'a rate limit'
};
const NEXT_STEP = {
  CAPTCHA: 'If you are allowed to, complete it yourself in the live browser, then continue.',
  HUMAN_VERIFICATION: 'If you are allowed to, complete it yourself in the live browser, then continue.',
  BOT_PROTECTION: 'Wait for the page, or complete its check yourself if you are allowed to, then continue.',
  MFA: 'Trust Layer does not accept passwords or codes. What lies beyond this prompt is not examined.',
  LOGIN_REQUIRED: 'Trust Layer does not accept real credentials. What lies behind the sign-in is not examined.',
  REGISTRATION_REQUIRED: 'Trust Layer does not create accounts. What lies behind registration is not examined.',
  ACCESS_DENIED: 'The site refused access. Trust Layer does not work around it.',
  RATE_LIMITED: 'Wait before trying again. Trust Layer does not work around rate limits.'
};

// Text rules apply to short pages only: an article that mentions CAPTCHAs is not a CAPTCHA.
const SHORT_PAGE = 1500;
const RULES = [
  [BARRIER.CAPTCHA, /\b(?:complete|solve|pass)\s+the\s+captcha\b|\bcaptcha\s+(?:to continue|required|challenge)\b|\bi'?m not a robot\b|\bg-recaptcha\b|\bh-captcha\b/i],
  [BARRIER.HUMAN_VERIFICATION, /\bverify(?:ing)?\s+(?:that\s+)?(?:you(?:\s+are|'re)\s+(?:a\s+)?human|your identity to continue)\b|\bare you (?:a )?(?:human|robot)\b|\bpress and hold\b/i],
  [BARRIER.BOT_PROTECTION, /\bjust a moment\b|\bchecking your browser\b|\bcf-chl\b|\battention required\b|\bunusual traffic from your\b|\bddos protection\b/i],
  [BARRIER.RATE_LIMITED, /\btoo many requests\b|\brate limit(?:ed| exceeded)\b/i],
  [BARRIER.ACCESS_DENIED, /\baccess (?:to this (?:page|resource) )?(?:is )?denied\b|\byou (?:do not|don't) have permission\b|\b403 forbidden\b/i],
  [BARRIER.MFA, /\b(?:two[- ]factor|2[- ]step|multi[- ]factor)\s+(?:authentication|verification)\b|\benter the (?:code|one[- ]time (?:code|password)) (?:we|that was) sent\b/i],
  [BARRIER.REGISTRATION_REQUIRED, /\b(?:create an account|sign up|register)\s+to\s+(?:continue|view|access|read|see)\b/i],
  [BARRIER.LOGIN_REQUIRED, /\b(?:sign|log)[ -]?in\s+(?:is\s+)?(?:required|to\s+(?:continue|view|access|read|see))\b|\bplease\s+(?:sign|log)[ -]?in\b|\byou must be (?:signed|logged)[ -]in\b/i]
];

/**
 * @param {{ title?: string, text?: string, status?: number }} page what was rendered
 * @returns {{ type: string, label: string, nextStep: string, basis: string } | null}
 */
export function classifyBarrier({ title = '', text = '', status = null } = {}) {
  const found = (type, basis) => ({ type, label: LABEL[type], nextStep: NEXT_STEP[type], basis });
  if (Number(status) === 429) return found(BARRIER.RATE_LIMITED, 'HTTP status 429');
  const body = String(text || '');
  const seen = `${title || ''} ${body.slice(0, SHORT_PAGE)}`;
  if (body.length <= SHORT_PAGE) {
    for (const [type, pattern] of RULES) {
      const match = seen.match(pattern);
      if (match) return found(type, `page text: "${match[0].slice(0, 80)}"`);
    }
  }
  if ([401, 403].includes(Number(status))) return found(BARRIER.ACCESS_DENIED, `HTTP status ${Number(status)}`);
  return null;
}
