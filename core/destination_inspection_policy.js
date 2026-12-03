const SAFE_REASONS = Object.freeze({
  NOT_AUTONOMOUS: 'AUTONOMOUS_INSPECTION_REQUIRED',
  NOT_LINK: 'NOT_A_LINK',
  DISABLED: 'LINK_DISABLED',
  INVALID: 'INVALID_DESTINATION',
  UNSUPPORTED: 'UNSUPPORTED_SCHEME',
  CREDENTIALS: 'URL_CREDENTIALS_PRESENT',
  QUERY_OR_FRAGMENT: 'QUERY_OR_FRAGMENT_PRESENT',
  CROSS_ORIGIN: 'CROSS_ORIGIN_DESTINATION',
  DOWNLOAD: 'DOWNLOAD_LINK',
  SENSITIVE: 'SENSITIVE_OR_STATEFUL_SEMANTICS',
  AMBIGUOUS: 'AMBIGUOUS_DESTINATION_SEMANTICS',
  UNSAFE_ORIGIN: 'SOURCE_ORIGIN_UNAVAILABLE'
});

const DISALLOWED_SEMANTICS = /\b(?:log\s?in|sign\s?in|log\s?out|sign\s?out|logout|signin|auth(?:enticate|orization)?|password|credential|register|registration|account|profile|identity|verify|verification|kyc|payment|pay|purchase|checkout|order|billing|subscribe|unsubscribe|delete|remove|cancel|transfer|withdraw|deposit|upload|download|reset|recover|security|settings)\b/i;
const INFORMATIONAL_SEMANTICS = /\b(?:about|contact|help|support|faq|information|info|learn|service|services|details|read|documentation|docs|terms|privacy|policy|accessibility|company|mission|history)\b/i;
const DOWNLOAD_EXTENSION = /\.(?:pdf|zip|rar|7z|gz|tar|exe|msi|dmg|apk|docx?|xlsx?|pptx?|csv|png|jpe?g|gif|svg|mp[34]|mov|webm)(?:$|\/)/i;

function origin(value) {
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) ? url.origin : null;
  } catch { return null; }
}

/** Conservative allowlist: only clearly informational same-origin links are visited. */
export function assessDestinationEligibility({ element, rawDestinationUrl, sourceUrl, autonomous = false } = {}) {
  const exclude = reason => ({ eligible: false, status: 'EXCLUDED', reason });
  if (autonomous !== true) return exclude(SAFE_REASONS.NOT_AUTONOMOUS);
  if (!element || element.kind !== 'link' || typeof element.elementId !== 'string') return exclude(SAFE_REASONS.NOT_LINK);
  if (element.visible !== true || element.enabled !== true) return exclude(SAFE_REASONS.DISABLED);
  if (typeof rawDestinationUrl !== 'string' || rawDestinationUrl.length > 4096) return exclude(SAFE_REASONS.INVALID);
  let source;
  let destination;
  try {
    source = new URL(sourceUrl);
    destination = new URL(rawDestinationUrl, source);
  } catch { return exclude(SAFE_REASONS.INVALID); }
  if (!['http:', 'https:'].includes(destination.protocol)) return exclude(SAFE_REASONS.UNSUPPORTED);
  if (destination.username || destination.password) return exclude(SAFE_REASONS.CREDENTIALS);
  if (destination.search || destination.hash) return exclude(SAFE_REASONS.QUERY_OR_FRAGMENT);
  if (!['http:', 'https:'].includes(source.protocol) || source.origin !== destination.origin) return exclude(SAFE_REASONS.CROSS_ORIGIN);
  if (element.download === true || DOWNLOAD_EXTENSION.test(destination.pathname)) return exclude(SAFE_REASONS.DOWNLOAD);
  const semanticText = `${element.label || ''} ${element.context || ''} ${destination.pathname}`.slice(0, 1200);
  if (DISALLOWED_SEMANTICS.test(semanticText)) return exclude(SAFE_REASONS.SENSITIVE);
  if (!INFORMATIONAL_SEMANTICS.test(semanticText)) return exclude(SAFE_REASONS.AMBIGUOUS);
  return { eligible: true, status: 'ELIGIBLE', reason: null, destinationUrl: destination.href, destinationOrigin: destination.origin };
}

function boundedSetting(name, fallback, maximum) {
  const raw = Number(process.env[name]);
  return Number.isInteger(raw) && raw >= 0 ? Math.min(raw, maximum) : fallback;
}

export const DESTINATION_INSPECTION_LIMITS = Object.freeze({
  maxDestinations: boundedSetting('TRUSTLAYER_DESTINATION_MAX_COUNT', 5, 5),
  perDestinationTimeoutMs: Math.max(1_000, boundedSetting('TRUSTLAYER_DESTINATION_TIMEOUT_MS', 10_000, 10_000)),
  totalBudgetMs: boundedSetting('TRUSTLAYER_DESTINATION_TOTAL_BUDGET_MS', 30_000, 30_000)
});
