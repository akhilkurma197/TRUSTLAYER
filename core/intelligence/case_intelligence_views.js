/**
 * Trust Layer — Investigation Console intelligence view models.
 *
 * Derives the Domain & Host, Network & Behaviour, Data Flow Topology, Trust
 * Breakpoints and Drift Analysis views from ONE case schema (plus that case's
 * Trust Memory history). It is a projection layer over the seven specialist
 * services' existing outputs, not a new intelligence service: it never fetches,
 * never re-scores a URL, and never invents an observation.
 *
 * Shared contracts
 *  - Every view item carries `classification` (DIRECTLY_OBSERVED | CORRELATED |
 *    INFERRED | PREDICTED | UNATTRIBUTED | UNKNOWN) and `evidenceRefs` (ids from
 *    the case evidence ledger: E-… from the pipeline, OE-… from the orchestrator).
 *  - Findings get a stable `findingId` derived from what they are about, so the
 *    same discrepancy has the same id in every view (cross-view navigation).
 *  - Sensitive values never appear: URLs are redacted, query values dropped,
 *    userinfo reduced to a boolean, no bodies, cookies, tokens or field values.
 */
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { CanonicalUrlParser } from '../url/canonical_url_parser.js';
import { parseDomainAnatomy } from '../identity/public_suffix.js';
import { KNOWN_SERVICE_PROVIDERS } from '../identity/brand_registry.js';
import { redactSensitiveUrl } from '../investigators/url_redaction.js';

export const CASE_VIEWS_VERSION = 'case-intelligence-views-v1';
export const REQUEST_OUTCOME = Object.freeze({
  POLICY_BLOCKED: 'POLICY_BLOCKED', CLIENT_BLOCKED: 'CLIENT_BLOCKED', ORIGIN_RESPONSE: 'ORIGIN_RESPONSE', NETWORK_ERROR: 'NETWORK_ERROR'
});
export const DRIFT_CLASS = Object.freeze({
  NO_SIGNIFICANT_CHANGE: 'NO_SIGNIFICANT_CHANGE', BENIGN_CHANGE: 'BENIGN_CHANGE', UNEXPLAINED_CHANGE: 'UNEXPLAINED_CHANGE',
  SECURITY_RELEVANT_CHANGE: 'SECURITY_RELEVANT_CHANGE', INTEGRITY_RELEVANT_CHANGE: 'INTEGRITY_RELEVANT_CHANGE',
  INSUFFICIENT_HISTORICAL_DATA: 'INSUFFICIENT_HISTORICAL_DATA'
});

const TIERS = new Set(['DIRECTLY_OBSERVED', 'CORRELATED', 'INFERRED', 'PREDICTED', 'UNATTRIBUTED', 'UNKNOWN']);
const tier = value => (TIERS.has(value) ? value : 'UNKNOWN');
const arr = value => (Array.isArray(value) ? value : []);
const str = (value, max = 300) => (typeof value === 'string' ? value.slice(0, max) : null);
const findingId = (...parts) => `F-${createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 12)}`;
const safeUrl = value => { if (typeof value !== 'string' || !value) return null; try { return redactSensitiveUrl(value); } catch { return null; } };
const hostOf = value => { try { return new URL(value).hostname.toLowerCase(); } catch { return null; } };
const siteOf = host => { if (!host) return null; if (isIP(host.replace(/^\[|\]$/g, ''))) return host; try { return parseDomainAnatomy(host).registrableDomain || host; } catch { return host; } };
/** Path only — never the query string or fragment. */
const safePath = value => { try { const u = new URL(value); return `${u.pathname}${u.search ? ' (query omitted)' : ''}`; } catch { return null; } };

// ─────────────────────────────────────────────── Mode B redirect adapter
const MODE_B_STATUSES = new Set(['SUCCESS', 'BLOCKED', 'FAILED']);
/**
 * Explicit adapter for the Mode B (host-side redirect probe) result.
 *
 * Source contract (core/investigators/redirect_tracer.js → http_recon.js):
 *   { status: 'SUCCESS'|'BLOCKED'|'FAILED', hopsCount, initialUrl, finalUrl, error,
 *     redirectChain: [{ hop, fromUrl, toUrl, method, status, statusText?, policyStatus?,
 *                       location, latencyMs, timestamp, blocked, blockedReason, error, isFinal }] }
 * It is found at schema.redirectAssessment (legacy pipeline) or at the Communication
 * Intelligence task output (orchestrator pipeline). Anything absent stays null and is
 * listed in `issues`; nothing is filled in by guesswork.
 */
export function adaptModeBRedirect(schema) {
  const candidates = [
    ['schema.redirectAssessment', schema?.redirectAssessment],
    ['Communication Intelligence', schema?.orchestrationResult?.taskResults?.task_comm?.output?.redirectAssessment]
  ];
  const [source, raw] = candidates.find(([, value]) => value && typeof value === 'object') || [null, null];
  if (!raw) return { status: 'NOT_RUN', source: null, hops: [], issues: [], note: 'No redirect probe result is recorded for this case.' };
  const issues = [];
  const status = MODE_B_STATUSES.has(raw.status) ? raw.status : 'MALFORMED';
  if (status === 'MALFORMED') issues.push(`Unrecognised probe status ${JSON.stringify(raw.status ?? null).slice(0, 40)}.`);
  if (!Array.isArray(raw.redirectChain)) {
    issues.push('The redirect chain is missing or is not a list.');
    return { status: status === 'MALFORMED' ? 'MALFORMED' : status, source, hops: [], issues, initialUrl: safeUrl(raw.initialUrl), finalUrl: safeUrl(raw.finalUrl),
      reportedHopsCount: Number.isInteger(raw.hopsCount) ? raw.hopsCount : null, error: str(raw.error, 200) };
  }
  const hops = raw.redirectChain.slice(0, 20).map((hop, index) => {
    if (!hop || typeof hop !== 'object') { issues.push(`Hop ${index + 1} is not an object and was skipped.`); return null; }
    const hopIssues = [];
    const fromUrl = safeUrl(hop.fromUrl); const toUrl = safeUrl(hop.toUrl);
    if (!fromUrl) hopIssues.push('source URL not recorded');
    if (!toUrl) hopIssues.push('destination URL not recorded or invalid');
    const httpStatus = Number.isInteger(hop.status) && hop.status >= 100 && hop.status <= 599 ? hop.status : null;
    if (httpStatus === null && !hop.blocked && !Number.isInteger(hop.policyStatus)) hopIssues.push('HTTP status not recorded');
    const outcome = hop.blocked === true ? 'POLICY_BLOCKED' : Number.isInteger(hop.policyStatus) ? 'PROXY_REFUSED_OR_FAILED' : httpStatus !== null ? 'ORIGIN_RESPONSE' : hop.error ? 'NETWORK_ERROR' : 'UNKNOWN';
    const fromHost = hostOf(fromUrl); const toHost = hostOf(toUrl);
    return { step: Number.isInteger(hop.hop) ? hop.hop : index + 1, fromUrl, toUrl, url: toUrl || fromUrl, host: toHost || fromHost, fromHost, toHost,
      method: str(hop.method, 12), status: httpStatus, statusText: str(hop.statusText, 60), outcome,
      blockedReason: str(hop.blockedReason, 200), error: str(hop.error, 200), latencyMs: Number.isFinite(hop.latencyMs) ? hop.latencyMs : null,
      timestamp: Number.isFinite(hop.timestamp) ? hop.timestamp : null, final: hop.isFinal === true,
      crossSite: Boolean(fromHost && toHost && siteOf(fromHost) !== siteOf(toHost)), issues: hopIssues };
  }).filter(Boolean);
  if (Number.isInteger(raw.hopsCount) && raw.hopsCount !== hops.filter(h => h.fromUrl !== h.toUrl).length) issues.push(`Reported hop count (${raw.hopsCount}) differs from the recorded redirects.`);
  return { status, source, hops, issues, initialUrl: safeUrl(raw.initialUrl), finalUrl: safeUrl(raw.finalUrl),
    reportedHopsCount: Number.isInteger(raw.hopsCount) ? raw.hopsCount : null, error: str(raw.error, 200),
    note: status === 'BLOCKED' ? 'The probe was stopped by Trust Layer’s SSRF/egress policy; a policy block is not evidence about the destination.'
      : status === 'FAILED' ? 'The probe did not complete; hops after the failure are unknown.' : null };
}

function evidenceRefs(schema, predicate, limit = 8) {
  return arr(schema?.evidence).filter(item => item && predicate(item)).slice(0, limit).map(item => item.id).filter(Boolean);
}

/** Which observation sources this case actually has. Views use this to say what is unknown. */
export function buildEvidenceCoverage(schema) {
  const live = schema?.liveInspection || null;
  const mode = schema?.inspectionMode === 'ISOLATED_LIVE'
    ? (schema?.interactiveSession?.enabled ? 'MANUAL_MODE_C' : schema?.autonomousInspection?.enabled ? 'AUTONOMOUS_MODE_C' : 'MODE_C')
    : schema?.inspectionMode === 'MODE_B' ? 'MODE_B' : 'URL_ONLY';
  const status = live?.status === 'BLOCKED' || schema?.status === 'BLOCKED' ? 'BLOCKED'
    : ['FAILED'].includes(schema?.status) ? 'FAILED'
      : schema?.completedAt ? (schema?.status === 'INCOMPLETE' ? 'INCOMPLETE' : 'COMPLETED') : 'IN_PROGRESS';
  const has = {
    urlStructure: Boolean(schema?.target),
    dns: arr(schema?.domainAnalysis?.dnsRecords).length > 0 || arr(schema?.identityAnalysis?.infrastructureIdentity?.dnsRecords).length > 0,
    tls: Boolean(live?.responseDiagnostics?.tls || schema?.identityAnalysis?.infrastructureIdentity?.tlsCertificate),
    redirectChain: arr(live?.redirectChain).length > 0 || adaptModeBRedirect(schema).hops.length > 0,
    renderedPage: Boolean(live?.pageExtraction),
    domSemantics: schema?.pageUnderstanding?.status === 'COMPLETED',
    browserNetwork: arr(live?.networkEvents).length > 0 || arr(live?.blockedRequests).length > 0,
    interactiveEvents: arr(schema?.interactiveSession?.events).length > 0,
    elementTraces: arr(schema?.elementTraces).length > 0,
    autonomousObservations: Boolean(schema?.autonomousInspection?.observations),
    identityService: Boolean(schema?.identityAnalysis?.observedDomainIdentity || schema?.orchestrationResult),
    integrity: Boolean(schema?.integrityAssessment),
    trustMemory: Boolean(schema?.trustMemory)
  };
  const missing = [];
  if (!has.renderedPage) missing.push(mode === 'URL_ONLY' || mode === 'MODE_B' ? 'Rendered page, forms and browser network traffic require an isolated live inspection (Mode C).' : 'The isolated browser did not return a rendered page.');
  if (!has.redirectChain) missing.push(mode === 'URL_ONLY' ? 'Redirects were not followed (URL-only analysis makes no request to the target).' : 'No redirect chain was recorded.');
  if (!has.dns) missing.push('No DNS answers are recorded for this case.');
  if (!has.tls) missing.push('No TLS certificate details are recorded for this case.');
  const modeB = adaptModeBRedirect(schema);
  if (mode === 'MODE_B' && modeB.status !== 'SUCCESS') missing.push(modeB.status === 'NOT_RUN' ? 'The Mode B redirect probe result is not recorded for this case.' : `Mode B redirect probe status: ${modeB.status}.${modeB.issues.length ? ` ${modeB.issues.join(' ')}` : ''}`);
  return { mode, status, available: has, missing, modeBRedirectStatus: modeB.status };
}

// ─────────────────────────────────────────────── Providers
function classifyDestination(host, pageSite) {
  const site = siteOf(host);
  if (!host) return { category: 'UNKNOWN', basis: 'Destination host could not be parsed.' };
  if (site && pageSite && site === pageSite) return { category: 'SAME_SITE', basis: `Same registrable domain as the page (${pageSite}).` };
  for (const provider of KNOWN_SERVICE_PROVIDERS) {
    if (arr(provider.domains).some(d => host === d || host.endsWith(`.${d}`))) {
      const category = { AUTH_PROVIDER: 'AUTHENTICATION_PROVIDER', PAYMENT_GATEWAY: 'PAYMENT_PROVIDER', CDN_INFRASTRUCTURE: 'CDN' }[provider.category] || provider.category;
      return { category, provider: provider.name, basis: `Host matches the Trust Layer provider registry entry "${provider.name}" (exact domain or subdomain match).` };
    }
  }
  return { category: 'UNKNOWN_THIRD_PARTY', basis: 'Different registrable domain with no provider-registry match. Its role is unknown, which is not evidence that it is malicious.' };
}

// ─────────────────────────────────────────────── Domain & Host
function ipClass(ip) {
  const v = isIP(ip);
  if (!v) return 'INVALID';
  if (v === 4) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'PRIVATE';
    if (a === 127) return 'LOOPBACK';
    if (a === 169 && b === 254) return 'LINK_LOCAL';
    if (a === 100 && b >= 64 && b <= 127) return 'CARRIER_GRADE_NAT';
    if (a === 0 || a >= 224) return 'RESERVED';
    return 'PUBLIC';
  }
  const lower = ip.toLowerCase();
  if (lower === '::1') return 'LOOPBACK';
  if (lower.startsWith('fe80')) return 'LINK_LOCAL';
  if (/^f[cd]/.test(lower)) return 'PRIVATE';
  return 'PUBLIC';
}

function tlsHostnameMatch(subject, host) {
  if (!subject || !host) return 'UNKNOWN';
  const cn = String(subject).replace(/^.*CN=/i, '').split(/[,/]/)[0].trim().toLowerCase();
  if (!cn) return 'UNKNOWN';
  if (cn === host) return 'MATCH';
  if (cn.startsWith('*.') && host.endsWith(cn.slice(1)) && host.split('.').length === cn.split('.').length) return 'MATCH';
  return 'SUBJECT_DIFFERS';
}

export function buildDomainHostView(schema) {
  const target = schema?.target || '';
  const parsed = (() => { try { return CanonicalUrlParser.parse(target); } catch { return null; } })();
  const host = parsed?.hostname || hostOf(target);
  const identity = schema?.identityAnalysis || {};
  const observed = identity.observedDomainIdentity || {};
  const pageSite = parsed?.registrableDomain || siteOf(host);

  let queryParameterNames = [];
  try { queryParameterNames = [...new URL(parsed?.normalizedUrl || target).searchParams.keys()].slice(0, 20); } catch {}
  const urlEvidence = evidenceRefs(schema, e => ['url', 'host'].includes(e.category));
  const anatomy = parsed?.isValid ? {
    submittedUrl: safeUrl(schema?.rawInput || target), canonicalUrl: safeUrl(parsed.normalizedUrl), scheme: parsed.protocol?.replace(':', ''),
    hostname: host, unicodeHostname: parsed.decodedPunycode !== host ? parsed.decodedPunycode : null,
    registrableDomain: parsed.registrableDomain, publicSuffix: parsed.publicSuffix, isPrivateSuffix: parsed.isPrivateSuffix === true,
    subdomains: arr(parsed.subdomains), subdomainDepth: parsed.subdomainDepth || 0,
    port: parsed.port || null, nonStandardPort: Boolean(parsed.hasExplicitPort && !['80', '443'].includes(String(parsed.port))),
    path: parsed.pathname || '/', pathSegments: (parsed.pathname || '/').split('/').filter(Boolean).length,
    queryParameterNames, queryValuesOmitted: queryParameterNames.length > 0,
    isIpLiteral: parsed.isIp === true, ipType: parsed.ipInfo?.ipType || null,
    isPunycode: parsed.isPunycode === true, confusables: arr(parsed.homoglyphs?.confusables).slice(0, 8),
    hasMixedScript: parsed.homoglyphs?.hasMixedScript === true,
    hasUserinfo: parsed.userinfo?.hasUserinfo === true, // credentials themselves are never output
    percentEncodedSequences: parsed.encoding?.numPercentEncoded || 0, nestedEncoding: parsed.encoding?.hasNestedEncoding === true,
    classification: 'DIRECTLY_OBSERVED', evidenceRefs: urlEvidence,
    basis: 'Parsed from the submitted URL string with the canonical URL parser and the pinned Public Suffix List.'
  } : { status: 'UNPARSEABLE', classification: 'UNKNOWN', evidenceRefs: [] };

  // Identity conclusions need complete hostname anatomy (valid parse, registrable domain and
  // public suffix, not an IP literal) AND identity evidence. Structural indicators alone never
  // establish impersonation: they are capped at LOW unless Identity Intelligence corroborates
  // them for this same registrable domain, and even then they stay indicators (never HIGH).
  const anatomyComplete = Boolean(parsed?.isValid && parsed.registrableDomain && parsed.publicSuffix && !parsed.isIp);
  const identityMismatchIds = anatomyComplete ? arr(identity.mismatchFindings).map(m => findingId('identity', m.findingType || m.findingId || '', m.claimed || '', m.observed || '')) : [];
  const brandCorroborated = anatomyComplete && identityMismatchIds.length > 0 && observed.impersonationDetails?.isImpersonation === true;
  const structureIndicators = [];
  const indicator = (code, title, whyItMatters, { corroborated = false, baseSeverity = 'LOW' } = {}) => structureIndicators.push({
    findingId: findingId('host-structure', code, host || ''), code, title, whyItMatters, kind: 'INDICATOR',
    severity: corroborated ? 'MEDIUM' : baseSeverity, corroborated, corroboratedBy: corroborated ? identityMismatchIds : [],
    classification: 'DIRECTLY_OBSERVED', implicationClassification: 'INFERRED', evidenceRefs: urlEvidence,
    conclusion: corroborated ? 'Consistent with the identity mismatch reported by Identity Intelligence; still not proof of intent or ownership.'
      : 'Indicator only. On its own this does not establish impersonation or any other conclusion.' });
  if (anatomy.hasUserinfo) indicator('USERINFO', 'Userinfo appears before the host', 'Text before "@" is not the destination; it can make an address look like a different site.', { baseSeverity: 'MEDIUM' });
  if (anatomy.isIpLiteral) indicator('IP_LITERAL', 'Host is a raw IP address', 'No domain identity can be checked for an IP literal; this is uncommon for consumer sites but has legitimate uses.');
  if (anatomy.isPunycode || anatomy.confusables?.length) indicator('PUNYCODE_OR_CONFUSABLES', 'Internationalised or confusable characters in the host', 'Look-alike characters can imitate a well-known domain; internationalised domains are also used legitimately.', { corroborated: brandCorroborated });
  if (observed.misleadingSubdomains && anatomyComplete) indicator('BRAND_TOKEN_IN_SUBDOMAIN', 'A brand-like label appears in the subdomain', `The registrable domain that controls this host is ${pageSite}; a label in the subdomain does not establish any relationship to a brand, in either direction.`, { corroborated: brandCorroborated });
  if ((anatomy.subdomainDepth || 0) >= 4) indicator('DEEP_SUBDOMAINS', `${anatomy.subdomainDepth} subdomain levels`, 'Long subdomain chains can push the registrable domain out of view; many CDNs and enterprise hosts also use them.');
  if (anatomy.nonStandardPort) indicator('NON_STANDARD_PORT', `Explicit non-standard port ${anatomy.port}`, 'Unusual for public websites; common for development, admin and self-hosted services.');

  // DNS: prefer the pipeline's resolver result, fall back to Identity Intelligence infrastructure output.
  const domainAnalysis = schema?.domainAnalysis || {};
  const infra = identity.infrastructureIdentity || {};
  const records = arr(domainAnalysis.dnsRecords).length ? arr(domainAnalysis.dnsRecords) : arr(infra.dnsRecords);
  const dnsSource = arr(domainAnalysis.dnsRecords).length ? (domainAnalysis.source || 'Pipeline DNS resolver') : (arr(infra.dnsRecords).length ? 'Identity Intelligence' : null);
  const dnsStatus = anatomy.isIpLiteral ? 'NOT_APPLICABLE'
    : records.length ? 'OBSERVED'
      : schema?.coverage?.host === 'FAILED' || /FAIL/i.test(String(infra.dnsStatus || '')) ? 'FAILED'
        : /SKIP/i.test(String(infra.dnsStatus || '')) ? 'NOT_RUN' : 'NOT_RUN';
  const byType = {};
  for (const r of records.slice(0, 60)) {
    const type = String(r?.type || 'A').toUpperCase();
    (byType[type] ||= []).push({ value: str(String(r?.value ?? ''), 255), ttl: Number.isFinite(r?.ttl) ? r.ttl : null,
      ipClass: ['A', 'AAAA'].includes(type) ? ipClass(String(r?.value || '')) : null });
  }
  const nameservers = arr(domainAnalysis.nameservers).length ? domainAnalysis.nameservers : arr(infra.nameservers);
  const dns = {
    status: dnsStatus, source: dnsSource, resolvedAt: domainAnalysis.timestamp || null,
    records: byType, nameservers: nameservers.slice(0, 10),
    notRecorded: ['A', 'AAAA', 'CNAME', 'MX', 'NS'].filter(type => !byType[type] && !(type === 'NS' && nameservers.length)),
    classification: records.length ? 'DIRECTLY_OBSERVED' : 'UNKNOWN',
    evidenceRefs: evidenceRefs(schema, e => e.category === 'host'),
    note: records.length ? 'Answers as returned by the resolver at the recorded time; DNS answers can differ by resolver, location and time.'
      : dnsStatus === 'NOT_APPLICABLE' ? 'The host is an IP literal; there is no DNS name to resolve.'
        : 'No DNS answers are recorded. This is a missing observation, not evidence that records do not exist.'
  };
  // Record types the resolver does not query are reported as not recorded, never as absent.
  if (dns.status === 'OBSERVED') dns.coverageNote = `Not queried or not returned: ${dns.notRecorded.join(', ') || 'none'}.`;

  const rawTls = schema?.liveInspection?.responseDiagnostics?.tls || infra.tlsCertificate || null;
  const finalHost = hostOf(schema?.liveInspection?.finalUrl) || host;
  const tls = rawTls && (rawTls.subjectName || rawTls.subject || rawTls.issuer) ? {
    status: 'OBSERVED', source: schema?.liveInspection?.responseDiagnostics?.tls ? 'Isolated browser TLS session (Mode C)' : 'Identity Intelligence',
    subject: str(rawTls.subjectName || rawTls.subject || rawTls.commonName, 200), issuer: str(rawTls.issuer, 200), protocol: str(rawTls.protocol, 40),
    validFrom: Number.isFinite(rawTls.validFrom) ? rawTls.validFrom * (rawTls.validFrom < 1e12 ? 1000 : 1) : null,
    validTo: Number.isFinite(rawTls.validTo) ? rawTls.validTo * (rawTls.validTo < 1e12 ? 1000 : 1) : null,
    subjectAltNames: arr(rawTls.subjectAltNames || rawTls.sans).slice(0, 20),
    sanStatus: arr(rawTls.subjectAltNames || rawTls.sans).length ? 'OBSERVED' : 'NOT_CAPTURED',
    hostnameMatch: tlsHostnameMatch(rawTls.subjectName || rawTls.subject || rawTls.commonName, finalHost), hostChecked: finalHost,
    classification: 'DIRECTLY_OBSERVED', evidenceRefs: evidenceRefs(schema, e => /tls|certificate|http|screenshot/i.test(`${e.category} ${e.title}`), 4),
    ownershipNote: 'A certificate shows which hostnames a CA validated, not which organisation operates the site unless it is an organisation-validated certificate naming it.'
  } : { status: 'NOT_RECORDED', classification: 'UNKNOWN', note: 'No TLS certificate was recorded. URL-only and redirect-only cases do not open a TLS session to the target page.' };
  if (tls.status === 'OBSERVED' && tls.validTo) tls.expiredAtObservation = tls.validTo < (schema?.completedAt || Date.now());

  const forms = arr(schema?.pageUnderstanding?.forms).length
    ? schema.pageUnderstanding.forms.map(f => ({ host: f.destination?.host, label: f.submitControls?.[0] || `Form ${f.index + 1}`, sensitive: f.informationRequested?.some(t => ['PASSWORD', 'OTP', 'PAYMENT_CARD', 'BANK_ACCOUNT', 'UPI_IDENTIFIER', 'GOVERNMENT_ID'].includes(t)) }))
    : arr(schema?.liveInspection?.pageExtraction?.forms).map((f, i) => ({ host: hostOf(f.action) || f.destinationHost, label: `Form ${i + 1}`, sensitive: f.hasPassword || f.hasSensitive }));
  const liveChainHosts = arr(schema?.liveInspection?.redirectChain).map(hop => hostOf(safeUrl(hop?.url)));
  const modeBHosts = adaptModeBRedirect(schema).hops.map(hop => hop.toHost);
  const relationships = [];
  const seenRel = new Set();
  const addRel = (kind, relHost, extra = {}) => {
    if (!relHost) return; const key = `${kind}|${relHost}`; if (seenRel.has(key)) return; seenRel.add(key);
    const cls = classifyDestination(relHost, pageSite);
    relationships.push({ kind, host: relHost, site: siteOf(relHost), category: cls.category, provider: cls.provider || null, basis: cls.basis, classification: 'DIRECTLY_OBSERVED', ...extra });
  };
  for (const relHost of [...liveChainHosts, ...modeBHosts]) addRel('REDIRECT_DESTINATION', relHost, { evidenceRefs: evidenceRefs(schema, e => /redirect/i.test(`${e.category} ${e.title}`), 4) });
  for (const f of forms) addRel('FORM_DESTINATION', f.host, { status: 'CONFIGURED', note: 'Configured submission target; nothing was submitted.', sensitive: Boolean(f.sensitive) });

  const brand = {
    anatomyComplete,
    conclusionNote: anatomyComplete ? null : 'Hostname anatomy is incomplete (unparseable host, IP literal or no registrable domain), so no brand or identity conclusion is drawn.',
    claimedBrand: identity.claimedEntity || identity.claimedIdentity?.brandName || null,
    targetedBrand: brandCorroborated ? observed.impersonationDetails.targetedBrand : null,
    officialDomains: observed.impersonationDetails?.brandRecord?.officialDomains || [],
    isOfficialBrandDomain: observed.impersonationDetails?.isLegitimateBrandDomain === true,
    continuity: identity.identityContinuity || 'UNKNOWN', supportLevel: identity.supportLevel || 'INSUFFICIENT_INFORMATION',
    mismatches: (anatomyComplete ? arr(identity.mismatchFindings) : []).map(m => ({ findingId: findingId('identity', m.findingType || m.findingId || '', m.claimed || '', m.observed || ''),
      title: m.title, claimed: m.claimed, observed: m.observed, severity: m.severity, whyItMatters: m.whyItMatters, uncertainty: m.uncertainty,
      classification: tier(m.epistemicTier), evidenceRefs: evidenceRefs(schema, e => e.category === 'identity' || /identity|brand|domain anatomy/i.test(e.title || ''), 4) })),
    relationships: arr(identity.relationships).slice(0, 12),
    ownershipVerified: false,
    ownershipNote: 'No registry, WHOIS or organisation-validation lookup establishes who owns this domain.'
  };

  return { anatomy, structureIndicators, dns, tls, brand, relationships, historical: null };
}

// ─────────────────────────────────────────────── Network & Behaviour
function outcomeOfEvent(event, blockedUrls) {
  if (blockedUrls.has(event.url)) return REQUEST_OUTCOME.POLICY_BLOCKED;
  if (event.status === 'FAILED') return /BLOCKED_BY_CLIENT|ERR_BLOCKED/i.test(String(event.error || '')) ? REQUEST_OUTCOME.CLIENT_BLOCKED : REQUEST_OUTCOME.NETWORK_ERROR;
  return Number.isFinite(Number(event.status)) ? REQUEST_OUTCOME.ORIGIN_RESPONSE : REQUEST_OUTCOME.NETWORK_ERROR;
}

export function buildNetworkBehaviourView(schema) {
  const target = schema?.target || '';
  const pageSite = siteOf(hostOf(schema?.liveInspection?.finalUrl) || hostOf(target));
  const live = schema?.liveInspection || {};
  const networkEvidence = evidenceRefs(schema, e => e.category === 'network' || /network|request/i.test(e.title || ''), 6);
  const blocked = arr(live.blockedRequests);
  const blockedUrls = new Set(blocked.map(b => safeUrl(b?.url)).filter(Boolean));
  const chain = arr(live.redirectChain);
  const chainUrls = new Set(chain.map(h => safeUrl(h?.url)).filter(Boolean));

  const requests = [];
  for (const e of arr(live.networkEvents).slice(0, 400)) {
    const url = safeUrl(e?.url); const host = hostOf(url);
    const cls = classifyDestination(host, pageSite);
    const isDocumentHop = chainUrls.has(url) && /document/i.test(String(e?.type || ''));
    requests.push({ source: 'ISOLATED_BROWSER', method: str(e?.method, 12) || 'GET', host, site: siteOf(host), path: safePath(url), resourceType: str(e?.type, 40),
      status: Number.isFinite(Number(e?.status)) ? Number(e.status) : null, outcome: outcomeOfEvent({ ...e, url }, blockedUrls),
      failure: e?.status === 'FAILED' ? str(e?.error, 80) : null, timingMs: Number.isFinite(e?.timingMs) ? e.timingMs : null,
      crossSite: Boolean(pageSite && siteOf(host) && siteOf(host) !== pageSite), category: cls.category, provider: cls.provider || null, categoryBasis: cls.basis,
      initiator: 'NOT_CAPTURED',
      // The page's own navigation chain is observed directly; everything else was observed during the
      // inspection without a captured initiator, so it is not attributed to any element or action.
      attribution: isDocumentHop ? 'DIRECTLY_OBSERVED' : 'UNATTRIBUTED', evidenceRefs: networkEvidence });
  }
  for (const b of blocked.slice(0, 100)) {
    const url = safeUrl(b?.url);
    if (requests.some(r => r.outcome === REQUEST_OUTCOME.POLICY_BLOCKED && r.path === safePath(url) && r.host === hostOf(url))) continue;
    const host = hostOf(url);
    requests.push({ source: 'EGRESS_POLICY', method: str(b?.method, 12) || 'GET', host, site: siteOf(host), path: safePath(url), resourceType: str(b?.resourceType || b?.type, 40),
      status: null, outcome: REQUEST_OUTCOME.POLICY_BLOCKED, failure: str(b?.reason, 120), timingMs: null, crossSite: Boolean(pageSite && siteOf(host) !== pageSite),
      ...(() => { const c = classifyDestination(host, pageSite); return { category: c.category, provider: c.provider || null, categoryBasis: c.basis }; })(),
      initiator: 'NOT_CAPTURED', attribution: 'UNATTRIBUTED', evidenceRefs: evidenceRefs(schema, e => /blocked/i.test(e.title || ''), 4),
      note: 'Blocked by Trust Layer egress policy: the destination was never contacted.' });
  }
  for (const r of arr(schema?.networkAnalysis?.requests).slice(0, 20)) {
    requests.push({ source: 'HOST_HTTP_PROBE', method: str(r?.method, 12) || 'GET', host: str(r?.host, 253), site: siteOf(r?.host), path: str(r?.path, 200),
      resourceType: 'document', status: Number.isFinite(Number(r?.status)) ? Number(r.status) : null, outcome: REQUEST_OUTCOME.ORIGIN_RESPONSE,
      timingMs: null, crossSite: false, category: 'SAME_SITE', categoryBasis: 'Request made by Trust Layer’s own redirect/HTTP probe, not by the page.',
      initiator: 'TRUST_LAYER_PROBE', attribution: 'DIRECTLY_OBSERVED', evidenceRefs: evidenceRefs(schema, e => e.category === 'http', 3) });
  }

  const destinations = new Map();
  for (const r of requests) {
    if (!r.site) continue;
    const d = destinations.get(r.site) || { site: r.site, hosts: new Set(), category: r.category, provider: r.provider, categoryBasis: r.categoryBasis,
      requests: 0, outcomes: {}, methods: new Set(), resourceTypes: new Set(), crossSite: r.crossSite, firstMs: null, lastMs: null };
    d.hosts.add(r.host); d.requests++; d.outcomes[r.outcome] = (d.outcomes[r.outcome] || 0) + 1; d.methods.add(r.method); if (r.resourceType) d.resourceTypes.add(r.resourceType);
    if (Number.isFinite(r.timingMs)) { d.firstMs = d.firstMs === null ? r.timingMs : Math.min(d.firstMs, r.timingMs); d.lastMs = d.lastMs === null ? r.timingMs : Math.max(d.lastMs, r.timingMs); }
    destinations.set(r.site, d);
  }
  const destinationGroups = [...destinations.values()].map(d => ({ ...d, hosts: [...d.hosts].slice(0, 8), methods: [...d.methods], resourceTypes: [...d.resourceTypes].slice(0, 6),
    findingId: findingId('destination', d.site) }))
    .sort((a, b) => (a.crossSite === b.crossSite ? b.requests - a.requests : a.crossSite ? -1 : 1));

  const redirectChains = [];
  if (chain.length) redirectChains.push({ source: 'ISOLATED_BROWSER', hops: chain.slice(0, 10).map((h, i) => ({ step: i + 1, url: safeUrl(h?.url), host: hostOf(h?.url), status: h?.status ?? null,
    location: safeUrl(h?.location), crossSite: i > 0 && siteOf(hostOf(h?.url)) !== siteOf(hostOf(chain[i - 1]?.url)), final: h?.final === true })), classification: 'DIRECTLY_OBSERVED' });
  const modeB = adaptModeBRedirect(schema);
  if (modeB.status !== 'NOT_RUN') redirectChains.push({ source: 'HOST_HTTP_PROBE', status: modeB.status, issues: modeB.issues, note: modeB.note,
    hops: modeB.hops.map(h => ({ step: h.step, url: h.toUrl || h.fromUrl, host: h.host, status: h.status, location: h.toUrl, crossSite: h.crossSite, final: h.final,
      outcome: h.outcome, blockedReason: h.blockedReason, issues: h.issues })), classification: modeB.hops.length ? 'DIRECTLY_OBSERVED' : 'UNKNOWN' });

  // Behaviour: who acted, and what was observed. Pointer movement and scrolling are counted, not narrated.
  const events = arr(schema?.interactiveSession?.events);
  const noise = /pointer_move|pointer_scroll|scroll/;
  const operatorActions = events.filter(e => e?.type === 'user_action' && !noise.test(String(e?.telemetry?.actionType || e?.action || e?.observation || '')));
  const activity = {
    operator: { meaningfulActions: operatorActions.length, pointerAndScrollEvents: events.filter(e => e?.type === 'user_action').length - operatorActions.length,
      recent: operatorActions.slice(-12).map(e => ({ sequence: e.sequence, at: e.timestamp || e.observedAt || null, action: str(e?.telemetry?.actionType || e?.action, 40), observation: str(e?.observation, 200), url: safeUrl(e?.url), evidenceRefs: arr(e?.evidenceRefs).slice(0, 4) })) },
    autonomous: schema?.autonomousInspection?.enabled ? { status: schema.autonomousInspection.status, observations: schema.autonomousInspection.observations ? 'RECORDED' : 'NONE',
      limitations: arr(schema.autonomousInspection.limitations).slice(0, 4), actor: 'AUTONOMOUS_SCRIPT' } : null,
    passive: { domChanges: events.filter(e => e?.type === 'dom_change').length, navigations: events.filter(e => e?.type === 'navigation_observation').length,
      blockedRequests: events.filter(e => e?.type === 'blocked_request').length },
    actionTraceJourneys: arr(schema?.actionJourneys).length
  };
  const journeys = arr(schema?.elementTraces).slice(-10).map(j => ({ traceId: j.traceId, element: j.element?.label || null, decision: j.decision, stopCode: j.stopCode,
    summary: j.outcome?.summary || null, finalDestination: safeUrl(j.outcome?.finalDestination), evidenceId: j.evidenceId || null,
    steps: arr(j.steps).map(s => ({ step: s.step, action: s.action, observation: s.observation, destination: safeUrl(s.destination), result: s.result, classification: tier(s.classification), evidenceRef: s.evidenceRef, uncertainty: s.uncertainty })),
    correlatedRequests: arr(j.correlatedActivity).length, attributionCaveat: j.attributionCaveat || null }));

  const counts = Object.fromEntries(Object.values(REQUEST_OUTCOME).map(o => [o, requests.filter(r => r.outcome === o).length]));
  return {
    requests, destinationGroups, redirectChains, activity, journeys, outcomeCounts: counts,
    attributionNote: 'Requests observed during the inspection are UNATTRIBUTED unless the browser recorded the relationship (the page’s own navigation chain, or an element trace). Timing alone never attributes a request to an action.',
    responseNote: 'An HTTP response shows the server answered; it does not show that any business operation succeeded. A blocked request never reached its destination.'
  };
}

// ─────────────────────────────────────────────── Data Flow Topology
export function buildDataFlowTopology(schema, { domainView = null, networkView = null } = {}) {
  const nodes = new Map(); const edges = [];
  const target = schema?.target || '';
  const pageUrl = safeUrl(schema?.liveInspection?.finalUrl || target);
  const pageHost = hostOf(pageUrl); const pageSite = siteOf(pageHost);
  const node = (id, type, label, extra = {}) => { if (!nodes.has(id)) nodes.set(id, { id, type, label: str(label, 120), ...extra }); return id; };
  const edge = (from, to, relation, classification, basis, refs = [], extra = {}) => {
    if (!nodes.has(from) || !nodes.has(to)) return;
    const id = `${from}->${relation}->${to}`;
    if (edges.some(e => e.id === id)) return;
    edges.push({ id, from, to, relation, classification: tier(classification), basis, evidenceRefs: refs, ...extra });
  };
  if (!pageHost) return { nodes: [], edges: [], explanation: 'No valid target URL; no topology can be built.', limitations: [] };

  const page = node('page', 'PAGE', pageHost, { url: pageUrl });
  const site = node(`site:${pageSite}`, 'REGISTRABLE_DOMAIN', pageSite);
  edge(site, page, 'CONTAINS', 'DIRECTLY_OBSERVED', 'Hostname belongs to this registrable domain (Public Suffix List).', domainView?.anatomy?.evidenceRefs || []);
  if (domainView?.brand?.targetedBrand) {
    const brand = node(`brand:${domainView.brand.targetedBrand}`, 'HISTORICAL_OR_CLAIMED_ENTITY', `${domainView.brand.targetedBrand} (referenced brand)`);
    edge(site, brand, 'IDENTIFIED_AS', 'INFERRED', `Identity Intelligence: the domain references ${domainView.brand.targetedBrand} but is not one of its official domains. This edge records the reference, not ownership.`, domainView.brand.mismatches?.[0]?.evidenceRefs || []);
  }

  const chain = networkView?.redirectChains?.[0]?.hops || [];
  let prev = null;
  for (const hop of chain) {
    if (!hop.host) continue;
    const id = node(`hop:${hop.step}:${hop.host}`, 'REDIRECT_HOP', `${hop.step}. ${hop.host}${hop.status ? ` (${hop.status})` : ''}`, { url: hop.url });
    if (prev) edge(prev, id, 'REDIRECTS_TO', 'DIRECTLY_OBSERVED', `HTTP ${hop.status ?? ''} redirect recorded by the ${networkView.redirectChains[0].source === 'HOST_HTTP_PROBE' ? 'redirect probe' : 'isolated browser'}.`.replace('  ', ' '));
    prev = id;
  }
  if (prev && chain.length > 1) edge(prev, page, 'NAVIGATES_TO', 'DIRECTLY_OBSERVED', 'Final document of the redirect chain.');

  const pu = schema?.pageUnderstanding?.status === 'COMPLETED' ? schema.pageUnderstanding : null;
  const pageEvidence = evidenceRefs(schema, e => /page|extraction|dom/i.test(`${e.category} ${e.title}`), 4);
  const formsSrc = pu ? pu.forms : arr(schema?.liveInspection?.pageExtraction?.forms).map((f, i) => ({ index: i, path: null, method: f.method, purpose: 'UNKNOWN',
    destination: { url: safeUrl(f.action), host: hostOf(f.action) || f.destinationHost, relation: f.isExternal ? 'CROSS_SITE' : 'SAME_SITE' },
    informationRequested: [...(f.hasPassword ? ['PASSWORD'] : []), ...(f.hasSensitive && !f.hasPassword ? ['OTHER_SENSITIVE'] : [])], submitControls: [] }));
  for (const f of formsSrc) {
    const formId = node(`form:${f.index}`, 'FORM', `Form ${f.index + 1}${f.purpose && f.purpose !== 'UNKNOWN' ? ` · ${f.purpose.toLowerCase().replace(/_/g, ' ')}` : ''}`, { domPath: f.path, method: f.method });
    edge(page, formId, 'CONTAINS', 'DIRECTLY_OBSERVED', 'Form element present in the rendered DOM.', pageEvidence);
    for (const info of arr(f.informationRequested)) {
      const infoId = node(`info:${info}`, 'INPUT_CATEGORY', info.toLowerCase().replace(/_/g, ' '), { sensitive: ['PASSWORD', 'OTP', 'PAYMENT_CARD', 'BANK_ACCOUNT', 'UPI_IDENTIFIER', 'GOVERNMENT_ID', 'OTHER_SENSITIVE'].includes(info) });
      edge(formId, infoId, 'REQUESTS', pu ? 'DIRECTLY_OBSERVED' : 'INFERRED', pu ? 'Field type / autocomplete / label in the form requests this category.' : 'Inferred from legacy field flags.', pageEvidence);
    }
    for (const label of arr(f.submitControls).slice(0, 2)) {
      const control = node(`control:${f.index}:${label}`, 'BUTTON_OR_LINK', label);
      edge(formId, control, 'CONTAINS', 'DIRECTLY_OBSERVED', 'Submit control of this form.');
    }
    const destHost = f.destination?.host;
    if (destHost) {
      const destSite = siteOf(destHost);
      const destId = destSite === pageSite ? site : node(`dest:${destSite}`, 'NETWORK_DESTINATION', destSite);
      // Configured, not transmitted: the form was never submitted.
      edge(formId, destId, 'CONFIGURED_TO_SUBMIT_TO', 'DIRECTLY_OBSERVED', `Form ${f.method || 'GET'} action points to ${destHost}. This is configuration only; no submission was performed and no transmission was observed.`, pageEvidence, { configuredOnly: true });
    }
  }

  for (const d of arr(networkView?.destinationGroups).slice(0, 40)) {
    if (d.site === pageSite) continue;
    const destId = node(`dest:${d.site}`, 'NETWORK_DESTINATION', d.site, { category: d.category });
    const allBlocked = (d.outcomes.POLICY_BLOCKED || 0) + (d.outcomes.CLIENT_BLOCKED || 0) === d.requests;
    edge(page, destId, allBlocked ? 'REQUESTS' : 'COMMUNICATES_WITH', 'DIRECTLY_OBSERVED',
      allBlocked ? `${d.requests} request(s) to ${d.site} were attempted and all were blocked; no communication completed.`
        : `${d.requests} request(s) observed during the inspection (${Object.entries(d.outcomes).map(([k, v]) => `${v} ${k}`).join(', ')}). Initiator not captured.`, [], { requestCount: d.requests, blockedOnly: allBlocked });
    if (d.provider) {
      const prov = node(`provider:${d.provider}`, 'THIRD_PARTY_PROVIDER', d.provider);
      edge(destId, prov, 'IDENTIFIED_AS', 'INFERRED', d.categoryBasis);
    }
  }

  for (const j of arr(schema?.elementTraces).slice(-10)) {
    if (!j?.element?.label) continue;
    const ctl = node(`trace:${j.traceId}`, 'BUTTON_OR_LINK', `"${j.element.label}"`, { traceId: j.traceId });
    edge(page, ctl, 'CONTAINS', 'DIRECTLY_OBSERVED', 'Element selected for an element trace.', j.evidenceId ? [j.evidenceId] : []);
    const finalHost = hostOf(j.outcome?.finalDestination);
    if (j.decision === 'ACTIVATE' && finalHost && j.outcome?.destinationEstablished) {
      const fs = siteOf(finalHost);
      const destId = fs === pageSite ? site : node(`dest:${fs}`, 'NETWORK_DESTINATION', fs);
      edge(ctl, destId, 'NAVIGATES_TO', 'DIRECTLY_OBSERVED', `Element trace ${j.traceId}: activation was followed by navigation to ${finalHost} (browser-recorded).`, j.evidenceId ? [j.evidenceId] : []);
    }
    if (arr(j.correlatedActivity).length) {
      const corr = node(`obs:${j.traceId}`, 'BROWSER_OBSERVATION', `${j.correlatedActivity.length} request(s) during trace window`);
      edge(corr, ctl, 'OBSERVED_AFTER', 'CORRELATED', 'Started after activation; timing only, not shown to be caused by the element.');
    }
  }

  // Historical form-destination change from Trust Memory drift findings.
  for (const f of arr(schema?.driftAssessment?.findings).filter(x => /FORM_DESTINATION/.test(`${x.category} ${x.subtype}`)).slice(0, 3)) {
    const prevNode = node(`hist:${f.findingId}`, 'HISTORICAL_OR_CLAIMED_ENTITY', `Previously: ${str(String(f.previousValue ?? 'unknown'), 60)}`);
    edge(site, prevNode, 'HISTORICALLY_CHANGED_FROM', tier(f.epistemicTier), str(f.whatChanged, 200) || 'Form destination differs from the stored baseline.', arr(f.supportingEvidence).slice(0, 4));
  }

  const nodeList = [...nodes.values()];
  const formsCount = formsSrc.length;
  const crossSiteForms = formsSrc.filter(f => f.destination?.host && siteOf(f.destination.host) !== pageSite);
  const sensitiveCross = crossSiteForms.filter(f => arr(f.informationRequested).some(t => ['PASSWORD', 'OTP', 'PAYMENT_CARD', 'BANK_ACCOUNT', 'UPI_IDENTIFIER', 'GOVERNMENT_ID', 'OTHER_SENSITIVE'].includes(t)));
  const thirdParties = arr(networkView?.destinationGroups).filter(d => d.site !== pageSite);
  const parts = [];
  if (!schema?.liveInspection?.pageExtraction) parts.push(`Only URL-level information is available for ${pageHost}: the page was not rendered, so its forms and communications are unknown. An isolated live inspection (Mode C) could establish them.`);
  else {
    parts.push(`The inspected page on ${pageSite} contains ${formsCount} visible form(s).`);
    if (crossSiteForms.length) parts.push(`${crossSiteForms.length} form(s) are configured to submit to a different registrable domain (${[...new Set(crossSiteForms.map(f => siteOf(f.destination.host)))].join(', ')})${sensitiveCross.length ? `, including ${sensitiveCross.length} that request sensitive information` : ''}.`);
    parts.push(thirdParties.length ? `${thirdParties.length} other registrable domain(s) were contacted or attempted during the inspection (${thirdParties.filter(d => d.category === 'UNKNOWN_THIRD_PARTY').length} with no provider-registry match).` : 'No third-party destinations were observed.');
    parts.push('No evidence establishes that any form values were transmitted: forms were not submitted.');
  }
  if (chain.length > 1) parts.push(`The target redirected through ${chain.length - 1} hop(s) before the final page.`);
  return { nodes: nodeList, edges, explanation: parts.join(' '),
    legend: { configuredOnly: 'Dashed edges are configuration (where a form would submit), not observed transmission.' },
    limitations: buildEvidenceCoverage(schema).missing };
}

// ─────────────────────────────────────────────── Trust Breakpoints
export function buildTrustBreakpoints(schema, { domainView, networkView, topology, drift } = {}) {
  const items = new Map();
  const add = bp => {
    const existing = items.get(bp.findingId);
    if (existing) { existing.evidenceRefs = [...new Set([...existing.evidenceRefs, ...bp.evidenceRefs])]; existing.sources = [...new Set([...existing.sources, ...bp.sources])]; return; }
    items.set(bp.findingId, { confidence: null, confidenceNote: 'No calibrated confidence is available for this breakpoint.', status: 'ACTIVE', ...bp });
  };
  const host = domainView?.anatomy?.hostname || hostOf(schema?.target);
  const pageSite = domainView?.anatomy?.registrableDomain || siteOf(host);

  for (const m of arr(domainView?.brand?.mismatches)) add({ findingId: m.findingId, category: 'BRAND_IDENTITY_MISMATCH', dimension: 'SECURITY', title: m.title || 'Brand identity mismatch',
    observed: `Claimed or referenced: ${m.claimed || 'unknown'}; observed domain: ${m.observed || pageSite}.`, whyItMatters: m.whyItMatters,
    evidenceRefs: m.evidenceRefs, classification: m.classification, severity: m.severity || 'MEDIUM', service: 'Identity Intelligence', sources: ['identity'],
    unknown: m.uncertainty || 'Intent and ownership are not established.', resolveBy: 'Confirm the organisation’s official domains from an independent source (for example its verified app or a typed address).', views: ['domain', 'dataflow'] });
  // Hostname indicators: corroborated ones are attached to the identity breakpoint they support;
  // uncorroborated ones are listed as low-severity indicators, never as impersonation findings.
  const indicators = arr(domainView?.structureIndicators);
  for (const s of indicators.filter(x => x.corroborated)) {
    for (const id of s.corroboratedBy) { const target = items.get(id); if (target) target.supportingIndicators = [...new Set([...(target.supportingIndicators || []), s.title])]; }
  }
  for (const s of indicators.filter(x => !x.corroborated)) add({ findingId: s.findingId, category: 'SUSPICIOUS_HOSTNAME_STRUCTURE', dimension: 'VERIFICATION', title: `Indicator: ${s.title}`,
    observed: `Host ${host}.`, whyItMatters: s.whyItMatters, evidenceRefs: s.evidenceRefs, classification: 'DIRECTLY_OBSERVED', severity: 'LOW', service: 'URL Intelligence',
    sources: ['url'], unknown: s.conclusion, resolveBy: 'Corroborating identity evidence (an identity mismatch, the rendered page’s claims, or its destinations).', views: ['domain'], indicatorOnly: true });
  if (domainView?.brand?.claimedBrand && !domainView.brand.mismatches?.length && !domainView.brand.isOfficialBrandDomain) add({ findingId: findingId('unverified-org', pageSite || '', domainView.brand.claimedBrand),
    category: 'UNVERIFIED_ORGANISATION_IDENTITY', dimension: 'VERIFICATION', title: `Claimed identity "${domainView.brand.claimedBrand}" is not verified`, observed: `The page presents itself as ${domainView.brand.claimedBrand}; the domain ${pageSite} could not be linked to it.`,
    whyItMatters: 'Decisions based on who operates the site rest on an unverified claim.', evidenceRefs: [], classification: 'UNKNOWN', severity: 'INFO', service: 'Identity Intelligence', sources: ['identity'],
    unknown: 'Whether the organisation operates this domain.', resolveBy: 'An organisation-validated certificate naming the organisation, or the organisation’s own published domain list.', views: ['domain'], status: 'UNVERIFIED_ASSUMPTION' });

  if (domainView?.tls?.status === 'OBSERVED' && domainView.tls.hostnameMatch === 'SUBJECT_DIFFERS' && domainView.tls.sanStatus !== 'OBSERVED') add({ findingId: findingId('tls-subject', domainView.tls.hostChecked || '', domainView.tls.subject || ''),
    category: 'CERTIFICATE_IDENTITY_MISMATCH', dimension: 'VERIFICATION', title: 'Certificate subject does not name this host', observed: `Subject ${domainView.tls.subject}; host ${domainView.tls.hostChecked}.`,
    whyItMatters: 'The browser accepted the connection, so the host is probably listed in the certificate’s alternative names, which were not captured.', evidenceRefs: domainView.tls.evidenceRefs, classification: 'DIRECTLY_OBSERVED', severity: 'INFO',
    service: 'Identity Intelligence', sources: ['tls'], unknown: 'Subject Alternative Names were not captured.', resolveBy: 'Capture the certificate SAN list.', views: ['domain'], status: 'UNVERIFIED_ASSUMPTION' });

  for (const c of arr(schema?.pageUnderstanding?.concerns)) {
    const map = { SENSITIVE_FORM_CROSS_SITE_DESTINATION: ['UNEXPECTED_FORM_DESTINATION', 'Unexpected form destination'], SENSITIVE_FORM_INSECURE_TRANSPORT: ['UNEXPECTED_FORM_DESTINATION', 'Sensitive form uses insecure transport'],
      PASSWORD_AND_OTP_TOGETHER: ['SENSITIVE_INFORMATION_REQUEST_INCONSISTENCY', 'Password and one-time code requested together'], BRAND_CLAIM_SENSITIVE_REQUEST_OFF_DOMAIN: ['BRAND_IDENTITY_MISMATCH', 'Brand-associated page requests sensitive data off-domain'],
      CONSENT_CHOICE_ASYMMETRY: ['CONSENT_CHOICE_ASYMMETRY', 'Consent choices are not presented evenly'], ML_STRUCTURE_DISAGREEMENT: ['PAGE_PURPOSE_INCONSISTENCY', 'Page purpose classifications disagree'] }[c.code] || ['CONFLICTING_EVIDENCE', c.title];
    add({ findingId: findingId('page', c.code, c.evidencePath || ''), category: map[0], dimension: c.dimension, title: c.title || map[1], observed: c.title, whyItMatters: c.whyItMatters,
      evidenceRefs: evidenceRefs(schema, e => /page|extraction|dom/i.test(`${e.category} ${e.title}`), 3), domPath: c.evidencePath, classification: tier(c.classification),
      severity: c.severity, service: 'Page Understanding', sources: ['page'], unknown: c.doesNotProve ? `Not established: ${c.doesNotProve}` : null,
      resolveBy: c.code === 'SENSITIVE_FORM_CROSS_SITE_DESTINATION' ? 'Use an element trace on the submit control: Trust Layer reports the destination without submitting data.' : 'Review the cited element in the rendered page.', views: ['dataflow', 'network'] });
  }
  // Legacy cross-site credential forms, only when page understanding did not already cover them.
  if (!schema?.pageUnderstanding?.concerns) for (const [i, f] of arr(schema?.liveInspection?.pageExtraction?.forms).entries()) {
    const fh = hostOf(f.action) || f.destinationHost;
    if ((f.hasPassword || f.hasSensitive) && fh && siteOf(fh) !== pageSite) add({ findingId: findingId('page', 'SENSITIVE_FORM_CROSS_SITE_DESTINATION', String(i)), category: 'UNEXPECTED_FORM_DESTINATION', dimension: 'SECURITY',
      title: `Sensitive form configured to submit to ${siteOf(fh)}`, observed: `Form ${i + 1} on ${pageSite} has a ${f.method} action on ${fh}.`, whyItMatters: 'Sensitive information would leave the visible site if submitted.',
      evidenceRefs: evidenceRefs(schema, e => /form|page/i.test(`${e.category} ${e.title}`), 3), classification: 'DIRECTLY_OBSERVED', severity: 'HIGH', service: 'Information Intelligence', sources: ['page'],
      unknown: 'Not established: that any information was transmitted.', resolveBy: 'Trace the submit control with an element trace.', views: ['dataflow'] });
  }

  for (const chain of arr(networkView?.redirectChains)) {
    const cross = chain.hops.filter(h => h.crossSite);
    if (cross.length) add({ findingId: findingId('redirect', chain.hops.map(h => h.host).join('>')), category: 'SUSPICIOUS_REDIRECT', dimension: 'SECURITY', title: `Redirect crosses to ${[...new Set(cross.map(h => siteOf(h.host)))].join(', ')}`,
      observed: chain.hops.map(h => h.host).join(' → '), whyItMatters: 'The page the user ends up on is controlled by a different registrable domain than the link they followed. Common for tracking and login providers, and also for phishing.',
      evidenceRefs: [], classification: 'DIRECTLY_OBSERVED', severity: domainView?.brand?.mismatches?.length ? 'MEDIUM' : 'LOW', service: 'Communication Intelligence', sources: ['redirect'],
      unknown: 'Why the redirect exists.', resolveBy: 'Check whether the final domain is the organisation’s official domain or a known provider.', views: ['network', 'dataflow'] });
  }
  for (const d of arr(networkView?.destinationGroups)) {
    if (d.category !== 'UNKNOWN_THIRD_PARTY') continue;
    const mutating = d.methods.some(m => !['GET', 'HEAD', 'OPTIONS'].includes(m));
    if (!mutating) continue;
    const completed = d.outcomes.ORIGIN_RESPONSE || 0;
    add({ findingId: d.findingId, category: 'UNEXPECTED_EXTERNAL_COMMUNICATION', dimension: 'SECURITY', title: `${d.methods.join('/')} request(s) to unrecognised third party ${d.site}`,
      observed: `${d.requests} request(s); ${completed} got a response, ${(d.outcomes.POLICY_BLOCKED || 0) + (d.outcomes.CLIENT_BLOCKED || 0)} blocked.`,
      whyItMatters: 'Data-carrying requests to an unknown party are worth understanding; many are benign APIs or analytics.', evidenceRefs: [], classification: 'DIRECTLY_OBSERVED',
      severity: completed ? 'MEDIUM' : 'LOW', service: 'Communication Intelligence', sources: ['network'], unknown: 'Request contents are deliberately not inspected; what was sent is unknown. The initiating element was not captured.',
      resolveBy: 'Trace the element you suspect with an element trace to see whether its activation is followed by these requests.', views: ['network', 'dataflow'] });
  }

  for (const f of arr(schema?.integrityAssessment?.findings)) add({ findingId: findingId('integrity', f.findingId || f.category || '', f.title || f.explanation || ''),
    category: /CHOICE/.test(f.category) ? 'CONSENT_CHOICE_ASYMMETRY' : 'PROMISE_REALITY_DISCREPANCY', dimension: 'INTEGRITY', title: f.title || f.category,
    observed: str(f.explanation || f.observed, 300), whyItMatters: str(f.whyItMatters || 'Stated claims and observed behaviour do not align.', 300), evidenceRefs: arr(f.supportingEvidence || f.evidenceRefs).slice(0, 4).map(String),
    classification: tier(f.epistemicTier || 'INFERRED'), severity: f.severity || 'LOW', service: 'Investigation Intelligence (Website Integrity)', sources: ['integrity'],
    unknown: 'Intent; an interface-design or claim discrepancy is not evidence of phishing.', resolveBy: 'Compare the claim with the cited behaviour in the rendered page.', views: ['breakpoints'] });

  // One breakpoint per changed area: related attribute changes (e.g. a new form destination and a
  // new cross-origin form count) describe one underlying change and must not be listed four times.
  const relevantDrift = arr(drift?.differences).filter(x => [DRIFT_CLASS.SECURITY_RELEVANT_CHANGE, DRIFT_CLASS.INTEGRITY_RELEVANT_CHANGE].includes(x.changeClass));
  for (const area of [...new Set(relevantDrift.map(d => d.area))]) {
    const group = relevantDrift.filter(d => d.area === area);
    const security = group.some(d => d.changeClass === DRIFT_CLASS.SECURITY_RELEVANT_CHANGE);
    add({ findingId: findingId('drift-area', drift.current?.caseId || '', area, drift.previous?.version ?? ''), category: area === 'IDENTITY' ? 'HISTORICAL_IDENTITY_CHANGE' : 'BEHAVIOURAL_DRIFT',
      dimension: security ? 'SECURITY' : 'INTEGRITY', title: `${area.toLowerCase()} changed since v${drift.previous?.version} (${new Date(group[0].previousObservedAt).toISOString().slice(0, 10)})`,
      observed: group.map(d => d.difference).join('; '), whyItMatters: [...new Set(group.map(d => d.whyItMatters))].join(' '),
      evidenceRefs: [...new Set(group.flatMap(d => [...arr(d.previousEvidence), ...arr(d.currentEvidence)]))].slice(0, 8), relatedFindingIds: group.map(d => d.findingId),
      classification: 'DIRECTLY_OBSERVED', severity: 'MEDIUM', service: 'Trust Memory', sources: ['drift'], unknown: group[0].uncertainty,
      resolveBy: 'Confirm whether the site announced a redesign or provider change.', views: ['drift'] });
  }

  for (const c of arr(schema?.orchestrationResult?.assessment?.contradictions)) add({ findingId: findingId('contradiction', typeof c === 'string' ? c : c?.description || ''),
    category: 'CONFLICTING_EVIDENCE', dimension: 'VERIFICATION', title: 'Evidence sources disagree', observed: str(typeof c === 'string' ? c : c?.description, 300), whyItMatters: 'The assessment rests on evidence that points in different directions; both sides are kept.',
    evidenceRefs: [], classification: 'CORRELATED', severity: 'INFO', service: 'Investigation Intelligence', sources: ['assessment'], unknown: 'Which source is correct.', resolveBy: 'Collect the missing evidence listed for this case.', views: ['breakpoints'] });
  if (schema?.conflictDetected && schema?.conflictReason) add({ findingId: findingId('contradiction', schema.conflictReason), category: 'CONFLICTING_EVIDENCE', dimension: 'VERIFICATION',
    title: 'Model and observed evidence conflict', observed: str(schema.conflictReason, 300), whyItMatters: 'A prediction and an observation disagree; neither is discarded.', evidenceRefs: evidenceRefs(schema, e => /conflict/i.test(e.title || ''), 3),
    classification: 'CORRELATED', severity: 'INFO', service: 'Investigation Intelligence', sources: ['assessment'], unknown: 'Which signal is right.', resolveBy: 'Rendered-page evidence from Mode C.', views: ['breakpoints'] });

  const order = { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 };
  const list = [...items.values()].sort((a, b) => (order[a.severity] ?? 4) - (order[b.severity] ?? 4));
  return {
    priority: list.filter(b => ['HIGH', 'MEDIUM'].includes(b.severity) && b.status === 'ACTIVE'),
    other: list.filter(b => !['HIGH', 'MEDIUM'].includes(b.severity) && b.status === 'ACTIVE'),
    unverifiedAssumptions: list.filter(b => b.status === 'UNVERIFIED_ASSUMPTION'),
    all: list,
    note: 'Security and integrity breakpoints are kept separate. Severity reflects what the evidence shows, not a verdict; no breakpoint is created from missing data.'
  };
}

// ─────────────────────────────────────────────── Drift Analysis
const SENSITIVE_CATEGORIES = /password|payment|identity_sensitive|otp|card/;
function snapshotFields(record) {
  const snap = record?.normalizedSnapshot || {};
  const forms = arr(snap.page?.forms || snap.forms);
  const has = value => value !== undefined && value !== null;
  return {
    IDENTITY: [
      ['registrableDomain', 'Registrable domain', snap.registrableDomain || record?.registrableDomain],
      ['subdomains', 'Subdomain structure', has(snap.identity?.subdomainHierarchy) ? (snap.identity.subdomainHierarchy || '(none)') : undefined],
      ['claimedBrand', 'Claimed brand', has(snap.identity) ? (snap.identity?.claimedBrand || '(none claimed)') : undefined],
      ['punycode', 'Punycode / confusables', has(snap.identity) ? `${snap.identity?.isPunycode ? 'punycode' : 'no punycode'} / ${snap.identity?.hasHomoglyphs ? 'confusables' : 'none'}` : undefined],
      ['tlsIssuer', 'TLS issuer', snap.identity?.tls?.issuer || undefined],
      ['nameservers', 'Nameservers', arr(snap.identity?.nameservers).length ? snap.identity.nameservers.join(', ') : undefined]
    ],
    PAGE: [
      ['purpose', 'Page purpose', snap.primaryIntent],
      ['formCount', 'Number of forms', has(snap.page) ? String(forms.length) : undefined]
    ],
    INFORMATION: [
      ['sensitiveCategories', 'Sensitive field categories', has(snap.page) ? [...new Set(forms.flatMap(f => arr(f.fieldCategories)).filter(c => SENSITIVE_CATEGORIES.test(c)))].sort().join(', ') || '(none)' : undefined],
      ['passwordPayment', 'Password / payment inputs', has(snap.page) ? `${snap.page.hasPasswordInput ? 'password' : 'no password'} / ${snap.page.hasPaymentInput ? 'payment' : 'no payment'}` : undefined]
    ],
    COMMUNICATION: [
      ['formDestinations', 'Form destinations', has(snap.page) ? [...new Set(forms.map(f => f.destinationOrigin).filter(Boolean))].sort().join(', ') || '(none)' : undefined],
      ['crossOriginForms', 'Cross-origin forms', has(snap.page) ? String(forms.filter(f => f.isCrossOrigin).length) : undefined],
      ['externalDomains', 'External domains', has(snap.behaviour) ? arr(snap.behaviour.externalDomains).slice().sort().join(', ') || '(none)' : undefined],
      ['redirects', 'Redirect path', has(snap.behaviour) ? arr(snap.behaviour.redirects).map(r => r.registrableDomain || r.hostname).join(' → ') || '(no redirects)' : undefined]
    ]
  };
}

function classifyDifference(area, key, prev, curr) {
  const toSet = value => new Set(String(value).split(', ').filter(v => v && !v.startsWith('(')));
  if (key === 'sensitiveCategories' || key === 'passwordPayment') {
    const added = [...toSet(curr)].filter(v => !toSet(prev).has(v));
    if (key === 'passwordPayment') return /no password/.test(prev) && !/no password/.test(curr) || /no payment/.test(prev) && !/no payment/.test(curr)
      ? [DRIFT_CLASS.SECURITY_RELEVANT_CHANGE, 'A password or payment input appeared where none was recorded before.'] : [DRIFT_CLASS.UNEXPLAINED_CHANGE, 'Input requirements changed.'];
    return added.length ? [DRIFT_CLASS.SECURITY_RELEVANT_CHANGE, `Newly requested sensitive categories: ${added.join(', ')}.`] : [DRIFT_CLASS.UNEXPLAINED_CHANGE, 'Some sensitive categories are no longer requested.'];
  }
  if (key === 'formDestinations' || key === 'crossOriginForms') return [DRIFT_CLASS.SECURITY_RELEVANT_CHANGE, 'Where forms are configured to send information changed; a new destination receives whatever users type.'];
  if (['claimedBrand', 'punycode', 'registrableDomain'].includes(key)) return [DRIFT_CLASS.SECURITY_RELEVANT_CHANGE, 'The identity the site presents changed.'];
  if (key === 'purpose') return [DRIFT_CLASS.INTEGRITY_RELEVANT_CHANGE, 'The page now appears to serve a different purpose than before.'];
  if (key === 'externalDomains') {
    // A provider-registry match identifies WHICH service a host belongs to; it does not show that
    // this site's use of it is expected. Stored snapshots record only the host set — not the
    // request type, the initiating element, or whether forms or sensitive inputs route there —
    // so there is not enough context to call any addition benign. Stay cautious.
    const added = [...toSet(curr)].filter(v => !toSet(prev).has(v));
    const removed = [...toSet(prev)].filter(v => !toSet(curr).has(v));
    const describe = hosts => hosts.map(h => { const c = classifyDestination(h, null); return c.provider ? `${h} (registry: ${c.provider})` : `${h} (no registry match)`; }).join(', ');
    const parts = [];
    if (added.length) parts.push(`Newly contacted: ${describe(added)}.`);
    if (removed.length) parts.push(`No longer contacted: ${removed.join(', ')}.`);
    parts.push('Stored observations do not record what was exchanged with these hosts or why, so this change cannot be classified as benign; a registry match describes the provider, not whether its use here is legitimate.');
    return [DRIFT_CLASS.UNEXPLAINED_CHANGE, parts.join(' ')];
  }
  if (['tlsIssuer', 'nameservers'].includes(key)) return [DRIFT_CLASS.UNEXPLAINED_CHANGE, 'Infrastructure changes (certificate authority, DNS provider) are usually routine migrations.'];
  return [DRIFT_CLASS.UNEXPLAINED_CHANGE, 'A recorded attribute changed.'];
}

/**
 * @param {object} schema case schema
 * @param {Array} versions Trust Memory versions for the case's registrable domain (owner-scoped by the caller)
 */
export function buildDriftComparison(schema, versions = []) {
  const list = arr(versions).filter(v => v && Number.isFinite(v.version)).sort((a, b) => a.version - b.version);
  const coverage = { observations: list.length, firstObservedAt: list[0]?.observedAt || null, latestObservedAt: list[list.length - 1]?.observedAt || null,
    periodDays: list.length > 1 ? Math.round((list[list.length - 1].observedAt - list[0].observedAt) / 86_400_000 * 10) / 10 : 0 };
  const timeline = list.map((v, i) => ({ version: v.version, observedAt: v.observedAt, sourceCaseId: v.sourceCaseId, profile: v.sourceProfile, completeness: v.collectionCompleteness,
    isThisCase: v.sourceCaseId === schema?.id,
    changedSincePrevious: i === 0 ? null : ['identity', 'page', 'behaviour'].filter(k => v.fingerprints?.[k] && list[i - 1].fingerprints?.[k] && v.fingerprints[k] !== list[i - 1].fingerprints[k]) }));
  const current = list.find(v => v.sourceCaseId === schema?.id) || list[list.length - 1] || null;
  const previous = current ? [...list].reverse().find(v => v.version < current.version) || null : null;
  if (!current || !previous) {
    return { classification: DRIFT_CLASS.INSUFFICIENT_HISTORICAL_DATA, coverage, timeline, differences: [], comparable: [], notComparable: [],
      summary: list.length ? 'Only one stored observation exists for this website, so no baseline comparison is possible yet.' : 'No stored observation exists for this website in your Trust Memory.',
      engineFindings: arr(schema?.driftAssessment?.findings).length };
  }
  const prevFields = snapshotFields(previous); const currFields = snapshotFields(current);
  const differences = []; const comparable = []; const notComparable = [];
  for (const area of Object.keys(currFields)) {
    currFields[area].forEach(([key, label, currValue], index) => {
      const prevValue = prevFields[area][index][2];
      if (currValue === undefined || prevValue === undefined) { notComparable.push({ area, label, reason: prevValue === undefined && currValue === undefined ? 'Not recorded in either observation.' : `Recorded only in the ${prevValue === undefined ? 'current' : 'previous'} observation.` }); return; }
      comparable.push({ area, label });
      if (String(prevValue) === String(currValue)) return;
      const [changeClass, whyItMatters] = classifyDifference(area, key, String(prevValue), String(currValue));
      differences.push({ findingId: findingId('drift', current.registrableDomain || '', key, String(prevValue), String(currValue)), area, key, label,
        previous: String(prevValue), current: String(currValue), difference: `${label}: "${prevValue}" → "${currValue}"`,
        previousObservedAt: previous.observedAt, currentObservedAt: current.observedAt, firstSeenCurrentAt: current.observedAt,
        previousEvidence: arr(previous.evidenceRefs).slice(0, 4), currentEvidence: arr(current.evidenceRefs).slice(0, 4),
        previousCase: previous.sourceCaseId, currentCase: current.sourceCaseId,
        classification: 'DIRECTLY_OBSERVED', changeClass, whyItMatters,
        uncertainty: `Both values are stored observations (v${previous.version} ${previous.collectionCompleteness}, v${current.version} ${current.collectionCompleteness}); what happened between them was not observed.` });
    });
  }
  const rank = [DRIFT_CLASS.SECURITY_RELEVANT_CHANGE, DRIFT_CLASS.INTEGRITY_RELEVANT_CHANGE, DRIFT_CLASS.UNEXPLAINED_CHANGE, DRIFT_CLASS.BENIGN_CHANGE];
  const classification = differences.length ? rank.find(c => differences.some(d => d.changeClass === c)) : DRIFT_CLASS.NO_SIGNIFICANT_CHANGE;
  return { classification, coverage, timeline, differences, comparable, notComparable,
    previous: { version: previous.version, observedAt: previous.observedAt, caseId: previous.sourceCaseId, completeness: previous.collectionCompleteness },
    current: { version: current.version, observedAt: current.observedAt, caseId: current.sourceCaseId, completeness: current.collectionCompleteness },
    summary: differences.length ? `${differences.length} recorded attribute(s) changed between v${previous.version} and v${current.version}. A change is not evidence of compromise.` : `No recorded attribute changed between v${previous.version} and v${current.version}.`,
    engineFindings: arr(schema?.driftAssessment?.findings).length };
}

/** All five views for one case, built once so they share finding ids and evidence references. */
export function buildCaseIntelligenceViews(schema, { memoryVersions = [] } = {}) {
  const coverage = buildEvidenceCoverage(schema);
  const domain = buildDomainHostView(schema);
  const network = buildNetworkBehaviourView(schema);
  const drift = buildDriftComparison(schema, memoryVersions);
  domain.historical = { classification: drift.classification, differences: drift.differences.filter(d => d.area === 'IDENTITY' || d.key === 'formDestinations' || d.key === 'redirects'),
    coverage: drift.coverage };
  const topology = buildDataFlowTopology(schema, { domainView: domain, networkView: network });
  const breakpoints = buildTrustBreakpoints(schema, { domainView: domain, networkView: network, topology, drift });
  return { version: CASE_VIEWS_VERSION, caseId: schema?.id || null, generatedAt: Date.now(), coverage, domain, network, topology, breakpoints, drift };
}
