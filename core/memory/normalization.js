/**
 * Trust Layer — Category-Specific Observation Normalization & Deterministic Fingerprinting
 * Strips volatile parameters, timestamps, nonces, analytics query parameters,
 * and randomized DOM element IDs while preserving security-relevant structures.
 */

import { createHash } from 'node:crypto';
import { parseDomainAnatomy } from '../identity/public_suffix.js';

// Query parameters that frequently rotate or contain ephemeral tracking tokens
const VOLATILE_QUERY_PARAMS = new Set([
  'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
  'fbclid', 'gclid', 'gclsrc', 'dclid', 'msclkid', 'twclid',
  '_ga', '_gl', '_hsenc', '_hsmi', 'mc_cid', 'mc_eid',
  'nonce', 'state', 'session', 'session_id', 'sessionid', 'sid',
  'token', 'auth_token', 'access_token', 'csrf', 'csrf_token', 'authenticity_token',
  'ts', 'timestamp', 'time', '_t', '_k', 'cb', 'v', 'ver', 'version', 'rnd', 'cachebuster'
]);

// Field names matching sensitive credentials
const PASSWORD_NAME_REGEX = /(?:password|passwd|pwd|pass)/i;
const PAYMENT_NAME_REGEX = /(?:card.?num|credit.?card|cvv|cvc|card.?exp|routing.?num|bank.?account|account.?num|pan|upi.?vpa)/i;
const IDENTITY_SENSITIVE_REGEX = /(?:ssn|social.?security|passport|national.?id|aadhar|tax.?id)/i;

/**
 * Deterministic SHA-256 hash helper for normalized data structures.
 */
export function hashJson(data) {
  if (data === null || data === undefined) return '';
  const serialized = typeof data === 'string' ? data : JSON.stringify(data);
  return createHash('sha256').update(serialized).digest('hex');
}

/**
 * Normalizes a URL by removing ephemeral query parameters, tracking tags, and fragments.
 */
export function normalizeUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return '';
  try {
    const parsed = new URL(rawUrl);
    // Lowercase protocol and host
    const protocol = parsed.protocol.toLowerCase();
    const host = parsed.hostname.toLowerCase();
    const pathname = parsed.pathname.replace(/\/+$/, '') || '/';

    // Strip volatile query parameters
    const cleanParams = new URLSearchParams();
    const keys = Array.from(parsed.searchParams.keys()).sort();
    for (const key of keys) {
      const lowerKey = key.toLowerCase();
      if (!VOLATILE_QUERY_PARAMS.has(lowerKey) && !lowerKey.startsWith('utm_')) {
        cleanParams.append(key, parsed.searchParams.get(key));
      }
    }

    const search = cleanParams.toString() ? `?${cleanParams.toString()}` : '';
    return `${protocol}//${host}${pathname}${search}`;
  } catch {
    return rawUrl.trim().split('#')[0];
  }
}

/**
 * Normalizes a DOM form structure into a security-focused signature.
 * Strips element IDs and raw values; preserves method, destination, field types, and sensitive presence.
 */
export function normalizeFormSignature(form, baseOrigin = null) {
  if (!form || typeof form !== 'object') return null;

  const rawAction = form.action || form.destinationOrigin || form.actionOrigin || '';
  let normalizedDestinationOrigin = '';
  let normalizedDestinationPath = '';
  let isCrossOrigin = false;

  if (rawAction) {
    try {
      const actionUrl = new URL(rawAction, baseOrigin || 'http://localhost');
      normalizedDestinationOrigin = actionUrl.origin.toLowerCase();
      normalizedDestinationPath = actionUrl.pathname.replace(/\/+$/, '') || '/';
      if (baseOrigin) {
        try {
          const originHost = new URL(baseOrigin).origin.toLowerCase();
          isCrossOrigin = normalizedDestinationOrigin !== originHost;
        } catch {}
      }
    } catch {
      normalizedDestinationOrigin = rawAction;
    }
  }

  // Method normalization (default GET per HTML spec)
  const method = String(form.method || 'GET').toUpperCase();

  // Extract and categorize fields
  const rawFields = Array.isArray(form.inputs) ? form.inputs : (Array.isArray(form.fields) ? form.fields : []);
  let hasPassword = false;
  let hasPayment = false;
  let hasIdentitySensitive = false;
  const normalizedFieldCategories = [];

  for (const field of rawFields) {
    if (!field) continue;
    const name = String(field.name || field.label || '').toLowerCase();
    const type = String(field.type || '').toLowerCase();

    if (type === 'password' || field.isPassword || PASSWORD_NAME_REGEX.test(name)) {
      hasPassword = true;
      normalizedFieldCategories.push('password');
    } else if (PAYMENT_NAME_REGEX.test(name)) {
      hasPayment = true;
      normalizedFieldCategories.push('payment_field');
    } else if (IDENTITY_SENSITIVE_REGEX.test(name)) {
      hasIdentitySensitive = true;
      normalizedFieldCategories.push('identity_sensitive');
    } else if (type === 'email' || name.includes('email') || name.includes('username') || name.includes('login')) {
      normalizedFieldCategories.push('identity_credential');
    } else if (type === 'submit' || type === 'button' || type === 'image') {
      normalizedFieldCategories.push('submit_action');
    } else if (type === 'hidden') {
      // Omit volatile hidden fields like CSRF or timestamps
      if (!VOLATILE_QUERY_PARAMS.has(name)) {
        normalizedFieldCategories.push('hidden_input');
      }
    } else {
      normalizedFieldCategories.push('text_input');
    }
  }

  normalizedFieldCategories.sort();

  return {
    method,
    destinationOrigin: normalizedDestinationOrigin,
    destinationPath: normalizedDestinationPath,
    isCrossOrigin,
    hasPassword,
    hasPayment,
    hasIdentitySensitive,
    fieldCount: rawFields.length,
    fieldCategories: normalizedFieldCategories
  };
}

/**
 * Normalizes an array of forms on a page.
 */
export function normalizePageForms(forms = [], baseOrigin = null) {
  if (!Array.isArray(forms)) return [];
  const normalized = forms
    .map(f => normalizeFormSignature(f, baseOrigin))
    .filter(Boolean);

  // Sort deterministically by destination and method
  normalized.sort((a, b) => {
    const keyA = `${a.destinationOrigin}:${a.destinationPath}:${a.method}`;
    const keyB = `${b.destinationOrigin}:${b.destinationPath}:${b.method}`;
    return keyA.localeCompare(keyB);
  });

  return normalized;
}

/**
 * Normalizes a redirect chain into an ordered sequence of hostnames and relationships.
 */
export function normalizeRedirectChain(chain = []) {
  if (!Array.isArray(chain)) return [];
  return chain.map((hop, index) => {
    const rawDest = hop?.to || hop?.location || (typeof hop === 'string' ? hop : '');
    let hostname = '';
    let registrableDomain = '';
    try {
      const parsed = new URL(rawDest);
      hostname = parsed.hostname.toLowerCase();
      const anatomy = parseDomainAnatomy(hostname);
      registrableDomain = anatomy.registrableDomain || hostname;
    } catch {
      hostname = String(rawDest);
    }

    return {
      step: index + 1,
      hostname,
      registrableDomain,
      relationship: hop?.relationship || (index > 0 ? 'REDIRECT' : 'INITIAL')
    };
  });
}

/**
 * Normalizes external communication domains (XHR, subresources, APIs).
 */
export function normalizeExternalDomains(networkEvents = [], originHost = '') {
  if (!Array.isArray(networkEvents)) return [];
  const domainSet = new Set();
  const originClean = String(originHost || '').toLowerCase();

  for (const event of networkEvents) {
    const urlStr = event?.url || (typeof event === 'string' ? event : '');
    if (!urlStr) continue;
    try {
      const parsed = new URL(urlStr);
      const host = parsed.hostname.toLowerCase();
      if (host && host !== originClean) {
        const anatomy = parseDomainAnatomy(host);
        domainSet.add(anatomy.registrableDomain || host);
      }
    } catch {}
  }

  return Array.from(domainSet).sort();
}

/**
 * Normalizes TLS metadata for drift detection, separating renewals from identity changes.
 */
export function normalizeTlsMetadata(tls) {
  if (!tls || typeof tls !== 'object') return null;
  const cn = String(tls.subjectCN || tls.commonName || '').toLowerCase().trim();
  const sans = Array.isArray(tls.subjectAltNames)
    ? Array.from(new Set(tls.subjectAltNames.map(s => String(s).toLowerCase().trim()))).sort()
    : [];
  const issuer = String(tls.issuer || tls.issuerO || 'Unknown').trim();
  const isSelfSigned = Boolean(tls.isSelfSigned);
  const hostnameMatches = tls.hostnameMatches !== undefined ? Boolean(tls.hostnameMatches) : Boolean(tls.hostnameMatch);

  // Extract certificate validity year bounds (not exact second, to accommodate slight renewals)
  let validFromYear = null;
  let validToYear = null;
  if (tls.validFrom) {
    try { validFromYear = new Date(tls.validFrom).getFullYear(); } catch {}
  }
  if (tls.validTo) {
    try { validToYear = new Date(tls.validTo).getFullYear(); } catch {}
  }

  return {
    subjectCN: cn,
    subjectAltNames: sans,
    issuer,
    isSelfSigned,
    hostnameMatches,
    validFromYear,
    validToYear,
    validityEndTimestamp: tls.validTo ? new Date(tls.validTo).getTime() : null
  };
}

/**
 * Generates structured identity baseline summary.
 */
export function normalizeIdentityObservation(identityResult) {
  if (!identityResult || typeof identityResult !== 'object') return null;

  const claimed = identityResult.claimedIdentity || {};
  const domain = identityResult.observedDomainIdentity || {};
  const infra = identityResult.infrastructureIdentity || {};

  return {
    claimedBrand: claimed.brandName || identityResult.claimedEntity || null,
    claimedPurpose: claimed.claimedPurpose || null,
    officialDomain: claimed.officialDomain || null,
    registrableDomain: domain.registrableDomain || null,
    hostname: domain.hostname || null,
    subdomains: Array.isArray(domain.subdomains) ? domain.subdomains : [],
    subdomainHierarchy: domain.subdomainHierarchy || '',
    isPunycode: Boolean(domain.isPunycode),
    hasHomoglyphs: Boolean(domain.hasHomoglyphs),
    impersonationType: domain.impersonationDetails?.impersonationType || null,
    identityContinuity: identityResult.identityContinuity || identityResult.continuityStatus || 'UNKNOWN',
    tls: normalizeTlsMetadata(infra.tlsCertificate),
    dnsIpCount: Array.isArray(infra.ipAddresses) ? infra.ipAddresses.length : 0,
    nameservers: Array.isArray(infra.nameservers) ? [...infra.nameservers].sort() : []
  };
}

/**
 * Generates full baseline fingerprint bundle for a case observation.
 */
export function buildNormalizedObservationSnapshot({
  targetUrl,
  identityResult = null,
  pageExtraction = null,
  passiveObservation = null,
  pageIntent = null,
  networkEvents = [],
  redirectChain = [],
  forms = []
} = {}) {
  let origin = '';
  let registrableDomain = '';
  try {
    const u = new URL(targetUrl);
    origin = u.origin;
    const anatomy = parseDomainAnatomy(u.hostname);
    registrableDomain = anatomy.registrableDomain || u.hostname;
  } catch {}

  // 1. Identity
  const identity = normalizeIdentityObservation(identityResult);

  // 2. Forms
  const allForms = [
    ...(Array.isArray(forms) ? forms : []),
    ...(pageExtraction?.forms ? pageExtraction.forms : []),
    ...(passiveObservation?.form ? [passiveObservation.form] : [])
  ];
  const normalizedForms = normalizePageForms(allForms, origin);

  // 3. Page Structure & Intent
  const primaryIntent = pageIntent?.pagePurpose?.primary
    || pageIntent?.primary
    || passiveObservation?.context
    || 'INFORMATIONAL';

  const hasOverlay = Boolean(pageExtraction?.hasOverlay || passiveObservation?.overlayDetected);
  const pageStructure = {
    primaryIntent,
    formCount: normalizedForms.length,
    forms: normalizedForms,
    hasOverlay,
    hasPasswordInput: normalizedForms.some(f => f.hasPassword),
    hasPaymentInput: normalizedForms.some(f => f.hasPayment)
  };

  // 4. Behaviour & External Comms
  const externalDomains = normalizeExternalDomains(networkEvents, origin ? new URL(origin).hostname : '');
  const normalizedRedirects = normalizeRedirectChain(redirectChain);
  const behaviour = {
    externalDomains,
    externalDomainCount: externalDomains.length,
    redirects: normalizedRedirects,
    redirectHops: normalizedRedirects.length,
    crossOriginRedirect: normalizedRedirects.some(r => r.relationship === 'CROSS_ORIGIN')
  };

  // Deterministic fingerprints for rapid baseline comparison
  const fingerprints = {
    identity: hashJson(identity),
    infrastructure: hashJson({ tls: identity?.tls, nameservers: identity?.nameservers }),
    page: hashJson(pageStructure),
    behaviour: hashJson(behaviour),
    intent: hashJson({ primaryIntent, formCount: normalizedForms.length })
  };

  return {
    registrableDomain,
    hostname: origin ? new URL(origin).hostname : '',
    identity,
    page: pageStructure,
    behaviour,
    fingerprints,
    // Top-level aliases for convenience and direct access
    forms: normalizedForms,
    externalDomains,
    primaryIntent,
    intent: primaryIntent
  };
}
