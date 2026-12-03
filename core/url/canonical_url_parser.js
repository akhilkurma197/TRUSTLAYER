/**
 * Trust Layer — Canonical URL Parser & Normalizer
 * Robust WHATWG-compliant URL parsing with strict anomaly detection:
 * - Scheme and protocol anomalies (javascript:, data:, file:, missing schemes)
 * - Public Suffix List (PSL) domain anatomy integration
 * - IP addresses (dotted decimal, integer, hex/octal, IPv6)
 * - Homoglyphs, IDN Punycode, and confusables integration
 * - Nested and double percent-encoding
 * - Userinfo credential injection (@)
 * - Open redirect query parameter inspection
 * - Safe canonical representation and token redaction
 */

import { publicSuffixEngine, parseDomainAnatomy } from '../identity/public_suffix.js';
import { analyzeHomoglyphs, decodePunycode } from '../identity/homoglyphs.js';
import { redactSensitiveUrlTokens } from './url_contracts.js';

// Suspicious/Dangerous protocol schemes
const DANGEROUS_SCHEMES = new Set([
  'javascript:', 'data:', 'vbscript:', 'file:', 'blob:', 'about:', 'chrome:', 'res:'
]);

// Query keys frequently abused for unvalidated open redirects
const REDIRECT_PARAM_KEYS = new Set([
  'url', 'redirect', 'redirect_url', 'redirect_uri', 'dest', 'destination',
  'next', 'target', 'return', 'return_to', 'returnto', 'link', 'r', 'u',
  'to', 'goto', 'out', 'view', 'continue', 'forward'
]);

// High-risk or unusual network ports
const HIGH_RISK_PORTS = new Set([
  '21', '22', '23', '25', '53', '69', '110', '135', '137', '138', '139',
  '143', '445', '1433', '1521', '3306', '3389', '5432', '6379', '6667', '27017'
]);

export class CanonicalUrlParser {
  /**
   * Normalizes raw input string into a standard absolute URL.
   * Ensures protocols are standard and removes leading/trailing whitespace.
   */
  static normalizeInput(rawInput) {
    if (!rawInput || typeof rawInput !== 'string') return '';
    let clean = rawInput.trim();

    // Catch obfuscated schemes with whitespace or control characters
    clean = clean.replace(/[\r\n\t]/g, '');

    // If scheme is missing or relative, default to https://
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//i.test(clean)) {
      if (clean.startsWith('//')) {
        clean = 'https:' + clean;
      } else if (!clean.includes('://')) {
        clean = 'https://' + clean;
      }
    }

    return clean;
  }

  /**
   * Evaluates if a hostname string is a raw IP literal (IPv4, IPv6, integer, or hex/octal).
   */
  static parseIpRepresentation(hostname) {
    if (!hostname || typeof hostname !== 'string') {
      return { isIp: false, ipType: null, normalizedIp: null };
    }

    const host = hostname.trim().toLowerCase();

    // Standard IPv4: 192.168.1.1
    const ipv4Regex = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
    const m4 = host.match(ipv4Regex);
    if (m4) {
      const octets = [m4[1], m4[2], m4[3], m4[4]].map(Number);
      if (octets.every(o => o >= 0 && o <= 255)) {
        return { isIp: true, ipType: 'IPV4_STANDARD', normalizedIp: octets.join('.') };
      }
    }

    // IPv6: [2001:db8::1] or bare 2001:db8::1
    const bareIpv6 = host.replace(/^\[|\]$/g, '');
    if (bareIpv6.includes(':') && /^[0-9a-fA-F:]+$/.test(bareIpv6)) {
      return { isIp: true, ipType: 'IPV6', normalizedIp: `[${bareIpv6}]` };
    }

    // Single 32-bit Integer IP representation: http://2130706433 (127.0.0.1)
    if (/^\d{8,10}$/.test(host)) {
      const intVal = parseInt(host, 10);
      if (intVal >= 0 && intVal <= 4294967295) {
        const ip = [
          (intVal >>> 24) & 255,
          (intVal >>> 16) & 255,
          (intVal >>> 8) & 255,
          intVal & 255
        ].join('.');
        return { isIp: true, ipType: 'IPV4_INTEGER', normalizedIp: ip };
      }
    }

    // Hex representation: 0x7f000001 or 0x7f.0.0.1
    if (/^0x[0-9a-fA-F]+/i.test(host)) {
      return { isIp: true, ipType: 'IPV4_HEX_OCTAL', normalizedIp: host };
    }

    return { isIp: false, ipType: null, normalizedIp: null };
  }

  /**
   * Robustly parses raw URL into structured components, domain anatomy,
   * encoding features, credential components, and observable anomalies.
   *
   * @param {string} rawInput 
   * @returns {object} Canonical parsed URL object
   */
  static parse(rawInput) {
    const raw = typeof rawInput === 'string' ? rawInput.trim() : '';
    if (!raw) {
      return this._invalidResult(raw, 'Empty URL string');
    }

    // 1. Detect Protocol Anomalies
    const lowerRaw = raw.toLowerCase();
    const schemeMatch = lowerRaw.match(/^([a-zA-Z0-9+.-]+):/);
    const rawScheme = schemeMatch ? schemeMatch[1] + ':' : '';
    const isDangerousScheme = DANGEROUS_SCHEMES.has(rawScheme);

    if (isDangerousScheme) {
      return this._invalidResult(raw, `Dangerous or non-navigable protocol scheme: ${rawScheme}`, {
        isDangerousScheme: true,
        protocol: rawScheme
      });
    }

    // 2. Normalize and Parse via WHATWG URL
    const normalizedInput = this.normalizeInput(raw);
    let parsedObj;
    try {
      parsedObj = new URL(normalizedInput);
    } catch (err) {
      return this._invalidResult(raw, `URL parsing failed: ${err.message}`);
    }

    const protocol = parsedObj.protocol || 'https:';
    let hostname = (parsedObj.hostname || '').toLowerCase();

    // Guard against protocol token as hostname
    if (['http:', 'https:', 'ftp:', 'ws:', 'wss:', 'http', 'https'].includes(hostname)) {
      return this._invalidResult(raw, 'Malformed URL: Protocol parsed as hostname');
    }

    // 3. Userinfo & Credential-like components
    const hasUserinfo = Boolean(parsedObj.username || parsedObj.password || raw.includes('@'));
    const userinfo = {
      hasUserinfo,
      username: parsedObj.username || '',
      password: parsedObj.password || '',
      containsAtSymbol: raw.includes('@')
    };

    // 4. IP Host Inspection
    const ipInfo = this.parseIpRepresentation(hostname);

    // 5. Homoglyphs & Punycode Analysis
    const homoglyphRes = analyzeHomoglyphs(hostname);
    const isPunycode = hostname.includes('xn--') || /[^\u0000-\u007F]/.test(hostname);
    const decodedPunycode = isPunycode ? decodePunycode(hostname) : hostname;

    // 6. Public Suffix List (PSL) Domain Anatomy
    let domainAnatomy = null;
    let registrableDomain = hostname;
    let publicSuffix = '';
    let subdomains = [];
    let isPrivateSuffix = false;

    if (ipInfo.isIp) {
      registrableDomain = hostname;
      domainAnatomy = {
        hostname,
        registrableDomain: hostname,
        publicSuffix: null,
        subdomains: [],
        subdomainString: '',
        isIcann: false,
        isPrivate: false,
        isIp: true,
        isValid: true
      };
    } else {
      domainAnatomy = parseDomainAnatomy(hostname);
      registrableDomain = domainAnatomy.registrableDomain || hostname;
      publicSuffix = domainAnatomy.publicSuffix || '';
      subdomains = Array.isArray(domainAnatomy.subdomains) ? domainAnatomy.subdomains : [];
      isPrivateSuffix = Boolean(domainAnatomy.isPrivate);
    }

    // 7. Port Inspection
    const port = parsedObj.port || '';
    const hasExplicitPort = Boolean(port && port !== '80' && port !== '443');
    const isHighRiskPort = hasExplicitPort && HIGH_RISK_PORTS.has(port);

    // 8. Encoding & Obfuscation Analysis
    const percentMatches = raw.match(/%[0-9a-fA-F]{2}/g) || [];
    const numPercentEncoded = percentMatches.length;
    // Nested percent encoding: e.g. %252f (%25 is %)
    const hasNestedEncoding = /%25[0-9a-fA-F]{2}/i.test(raw);
    const hasNullByte = raw.includes('%00') || raw.includes('\0');

    // 9. Query & Redirect Parameter Inspection
    const trackingParameters = {};
    const functionalParameters = {};
    const potentialRedirects = [];

    const TRACKING_KEYS = new Set([
      'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
      'fbclid', 'gclid', 'gclsrc', 'dclid', 'msclkid', 'mc_eid', '_ga',
      'ref', 'fref'
    ]);

    for (const [key, val] of parsedObj.searchParams.entries()) {
      const lowerKey = key.toLowerCase();
      if (TRACKING_KEYS.has(lowerKey)) {
        trackingParameters[key] = val;
      } else {
        functionalParameters[key] = val;
      }

      // Check if parameter value is an observable external redirect destination
      if (REDIRECT_PARAM_KEYS.has(lowerKey)) {
        if (/^https?:\/\//i.test(val) || val.startsWith('//')) {
          try {
            const destUrl = new URL(val, parsedObj.origin);
            if (destUrl.origin !== parsedObj.origin) {
              potentialRedirects.push({
                parameterKey: key,
                targetUrl: val,
                targetOrigin: destUrl.origin,
                isCrossOrigin: true
              });
            }
          } catch {
            potentialRedirects.push({
              parameterKey: key,
              targetUrl: val,
              targetOrigin: null,
              isCrossOrigin: true
            });
          }
        }
      }
    }

    // 10. Canonical Clean URL & Redacted URL
    const canonicalObj = new URL(parsedObj.href);
    // Strip nonces and session tracking from clean URL
    for (const key of Object.keys(trackingParameters)) {
      canonicalObj.searchParams.delete(key);
    }
    const cleanNormalizedUrl = canonicalObj.href;
    const redactedUrl = redactSensitiveUrlTokens(parsedObj.href);

    return {
      isValid: true,
      rawInput: raw,
      normalizedUrl: parsedObj.href,
      cleanNormalizedUrl,
      redactedUrl,
      protocol,
      hostname,
      port,
      pathname: parsedObj.pathname || '/',
      query: parsedObj.search || '',
      fragment: parsedObj.hash || '',
      userinfo,
      ipInfo,
      isIp: ipInfo.isIp,
      isPunycode,
      decodedPunycode,
      homoglyphs: homoglyphRes,
      domainAnatomy,
      domain: registrableDomain,
      registrableDomain,
      publicSuffix,
      tld: publicSuffix ? (publicSuffix.startsWith('.') ? publicSuffix : '.' + publicSuffix) : '',
      subdomains,
      subdomainDepth: subdomains.length,
      isPrivateSuffix,
      hasExplicitPort,
      isHighRiskPort,
      encoding: {
        numPercentEncoded,
        hasNestedEncoding,
        hasNullByte
      },
      trackingParameters,
      functionalParameters,
      hasTrackingParams: Object.keys(trackingParameters).length > 0,
      potentialRedirects,
      error: null
    };
  }

  static _invalidResult(raw, errorMsg, extra = {}) {
    return {
      isValid: false,
      rawInput: raw,
      normalizedUrl: '',
      cleanNormalizedUrl: '',
      redactedUrl: redactSensitiveUrlTokens(raw),
      protocol: extra.protocol || '',
      hostname: '',
      port: '',
      pathname: '',
      query: '',
      fragment: '',
      userinfo: { hasUserinfo: false, username: '', password: '', containsAtSymbol: false },
      ipInfo: { isIp: false, ipType: null, normalizedIp: null },
      isIp: false,
      isPunycode: false,
      decodedPunycode: '',
      homoglyphs: { hasHomoglyphs: false, hasMixedScript: false, canonicalAscii: '' },
      domainAnatomy: null,
      domain: '',
      registrableDomain: '',
      publicSuffix: '',
      subdomains: [],
      subdomainDepth: 0,
      isPrivateSuffix: false,
      hasExplicitPort: false,
      isHighRiskPort: false,
      encoding: { numPercentEncoded: 0, hasNestedEncoding: false, hasNullByte: false },
      trackingParameters: {},
      functionalParameters: {},
      hasTrackingParams: false,
      potentialRedirects: [],
      error: errorMsg,
      ...extra
    };
  }
}
