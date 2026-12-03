/**
 * Trust Layer — URL Parser (Canonical Re-export)
 * Maintains backward-compatibility for imports from core/ml/url_parser.js.
 * All logic now lives in core/url/canonical_url_parser.js.
 */

import { CanonicalUrlParser } from '../url/canonical_url_parser.js';

/**
 * URLParser is a backward-compatible shim wrapping CanonicalUrlParser.
 * Legacy callers expecting .domain, .tld, .subdomains, .isIp, .isPunycode, etc. continue to work.
 */
export class URLParser {
  static normalizeInput(rawInput) {
    return CanonicalUrlParser.normalizeInput(rawInput);
  }

  static parse(input) {
    const result = CanonicalUrlParser.parse(input);
    // Ensure legacy consumers get expected shape
    return {
      ...result,
      // Backward-compat: some old callers use parsed.subdomains as an array
      subdomains: Array.isArray(result.subdomains) ? result.subdomains : [],
      isIp: result.ipInfo?.isIp || result.isIp || false,
      isPunycode: result.isPunycode || false
    };
  }

  static _invalidResult(raw, errorMsg) {
    return CanonicalUrlParser._invalidResult(raw, errorMsg);
  }
}
