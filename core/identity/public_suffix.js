/**
 * Trust Layer — Canonical Public Suffix & Registrable Domain Engine
 * Compliant with Mozilla Public Suffix List (PSL) specification.
 * Automatically loads data/benchmarks/public_suffix_list.dat with embedded fallback.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_PSL_PATH = path.resolve(__dirname, '../../data/benchmarks/public_suffix_list.dat');

// Fallback rules for critical TLDs if PSL file is unreadable
const FALLBACK_RULES = [
  'com', 'org', 'net', 'edu', 'gov', 'mil', 'int', 'io', 'ai', 'co', 'me', 'tv', 'cc', 'info', 'biz', 'xyz', 'top', 'site', 'online', 'app', 'dev', 'cloud',
  'uk', 'co.uk', 'org.uk', 'me.uk', 'gov.uk', 'ac.uk', 'sch.uk', 'net.uk',
  'in', 'co.in', 'net.in', 'org.in', 'gen.in', 'firm.in', 'ind.in', 'nic.in', 'ac.in', 'edu.in', 'gov.in', 'res.in',
  'au', 'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'br', 'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
  'ca', 'qc.ca', 'on.ca', 'bc.ca',
  'cn', 'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
  'de', 'fr', 'nl', 'eu', 'ch', 'es', 'it', 'se', 'no', 'fi', 'dk', 'be', 'at', 'pl', 'cz', 'ru',
  'jp', 'co.jp', 'ne.jp', 'or.jp', 'go.jp', 'ac.jp', 'ad.jp', 'ed.jp',
  'kr', 'co.kr', 'ne.kr', 'or.kr', 're.kr', 'pe.kr', 'go.kr', 'mil.kr', 'ac.kr',
  'nz', 'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz',
  'sg', 'com.sg', 'net.sg', 'org.sg', 'gov.sg', 'edu.sg',
  'za', 'co.za', 'net.za', 'org.za', 'gov.za', 'ac.za',
  'github.io', 'pages.dev', 'vercel.app', 'webflow.io', 'firebaseapp.com', 'cloudfront.net', 'azurewebsites.net', 's3.amazonaws.com'
];

class PublicSuffixEngine {
  constructor(pslPath = DEFAULT_PSL_PATH) {
    this.pslPath = pslPath;
    this.exactRules = new Map(); // rule -> { isPrivate: boolean }
    this.wildcardRules = new Map(); // parent -> { isPrivate: boolean }
    this.exceptionRules = new Map(); // rule without '!' -> { isPrivate: boolean }
    this.isLoaded = false;
    this._loadRules();
  }

  _loadRules() {
    try {
      if (fs.existsSync(this.pslPath)) {
        const content = fs.readFileSync(this.pslPath, 'utf8');
        this._parsePslContent(content);
        this.isLoaded = true;
        return;
      }
    } catch {
      // Fallback
    }

    // Apply fallback
    this._applyFallback();
    this.isLoaded = true;
  }

  _applyFallback() {
    for (const rule of FALLBACK_RULES) {
      const isPrivate = rule.includes('.github.io') || rule.includes('.pages.dev') || rule.includes('.vercel.app') || rule.includes('.webflow.io') || rule.includes('.firebaseapp.com') || rule.includes('.cloudfront.net') || rule.includes('.azurewebsites.net') || rule.includes('.s3.amazonaws.com');
      this.exactRules.set(rule.toLowerCase(), { isPrivate });
    }
  }

  _parsePslContent(content) {
    const lines = content.split(/\r?\n/);
    let isPrivate = false;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line.startsWith('//')) {
        if (line.includes('===BEGIN PRIVATE DOMAINS===')) {
          isPrivate = true;
        }
        continue;
      }

      // Check exception rule: starts with !
      if (line.startsWith('!')) {
        const rule = line.slice(1).toLowerCase();
        this.exceptionRules.set(rule, { isPrivate });
      } else if (line.startsWith('*.')) {
        const parent = line.slice(2).toLowerCase();
        this.wildcardRules.set(parent, { isPrivate });
      } else {
        const rule = line.toLowerCase();
        this.exactRules.set(rule, { isPrivate });
      }
    }
  }

  /**
   * Parse hostname into its public suffix and registrable domain components.
   * @param {string} rawHostname 
   * @returns {{
   *   hostname: string,
   *   publicSuffix: string|null,
   *   registrableDomain: string|null,
   *   subdomains: string[],
   *   subdomainString: string,
   *   isIcann: boolean,
   *   isPrivate: boolean,
   *   isIp: boolean,
   *   isValid: boolean
   * }}
   */
  parse(rawHostname) {
    if (!rawHostname || typeof rawHostname !== 'string') {
      return this._invalid(rawHostname);
    }

    let clean = rawHostname.trim().toLowerCase();
    // Strip trailing dot if present (FQDN)
    if (clean.endsWith('.')) clean = clean.slice(0, -1);
    if (!clean) return this._invalid(rawHostname);

    // Check IP address format (IPv4 or IPv6)
    const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(clean);
    const isIpv6 = clean.startsWith('[') || /^[a-f0-9:]+$/.test(clean) && clean.includes(':');
    if (isIpv4 || isIpv6) {
      return {
        hostname: clean,
        publicSuffix: null,
        registrableDomain: clean,
        subdomains: [],
        subdomainString: '',
        isIcann: false,
        isPrivate: false,
        isIp: true,
        isValid: true
      };
    }

    const labels = clean.split('.').filter(Boolean);
    if (labels.length === 0) return this._invalid(rawHostname);

    // If single label without dots, it is a bare TLD / local name
    if (labels.length === 1) {
      const rule = this.exactRules.get(labels[0]);
      return {
        hostname: clean,
        publicSuffix: labels[0],
        registrableDomain: null,
        subdomains: [],
        subdomainString: '',
        isIcann: rule ? !rule.isPrivate : true,
        isPrivate: rule ? rule.isPrivate : false,
        isIp: false,
        isValid: true
      };
    }

    // Find matching public suffix according to PSL specification
    // 1. Check exception rules (highest priority)
    for (let i = 0; i < labels.length; i++) {
      const candidate = labels.slice(i).join('.');
      if (this.exceptionRules.has(candidate)) {
        // In exception rules, the suffix is candidate minus its first label
        const suffixLabels = labels.slice(i + 1);
        const publicSuffix = suffixLabels.join('.');
        const regDomainLabels = labels.slice(i);
        const registrableDomain = regDomainLabels.join('.');
        const subdomains = labels.slice(0, i);
        const ruleMeta = this.exceptionRules.get(candidate);
        return {
          hostname: clean,
          publicSuffix,
          registrableDomain,
          subdomains,
          subdomainString: subdomains.join('.'),
          isIcann: !ruleMeta.isPrivate,
          isPrivate: ruleMeta.isPrivate,
          isIp: false,
          isValid: true
        };
      }
    }

    // 2. Check exact and wildcard rules to find longest matching suffix
    let longestMatch = null;
    let longestLabelCount = -1;
    let matchMeta = { isPrivate: false };

    for (let i = 0; i < labels.length; i++) {
      const candidate = labels.slice(i).join('.');
      const candidateLabelCount = labels.length - i;

      // Exact rule match
      if (this.exactRules.has(candidate)) {
        if (candidateLabelCount > longestLabelCount) {
          longestMatch = candidate;
          longestLabelCount = candidateLabelCount;
          matchMeta = this.exactRules.get(candidate);
        }
      }

      // Wildcard rule match: e.g. *.ck -> matches any candidate where parent of candidate is wildcard
      // If parent is candidate minus first label: labels.slice(i + 1).join('.')
      if (i + 1 < labels.length) {
        const wildcardParent = labels.slice(i + 1).join('.');
        if (this.wildcardRules.has(wildcardParent)) {
          if (candidateLabelCount > longestLabelCount) {
            longestMatch = candidate;
            longestLabelCount = candidateLabelCount;
            matchMeta = this.wildcardRules.get(wildcardParent);
          }
        }
      }
    }

    // Default rule: If no rule matches, the last label is the TLD / public suffix
    let publicSuffix;
    let isIcann = true;
    let isPrivate = false;

    if (longestMatch) {
      publicSuffix = longestMatch;
      isIcann = !matchMeta.isPrivate;
      isPrivate = matchMeta.isPrivate;
    } else {
      publicSuffix = labels[labels.length - 1];
    }

    const suffixLabels = publicSuffix.split('.');
    const suffixCount = suffixLabels.length;

    // Check if the input hostname IS the public suffix
    if (labels.length <= suffixCount) {
      return {
        hostname: clean,
        publicSuffix,
        registrableDomain: null, // Hostname is a TLD/public suffix itself
        subdomains: [],
        subdomainString: '',
        isIcann,
        isPrivate,
        isIp: false,
        isValid: true
      };
    }

    // Registrable domain is public suffix + one label
    const regDomainLabels = labels.slice(labels.length - suffixCount - 1);
    const registrableDomain = regDomainLabels.join('.');
    const subdomains = labels.slice(0, labels.length - suffixCount - 1);

    return {
      hostname: clean,
      publicSuffix,
      registrableDomain,
      subdomains,
      subdomainString: subdomains.join('.'),
      isIcann,
      isPrivate,
      isIp: false,
      isValid: true
    };
  }

  _invalid(raw) {
    return {
      hostname: String(raw || ''),
      publicSuffix: null,
      registrableDomain: null,
      subdomains: [],
      subdomainString: '',
      isIcann: false,
      isPrivate: false,
      isIp: false,
      isValid: false
    };
  }
}

// Singleton instance
export const publicSuffixEngine = new PublicSuffixEngine();

/**
 * Convenience helper to extract domain anatomy from URL or hostname.
 */
export function parseDomainAnatomy(input) {
  if (!input || typeof input !== 'string') return publicSuffixEngine._invalid(input);
  let host = input.trim();
  try {
    if (host.includes('://')) {
      host = new URL(host).hostname;
    } else if (host.includes('/')) {
      host = new URL(`https://${host}`).hostname;
    }
  } catch {
    // Keep host string
  }
  return publicSuffixEngine.parse(host);
}
