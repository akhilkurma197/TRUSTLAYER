/**
 * Trust Layer — Brand & Service Provider Knowledge Registry
 * Authoritative registry of primary brand domains, official services,
 * known third-party authentication/payment providers, and CDNs.
 */

import { damerauLevenshteinDistance, lexicalSimilarity, normalizeLeetSubstitutions, analyzeHomoglyphs } from './homoglyphs.js';

export const AUTHORITATIVE_BRANDS = [
  {
    id: 'brand_paypal',
    name: 'PayPal',
    keywords: ['paypal'],
    officialDomains: ['paypal.com', 'paypal.me', 'paypal-community.com'],
    authDomains: ['paypal.com'],
    industry: 'Financial & Payments'
  },
  {
    id: 'brand_google',
    name: 'Google',
    keywords: ['google', 'gmail'],
    officialDomains: ['google.com', 'google.co.uk', 'google.co.in', 'google.ca', 'google.de', 'google.fr', 'google.com.au', 'gmail.com', 'youtube.com'],
    authDomains: ['accounts.google.com'],
    industry: 'Technology & Cloud'
  },
  {
    id: 'brand_microsoft',
    name: 'Microsoft',
    keywords: ['microsoft', 'office365', 'outlook', 'azure', 'onedrive'],
    officialDomains: ['microsoft.com', 'live.com', 'office.com', 'office365.com', 'azure.com', 'outlook.com', 'onedrive.com', 'bing.com'],
    authDomains: ['login.microsoftonline.com', 'login.live.com', 'account.activedirectory.windowsazure.com'],
    industry: 'Technology & Cloud'
  },
  {
    id: 'brand_apple',
    name: 'Apple',
    keywords: ['apple', 'icloud'],
    officialDomains: ['apple.com', 'icloud.com', 'me.com', 'apple.co.uk'],
    authDomains: ['appleid.apple.com', 'idmsa.apple.com'],
    industry: 'Consumer Technology'
  },
  {
    id: 'brand_amazon',
    name: 'Amazon',
    keywords: ['amazon', 'aws'],
    officialDomains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.in', 'amazon.ca', 'amazon.co.jp', 'aws.amazon.com'],
    authDomains: ['amazon.com', 'signin.aws.amazon.com'],
    industry: 'E-Commerce & Cloud'
  },
  {
    id: 'brand_chase',
    name: 'JPMorgan Chase',
    keywords: ['chase', 'jpmorgan'],
    officialDomains: ['chase.com', 'jpmorgan.com', 'jpmorganchase.com'],
    authDomains: ['chase.com'],
    industry: 'Banking'
  },
  {
    id: 'brand_wellsfargo',
    name: 'Wells Fargo',
    keywords: ['wellsfargo'],
    officialDomains: ['wellsfargo.com'],
    authDomains: ['wellsfargo.com'],
    industry: 'Banking'
  },
  {
    id: 'brand_bankofamerica',
    name: 'Bank of America',
    keywords: ['bankofamerica', 'bofa'],
    officialDomains: ['bankofamerica.com', 'bofa.com', 'merrilledge.com'],
    authDomains: ['bankofamerica.com'],
    industry: 'Banking'
  },
  {
    id: 'brand_netflix',
    name: 'Netflix',
    keywords: ['netflix'],
    officialDomains: ['netflix.com'],
    authDomains: ['netflix.com'],
    industry: 'Entertainment'
  },
  {
    id: 'brand_facebook',
    name: 'Meta / Facebook',
    keywords: ['facebook', 'meta', 'instagram', 'whatsapp'],
    officialDomains: ['facebook.com', 'meta.com', 'instagram.com', 'whatsapp.com', 'messenger.com', 'fb.com'],
    authDomains: ['facebook.com', 'meta.com'],
    industry: 'Social Media'
  },
  {
    id: 'brand_stripe',
    name: 'Stripe',
    keywords: ['stripe'],
    officialDomains: ['stripe.com', 'stripe.network'],
    authDomains: ['dashboard.stripe.com', 'checkout.stripe.com'],
    industry: 'Payment Processing'
  },
  {
    id: 'brand_dhl',
    name: 'DHL Express',
    keywords: ['dhl'],
    officialDomains: ['dhl.com', 'dhl.de', 'mydhl.express.dhl'],
    authDomains: ['dhl.com'],
    industry: 'Logistics'
  },
  {
    id: 'brand_fedex',
    name: 'FedEx',
    keywords: ['fedex'],
    officialDomains: ['fedex.com'],
    authDomains: ['fedex.com'],
    industry: 'Logistics'
  },
  {
    id: 'brand_github',
    name: 'GitHub',
    keywords: ['github'],
    officialDomains: ['github.com', 'github.io'],
    authDomains: ['github.com'],
    industry: 'Developer Platform'
  }
];

export const KNOWN_SERVICE_PROVIDERS = [
  // Authentication / Identity Providers
  {
    name: 'Google Identity Services (OAuth / SSO)',
    category: 'AUTH_PROVIDER',
    domains: ['accounts.google.com', 'google.com'],
    isTrustAnchor: true
  },
  {
    name: 'Microsoft Entra ID / Live ID',
    category: 'AUTH_PROVIDER',
    domains: ['login.microsoftonline.com', 'login.live.com', 'microsoft.com'],
    isTrustAnchor: true
  },
  {
    name: 'Apple ID Sign-in',
    category: 'AUTH_PROVIDER',
    domains: ['appleid.apple.com', 'apple.com'],
    isTrustAnchor: true
  },
  {
    name: 'Okta Identity',
    category: 'AUTH_PROVIDER',
    domains: ['okta.com', 'oktapreview.com'],
    isTrustAnchor: true
  },
  {
    name: 'Auth0 Identity Platform',
    category: 'AUTH_PROVIDER',
    domains: ['auth0.com', 'auth0.net'],
    isTrustAnchor: true
  },

  // Payment Gateways
  {
    name: 'Stripe Checkout',
    category: 'PAYMENT_GATEWAY',
    domains: ['stripe.com', 'stripe.network', 'checkout.stripe.com'],
    isTrustAnchor: true
  },
  {
    name: 'PayPal Checkout',
    category: 'PAYMENT_GATEWAY',
    domains: ['paypal.com', 'paypalobjects.com'],
    isTrustAnchor: true
  },
  {
    name: 'Razorpay Payments',
    category: 'PAYMENT_GATEWAY',
    domains: ['razorpay.com'],
    isTrustAnchor: true
  },
  {
    name: 'Square / Block',
    category: 'PAYMENT_GATEWAY',
    domains: ['squareup.com', 'square.com'],
    isTrustAnchor: true
  },

  // CDN & Cloud Infrastructure
  {
    name: 'Cloudflare Edge CDN',
    category: 'CDN_INFRASTRUCTURE',
    domains: ['cloudflare.com', 'cloudflare.net', 'pages.dev'],
    isTrustAnchor: true
  },
  {
    name: 'Amazon CloudFront CDN / S3',
    category: 'CDN_INFRASTRUCTURE',
    domains: ['cloudfront.net', 'amazonaws.com', 'aws.amazon.com'],
    isTrustAnchor: true
  },
  {
    name: 'Fastly CDN',
    category: 'CDN_INFRASTRUCTURE',
    domains: ['fastly.net', 'fastly.com'],
    isTrustAnchor: true
  },
  {
    name: 'Akamai Technologies CDN',
    category: 'CDN_INFRASTRUCTURE',
    domains: ['akamai.net', 'akamaiedge.net', 'akamai.com'],
    isTrustAnchor: true
  },
  {
    name: 'Vercel Deployment Platform',
    category: 'CDN_INFRASTRUCTURE',
    domains: ['vercel.app', 'vercel.com'],
    isTrustAnchor: true
  },

  // Analytics & Tags
  {
    name: 'Google Analytics & Tag Manager',
    category: 'ANALYTICS_SERVICE',
    domains: ['google-analytics.com', 'googletagmanager.com'],
    isTrustAnchor: false
  }
];

export class BrandRegistry {
  /**
   * Find brand record by its registrable domain.
   */
  static findBrandByDomain(registrableDomain) {
    if (!registrableDomain) return null;
    const clean = registrableDomain.toLowerCase().trim();
    return AUTHORITATIVE_BRANDS.find(brand =>
      brand.officialDomains.some(d => d === clean || clean.endsWith(`.${d}`))
    ) || null;
  }

  /**
   * Find brand record by brand name or keyword.
   */
  static findBrandByName(name) {
    if (!name || typeof name !== 'string') return null;
    const lower = name.toLowerCase().trim();
    return AUTHORITATIVE_BRANDS.find(brand =>
      brand.name.toLowerCase() === lower ||
      brand.keywords.some(k => lower.includes(k) || k.includes(lower))
    ) || null;
  }

  /**
   * Classify a domain against known legitimate service providers.
   */
  static classifyProvider(domainOrHost) {
    if (!domainOrHost || typeof domainOrHost !== 'string') return null;
    const clean = domainOrHost.toLowerCase().trim();

    for (const provider of KNOWN_SERVICE_PROVIDERS) {
      if (provider.domains.some(d => clean === d || clean.endsWith(`.${d}`))) {
        return {
          isKnownProvider: true,
          category: provider.category,
          name: provider.name,
          isTrustAnchor: provider.isTrustAnchor
        };
      }
    }

    return null;
  }

  /**
   * Identify brand impersonation markers in domain anatomy.
   * Examines:
   * 1. Brand name in subdomain of an unrelated registrable domain.
   * 2. Brand name embedded in registrable domain (e.g. 'paypal-security.com').
   * 3. Homoglyph / typosquat of official brand domains.
   */
  static analyzeDomainImpersonation({ hostname, registrableDomain, subdomains = [] } = {}) {
    if (!hostname || !registrableDomain) return null;

    const hostLower = hostname.toLowerCase();
    const regLower = registrableDomain.toLowerCase();
    const subStr = subdomains.join('.').toLowerCase();

    // 1. If registrable domain IS an official brand domain, it is legitimate!
    const officialBrand = this.findBrandByDomain(regLower);
    if (officialBrand) {
      return {
        isImpersonation: false,
        isLegitimateBrandDomain: true,
        targetedBrand: officialBrand.name,
        brandRecord: officialBrand,
        impersonationType: null,
        confidence: 'STRONGLY_SUPPORTED',
        explanation: `${hostname} is hosted under the official registrable domain for ${officialBrand.name}.`
      };
    }

    // 2. Check for Homoglyphs or Punycode lookalikes
    const homoglyphRes = analyzeHomoglyphs(hostname);
    if (homoglyphRes.hasHomoglyphs || homoglyphRes.hasMixedScript) {
      const canonicalHost = homoglyphRes.canonicalAscii;
      for (const brand of AUTHORITATIVE_BRANDS) {
        for (const officialDomain of brand.officialDomains) {
          if (canonicalHost === officialDomain || canonicalHost.endsWith(`.${officialDomain}`)) {
            return {
              isImpersonation: true,
              isLegitimateBrandDomain: false,
              targetedBrand: brand.name,
              brandRecord: brand,
              impersonationType: 'HOMOGLYPH_IMPERSONATION',
              confidence: 'STRONGLY_SUPPORTED',
              confusables: homoglyphRes.confusables,
              explanation: `Hostname uses Unicode confusable characters to visually mimic ${officialDomain} (${brand.name}).`
            };
          }
        }
      }
    }

    // 3. Check for Misleading Subdomain construction (Brand name in subdomain of unrelated domain)
    for (const brand of AUTHORITATIVE_BRANDS) {
      for (const kw of brand.keywords) {
        // e.g. 'paypal.com' or 'paypal' in subdomains
        if (subdomains.some(s => s === kw || s.includes(kw) || s === `${kw}-com` || s === `${kw}com`)) {
          return {
            isImpersonation: true,
            isLegitimateBrandDomain: false,
            targetedBrand: brand.name,
            brandRecord: brand,
            impersonationType: 'MISLEADING_SUBDOMAIN',
            confidence: 'STRONGLY_SUPPORTED',
            explanation: `Brand identifier '${brand.name}' is placed inside a subdomain of unrelated registrable domain '${regLower}'.`
          };
        }
      }
    }

    // 4. Check for Brand Embedding in Registrable Domain (e.g. 'paypal-security.com', 'chase-login-update.com')
    const regDomainBase = regLower.split('.')[0]; // e.g. 'paypal-security' from 'paypal-security.com'
    const normalizedReg = normalizeLeetSubstitutions(regDomainBase);

    for (const brand of AUTHORITATIVE_BRANDS) {
      for (const kw of brand.keywords) {
        // Must check if keyword is embedded with hyphens or surrounding deceptive terms
        const kwPattern = new RegExp(`(^|[-_.])${kw}([-_.]|$)`, 'i');
        const isEmbedded = kwPattern.test(regDomainBase) || kwPattern.test(normalizedReg);

        if (isEmbedded) {
          return {
            isImpersonation: true,
            isLegitimateBrandDomain: false,
            targetedBrand: brand.name,
            brandRecord: brand,
            impersonationType: 'EMBEDDED_BRAND_DOMAIN',
            confidence: 'SUPPORTED',
            explanation: `Registrable domain '${regLower}' embeds the brand name '${brand.name}' without being an official domain.`
          };
        }
      }
    }

    // 5. Check for Typosquatting (Levenshtein distance 1 or 2 from official domain bases)
    for (const brand of AUTHORITATIVE_BRANDS) {
      for (const officialDomain of brand.officialDomains) {
        const officialBase = officialDomain.split('.')[0];
        if (regDomainBase === officialBase) continue; // Handled earlier if TLD differs

        const dist = damerauLevenshteinDistance(regDomainBase, officialBase);
        const sim = lexicalSimilarity(regDomainBase, officialBase);

        // Typosquat: distance 1, or distance 2 for longer brand names (>= 6 chars)
        if (dist === 1 || (dist === 2 && officialBase.length >= 6 && sim >= 0.75)) {
          return {
            isImpersonation: true,
            isLegitimateBrandDomain: false,
            targetedBrand: brand.name,
            brandRecord: brand,
            impersonationType: 'TYPOSQUAT_IMPERSONATION',
            confidence: 'SUPPORTED',
            similarity: sim,
            distance: dist,
            explanation: `Registrable domain '${regLower}' is a close typosquat (distance ${dist}) of ${officialDomain} (${brand.name}).`
          };
        }
      }
    }

    return {
      isImpersonation: false,
      isLegitimateBrandDomain: false,
      targetedBrand: null,
      impersonationType: null,
      confidence: 'INSUFFICIENT_INFORMATION',
      explanation: 'No known brand impersonation indicators detected in domain lexical structure.'
    };
  }
}
