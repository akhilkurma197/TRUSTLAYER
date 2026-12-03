/**
 * Trust Layer — Advanced Deterministic URL Rule Engine
 * Transparent, evidence-driven anti-phishing rule evaluation with per-rule accounting,
 * exception handling, brand impersonation integration, and explainable evidence.
 */

import {
  URL_RULE_SEVERITY,
  URL_RULE_CATEGORY,
  createUrlRuleFinding
} from './url_contracts.js';
import { BrandRegistry, AUTHORITATIVE_BRANDS } from '../identity/brand_registry.js';
import { RiskAggregator } from '../rules/risk_aggregator.js';
import { isUserPublishedHost } from './user_content.js';

export const URL_RULE_CONFIG_V2 = {
  version: '2.0.0',
  name: 'TrustLayer-URL-Rule-Engine-v2',
  description: 'Deterministic URL risk rules with evidence binding, exception handling, and brand registry integration.',
  updatedAt: '2026-11-24T00:00:00Z',
  thresholds: {
    safeMax: 24,
    reviewMax: 59,
    phishingMin: 60
  },
  categoryCaps: {
    [URL_RULE_CATEGORY.HOST]: 45,
    [URL_RULE_CATEGORY.IDENTITY_IMPERSONATION]: 50,
    [URL_RULE_CATEGORY.STRUCTURE]: 30,
    [URL_RULE_CATEGORY.LEXICAL]: 35,
    [URL_RULE_CATEGORY.ENCODING_OBFUSCATION]: 35,
    [URL_RULE_CATEGORY.CREDENTIAL_DECEPTION]: 50,
    [URL_RULE_CATEGORY.REDIRECT]: 35
  }
};

export class URLRuleEngine {
  static get CONFIG() {
    return URL_RULE_CONFIG_V2;
  }

  /**
   * Evaluates a parsed URL and extracted features against the transparent rule set.
   *
   * @param {object} parsed Output from CanonicalUrlParser or URLParser
   * @param {object} features Output from URLFeatureExtractor.extract()
   * @returns {object} Rule evaluation outcome
   */
  static evaluate(parsed = {}, features = {}) {
    if (!features || Object.keys(features).length === 0) {
      return {
        ruleScore: 0,
        classification: 'UNDER_REVIEW',
        verdict: 'UNDER_REVIEW',
        outcome: 'UNVERIFIED',
        scope: 'URL_STRUCTURE_ONLY',
        isPreliminary: true,
        provenance: 'URL_RULES',
        confidenceLevel: 'NONE',
        rulesEvaluated: [],
        rulesTriggered: [],
        categoryBreakdown: {},
        explanation: 'URL feature extraction was incomplete or missing; review required.',
        configVersion: URL_RULE_CONFIG_V2.version,
        timestamp: Date.now()
      };
    }

    const host = String(parsed.hostname || '').toLowerCase();
    const regDomain = String(parsed.registrableDomain || parsed.domain || host).toLowerCase();
    const subdomains = Array.isArray(parsed.subdomains) ? parsed.subdomains : [];

    // Exception Check: Is this an authoritative brand domain or recognized trusted provider?
    const officialBrand = BrandRegistry.findBrandByDomain(regDomain);
    const knownProvider = BrandRegistry.classifyProvider(host) || BrandRegistry.classifyProvider(regDomain);
    const userPublished = isUserPublishedHost(host, parsed.isPrivateSuffix || features.isPrivateSuffix);
    // A platform's reputation never extends to pages that anyone can publish on it.
    const isTrustAnchor = !userPublished && Boolean((officialBrand && officialBrand.officialDomains.includes(regDomain)) || (knownProvider && knownProvider.isTrustAnchor));

    const rulesEvaluated = [];
    const triggeredRules = [];

    // Helper to evaluate and register rule
    const registerRule = ({
      ruleId,
      name,
      category,
      severity,
      weight,
      condition,
      explanation,
      extractedEvidence = {}
    }) => {
      const triggered = Boolean(condition);
      const evaluation = {
        ruleId,
        id: ruleId,
        name,
        category,
        severity,
        weight,
        triggered,
        contribution: triggered ? weight : 0,
        explanation,
        extractedEvidence,
        epistemicTier: 'DIRECTLY_OBSERVED',
        confidence: 'HIGH'
      };
      rulesEvaluated.push(evaluation);

      if (evaluation.triggered) {
        triggeredRules.push(evaluation);
      }
    };

    // ──────────────────────────────────────────────────────────────────────────
    // 1. RULE: USER_INFO_CREDENTIAL_INJECTION (@ symbol in URL)
    // ──────────────────────────────────────────────────────────────────────────
    const hasAtSymbol = features.num_at_symbols > 0 || (parsed.userinfo && parsed.userinfo.containsAtSymbol);
    registerRule({
      ruleId: 'URL-RULE-001',
      name: 'USER_INFO_CREDENTIAL_INJECTION',
      category: URL_RULE_CATEGORY.CREDENTIAL_DECEPTION,
      severity: URL_RULE_SEVERITY.CRITICAL,
      weight: 45,
      condition: hasAtSymbol,
      explanation: "URL contains RFC 3986 userinfo '@' symbol preceding the host, commonly used to disguise destination hosts.",
      extractedEvidence: { numAtSymbols: features.num_at_symbols, userinfo: parsed.userinfo }
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 2. RULE: BRAND_IMPERSONATION & DECEPTIVE SUBDOMAINS
    // ──────────────────────────────────────────────────────────────────────────
    let impersonationTriggered = false;
    let impersonationEvidence = {};
    let impersonationDesc = '';

    if (!isTrustAnchor) {
      const impRes = BrandRegistry.analyzeDomainImpersonation({
        hostname: host,
        registrableDomain: regDomain,
        subdomains
      });

      if (impRes && impRes.isImpersonation) {
        impersonationTriggered = true;
        impersonationDesc = impRes.explanation || `Hostname mimics authoritative brand ${impRes.targetedBrand}.`;
        impersonationEvidence = impRes;
      } else if (features.has_brand_token_mismatch === 1) {
        impersonationTriggered = true;
        impersonationDesc = `Recognized brand tokens (${(features.detected_brands || []).join(', ')}) appear in subdomain or path of unofficial domain '${regDomain}'.`;
        impersonationEvidence = { detectedBrands: features.detected_brands, domain: regDomain };
      }
    }

    registerRule({
      ruleId: 'URL-RULE-002',
      name: 'BRAND_IMPERSONATION_OR_MISMATCH',
      category: URL_RULE_CATEGORY.IDENTITY_IMPERSONATION,
      severity: URL_RULE_SEVERITY.CRITICAL,
      weight: 40,
      condition: impersonationTriggered,
      explanation: impersonationDesc || 'URL impersonates or embeds recognized brand tokens in an unverified apex domain.',
      extractedEvidence: impersonationEvidence
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 3. RULE: HOMOGLYPH_PUNYCODE_CONFUSABLE
    // ──────────────────────────────────────────────────────────────────────────
    const hasPunycodeOrHomoglyph = (features.has_punycode === 1 || features.has_homoglyphs === 1) && !isTrustAnchor;
    registerRule({
      ruleId: 'URL-RULE-003',
      name: 'HOMOGLYPH_PUNYCODE_CONFUSABLE',
      category: URL_RULE_CATEGORY.IDENTITY_IMPERSONATION,
      severity: URL_RULE_SEVERITY.CRITICAL,
      weight: 35,
      condition: hasPunycodeOrHomoglyph,
      explanation: 'Hostname contains Punycode (xn--) or internationalized Cyrillic/Greek homoglyphs that visually spoof ASCII domains.',
      extractedEvidence: {
        isPunycode: parsed.isPunycode,
        decodedPunycode: parsed.decodedPunycode,
        homoglyphs: parsed.homoglyphs
      }
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 4. RULE: RAW_IP_ADDRESS_AS_HOSTNAME
    // ──────────────────────────────────────────────────────────────────────────
    const isIpHost = features.has_ip_address === 1 || (parsed.ipInfo && parsed.ipInfo.isIp);
    registerRule({
      ruleId: 'URL-RULE-004',
      name: 'RAW_IP_ADDRESS_AS_HOSTNAME',
      category: URL_RULE_CATEGORY.HOST,
      severity: URL_RULE_SEVERITY.HIGH,
      weight: 35,
      condition: isIpHost,
      explanation: 'URL uses a raw IP address literal (IPv4/IPv6/Integer) instead of a registered domain name, bypassing domain reputation.',
      extractedEvidence: { ipInfo: parsed.ipInfo }
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 5. RULE: SUSPICIOUS_HIGH_ABUSE_TLD
    // ──────────────────────────────────────────────────────────────────────────
    const hasSuspiciousTld = features.has_suspicious_tld === 1 && !isTrustAnchor;
    registerRule({
      ruleId: 'URL-RULE-005',
      name: 'SUSPICIOUS_HIGH_ABUSE_TLD',
      category: URL_RULE_CATEGORY.HOST,
      severity: URL_RULE_SEVERITY.MEDIUM,
      weight: 20,
      condition: hasSuspiciousTld,
      explanation: `URL utilizes generic TLD (${parsed.publicSuffix || 'disposable'}) statistically overrepresented in disposable phishing deployments.`,
      extractedEvidence: { tld: parsed.publicSuffix || '' }
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 6. RULE: NON_STANDARD_OR_HIGH_RISK_PORT
    // ──────────────────────────────────────────────────────────────────────────
    const hasPort = features.has_port === 1 || parsed.hasExplicitPort;
    const isHighRiskPort = parsed.isHighRiskPort;
    registerRule({
      ruleId: 'URL-RULE-006',
      name: 'NON_STANDARD_HTTP_PORT',
      category: URL_RULE_CATEGORY.HOST,
      severity: isHighRiskPort ? URL_RULE_SEVERITY.HIGH : URL_RULE_SEVERITY.MEDIUM,
      weight: isHighRiskPort ? 25 : 15,
      condition: hasPort,
      explanation: isHighRiskPort
        ? `URL specifies a high-risk service port (${parsed.port}) commonly blocked by perimeter firewalls.`
        : `URL connects to an explicit non-standard HTTP/HTTPS port (${parsed.port}).`,
      extractedEvidence: { port: parsed.port, isHighRisk: isHighRiskPort }
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 7. RULE: OPEN_REDIRECT_PARAMETER
    // ──────────────────────────────────────────────────────────────────────────
    const hasRedirectParam = Array.isArray(parsed.potentialRedirects) && parsed.potentialRedirects.length > 0;
    registerRule({
      ruleId: 'URL-RULE-007',
      name: 'OPEN_REDIRECT_PARAMETER',
      category: URL_RULE_CATEGORY.REDIRECT,
      severity: URL_RULE_SEVERITY.MEDIUM,
      weight: 20,
      condition: hasRedirectParam,
      explanation: 'URL query contains observable destination parameters pointing to external cross-origin targets, presenting an open redirect hazard.',
      extractedEvidence: { redirects: parsed.potentialRedirects }
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 8. RULE: SUSPICIOUS_URL_OBFUSCATION_ENCODING
    // ──────────────────────────────────────────────────────────────────────────
    const hasObfuscation = (parsed.encoding && (parsed.encoding.hasNestedEncoding || parsed.encoding.hasNullByte)) || features.num_percent_encoded >= 3;
    registerRule({
      ruleId: 'URL-RULE-008',
      name: 'SUSPICIOUS_URL_OBFUSCATION_ENCODING',
      category: URL_RULE_CATEGORY.ENCODING_OBFUSCATION,
      severity: parsed.encoding?.hasNestedEncoding ? URL_RULE_SEVERITY.HIGH : URL_RULE_SEVERITY.MEDIUM,
      weight: parsed.encoding?.hasNestedEncoding ? 25 : 15,
      condition: hasObfuscation,
      explanation: parsed.encoding?.hasNestedEncoding
        ? 'Nested percent-encoding (%25) detected in URL, often used to bypass Web Application Firewall filters.'
        : 'Multiple percent-encoded character entities detected in URL structure.',
      extractedEvidence: { encoding: parsed.encoding, percentCount: features.num_percent_encoded }
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 9. RULE: SENSITIVE_KEYWORD_STACKING
    // ──────────────────────────────────────────────────────────────────────────
    const sensitiveWords = features.sensitive_word_count || 0;
    const hasSensitiveStacking = sensitiveWords >= 2 && !isTrustAnchor;
    registerRule({
      ruleId: 'URL-RULE-009',
      name: 'SENSITIVE_KEYWORD_STACKING',
      category: URL_RULE_CATEGORY.LEXICAL,
      severity: URL_RULE_SEVERITY.MEDIUM,
      weight: 18,
      condition: hasSensitiveStacking,
      explanation: `Multiple high-sensitivity action keywords (count: ${sensitiveWords}) detected in path or query on unverified domain '${regDomain}'.`,
      extractedEvidence: { count: sensitiveWords, regDomain }
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 10. RULE: DEEP_SUBDOMAIN_NESTING
    // ──────────────────────────────────────────────────────────────────────────
    const numSubdomains = subdomains.length || features.num_subdomains || 0;
    const hasDeepSubdomains = numSubdomains >= 3 && !isTrustAnchor;
    registerRule({
      ruleId: 'URL-RULE-010',
      name: 'DEEP_SUBDOMAIN_NESTING',
      category: URL_RULE_CATEGORY.STRUCTURE,
      severity: URL_RULE_SEVERITY.LOW,
      weight: 12,
      condition: hasDeepSubdomains,
      explanation: `URL contains ${numSubdomains} subdomain tiers, often used to simulate official hostnames under disposable infrastructure.`,
      extractedEvidence: { subdomains, count: numSubdomains }
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 11. RULE: EXCESSIVE_HOSTNAME_ENTROPY
    // ──────────────────────────────────────────────────────────────────────────
    const hasHighEntropy = features.hostname_entropy > 3.75 && !isTrustAnchor;
    registerRule({
      ruleId: 'URL-RULE-011',
      name: 'EXCESSIVE_HOSTNAME_ENTROPY',
      category: URL_RULE_CATEGORY.HOST,
      severity: URL_RULE_SEVERITY.MEDIUM,
      weight: 18,
      condition: hasHighEntropy,
      explanation: `Hostname exhibits elevated Shannon entropy (${features.hostname_entropy}), characteristic of Domain Generation Algorithms (DGA) or randomized hosting.`,
      extractedEvidence: { entropy: features.hostname_entropy }
    });

    // ──────────────────────────────────────────────────────────────────────────
    // 12. RULE: KNOWN_URL_SHORTENER
    // ──────────────────────────────────────────────────────────────────────────
    const isShortener = features.is_url_shortener === 1;
    registerRule({
      ruleId: 'URL-RULE-012',
      name: 'KNOWN_URL_SHORTENER',
      category: URL_RULE_CATEGORY.ENCODING_OBFUSCATION,
      severity: URL_RULE_SEVERITY.INFORMATIONAL,
      weight: 8,
      condition: isShortener,
      explanation: 'URL uses a public shortening service (bit.ly, t.co, tinyurl), masking the eventual destination host from immediate inspection.',
      extractedEvidence: { host }
    });

    // ── Generic structural signals: no brand names involved ──
    const nameLabel = regDomain.split('.')[0] || '';
    const suffixInSubdomain = subdomains.some(s => /^(?:com|net|org|co|gov|edu)$/.test(s) || /-(?:com|net|org)$/.test(s));
    registerRule({
      ruleId: 'URL-RULE-013', name: 'DOMAIN_SUFFIX_INSIDE_SUBDOMAIN', category: URL_RULE_CATEGORY.IDENTITY_IMPERSONATION, severity: URL_RULE_SEVERITY.HIGH, weight: 30,
      condition: suffixInSubdomain && !isTrustAnchor,
      explanation: `The subdomain contains a domain ending (such as ".com"), which makes the address read like another site while the real domain is '${regDomain}'.`,
      extractedEvidence: { subdomains, regDomain }
    });
    const actionWords = /(?:login|signin|sign-in|secure|security|account|verify|verification|update|confirm|recover|unlock|billing|webmail|wallet|support|kyc|refund|reward)/g;
    const stacked = nameLabel.includes('-') && (nameLabel.match(actionWords) || []).length >= 1 && (nameLabel.split('-').length >= 3 || (nameLabel.match(actionWords) || []).length >= 2);
    registerRule({
      ruleId: 'URL-RULE-014', name: 'ACTION_WORDS_BUILT_INTO_DOMAIN', category: URL_RULE_CATEGORY.LEXICAL, severity: URL_RULE_SEVERITY.MEDIUM, weight: 20,
      condition: stacked && !isTrustAnchor,
      explanation: `The registrable domain '${regDomain}' is assembled from several hyphenated words including account or login terms.`,
      extractedEvidence: { name: nameLabel }
    });
    const credentialPath = /(?:login|log-in|signin|sign-in|verify|verification|password|passwd|credential|webscr|authenticate|account\/(?:update|confirm|verify))/i.test(String(parsed.pathname || ''));
    const userContentHost = userPublished;
    registerRule({
      ruleId: 'URL-RULE-015', name: 'SIGN_IN_PAGE_ON_SHARED_HOSTING', category: URL_RULE_CATEGORY.CREDENTIAL_DECEPTION, severity: URL_RULE_SEVERITY.MEDIUM, weight: 25,
      condition: userContentHost && (credentialPath || actionWords.test(host) || /(?:login|signin|verify|bank|account|password)/i.test(String(parsed.pathname || ''))) && !isTrustAnchor,
      explanation: 'A sign-in or account page is on a shared hosting domain where anyone can publish.',
      extractedEvidence: { regDomain }
    });
    actionWords.lastIndex = 0;
    registerRule({
      ruleId: 'URL-RULE-016', name: 'URL_NESTED_INSIDE_PATH', category: URL_RULE_CATEGORY.REDIRECT, severity: URL_RULE_SEVERITY.MEDIUM, weight: 15,
      condition: /(?:https?:|https?%3a)(?:\/|%2f){2}/i.test(String(parsed.pathname || '')) && !isTrustAnchor,
      explanation: 'Another web address is embedded in the path.', extractedEvidence: {}
    });
    registerRule({
      ruleId: 'URL-RULE-017', name: 'EXECUTABLE_OR_SCRIPT_DOWNLOAD', category: URL_RULE_CATEGORY.STRUCTURE, severity: URL_RULE_SEVERITY.MEDIUM, weight: 20,
      condition: /\.(?:exe|scr|msi|bat|cmd|ps1|vbs|jar|apk|iso|hta)$/i.test(String(parsed.pathname || '')) && !isTrustAnchor,
      explanation: 'The address points directly at an executable or script file.', extractedEvidence: {}
    });
    registerRule({
      ruleId: 'URL-RULE-018', name: 'SIGN_IN_PATH_WITHOUT_ENCRYPTION', category: URL_RULE_CATEGORY.CREDENTIAL_DECEPTION, severity: URL_RULE_SEVERITY.MEDIUM, weight: 15,
      condition: credentialPath && parsed.protocol === 'http:' && !isTrustAnchor,
      explanation: 'A sign-in or verification path is offered without HTTPS.', extractedEvidence: {}
    });

    // Letter groups that read like one letter ("rn" as "m") or digits standing in for letters.
    const baseName = regDomain.split('.')[0] || '';
    const readsAs = baseName.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd').replace(/1/g, 'l').replace(/0/g, 'o').replace(/5/g, 's');
    const imitated = readsAs !== baseName ? AUTHORITATIVE_BRANDS.find(b => b.officialDomains.some(d => d.split('.')[0] === readsAs) && !b.officialDomains.includes(regDomain)) : null;
    registerRule({
      ruleId: 'URL-RULE-019', name: 'LOOKALIKE_LETTER_SEQUENCE', category: URL_RULE_CATEGORY.IDENTITY_IMPERSONATION, severity: URL_RULE_SEVERITY.HIGH, weight: 40,
      condition: Boolean(imitated) && !isTrustAnchor,
      explanation: imitated ? `'${baseName}' reads like '${readsAs}', a listed name of ${imitated.name}, using look-alike characters.` : 'The name does not imitate a listed brand with look-alike characters.',
      extractedEvidence: { name: baseName, readsAs: imitated ? readsAs : null }
    });
    const query = String(parsed.query || '').replace(/^\?/, '');
    const parameters = query ? query.split('&').filter(Boolean).length : 0;
    registerRule({
      ruleId: 'URL-RULE-020', name: 'MANY_QUERY_PARAMETERS', category: URL_RULE_CATEGORY.STRUCTURE, severity: URL_RULE_SEVERITY.LOW, weight: 8,
      condition: parameters >= 10 && !isTrustAnchor,
      explanation: `The address carries ${parameters} query parameters.`, extractedEvidence: { parameters }
    });
    const redirectsToSignIn = hasRedirectParam && /(?:login|log-in|signin|sign-in|verify|password|account|auth)/i.test(JSON.stringify(parsed.potentialRedirects));
    registerRule({
      ruleId: 'URL-RULE-021', name: 'REDIRECT_TO_SIGN_IN_ELSEWHERE', category: URL_RULE_CATEGORY.REDIRECT, severity: URL_RULE_SEVERITY.MEDIUM, weight: 15,
      condition: redirectsToSignIn && !isTrustAnchor,
      explanation: 'A redirect parameter sends the visitor to a sign-in or account page on another site.', extractedEvidence: {}
    });

    // Deterministic Aggregation with Category Caps
    const aggregateResult = RiskAggregator.aggregate(rulesEvaluated, URL_RULE_CONFIG_V2);

    // Build plain-language explanation
    let explanation = '';
    if (triggeredRules.length === 0) {
      explanation = isTrustAnchor
        ? `No suspicious structural or lexical rules triggered. Host is verified under authoritative domain '${regDomain}'.`
        : 'No suspicious structural, lexical, or obfuscation rules were triggered. URL falls within low-risk threshold.';
    } else {
      const highSeverity = triggeredRules.filter(r => r.severity === URL_RULE_SEVERITY.HIGH || r.severity === URL_RULE_SEVERITY.CRITICAL);
      if (highSeverity.length > 0) {
        explanation = `Flagged by ${triggeredRules.length} rule(s) including high-severity signals: ${highSeverity.map(r => r.name).join(', ')}.`;
      } else {
        explanation = `Triggered ${triggeredRules.length} minor/warning risk signal(s) totaling ${aggregateResult.score} risk points.`;
      }
    }

    return {
      ruleScore: aggregateResult.score,
      classification: aggregateResult.classification,
      verdict: aggregateResult.classification,
      outcome: aggregateResult.classification === 'PHISHING' || aggregateResult.classification === 'UNDER_REVIEW'
        ? 'SUSPICIOUS' : 'UNVERIFIED',
      scope: 'URL_STRUCTURE_ONLY',
      isPreliminary: true,
      provenance: 'URL_RULES',
      confidenceLevel: aggregateResult.classification === 'PHISHING' ? 'HIGH' : 'LOW',
      rulesEvaluated,
      rulesTriggered: triggeredRules,
      categoryBreakdown: aggregateResult.categoryBreakdown,
      explanation,
      configVersion: URL_RULE_CONFIG_V2.version,
      timestamp: Date.now()
    };
  }
}
