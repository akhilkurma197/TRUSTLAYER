/**
 * Trust Layer — URL Feature Extractor (Canonical Re-export)
 * Maintains backward-compatibility for imports from core/ml/url_features.js.
 * All logic now lives in core/url/url_feature_extractor.js.
 */

export {
  URLFeatureExtractor,
  SUSPICIOUS_TLDS_LIST,
  URL_SHORTENERS_LIST,
  SENSITIVE_KEYWORDS_LIST,
  BRAND_TOKENS_LIST
} from '../url/url_feature_extractor.js';

// Legacy export alias
export { SUSPICIOUS_TLDS_LIST as SUSPICIOUS_TLDS } from '../url/url_feature_extractor.js';
