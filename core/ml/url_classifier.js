/**
 * Trust Layer — URL Classifier (Canonical Re-export)
 * Maintains backward-compatibility for imports from core/ml/url_classifier.js.
 * All logic now lives in core/url/ml_inference_engine.js.
 */

import { MLInferenceEngine } from '../url/ml_inference_engine.js';

export class URLClassifier {
  static get MODEL_METADATA() {
    return MLInferenceEngine.getActiveModelMetadata(false);
  }

  static predict(url) {
    return MLInferenceEngine.predict(url, { useCandidate: false });
  }
}
