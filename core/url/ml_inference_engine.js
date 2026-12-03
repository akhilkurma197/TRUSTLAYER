/**
 * Trust Layer — Unified ML Inference Engine for URL Classification
 * Executes mathematically verified inference using trained weights,
 * feature scaling, Platt logistic calibration, and validation-selected abstention margins.
 */

import { URLFeatureExtractor } from './url_feature_extractor.js';
import MODEL_V1 from '../../models/url_model_v1/model.json' with { type: 'json' };
import { HOST_MODEL, scoreHost } from './host_model.js';
import { URL_MODEL, scoreUrl } from './url_model.js';
import { BrandRegistry } from '../identity/brand_registry.js';
import { isUserPublishedHost } from './user_content.js';

/** v4 (host and path) unless the operator rolls back: v3 (registrable domain only) or v1 (28 written features). */
const chosenModel = requested => requested || (['v1', 'v3'].includes(process.env.TRUSTLAYER_URL_MODEL) ? process.env.TRUSTLAYER_URL_MODEL : 'v4');
const current = requested => (chosenModel(requested) === 'v3' ? HOST_MODEL : URL_MODEL);

// Try loading candidate model artifact if available
let CANDIDATE_V2 = null;
try {
  const candidateModule = await import('../../models/url_model_candidate_v2/candidate_model.json', { with: { type: 'json' } });
  CANDIDATE_V2 = candidateModule.default;
} catch {
  // Candidate v2 artifact remains optional if not compiled
}

export class MLInferenceEngine {
  /**
   * Returns active model metadata.
   */
  static getActiveModelMetadata(useCandidate = false) {
    if (!useCandidate && chosenModel() !== 'v1') {
      const active = current();
      return { name: active.name, type: active.kind, version: active.version, schemaVersion: active === URL_MODEL ? 'url_features_v4' : 'host_features_v3', trainedAt: null, isCalibrated: true,
        decisionPolicy: { threshold: active.thresholds.elevated, quiet: active.quiet, high: active.thresholds.high } };
    }
    const artifact = (useCandidate && CANDIDATE_V2) ? CANDIDATE_V2 : MODEL_V1;
    return {
      name: artifact.model_name || artifact.modelName,
      type: artifact.model_type || 'regularized_logistic_regression',
      version: artifact.artifactVersion || '1.0.0',
      schemaVersion: artifact.schema_version || artifact.schemaVersion,
      trainedAt: artifact.trained_at || artifact.createdAt,
      isCalibrated: Boolean(artifact.calibration && Number.isFinite(artifact.calibration.slope)),
      decisionPolicy: artifact.decisionPolicy || { threshold: 0.5, abstentionMargin: 0.12 }
    };
  }

  /**
   * Performs real ML inference on a URL string or extracted feature vector.
   *
   * @param {string|object} urlOrExtraction 
   * @param {object} [options]
   * @param {boolean} [options.useCandidate=false]
   * @returns {object} Standardized ML Prediction outcome
   */
  static predict(urlOrExtraction, { useCandidate = false, model: requested = null } = {}) {
    let extraction = null;
    let url = '';

    if (typeof urlOrExtraction === 'string') {
      url = urlOrExtraction;
      extraction = URLFeatureExtractor.extract(url);
    } else if (urlOrExtraction && urlOrExtraction.extractionStatus) {
      extraction = urlOrExtraction;
      url = extraction.parsed?.normalizedUrl || '';
    } else {
      return this._errorResult(url, 'Invalid input for ML inference');
    }

    if (extraction.extractionStatus !== 'SUCCESS') {
      return this._errorResult(url, extraction.error || 'Feature extraction failed');
    }

    const { featureVector, parsed, features } = extraction;
    if (!useCandidate && chosenModel(requested) !== 'v1') return this._learnedResult(url, parsed, features, chosenModel(requested));
    const model = (useCandidate && CANDIDATE_V2) ? CANDIDATE_V2 : MODEL_V1;
    const weights = model.weights || [];
    const bias = model.bias || 0;
    const means = model.scaler?.means || [];
    const stds = model.scaler?.stds || [];
    const schema = URLFeatureExtractor.SCHEMA;

    // Feature validation & scaling
    if (!Array.isArray(featureVector) || featureVector.length !== schema.length) {
      return this._errorResult(url, `Feature dimension mismatch: expected ${schema.length}, got ${featureVector?.length}`);
    }

    let logit = bias;
    const contributions = [];

    for (let j = 0; j < featureVector.length; j++) {
      let xVal = featureVector[j];
      // Missing or non-finite value handling
      if (!Number.isFinite(xVal)) {
        xVal = means[j] || 0;
      }

      const mean = means[j] || 0;
      const std = (stds[j] && stds[j] > 0) ? stds[j] : 1;
      const normX = (xVal - mean) / std;
      const weight = weights[j] || 0;
      const contribution = parseFloat((weight * normX).toFixed(4));

      logit += contribution;

      contributions.push({
        name: schema[j].name,
        value: xVal,
        normalizedValue: parseFloat(normX.toFixed(4)),
        weight,
        contribution,
        description: schema[j].description
      });
    }

    // Sigmoid / Platt Calibration
    let probPhishing = 0.5;
    const calibration = model.calibration;

    if (calibration && Number.isFinite(calibration.slope) && Number.isFinite(calibration.intercept)) {
      // Applied Platt Sigmoid: P = 1 / (1 + exp(-(slope * logit + intercept)))
      const calibratedLogit = calibration.slope * logit + calibration.intercept;
      const boundedLogit = Math.max(Math.min(calibratedLogit, 35), -35);
      probPhishing = parseFloat((1 / (1 + Math.exp(-boundedLogit))).toFixed(4));
    } else {
      // Standard Sigmoid
      const boundedLogit = Math.max(Math.min(logit, 20), -20);
      probPhishing = parseFloat((1 / (1 + Math.exp(-boundedLogit))).toFixed(4));
    }

    const probLegit = parseFloat((1 - probPhishing).toFixed(4));

    // Decision Policy & Abstention Evaluation
    let prediction = 'LEGITIMATE';
    let confidenceLevel = 'HIGH';
    let abstain = false;
    let abstainReason = null;

    if (model.decisionPolicy && Number.isFinite(model.decisionPolicy.threshold)) {
      const { threshold, abstentionMargin = 0 } = model.decisionPolicy;
      const distance = Math.abs(probPhishing - threshold);

      if (distance < abstentionMargin) {
        prediction = 'UNCERTAIN';
        confidenceLevel = 'LOW';
        abstain = true;
        abstainReason = `Calibrated probability (${probPhishing}) falls within the uncertainty margin [${(threshold - abstentionMargin).toFixed(2)}, ${(threshold + abstentionMargin).toFixed(2)}].`;
      } else if (probPhishing >= threshold) {
        prediction = 'PHISHING';
        confidenceLevel = probPhishing >= 0.85 ? 'CRITICAL' : 'HIGH';
      } else {
        prediction = 'LEGITIMATE';
        confidenceLevel = probPhishing <= 0.15 ? 'HIGH' : 'MODERATE';
      }
    } else {
      // Legacy fixed thresholds: [0.38, 0.62]
      if (probPhishing >= 0.38 && probPhishing <= 0.62) {
        prediction = 'UNCERTAIN';
        confidenceLevel = 'LOW';
        abstain = true;
        abstainReason = 'URL lexical signals are inconclusive. Deep HTTP/page observation required.';
      } else if (probPhishing > 0.62) {
        prediction = 'PHISHING';
        confidenceLevel = probPhishing >= 0.85 ? 'CRITICAL' : 'HIGH';
      } else {
        prediction = 'LEGITIMATE';
        confidenceLevel = probPhishing <= 0.15 ? 'HIGH' : 'MODERATE';
      }
    }

    // Top Contributing Features Ranking
    const topContributing = contributions
      .filter(c => Math.abs(c.contribution) > 0.05)
      .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
      .slice(0, 6);

    return {
      status: 'SUCCESS',
      url: parsed?.normalizedUrl || url,
      hostname: parsed?.hostname || '',
      protocol: parsed?.protocol || '',
      pathname: parsed?.pathname || '/',
      modelName: model.model_name || model.modelName || 'URL-ML-Engine',
      modelVersion: model.artifactVersion || '1.0.0',
      isCalibrated: Boolean(calibration && Number.isFinite(calibration.slope)),
      probabilityPhishing: probPhishing,
      probabilityLegitimate: probLegit,
      prediction,
      confidenceLevel,
      abstain,
      abstainReason,
      topContributingFeatures: topContributing,
      rawFeatures: features,
      schema
    };
  }

  /** The calibrated score of a learned model, in the same shape as the earliest model's result. */
  static _learnedResult(url, parsed, features, version) {
    const active = current(version);
    const pathAware = active === URL_MODEL;
    const scored = pathAware ? scoreUrl(parsed?.normalizedUrl || url) : scoreHost(parsed?.hostname || url);
    // A name with no registered domain (localhost, an intranet name) is outside what the model learned.
    if (!scored || !scored.host.includes('.') && !scored.host.includes(':')) return this._errorResult(url, 'No registrable domain to assess');
    // Names reserved for tests and private use cannot exist on the public web, so a model of public names says nothing.
    if (/\.(?:test|example|invalid|localhost|local|internal)$/.test(scored.host)) return this._errorResult(url, 'A reserved or private-use name is outside what the URL model covers');
    const p = scored.probability;
    const { elevated, high } = active.thresholds;
    const uncertain = p >= active.quiet && p < elevated;
    // The model judges letters, so a well-known name can score high. Reference data wins for a listed official
    // domain (never for pages anyone can publish on a platform).
    const listed = !isUserPublishedHost(parsed?.hostname, parsed?.isPrivateSuffix) && Boolean(BrandRegistry.findBrandByDomain(parsed?.registrableDomain || '')?.officialDomains.includes(parsed?.registrableDomain));
    const prediction = listed ? 'LEGITIMATE' : p >= elevated ? 'PHISHING' : uncertain ? 'UNCERTAIN' : 'LEGITIMATE';
    return {
      status: 'SUCCESS', url: parsed?.normalizedUrl || url, hostname: parsed?.hostname || '', protocol: parsed?.protocol || '', pathname: parsed?.pathname || '/',
      modelName: active.name, modelVersion: active.version, isCalibrated: true,
      probabilityPhishing: p, probabilityLegitimate: Math.round((1 - p) * 10000) / 10000,
      prediction, abstain: !listed && uncertain, abstainReason: !listed && uncertain ? 'The address alone does not separate this from legitimate sites.' : null, officialDomainListed: listed,
      confidenceLevel: listed ? 'MODERATE' : p >= high ? 'HIGH' : uncertain ? 'LOW' : 'MODERATE', scope: pathAware ? 'HOST_AND_PATH' : 'HOST_NAME_ONLY', strength: listed ? 'QUIET' : p >= high ? 'HIGH' : p >= elevated ? 'ELEVATED' : uncertain ? 'UNCERTAIN' : 'QUIET',
      topContributingFeatures: [], rawFeatures: features, hostFeatures: scored.features, schema: URLFeatureExtractor.SCHEMA
    };
  }

  static _errorResult(url, errorMsg) {
    return {
      status: 'EXTRACTION_ERROR',
      url,
      hostname: '',
      modelName: chosenModel() !== 'v1' ? current().name : MODEL_V1.model_name || 'URL-ML-Engine',
      modelVersion: chosenModel() !== 'v1' ? current().version : '1.0.0',
      isCalibrated: false,
      probabilityPhishing: null,
      probabilityLegitimate: null,
      prediction: 'UNCERTAIN',
      confidenceLevel: 'NONE',
      abstain: true,
      abstainReason: errorMsg,
      topContributingFeatures: [],
      rawFeatures: null,
      schema: URLFeatureExtractor.SCHEMA
    };
  }
}
