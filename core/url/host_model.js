/**
 * Trust Layer — URL host model v3 inference (hashed character n-gram score + XGBoost trees + Platt calibration).
 * Trained by ml/training/train_host_model.py; features come from host_features.js, the same code used to train.
 * Judges the REGISTRABLE DOMAIN only (the name someone registered). A low score is not evidence that a page is safe.
 */
import MODEL from '../../models/url_model_host_v3/model.json' with { type: 'json' };
import { modelHost, NUMERIC_FEATURES, ngramBuckets, numericFeatures } from './host_features.js';

const sigmoid = x => 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, x))));
const logit = p => { const q = Math.min(1 - 1e-7, Math.max(1e-7, p)); return Math.log(q / (1 - q)); };
const weights = new Map(MODEL.ngram.indices.map((index, i) => [index, MODEL.ngram.weights[i]]));

export const HOST_MODEL = Object.freeze({ name: MODEL.name, version: MODEL.version, kind: MODEL.kind, thresholds: Object.freeze({ ...MODEL.thresholds }),
  /** Below this calibrated score the host looks ordinary; between it and "elevated" the model cannot tell. */
  quiet: 0.2 });

function treeValue(node, values) {
  while (node.leaf === undefined) {
    const value = values[Number(node.split.slice(1))];
    const next = value === undefined || Number.isNaN(value) ? node.missing : Math.fround(value) < Math.fround(node.split_condition) ? node.yes : node.no;
    node = node.children.find(child => child.nodeid === next);
  }
  return node.leaf;
}

/** The calibrated score from ready-made features (also used by the parity test against the trainer). */
export function scoreFeatures(numeric, buckets) {
  const scale = 1 / Math.sqrt(Math.max(1, buckets.length));
  let linear = MODEL.ngram.intercept;
  for (const b of buckets) linear += (weights.get(b) || 0) * scale;
  const gramScore = sigmoid(linear);
  const values = [...numeric, gramScore];
  let margin = MODEL.baseMargin;
  for (const tree of MODEL.trees) margin += treeValue(tree, values);
  const probability = sigmoid(MODEL.calibration.slope * logit(sigmoid(margin)) + MODEL.calibration.intercept);
  return { probability, gramScore };
}

export function scoreHost(host) {
  const canonical = modelHost(host);
  if (!canonical) return null;
  const numeric = numericFeatures(canonical);
  const { probability, gramScore } = scoreFeatures(numeric, ngramBuckets(canonical));
  return { host: canonical, probability: Math.round(probability * 10000) / 10000, gramScore: Math.round(gramScore * 10000) / 10000,
    features: Object.fromEntries(NUMERIC_FEATURES.map((name, i) => [name, numeric[i]])) };
}
