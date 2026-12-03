/**
 * Trust Layer — URL model v4 inference (hashed host and path n-gram score + XGBoost trees + Platt calibration).
 * Trained by ml/training/train_url_model_v4.py; features come from url_model_features.js, the same code used to
 * train. Judges the host and path of an address, not the page. A low score is not evidence that a page is safe.
 */
import MODEL from '../../models/url_model_v4/model.json' with { type: 'json' };
import { gramBuckets, NUMERIC_FEATURES, numericFeatures, urlParts } from './url_model_features.js';

const sigmoid = x => 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, x))));
const logit = p => { const q = Math.min(1 - 1e-7, Math.max(1e-7, p)); return Math.log(q / (1 - q)); };
// The n-gram weights are stored sorted by bucket index, so a weight is found by binary search over the arrays as they were parsed.
// Building a map of every bucket (about 450,000) at load cost more than parsing the whole model file; the values are the same.
// If a model file were ever not sorted, the map is built instead, so a lookup can never return a wrong weight.
const GRAM_INDICES = MODEL.ngram.indices, GRAM_WEIGHTS = MODEL.ngram.weights;
const gramsSorted = (() => { for (let i = 1; i < GRAM_INDICES.length; i++) if (GRAM_INDICES[i - 1] >= GRAM_INDICES[i]) return false; return true; })();
const gramMap = gramsSorted ? null : new Map(GRAM_INDICES.map((index, i) => [index, GRAM_WEIGHTS[i]]));
function gramWeight(bucket) {
  if (gramMap) return gramMap.get(bucket) || 0;
  let low = 0, high = GRAM_INDICES.length - 1;
  while (low <= high) {
    const mid = (low + high) >>> 1, value = GRAM_INDICES[mid];
    if (value === bucket) return GRAM_WEIGHTS[mid] || 0;
    if (value < bucket) low = mid + 1; else high = mid - 1;
  }
  return 0;
}

export const URL_MODEL = Object.freeze({ name: MODEL.name, version: MODEL.version, kind: MODEL.kind, thresholds: Object.freeze({ ...MODEL.thresholds }),
  /** Below this calibrated score the address looks ordinary; between it and "elevated" the model cannot tell. */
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
  for (const b of buckets) linear += gramWeight(b) * scale;
  const gramScore = sigmoid(linear);
  let raw = gramScore;
  if (MODEL.trees) {
    const values = [...numeric, gramScore];
    let margin = MODEL.baseMargin;
    for (const tree of MODEL.trees) margin += treeValue(tree, values);
    raw = MODEL.kind === 'mean_of_ngram_and_stacked' ? (sigmoid(margin) + gramScore) / 2 : sigmoid(margin);
  }
  return { probability: sigmoid(MODEL.calibration.slope * logit(raw) + MODEL.calibration.intercept), gramScore };
}

export function scoreUrl(url) {
  const parts = urlParts(url);
  if (!parts) return null;
  const numeric = numericFeatures(parts);
  const { probability, gramScore } = scoreFeatures(numeric, gramBuckets(parts));
  return { host: parts.domain, path: parts.path, probability: Math.round(probability * 10000) / 10000, gramScore: Math.round(gramScore * 10000) / 10000,
    features: Object.fromEntries(NUMERIC_FEATURES.map((name, i) => [name, numeric[i]])) };
}
