/**
 * Trust Layer 2.0 — Structural fingerprints for phishing-kit / template lineage.
 *
 * A fingerprint is a set of independently comparable COMPONENTS. Similarity is
 * reported per component with its definition; there is no blended percentage.
 * A relationship is only proposed when several independent components agree,
 * and it means "structurally related", never "same operator".
 */
import { createHash } from 'node:crypto';
import { compareVisualHashes } from './visual_hash.js';
import { siteOf } from './world_model.js';

export const FINGERPRINT_VERSION = 'tl-structural-fp-v1';
const MINHASH_SIZE = 64;
const h32 = (s, seed) => createHash('sha256').update(`${seed}:${s}`).digest().readUInt32BE(0);

function shingles(tokens, k = 5) {
  const out = new Set();
  for (let i = 0; i + k <= tokens.length; i++) out.add(tokens.slice(i, i + k).join(' '));
  return out;
}
function minhash(set) {
  if (!set.size) return [];
  const sig = new Array(MINHASH_SIZE).fill(0xffffffff);
  for (const item of set) for (let i = 0; i < MINHASH_SIZE; i++) { const v = h32(item, i); if (v < sig[i]) sig[i] = v; }
  return sig;
}
const minhashSimilarity = (a, b) => (!a.length || !b.length ? null : a.filter((v, i) => v === b[i]).length / MINHASH_SIZE);
const jaccard = (a, b) => { if (!a.length && !b.length) return null; const A = new Set(a), B = new Set(b); let i = 0; for (const x of A) if (B.has(x)) i++; return i / (A.size + B.size - i || 1); };

const normaliseFile = url => {
  try {
    const u = new URL(url);
    const base = (u.pathname.split('/').pop() || '').toLowerCase().replace(/[.-][0-9a-f]{6,}(?=\.)/g, '.*').replace(/\d{3,}/g, '#');
    return base || null;
  } catch { return null; }
};

export function buildFingerprint({ perception, visualHash, pageSite }) {
  const site = pageSite || siteOf(perception.url);
  const relationKey = url => (siteOf(url) === site ? 'self' : siteOf(url) || 'unknown');
  const formsByRef = new Map();
  for (const e of perception.elements || []) if (e.formRef && ['input', 'select', 'textarea', 'button'].includes(e.tag)) {
    const list = formsByRef.get(e.formRef) || []; list.push(e.tag === 'button' ? 'button' : (e.type || e.tag)); formsByRef.set(e.formRef, list);
  }
  const destinations = [...new Set((perception.elements || []).filter(e => e.formAction).map(e => {
    try { const u = new URL(e.formAction); return `${siteOf(e.formAction) === site ? 'self' : 'external'}:${u.pathname.replace(/\d+/g, '#').replace(/[^/]+\.(php|aspx?|jsp)$/i, m => m.toLowerCase())}`; } catch { return null; }
  }).filter(Boolean))];
  return {
    version: FINGERPRINT_VERSION,
    components: {
      structure: minhash(shingles(perception.skeleton || [])),
      forms: [...formsByRef.values()].map(list => list.join('|')).sort(),
      scripts: [...new Set((perception.scripts || []).map(u => `${relationKey(u)}/${normaliseFile(u) || '?'}`))].sort(),
      assets: [...new Set([...(perception.images || []), ...(perception.stylesheets || []), ...(perception.icons || [])].map(normaliseFile).filter(Boolean))].sort().slice(0, 120),
      destinations,
      visual: visualHash || null
    },
    generator: perception.metaGenerator || null
  };
}

export const COMPONENT_RULES = Object.freeze({
  structure: { threshold: 0.8, definition: 'MinHash estimate (64 permutations) of Jaccard similarity over 5-token DOM-skeleton shingles.' },
  forms: { threshold: 0.99, definition: 'Exact match of the ordered field-type signature of each form (Jaccard over form signatures).' },
  scripts: { threshold: 0.6, definition: 'Jaccard over script references normalised to (first-party|third-party site)/filename with build hashes removed.' },
  assets: { threshold: 0.6, definition: 'Jaccard over image, stylesheet and icon filenames with build hashes removed.' },
  destinations: { threshold: 0.99, definition: 'Exact match of form-destination path shapes (digits generalised).' },
  visual: { threshold: 12, definition: 'Number of 4×4 screenshot regions whose dHash Hamming distance is ≤ 10 (out of 16).' }
});

/** Compare two fingerprints. Components without data on either side are "not comparable", not "different". */
export function compareFingerprints(a, b) {
  const result = {};
  const ca = a.components, cb = b.components;
  const put = (name, value) => {
    const rule = COMPONENT_RULES[name];
    result[name] = value === null ? { comparable: false } : { comparable: true, value: Number(value.toFixed ? value.toFixed(2) : value), matched: value >= rule.threshold, threshold: rule.threshold, definition: rule.definition };
  };
  put('structure', minhashSimilarity(ca.structure, cb.structure));
  put('forms', ca.forms.length && cb.forms.length ? jaccard(ca.forms, cb.forms) : null);
  put('scripts', ca.scripts.length && cb.scripts.length ? jaccard(ca.scripts, cb.scripts) : null);
  put('assets', ca.assets.length && cb.assets.length ? jaccard(ca.assets, cb.assets) : null);
  put('destinations', ca.destinations.length && cb.destinations.length ? jaccard(ca.destinations, cb.destinations) : null);
  const visual = ca.visual && cb.visual ? compareVisualHashes(ca.visual, cb.visual) : null;
  put('visual', visual?.comparable ? visual.matchedRegionCount : null);
  const comparable = Object.entries(result).filter(([, v]) => v.comparable);
  const matched = comparable.filter(([, v]) => v.matched).map(([k]) => k);
  const differed = comparable.filter(([, v]) => !v.matched).map(([k]) => k);
  const relationship = matched.length >= 3 ? 'STRUCTURALLY_RELATED' : matched.length === 2 ? 'PARTIALLY_SIMILAR' : 'NOT_RELATED';
  return { relationship, matchedComponents: matched, differingComponents: differed, notComparable: Object.keys(result).filter(k => !result[k].comparable), components: result,
    interpretation: relationship === 'STRUCTURALLY_RELATED'
      ? 'Several independent structural components match. This suggests a shared template or kit; it does not establish a shared owner or operator.'
      : relationship === 'PARTIALLY_SIMILAR' ? 'Two components match. Common frameworks and templates can explain this level of similarity.' : 'No meaningful structural relationship was found.' };
}
