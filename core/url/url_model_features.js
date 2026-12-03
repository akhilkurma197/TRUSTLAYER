/**
 * Trust Layer — Host and path features for the URL model (v4). One definition for training and inference.
 *
 * Deliberately NOT used, because in the training data they describe how it was collected rather than phishing:
 *   - scheme and "www."  (legitimate rows usually carry www, phishing rows seldom do),
 *   - the query string   (the legitimate rows have almost none),
 *   - a trailing slash.
 * Query, redirect and encoding signals are judged by the written URL rules instead. No brand names appear here.
 */
import { canonicalHost, modelHost, numericFeatures as hostNumeric, NUMERIC_FEATURES as HOST_NUMERIC } from './host_features.js';

export const GRAM_BUCKETS = 1 << 18;
/** Host grams use buckets [0, 2^18), path grams [2^18, 2^19). */
export const TOTAL_BUCKETS = GRAM_BUCKETS * 2;
const PATH_LIMIT = 160;
const SENSITIVE = /log-?in|sign-?in|verif|account|secur|password|passwd|update|confirm|auth|bank|wallet|billing|payment|recover|unlock|webmail|session/g;

export function urlParts(value) {
  let text = String(value || '').trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text = `http://${text}`;
  let url;
  try { url = new URL(text); } catch { return null; }
  const host = canonicalHost(url.hostname);
  if (!host) return null;
  let path = url.pathname;
  try { path = decodeURIComponent(path); } catch {}
  path = path.toLowerCase().replace(/\/+$/, '').slice(0, PATH_LIMIT);
  return { host, path, domain: modelHost(url.hostname) };
}

const entropy = text => {
  if (!text) return 0;
  const counts = new Map();
  for (const c of text) counts.set(c, (counts.get(c) || 0) + 1);
  let total = 0;
  for (const n of counts.values()) total -= (n / text.length) * Math.log2(n / text.length);
  return total;
};
const count = (text, pattern) => (text.match(pattern) || []).length;

const PATH_NUMERIC = ['path_length', 'path_depth', 'longest_segment', 'path_digit_ratio', 'path_hyphens', 'path_underscores', 'path_dots', 'path_entropy',
  'sensitive_words_in_path', 'domain_like_text_in_path', 'script_extension', 'document_extension', 'binary_extension', 'long_mixed_segment', 'at_in_path', 'tilde_in_path'];
export const NUMERIC_FEATURES = Object.freeze([...HOST_NUMERIC, ...PATH_NUMERIC]);

export function numericFeatures({ host, path }) {
  const segments = path.split('/').filter(Boolean);
  const digits = count(path, /\d/g);
  return [...hostNumeric(host), ...[
    path.length, segments.length, segments.reduce((m, s) => Math.max(m, s.length), 0), path.length ? digits / path.length : 0,
    count(path, /-/g), count(path, /_/g), count(path, /\./g), entropy(path),
    count(path, SENSITIVE), /\.(?:com|net|org|co)(?:\/|$|-|\.)/.test(path) ? 1 : 0,
    /\.(?:php|aspx?|jsp|cgi)$/.test(path) ? 1 : 0, /\.(?:html?|pdf)$/.test(path) ? 1 : 0, /\.(?:exe|scr|msi|apk|zip|rar|iso|bat|js)$/.test(path) ? 1 : 0,
    segments.some(s => s.length >= 20 && /\d/.test(s) && /[a-z]/.test(s)) ? 1 : 0, path.includes('@') ? 1 : 0, path.includes('~') ? 1 : 0
  ].map(v => Math.round(v * 10000) / 10000)];
}

/** FNV-1a over UTF-16 code units. */
function bucket(text) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) { hash ^= text.charCodeAt(i); hash = Math.imul(hash, 0x01000193) >>> 0; }
  return hash % GRAM_BUCKETS;
}

/** Distinct hashed character n-grams of "^host$" and, offset, of the path and its whole words. */
export function gramBuckets({ host, path }) {
  const out = new Set();
  const framed = `^${host}$`;
  for (let n = 3; n <= 5; n++) for (let i = 0; i + n <= framed.length; i++) out.add(bucket(framed.slice(i, i + n)));
  for (const label of host.split(/[.-]/)) if (label) out.add(bucket(`h:${label}`));
  const route = path || '/';
  for (let n = 3; n <= 4; n++) for (let i = 0; i + n <= route.length; i++) out.add(GRAM_BUCKETS + bucket(route.slice(i, i + n)));
  for (const word of route.split(/[^a-z0-9]+/)) if (word && word.length <= 24) out.add(GRAM_BUCKETS + bucket(`w:${word}`));
  return [...out].sort((a, b) => a - b);
}
