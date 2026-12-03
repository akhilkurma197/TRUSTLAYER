/**
 * Trust Layer — Host-name features for the URL model.
 *
 * Used for BOTH training (ml/training/export_host_features.js) and inference, so there is one definition.
 * Only the host name is used: the training data's legitimate URLs are all bare https://www. homepages, so scheme,
 * "www" and path would teach the model the shape of the dataset instead of anything about phishing. Path and query
 * signals are judged by explicit rules (url_signals.js). No brand names appear here.
 */
import { parseDomainAnatomy } from '../identity/public_suffix.js';

export const HASH_BUCKETS = 1 << 18;
const NGRAM_SIZES = [3, 4, 5];
const ACTION_WORDS = ['login', 'log-in', 'signin', 'sign-in', 'secure', 'security', 'account', 'verify', 'verification', 'update', 'confirm', 'auth', 'support', 'service', 'bank', 'wallet', 'pay', 'billing', 'recover', 'unlock', 'webmail', 'alert', 'reward', 'refund', 'kyc'];
const SUFFIX_LIKE = new Set(['com', 'net', 'org', 'co', 'in', 'gov', 'edu', 'io', 'uk']);

export function canonicalHost(value) {
  let host = String(value || '').trim().toLowerCase();
  try { if (host.includes('://')) host = new URL(host).hostname; } catch { return ''; }
  return host.replace(/\.+$/, '').replace(/^www\d?\./, '');
}

/** The part of the host the registrable-domain model judges: the domain someone registered (or was given). */
export function modelHost(value) {
  const host = canonicalHost(value);
  if (!host || /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) return host;
  return parseDomainAnatomy(host).registrableDomain || host;
}

const entropy = text => {
  if (!text) return 0;
  const counts = new Map();
  for (const c of text) counts.set(c, (counts.get(c) || 0) + 1);
  let total = 0;
  for (const n of counts.values()) total -= (n / text.length) * Math.log2(n / text.length);
  return total;
};

export const NUMERIC_FEATURES = Object.freeze(['host_length', 'registrable_label_length', 'label_count', 'subdomain_count', 'subdomain_length', 'hyphen_count', 'registrable_hyphens', 'digit_count', 'digit_ratio',
  'host_entropy', 'registrable_entropy', 'longest_label', 'is_ip', 'is_punycode', 'user_content_suffix', 'suffix_like_label_in_subdomain', 'action_word_count', 'letter_digit_mix', 'consonant_run', 'suffix_length']);

export function numericFeatures(rawHost) {
  const host = canonicalHost(rawHost);
  const anatomy = parseDomainAnatomy(host);
  const ip = Boolean(anatomy.isIp) || /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
  const labels = host.split('.').filter(Boolean);
  const registrable = anatomy.registrableDomain || host;
  const name = ip ? '' : registrable.slice(0, Math.max(0, registrable.indexOf('.'))) || registrable;
  const subdomain = ip || !host.endsWith(registrable) ? '' : host.slice(0, Math.max(0, host.length - registrable.length - 1));
  const subLabels = subdomain ? subdomain.split('.') : [];
  const digits = (host.match(/\d/g) || []).length;
  return [
    host.length, name.length, labels.length, subLabels.length, subdomain.length,
    (host.match(/-/g) || []).length, (name.match(/-/g) || []).length, digits, host.length ? digits / host.length : 0,
    entropy(host), entropy(name), labels.reduce((m, l) => Math.max(m, l.length), 0),
    ip ? 1 : 0, host.includes('xn--') || /[^\x00-\x7f]/.test(host) ? 1 : 0, anatomy.isPrivate ? 1 : 0,
    subLabels.some(l => SUFFIX_LIKE.has(l)) ? 1 : 0,
    ACTION_WORDS.filter(w => host.includes(w)).length,
    /[a-z]\d+[a-z]/.test(name) ? 1 : 0,
    (name.match(/[bcdfghjklmnpqrstvwxz]+/g) || []).reduce((m, r) => Math.max(m, r.length), 0),
    String(anatomy.publicSuffix || '').length
  ].map(v => Math.round(v * 10000) / 10000);
}

/** FNV-1a over UTF-16 code units. */
function bucket(text) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) { hash ^= text.charCodeAt(i); hash = Math.imul(hash, 0x01000193) >>> 0; }
  return hash % HASH_BUCKETS;
}

/** The distinct hashed character n-grams of "^host$". */
export function ngramBuckets(rawHost) {
  const host = `^${canonicalHost(rawHost)}$`;
  const out = new Set();
  for (const n of NGRAM_SIZES) for (let i = 0; i + n <= host.length; i++) out.add(bucket(host.slice(i, i + n)));
  return [...out].sort((a, b) => a - b);
}
