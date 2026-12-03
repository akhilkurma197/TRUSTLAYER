/**
 * Trust Layer — Size-aware context for a local model with a small window.
 *
 * Instructions, system policy and the output schema are never trimmed. A RECORD (any item with an id or an
 * element ref) is sent whole or not at all, so evidence never arrives as a misleading fragment. The data is
 * reduced in this order, and every reduction is reported:
 *   1. free text that is not part of a record (such as a page excerpt) is shortened and visibly marked;
 *   2. whole records are removed, section by section in the caller's drop order, skipping required ones.
 * Records required by a protected record (its evidenceRefs) are required too. If the required content cannot
 * fit, the request is not sent at all.
 *
 * References stay consistent with what is sent: an id that is not included is removed from evidenceRefs and
 * hypothesisIds, and masked wherever a retained text mentions it. `retainedIds` is exactly what was supplied.
 */
import { controlData, wrapUntrusted } from './untrusted_content.js';

const MAX_SECTION_ITEMS = 200;
const TEXT_STEPS = [800, 400, 160];
const CUT = ' ...[text cut]';
const REFERENCE_LISTS = new Set(['evidenceRefs', 'hypothesisIds']);
const RECORD_ID = /\b(?:IV|H)-\d{3,}\b/g;
export const WRAP_OPTIONS = Object.freeze({ maxString: 1500, maxItems: MAX_SECTION_ITEMS });

/** Deliberately conservative: measured JSON ran at about 3.3 ASCII characters per token; other scripts are denser. */
export function estimateTokens(text) {
  const value = String(text || '');
  const nonAscii = value.length - value.replace(/[^\x00-\x7f]/g, '').length;
  return Math.ceil((value.length - nonAscii) / 3 + nonAscii);
}

const identity = item => (item && typeof item === 'object' && !Array.isArray(item) ? item.id || item.ref || null : null);
const isEvidenceLike = id => /^(?:IV|H)-\d{3,}$/.test(id);

/** Longest string anywhere in a value: the wrapper would silently cut one beyond its limit. */
const longest = value => (typeof value === 'string' ? value.length : value && typeof value === 'object' ? Math.max(0, ...Object.values(value).map(longest)) : 0);

/** Shorten free text only. Anything that is a record (has an id or ref) is returned untouched. */
function shortenFreeText(value, max) {
  if (typeof value === 'string') return value.length > max ? `${value.slice(0, max)}${CUT}` : value;
  if (identity(value)) return value;
  if (Array.isArray(value)) return value.map(v => shortenFreeText(v, max));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, shortenFreeText(v, max)]));
  return value;
}

/** Drop references to records that are not in this request. */
function consistent(value, retained, missing, key = '') {
  if (Array.isArray(value)) {
    const list = REFERENCE_LISTS.has(key) ? value.filter(ref => typeof ref !== 'string' || retained.has(ref)) : value;
    return list.map(v => consistent(v, retained, missing));
  }
  if (typeof value === 'string') return key === 'id' || key === 'ref' ? value : value.replace(RECORD_ID, id => (missing.has(id) ? '(record not sent)' : id));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, consistent(v, retained, missing, k)]));
  return value;
}

/**
 * @param {{ trusted?: object, untrusted: object, budgetTokens: number, fixedTokens?: number,
 *           dropOrder?: {key: string, from?: 'start'|'end'}[], protect?: Iterable<string> }} request
 * @returns {{ ok: boolean, trusted: object, untrusted: object, report: object }}
 */
export function fitContext({ trusted = {}, untrusted = {}, budgetTokens, fixedTokens = 0, dropOrder = [], protect = [] }) {
  const keep = new Set(protect);
  const report = { reduced: false, budgetTokens, estimatedTokens: 0, shortenedTo: null, omitted: {}, omittedIds: [], retainedIds: [] };
  const omittedIds = new Set();
  let data = Object.fromEntries(Object.entries(untrusted).map(([k, v]) => [k, Array.isArray(v) ? [...v] : v]));
  const records = () => Object.values(data).filter(Array.isArray).flat().filter(identity);

  // A protected record needs the evidence it points to.
  for (const item of records()) if (keep.has(identity(item))) for (const ref of item.evidenceRefs || []) keep.add(ref);
  for (const list of Object.values(trusted).filter(Array.isArray)) for (const item of list) if (keep.has(identity(item))) for (const ref of item.evidenceRefs || []) keep.add(ref);

  let requiredLost = false;
  const note = (section, item) => {
    report.reduced = true;
    report.omitted[section] = (report.omitted[section] || 0) + 1;
    const id = identity(item);
    if (id) { omittedIds.add(id); if (keep.has(id)) requiredLost = true; }
  };

  for (const [key, value] of Object.entries(data)) {
    if (!Array.isArray(value)) continue;
    let list = value.filter(item => { if (!identity(item) || longest(item) <= WRAP_OPTIONS.maxString) return true; note(key, item); return false; });
    if (list.length > MAX_SECTION_ITEMS) {
      const from = dropOrder.find(d => d.key === key)?.from || 'end';
      const excess = list.length - MAX_SECTION_ITEMS;
      // Required records are kept; the cap falls on the others, from the caller's drop end.
      const order = from === 'start' ? list : [...list].reverse();
      const drop = new Set(order.filter(item => !keep.has(identity(item))).slice(0, excess));
      drop.forEach(item => note(key, item));
      list = list.filter(item => !drop.has(item));
    }
    data[key] = list;
  }

  const view = () => {
    const retained = new Set(records().map(identity));
    const missing = new Set([...omittedIds].filter(isEvidenceLike));
    const control = Object.fromEntries(Object.entries(trusted).map(([k, v]) => [k, Array.isArray(v) ? v.filter(item => !omittedIds.has(identity(item))) : v]));
    return { retained, trusted: consistent(control, retained, missing), untrusted: consistent(data, retained, missing) };
  };
  const size = () => { const v = view(); return fixedTokens + estimateTokens(JSON.stringify(controlData(v.trusted))) + estimateTokens(wrapUntrusted(v.untrusted, WRAP_OPTIONS)); };
  const done = () => {
    const v = view();
    report.estimatedTokens = size();
    report.omittedIds = [...omittedIds];
    report.retainedIds = [...v.retained];
    return { ok: !requiredLost && report.estimatedTokens <= budgetTokens, trusted: v.trusted, untrusted: v.untrusted, report };
  };
  if (size() <= budgetTokens) return done();

  const original = data;
  for (const max of TEXT_STEPS) {
    const next = Object.fromEntries(Object.entries(original).map(([k, v]) => [k, shortenFreeText(v, max)]));
    if (JSON.stringify(next) === JSON.stringify(original)) continue;
    data = next;
    report.reduced = true;
    report.shortenedTo = max;
    if (size() <= budgetTokens) return done();
  }

  // Every trusted section is bounded too: items are only ever removed together with their descriptive text.
  for (const { key, from = 'end' } of dropOrder) {
    if (!Array.isArray(data[key])) continue;
    const items = [...data[key]];
    data = { ...data, [key]: items };
    // Estimate in batches so that a very large section does not cost one serialisation per item.
    while (size() > budgetTokens) {
      const batch = Math.max(1, Math.floor((size() - budgetTokens) / 150));
      let removed = 0;
      for (let i = from === 'start' ? 0 : items.length - 1; removed < batch && i >= 0 && i < items.length; ) {
        if (keep.has(identity(items[i]))) { i += from === 'start' ? 1 : -1; continue; }
        note(key, items.splice(i, 1)[0]);
        removed++;
        if (from !== 'start') i--;
      }
      if (!removed) break;
    }
    if (size() <= budgetTokens) return done();
  }
  return done();
}

export function describeReduction(report) {
  if (!report?.reduced) return null;
  const dropped = Object.entries(report.omitted).map(([section, n]) => `${n} ${section} item(s)`).join(', ');
  return `The model saw reduced context: ${[report.shortenedTo ? `page text shortened to ${report.shortenedTo} characters` : null, dropped ? `${dropped} not sent` : null].filter(Boolean).join('; ')}.`;
}
