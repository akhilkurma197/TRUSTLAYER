/**
 * Trust Layer — State replay engine.
 *
 * Every verified transition stores a multi-signal ELEMENT IDENTITY (role, tag, type,
 * accessible name, DOM path, structural context, form membership, position). Replay
 * re-acquires each element in the CURRENT observation by scoring those signals and
 * refuses to act unless one candidate is clearly best — it never clicks "something
 * similar". After every replayed step the resulting state is checked against the
 * recorded one; a mismatch stops the branch and is recorded with its reason.
 *
 * Revisited states are compared with their earlier observation (elements, dialogs,
 * visual regions, resource origins); earlier observations are kept, never overwritten.
 */
import { compareVisualHashes, regionName } from './visual_hash.js';

export const REPLAY_MIN_SCORE = 6;
export const REPLAY_MIN_MARGIN = 2;
export const STATE_MATCH_SIMILARITY = 0.7;

const norm = v => String(v || '').replace(/\s+/g, ' ').trim().toLowerCase();
const parentPath = ref => String(ref || '').split('>').slice(0, -1).join('>');

export function identityOf(element) {
  if (!element) return null;
  return { role: element.role || null, tag: element.tag, type: element.type || null, name: norm(element.name).slice(0, 120), ref: element.ref, context: parentPath(element.ref),
    formRef: element.formRef || null, box: element.box ? { x: element.box.x, y: element.box.y, w: element.box.w, h: element.box.h } : null, visualOnly: element.visualOnly === true };
}

/** Score every candidate; accept only a confident, unambiguous best match. */
export function reacquire(identity, perception) {
  if (!identity || !perception) return { element: null, reason: 'No identity or observation to match against.' };
  const candidates = [...(perception.elements || []), ...(perception.pointerTargets || []).map(p => ({ ...p, visualOnly: true, visible: true }))].filter(e => e.visible !== false && !e.disabled);
  const scored = candidates.map(e => {
    let score = 0;
    const signals = [];
    if (identity.name && norm(e.name) === identity.name) { score += 4; signals.push('accessible name'); }
    else if (identity.name && norm(e.name).includes(identity.name.slice(0, 24)) && identity.name.length >= 6) { score += 2; signals.push('partial name'); }
    if (e.tag === identity.tag) { score += 1; signals.push('tag'); }
    if ((e.role || null) === identity.role) { score += 1; signals.push('role'); }
    if ((e.type || null) === identity.type) { score += 1; signals.push('type'); }
    if (e.ref === identity.ref) { score += 2; signals.push('DOM path'); }
    else if (parentPath(e.ref) === identity.context) { score += 1; signals.push('structural context'); }
    if (identity.formRef && e.formRef === identity.formRef) { score += 1; signals.push('form'); }
    if (identity.box && e.box) {
      const d = Math.hypot((e.box.x + e.box.w / 2) - (identity.box.x + identity.box.w / 2), (e.box.y + e.box.h / 2) - (identity.box.y + identity.box.h / 2));
      if (d < 60) { score += 1; signals.push('visual location'); }
    }
    return { e, score, signals };
  }).sort((a, b) => b.score - a.score);
  const [best, second] = scored;
  if (!best || best.score < REPLAY_MIN_SCORE) return { element: null, score: best?.score || 0, reason: `No element matched the recorded identity confidently (best score ${best?.score || 0} < ${REPLAY_MIN_SCORE}).` };
  if (second && best.score - second.score < REPLAY_MIN_MARGIN) return { element: null, score: best.score, reason: `Ambiguous: two elements match the recorded identity almost equally (${best.score} vs ${second.score}); replay stops rather than guessing.` };
  return { element: best.e, score: best.score, signals: best.signals };
}

const names = p => new Set((p?.elements || []).filter(e => e.visible).map(e => `${e.tag}:${norm(e.name)}`));
export function stateSimilarity(a, b) {
  const A = names(a), B = names(b);
  if (!A.size && !B.size) return 1;
  let i = 0; for (const x of A) if (B.has(x)) i++;
  return i / (A.size + B.size - i);
}

/** Compare a revisited state with its earlier observation. Pure: returns a diff, mutates nothing. */
export function compareStates(earlier, later) {
  const before = names(earlier.perception), after = names(later.perception);
  const added = [...after].filter(x => !before.has(x)), removed = [...before].filter(x => !after.has(x));
  const visual = earlier.visualHash && later.visualHash ? compareVisualHashes(earlier.visualHash, later.visualHash) : null;
  const originsBefore = new Set((earlier.perception?.resourceOrigins || []).map(r => r.origin)), originsAfter = new Set((later.perception?.resourceOrigins || []).map(r => r.origin));
  return {
    similarity: Number(stateSimilarity(earlier.perception, later.perception).toFixed(2)),
    elementsAdded: added.slice(0, 20), elementsRemoved: removed.slice(0, 20),
    dialogsBefore: earlier.perception?.openDialogs ?? null, dialogsAfter: later.perception?.openDialogs ?? null,
    visualRegionsChanged: visual?.comparable ? visual.regionDistances.map((d, i) => (d > 10 ? regionName(i) : null)).filter(Boolean) : null,
    resourceOriginsAdded: [...originsAfter].filter(o => !originsBefore.has(o)).slice(0, 10), resourceOriginsRemoved: [...originsBefore].filter(o => !originsAfter.has(o)).slice(0, 10),
    titleChanged: (earlier.perception?.title || '') !== (later.perception?.title || '')
  };
}

/** Visual difference between two states (which screen regions changed), when both have hashes. */
export function visualDiff(hashA, hashB) {
  if (!hashA || !hashB) return null;
  const cmp = compareVisualHashes(hashA, hashB);
  if (!cmp.comparable) return null;
  return { changedRegions: cmp.regionDistances.map((d, i) => (d > 10 ? regionName(i) : null)).filter(Boolean), globalDistance: cmp.globalDistance };
}
