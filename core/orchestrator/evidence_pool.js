/**
 * Trust Layer — Shared Evidence Pool & Replay Manager
 * Enforces evidence integrity, provenance, freshness, and case isolation.
 * Prevents cross-case contamination and preserves conflicting observations.
 */

import { EVIDENCE_PROVENANCE } from '../case_schema.js';
import { EPISTEMIC_TIER } from './contracts.js';

export const DEFAULT_EVIDENCE_TTL_MS = 5 * 60_000; // 5 minutes

export class EvidencePool {
  constructor({ caseId, targetUrl, maxAgeMs = DEFAULT_EVIDENCE_TTL_MS, now = () => Date.now(), idPrefix = 'E' } = {}) {
    if (typeof caseId !== 'string' || !caseId) throw new TypeError('EvidencePool requires a caseId.');
    this.caseId = caseId;
    // 'E' by default; 'OE' when merged into a case that already has its own E-ids.
    this.idPrefix = typeof idPrefix === 'string' && /^[A-Z]{1,3}$/.test(idPrefix) ? idPrefix : 'E';
    this.targetUrl = targetUrl || '';
    this.targetOrigin = this._safeOrigin(targetUrl);
    this.maxAgeMs = maxAgeMs;
    this.now = now;

    this.items = new Map(); // id -> EvidenceRecord
    this.conflicts = [];
    this.reusedCount = 0;
  }

  _safeOrigin(url) {
    try {
      const u = new URL(url);
      return ['http:', 'https:'].includes(u.protocol) ? u.origin : null;
    } catch {
      return null;
    }
  }

  /**
   * Add new directly collected or derived evidence to this case.
   */
  addEvidence({
    type = EVIDENCE_PROVENANCE.OBSERVED,
    category,
    title,
    detail,
    data = {},
    epistemicTier = EPISTEMIC_TIER.DIRECTLY_OBSERVED,
    source = 'orchestrator'
  }) {
    const counter = this.items.size + 1;
    const id = `${this.idPrefix}-${String(counter).padStart(3, '0')}`;
    const timestamp = this.now();

    const record = {
      id,
      caseId: this.caseId,
      type: Object.values(EVIDENCE_PROVENANCE).includes(type) ? type : EVIDENCE_PROVENANCE.UNKNOWN,
      category: category || 'general',
      title: String(title || 'Evidence').slice(0, 200),
      detail: String(detail || '').slice(0, 1000),
      data: data && typeof data === 'object' ? data : {},
      epistemicTier: Object.values(EPISTEMIC_TIER).includes(epistemicTier) ? epistemicTier : EPISTEMIC_TIER.UNKNOWN,
      source,
      timestamp,
      freshness: 'live'
    };

    this.items.set(id, record);
    this._detectPotentialConflicts(record);
    return record;
  }

  /**
   * Import reusable evidence from Quick Protection into Deep Investigation.
   * Strictly validates compatibility, freshness, and scope.
   */
  importReusableEvidence(candidateList = []) {
    if (!Array.isArray(candidateList)) return { imported: 0, rejected: 0, reasons: [] };

    let imported = 0;
    let rejected = 0;
    const reasons = [];

    for (const item of candidateList) {
      if (!item || typeof item !== 'object') {
        rejected++;
        reasons.push('Invalid evidence object structure.');
        continue;
      }

      // 1. Freshness check
      const age = this.now() - (item.timestamp || item.ts || 0);
      if (age < 0 || age > this.maxAgeMs) {
        rejected++;
        reasons.push(`Evidence '${item.id || item.title}' is stale (${age}ms old, max ${this.maxAgeMs}ms).`);
        continue;
      }

      // 2. Scope / Target Origin compatibility check
      const itemTarget = item.targetUrl || item.target || item.data?.targetUrl;
      if (itemTarget && this.targetOrigin) {
        const itemOrigin = this._safeOrigin(itemTarget);
        if (itemOrigin && itemOrigin !== this.targetOrigin) {
          rejected++;
          reasons.push(`Evidence '${item.id || item.title}' targets origin '${itemOrigin}' which mismatches case origin '${this.targetOrigin}'.`);
          continue;
        }
      }

      // 3. Simulated / Fake evidence rejection
      if (item.type === EVIDENCE_PROVENANCE.SIMULATED) {
        rejected++;
        reasons.push(`Simulated evidence '${item.id}' rejected from production investigation.`);
        continue;
      }

      // Safe to import — assign new case-bound ID, keep origin reference
      const counter = this.items.size + 1;
      const newId = `${this.idPrefix}-${String(counter).padStart(3, '0')}`;
      const record = {
        id: newId,
        caseId: this.caseId,
        type: item.type || EVIDENCE_PROVENANCE.DERIVED,
        category: item.category || 'imported',
        title: item.title || 'Imported Quick Protection Evidence',
        detail: item.detail || '',
        data: item.data || {},
        epistemicTier: item.epistemicTier || EPISTEMIC_TIER.CORRELATED,
        source: item.source || 'quick_protection_replay',
        originalSource: typeof item.originalSource === 'string' ? item.originalSource.slice(0, 80) : null,
        handoffSource: item.handoffSource === 'quick_protection_handoff' ? item.handoffSource : null,
        timestamp: item.timestamp || item.ts || this.now(),
        freshness: 'replayed',
        originalEvidenceId: item.id || null
      };

      this.items.set(newId, record);
      imported++;
      this.reusedCount++;
      this._detectPotentialConflicts(record);
    }

    return { imported, rejected, reasons };
  }

  /**
   * Resolve an array of evidence IDs, returning only verified records belonging to this pool.
   */
  resolveEvidenceRefs(refs = []) {
    if (!Array.isArray(refs)) return [];
    const resolved = [];
    for (const ref of refs) {
      if (typeof ref === 'string' && this.items.has(ref)) {
        resolved.push(this.items.get(ref));
      }
    }
    return resolved;
  }

  /**
   * Internal conflict and contradiction detector.
   * If two signals disagree, keep both and record the discrepancy.
   */
  _detectPotentialConflicts(newRecord) {
    for (const [id, existing] of this.items.entries()) {
      if (id === newRecord.id) continue;

      // Model vs Rule disagreement
      if (
        (newRecord.data?.modelPrediction === 'LEGITIMATE' && existing.data?.ruleClassification === 'PHISHING') ||
        (newRecord.data?.ruleClassification === 'PHISHING' && existing.data?.modelPrediction === 'LEGITIMATE')
      ) {
        this.conflicts.push({
          type: 'MODEL_VS_RULES_CONFLICT',
          evidenceIds: [existing.id, newRecord.id],
          description: `Evidence ${existing.id} and ${newRecord.id} disagree on risk classification.`
        });
      }

      // Claimed vs Observed entity mismatch
      if (
        newRecord.category === 'entity' && existing.category === 'entity' &&
        newRecord.data?.claimedEntity && existing.data?.observedEntity &&
        newRecord.data.claimedEntity.toLowerCase() !== existing.data.observedEntity.toLowerCase()
      ) {
        this.conflicts.push({
          type: 'ENTITY_MISMATCH',
          evidenceIds: [existing.id, newRecord.id],
          description: `Claimed entity '${newRecord.data.claimedEntity}' conflicts with observed entity '${existing.data.observedEntity}'.`
        });
      }
    }
  }

  /**
   * Export all evidence for case schema serialization.
   */
  toArray() {
    return Array.from(this.items.values());
  }

  /**
   * Get all recorded contradictions.
   */
  getContradictions() {
    return [...this.conflicts];
  }
}
