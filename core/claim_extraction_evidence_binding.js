const PAGE_EXTRACTION_PATH = /^pageExtraction\.(?:title|headings|buttons|links|forms)(?:$|\.|\[)/;
const SAFE_ID = /^[A-Za-z0-9:_-]{1,160}$/;

function isExtractionProvenance(ref) {
  return ref && typeof ref === 'object' && !Array.isArray(ref) &&
    ref.source === 'liveInspection.pageExtraction' &&
    typeof ref.path === 'string' && PAGE_EXTRACTION_PATH.test(ref.path);
}

/** Bind the exact page extraction object to its observed ledger record in memory. */
export function bindPageExtractionEvidence({ caseId, snapshot, adapterSnapshot, evidenceRecord } = {}) {
  if (typeof caseId !== 'string' || !SAFE_ID.test(caseId) || !snapshot || typeof snapshot !== 'object' ||
      snapshot !== adapterSnapshot || !evidenceRecord || evidenceRecord.type !== 'OBSERVED' ||
      (evidenceRecord.caseId !== undefined && evidenceRecord.caseId !== caseId) ||
      (evidenceRecord.investigationId !== undefined && evidenceRecord.investigationId !== caseId) ||
      evidenceRecord.category !== 'page' || evidenceRecord.data !== snapshot ||
      typeof evidenceRecord.id !== 'string' || !SAFE_ID.test(evidenceRecord.id)) return null;
  return Object.freeze({
    caseId,
    evidenceId: evidenceRecord.id,
    sourceType: evidenceRecord.type,
    snapshotIdentity: Object.freeze({}),
    snapshot
  });
}

/** Attach private binding references only to exact page-extraction provenance paths. */
export function mapPageExtractionEvidenceReferences({
  caseId, claims, comparisons, evidence, binding, adapterSnapshot
} = {}) {
  if (typeof caseId !== 'string' || !SAFE_ID.test(caseId) || !Array.isArray(claims) || !Array.isArray(comparisons) ||
      !Array.isArray(evidence) || !binding || binding.caseId !== caseId ||
      binding.sourceType !== 'OBSERVED' || binding.snapshot !== adapterSnapshot) return [];
  const records = evidence.filter(item => item?.id === binding.evidenceId);
  if (records.length !== 1 || records[0].type !== 'OBSERVED' || records[0].category !== 'page' ||
      (records[0].caseId !== undefined && records[0].caseId !== caseId) ||
      (records[0].investigationId !== undefined && records[0].investigationId !== caseId) ||
      records[0].data !== binding.snapshot) return [];

  const claimById = new Map();
  for (const claim of claims) {
    if (claim && typeof claim.claimId === 'string') {
      const matches = claimById.get(claim.claimId) || [];
      matches.push(claim);
      claimById.set(claim.claimId, matches);
    }
  }

  return comparisons.map(comparison => {
    if (!comparison || typeof comparison !== 'object' || Array.isArray(comparison) ||
        comparison.status !== 'DISCREPANCY') return comparison;
    const matches = claimById.get(comparison.claimRef) || [];
    if (matches.length !== 1) return comparison;
    const topic = matches[0].normalizedClaim?.topic;
    if (!['PURPOSE', 'PASSWORD_REQUEST', 'PAYMENT_REQUIRED', 'FORM_DESTINATION_PROMISE'].includes(topic)) return comparison;
    const relevantObservedEvidence = Array.isArray(comparison.relevantObservedEvidence)
      ? comparison.relevantObservedEvidence.map(item => {
        if (!item || typeof item !== 'object' || Array.isArray(item)) return item;
        const paths = Array.isArray(item.provenance) ? item.provenance : [item.provenance];
        if (!paths.length || paths.some(ref => !isExtractionProvenance(ref))) return item;
        return {
          ...item,
          evidenceReference: {
            caseId,
            evidenceId: binding.evidenceId,
            sourceType: binding.sourceType,
            snapshotIdentity: binding.snapshotIdentity,
            provenance: paths.map(ref => ({
              source: ref.source,
              path: ref.path,
              ...(typeof ref.field === 'string' ? { field: ref.field } : {})
            }))
          }
        };
      }) : comparison.relevantObservedEvidence;
    return { ...comparison, relevantObservedEvidence };
  });
}

export function isPageExtractionEvidenceProvenance(ref) {
  return isExtractionProvenance(ref);
}
