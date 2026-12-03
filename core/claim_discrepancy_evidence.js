import { isPageExtractionEvidenceProvenance } from './claim_extraction_evidence_binding.js';

const VALID_STRENGTHS = new Set(['LOW', 'MODERATE', 'STRONG']);
const SAFE_ID = /^[A-Za-z0-9:_-]{1,160}$/;

function normalizedProvenance(value, validator = () => true) {
  if (!Array.isArray(value) || value.length === 0 || value.some(ref =>
    !ref || typeof ref !== 'object' || Array.isArray(ref) ||
    typeof ref.source !== 'string' || !ref.source.trim() ||
    typeof ref.path !== 'string' || !ref.path.trim() || !validator(ref))) return null;
  return value.map(ref => ({
    source: ref.source,
    path: ref.path,
    ...(typeof ref.field === 'string' ? { field: ref.field } : {})
  }));
}

function recordId(caseId, claimRef) {
  return `CD-${caseId.length}-${caseId}-${claimRef.length}-${claimRef}`;
}

/**
 * Project only source-bound DISCREPANCY comparisons into a separate case
 * representation. This does not append to schema.evidence or affect risk.
 */
export function buildClaimDiscrepancyEvidence({
  caseId, claims, comparisons, evidence, sourceBinding, adapterSnapshot, observedAt
} = {}) {
  if (typeof caseId !== 'string' || !SAFE_ID.test(caseId) || !Array.isArray(claims) ||
      !Array.isArray(comparisons) || !Array.isArray(evidence) ||
      !sourceBinding || sourceBinding.caseId !== caseId || sourceBinding.sourceType !== 'OBSERVED' ||
      typeof sourceBinding.evidenceId !== 'string' || !SAFE_ID.test(sourceBinding.evidenceId) ||
      !sourceBinding.snapshotIdentity || !sourceBinding.snapshot || typeof sourceBinding.snapshot !== 'object' ||
      sourceBinding.snapshot !== adapterSnapshot) return [];

  const sourceRecords = evidence.filter(item => item?.id === sourceBinding.evidenceId);
  if (sourceRecords.length !== 1 || sourceRecords[0].type !== 'OBSERVED' || sourceRecords[0].category !== 'page' ||
      (sourceRecords[0].caseId !== undefined && sourceRecords[0].caseId !== caseId) ||
      (sourceRecords[0].investigationId !== undefined && sourceRecords[0].investigationId !== caseId) ||
      sourceRecords[0].data !== sourceBinding.snapshot) return [];

  const claimById = new Map();
  for (const claim of claims) {
    if (!claim || typeof claim !== 'object' || Array.isArray(claim) || typeof claim.claimId !== 'string') continue;
    const matches = claimById.get(claim.claimId) || [];
    matches.push(claim);
    claimById.set(claim.claimId, matches);
  }

  const output = [];
  const seen = new Set();
  for (const comparison of comparisons) {
    if (!comparison || typeof comparison !== 'object' || Array.isArray(comparison) ||
        comparison.status !== 'DISCREPANCY' || typeof comparison.claimRef !== 'string' ||
        !SAFE_ID.test(comparison.claimRef) || seen.has(comparison.claimRef) ||
        !VALID_STRENGTHS.has(comparison.evidenceStrength)) continue;
    const claimsForRef = claimById.get(comparison.claimRef) || [];
    if (claimsForRef.length !== 1) continue;
    if (!['PURPOSE', 'PASSWORD_REQUEST', 'PAYMENT_REQUIRED', 'FORM_DESTINATION_PROMISE'].includes(claimsForRef[0].normalizedClaim?.topic)) continue;

    const comparisonProvenance = normalizedProvenance(comparison.provenance);
    if (!comparisonProvenance || !Array.isArray(comparison.relevantObservedEvidence)) continue;

    const referencesById = new Map();
    let malformedReference = false;
    for (const item of comparison.relevantObservedEvidence) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        malformedReference = true;
        break;
      }
      if (!Object.hasOwn(item, 'evidenceReference')) continue;
      const ref = item.evidenceReference;
      if (!ref || typeof ref !== 'object' || Array.isArray(ref) ||
          ref.caseId !== caseId || ref.evidenceId !== sourceBinding.evidenceId ||
          ref.sourceType !== 'OBSERVED' || ref.snapshotIdentity !== sourceBinding.snapshotIdentity) {
        malformedReference = true;
        break;
      }
      const pathProvenance = normalizedProvenance(ref.provenance, isPageExtractionEvidenceProvenance);
      if (!pathProvenance.length) {
        malformedReference = true;
        break;
      }
      const comparisonPaths = new Set(comparisonProvenance.map(path => `${path.source}|${path.path}|${path.field || ''}`));
      if (pathProvenance.some(path => !comparisonPaths.has(`${path.source}|${path.path}|${path.field || ''}`))) {
        malformedReference = true;
        break;
      }
      const current = referencesById.get(ref.evidenceId) || {
        caseId, evidenceId: ref.evidenceId, provenance: []
      };
      current.provenance.push(...pathProvenance);
      referencesById.set(ref.evidenceId, current);
    }
    if (malformedReference || referencesById.size === 0) continue;

    const uniqueReferences = [...referencesById.values()].map(ref => ({
      ...ref,
      provenance: [...new Map(ref.provenance.map(path =>
        [`${path.source}|${path.path}|${path.field || ''}`, path])).values()]
    }));
    seen.add(comparison.claimRef);
    output.push({
      id: recordId(caseId, comparison.claimRef),
      caseId,
      claimId: comparison.claimRef,
      claimIdentityScope: 'CASE_REPORT_SNAPSHOT',
      originalComparisonStatus: comparison.status,
      evidenceStrength: comparison.evidenceStrength,
      evidenceReferences: uniqueReferences,
      provenance: comparisonProvenance,
      limitations: Array.isArray(comparison.limitations)
        ? [...new Set(comparison.limitations.filter(item => typeof item === 'string'))]
        : [],
      observedAt: Number.isFinite(observedAt) && observedAt > 0 ? observedAt : null,
      meaning: 'INFERRED_CLAIM_DISCREPANCY_NOT_A_MALICIOUSNESS_OR_OPERATION_OUTCOME_VERDICT'
    });
  }
  return output;
}
