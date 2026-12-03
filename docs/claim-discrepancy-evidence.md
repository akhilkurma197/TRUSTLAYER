# Claim discrepancy evidence contract

`caseSchema.claimDiscrepancyEvidence` is an additive, case-scoped projection of eligible Investigation Intelligence comparisons. It is separate from `caseSchema.evidence`, Evidence Event v1, legacy Page Intent `purposeMismatch`, and risk aggregation.

A record is emitted only when all of these conditions hold:

- Comparison status is exactly `DISCREPANCY`.
- `claimRef` identifies exactly one claim in the same intelligence report, and that claim topic is one of `PURPOSE`, `PASSWORD_REQUEST`, `PAYMENT_REQUIRED`, or `FORM_DESTINATION_PROMISE`.
- Comparison and evidence-reference provenance are nonempty arrays whose every entry has a source and path.
- The reference names the active case's bound extraction evidence row, whose type is `OBSERVED`, category is `page`, and `data` is the exact same object used as `liveInspection.pageExtraction` by the adapter.
- Every supporting path has source `liveInspection.pageExtraction` and points into `pageExtraction.title`, `headings`, `buttons`, `links`, or `forms`. Network, blocked-request, redirect, screenshot, interaction, and identity paths are not mapped.
- The in-memory extraction binding identity matches. A cloned or similar-looking object does not qualify.

The record preserves its case ID, original snapshot-local `claimRef`, original comparison status, evidence references and their provenance, comparison provenance, evidence strength, limitations, and available observation timestamp. `claimRef` values such as `claim-1` follow text traversal order and are not stable cross-investigation identities; `claimIdentityScope` states `CASE_REPORT_SNAPSHOT`. Record IDs use length-prefixed case and claim components so delimiters in either value cannot make the pair ambiguous. Duplicate claim comparisons produce at most one record. The source comparison remains unchanged. Missing or malformed support means no record is emitted; the original comparison remains available in `investigationIntelligence.claimComparisons`.

This is an **inferred claim discrepancy**, not a collected event or a verdict. It has no severity or numeric risk score and does not establish maliciousness, fraud, impersonation, ownership, submission, or successful data transmission. `UNVERIFIED`, `INSUFFICIENT_EVIDENCE`, `CONSISTENT`, and `NOT_APPLICABLE` are never promoted. A configured destination and a blocked request do not independently qualify.

The analyzer itself continues to emit provenance paths without ledger IDs. A separate mapping layer attaches a temporary evidence reference only when it can prove exact extraction object identity and a supported extraction path. The reference is used to build `claimDiscrepancyEvidence`; it is not added to the original intelligence report or serialized as an Evidence Event. `DOM Analysis` data is retained by the existing engine only when forms or scripts exist, so page-only discrepancies without that source row remain unlinked. Simulated `DOM Analysis` is excluded. No Evidence Event v1 fields or validation rules are changed.
