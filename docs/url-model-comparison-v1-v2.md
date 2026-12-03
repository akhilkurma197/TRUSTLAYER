# URL model comparison: production V1 vs candidate V2 (2026-11-26)

Reproduce with `node ml/evaluation/compare_url_models.js` (writes `reports/url_model_comparison_v1_v2.json`).

## Decision

**V1 (URL-TABULAR-V1) stays in production. Candidate V2 is not promoted.** Thresholds are unchanged.

V2 is much stronger on PhiUSIIL, but it labels 39 of 40 legitimate deep links on official domains as phishing. The cause is a property of the dataset, not the model. Promoting V2 would make Trust Layer wrong on everyday URLs such as sign-in pages, bank pages and GitHub files.

## The dataset confound

| PhiUSIIL (UCI 967) | Rows | Rows with a path or query |
|---|---|---|
| Legitimate | 134,850 | **0** |
| Phishing | 100,520 | 28,312 |

Every legitimate URL in PhiUSIIL is a bare homepage. A model trained on it can learn "a path or query string means phishing". PhiUSIIL metrics cannot reveal this, because no legitimate PhiUSIIL row has a path.

## Evaluation sets

- **V2 final test:** 19,908 rows across 14,335 domains. It is domain-disjoint, near-duplicate-disjoint and exact-URL-disjoint from V2's training, validation and calibration partitions, and was reconstructed and checked against V2's frozen provenance.
- **Earlier holdout:** 35,179 rows. It was excluded from all of V2's partitions and was never used to train either model.
- **Homepage-only slices** of both sets. Both classes are restricted to URLs with no path and no query, which removes the confound.
- **Legitimate deep-link probe:** `data/benchmarks/legit_deep_link_probe_v1.json`. It has 40 hand-selected official-domain URLs with paths and queries. It is a false-positive probe, not a representative sample.

V2's "matched" threshold (0.9397) was chosen on V2's validation partition so that its false-positive rate matches V1's validation FPR (0.17%). It was never tuned on any test set.

## Results

### V2 final test (n = 19,908; 8,440 phishing)

| Model | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC | Brier | ECE |
|---|---|---|---|---|---|---|---|---|---|
| V1 @0.50 | 99.46% | 30.49% | 0.467 | 0.12% | 69.51% | 0.922 | 0.930 | 0.187 | 0.224 |
| V2 @0.758 (frozen) | 98.31% | 85.97% | 0.917 | 1.09% | 14.03% | 0.979 | 0.979 | 0.046 | 0.018 |
| V2 @0.940 (FPR-matched) | 99.80% | 77.44% | 0.872 | 0.11% | 22.56% | 0.979 | 0.979 | 0.046 | 0.018 |

Abstention: V1 with its [0.38, 0.62] band covers 92.3% of rows, with 99.82% covered precision and 31.4% covered recall. V2 with its frozen margin covers 94.2%, with 99.71% covered precision and 87.8% covered recall.

### Earlier holdout (n = 35,179; 14,957 phishing)

| Model | Precision | Recall | FPR | FNR | ROC-AUC | Brier |
|---|---|---|---|---|---|---|
| V1 @0.50 | 99.45% | 37.31% | 0.15% | 62.69% | 0.889 | 0.195 |
| V2 @0.758 | 98.47% | 86.14% | 0.99% | 13.86% | 0.974 | 0.046 |
| V2 @0.940 | 99.63% | 74.21% | 0.20% | 25.79% | 0.974 | 0.046 |

### Homepage-only slices (confound removed)

V2 keeps a large advantage when both classes are homepages:

| Set | Model | Recall at about 0.1–0.2% FPR |
|---|---|---|
| V2 final test | V1 | 31.4% |
| V2 final test | V2 @0.940 | 74.7% |
| Earlier holdout | V1 | 38.1% |
| Earlier holdout | V2 @0.940 | 69.1% |

So V2 has learned real hostname signal as well as the path artifact.

### Legitimate deep-link probe (40 official-domain URLs)

| System | Flagged as phishing |
|---|---|
| V1 @0.50 | 0 / 40 |
| V2 @0.758 | **39 / 40** |
| V2 @0.940 | **37 / 40** |
| Production decision engine (rules + V1 + identity) | 0 HIGH_RISK, 2 to review |

### What users actually see: production decision engine on the earlier holdout

The engine combines rules, V1 and identity. HIGH_RISK counts as a phishing call, LOW_CONCERN as a legitimate call, and CAUTION or INSUFFICIENT_INFORMATION as review.

| Measure | Value |
|---|---|
| Direct precision | 94.7% |
| Direct recall | **8.4%** |
| Direct FPR | 0.35% |
| Coverage (rows given a direct answer) | 71.0% |

- 7,917 phishing rows go to review.
- **5,783 phishing rows (38.7%) receive LOW_CONCERN.**
- 70 legitimate rows receive HIGH_RISK.

This is the honest current performance: the product rarely issues false alarms, but it misses most phishing at the URL-only stage.

## Promotion gate

A candidate may replace V1 only if all of the following hold:

1. On a clean domain-disjoint test, it has higher recall at an FPR no worse than V1's.
2. It is calibrated (Brier and ECE are reported).
3. Its false-positive rate on legitimate URLs **with paths** is measured on an independent, path-representative legitimate set and does not exceed V1's.
4. Its artifacts (manifest, schema, thresholds, provenance) are versioned, and V1 is retained for rollback.

V2 passes 1, 2 and 4, and fails 3 decisively.

## Recommended next step

The proposed experiment (not run yet) is a **hostname-only model (V3)**. It would be trained only on hostname and domain features, so the path cannot be used as a label proxy. It would be evaluated on the homepage-only slices and the deep-link probe; path-based checks would stay with the deterministic rules.

Separately, a legitimate URL set with real paths is needed: for example, links crawled from official sitemaps of the organisations in the brand registry, collected with timestamps and kept as a test-only set. Until both exist, retraining or changing thresholds would move the error rather than reduce it.

## Feature-definition drift (also reported in phiusiil-url-benchmark-results.md)

`num_subdomains` now excludes Public Suffix List labels. V1 was trained with the older count, so V1 should be retrained under the current schema at the same time as any promotion work.
