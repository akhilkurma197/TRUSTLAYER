# URL model candidate v2: offline evaluation report

## Status

This is an offline development candidate. It is not wired into URL submission, the production classifier, verdict generation, or risk aggregation. No production model or threshold was changed.

Rebuild with:

```sh
node ml/training/train_url_model_candidate.js --out models/url_model_candidate_v2_rebuild
```

The output directory must not already exist. The trainer pins the benchmark and Public Suffix List by SHA-256 and refuses to overwrite an artifact directory. Run the candidate checks with:

```sh
node --test tests/url_model_candidate.test.js
```

## Data and transformations

The source is the PhiUSIIL Phishing URL (Website) dataset, UCI dataset 967, version 2024-05-12. It contains 235,795 source rows and 235,370 exact URL/label-deduplicated records. Source label 0 maps to phishing (100,945 source rows) and source label 1 to legitimate (134,850 source rows). The labels have no per-row adjudication history and are not independently verified current outcomes.

The builder excludes 789 records sharing a registrable domain with the legacy training corpus and 35,179 records on the 30,012 registrable domains in the previously inspected benchmark test split. Conflicting-label exact URLs and malformed builder rows were zero. The runtime parser rejected zero additional records. Dataset-provided features were not used: all 28 features were recomputed by `URLFeatureExtractor` in `core/ml/url_features.js`, using its production schema and order. Exact URLs with consistent labels are merged while source row ordinals are retained. Near duplicates remain, but their registrable domains are grouped into one partition.

The split uses the pinned Public Suffix List and seed `trustlayer-phiusiil-candidate-v2-2026-11-07`. Its approximate 70/10/10/10 ratios are row-weighted across deterministically ordered domain groups; class-profile strata preserve class balance where possible.

| Partition | Records | Registrable domains | Legitimate | Phishing |
| --- | ---: | ---: | ---: | ---: |
| Train | 139,719 | 119,694 | 80,251 | 59,468 |
| Validation | 19,883 | 16,999 | 11,452 | 8,431 |
| Calibration | 19,892 | 16,254 | 11,451 | 8,441 |
| Final test | 19,908 | 14,335 | 11,468 | 8,440 |

There are zero registrable-domain, near-duplicate-group, and exact-URL overlaps across partitions. The earlier inspected holdout domains are excluded before this split. Final test data is not used for model selection, calibration, or decision-policy selection.

## Candidate and decision policy

The candidate is inverse-frequency weighted L2 logistic regression trained by deterministic full-batch gradient descent. Its scaler is fitted only on training rows; zero-variance feature dimensions use standard deviation 1. The fixed regularization grid is `0.0001`, `0.001`, `0.01`; validation PR-AUC selects `0.0001` (0.973331). It uses the same 28 runtime features in the same order.

Platt logistic calibration is fitted on the separate calibration partition (slope 4.962231, intercept 1.383685). These parameters are then used to select a threshold on validation at a target maximum FPR of 1%, producing threshold 0.758028 (validation recall 85.62%, FPR 0.995%). A validation-only margin around that threshold targets no more than 5% covered error; the chosen margin is 0.172793 and validation coverage is 93.11% with 5.00% covered error. The candidate loader returns `UNCERTAIN` within that margin. This is internal calibration and policy selection against the same dataset source, not external probability validation.

## Frozen final-test comparison

Both models were evaluated on the same 19,908 final-test records and their 14,335 unseen registrable domains. Production is evaluated at its existing 0.5 probability comparator; the candidate is evaluated at its validation-selected threshold. These are dataset-label results, not real-world accuracy claims.

| Metric | Production | Candidate |
| --- | ---: | ---: |
| Accuracy | 70.41% | 93.39% |
| Precision | 99.46% | 98.31% |
| Recall | 30.38% | 85.90% |
| F1 | 46.54% | 91.69% |
| Macro F1 | 63.04% | 93.10% |
| False-positive rate | 0.122% | 1.090% |
| False-negative rate | 69.62% | 14.10% |
| ROC-AUC | 0.9213 | 0.9788 |
| PR-AUC | 0.9296 | 0.9790 |
| Brier score | 0.1874 | 0.0466 |
| ECE, 10 equal-width bins | 0.2251 | 0.0172 |

Production confusion counts (TP/FP/TN/FN): 2,564 / 14 / 11,454 / 5,876. Candidate counts: 7,250 / 125 / 11,343 / 1,190. The candidate flags 4,688 phishing-labelled records production did not, with 111 additional false positives relative to production; 1,188 phishing-labelled records are missed by both. It also misses two records that production flags at the 0.5 comparator. These comparisons do not mean the candidate is preferable for deployment: its test FPR is about nine times production's and slightly exceeds its validation target.

With abstention, candidate coverage is 94.20% (1,154 abstentions); on covered records precision is 99.71%, recall 87.69%, FPR 0.169%, and covered error 5.05%. Production's existing `[0.38, 0.62]` abstention band covers 92.26%; covered precision is 99.82%, recall 31.28%, and FPR 0.035%. The candidate covered error is a little above its 5% validation target, which is expected to vary on held-out data.

Registrable-domain cluster bootstrap, 500 resamples with fixed seed `0x5f3759df`, gives 95% percentile intervals: candidate recall 73.66–92.15%, production recall 26.81–34.37%, recall delta 43.53–62.11 percentage points; candidate FPR 0.909–1.270%, production FPR 0.061–0.184%, FPR delta 0.792–1.148 percentage points. These intervals quantify sampling variation within this labeled benchmark, not label validity or transfer to live traffic.

Example error rows are identified by source row IDs in `models/url_model_candidate_v2/evaluation.json`; raw URLs are intentionally not copied into the report. Examples include newly detected phishing-labelled `uci-967-record-493` (`weeblysite.com`, candidate 0.985 vs production 0.393), a newly introduced false positive `uci-967-record-638` (`1905farmhouse.com`, candidate 0.776 vs production 0.100), and a record missed by both, `uci-967-record-145` (`syk1pe9wox.firebaseapp.com`, candidate 0.697 vs production 0.127). These records are illustrative of dataset labels only. On the test split, the existing deterministic URL rule engine returned PHISHING for 52 rows, UNDER_REVIEW for 1,262, and SAFE for 18,594; model/rule classifications disagreed on 7,350 rows. No rule aggregation behavior was changed.

## Interpretation and next steps

The candidate substantially increases recall and ranking metrics on the isolated UCI split, but pays for that with materially more false positives. It should remain offline. The three major limitations are:

1. Dataset labels may be noisy, stale, or based on source-level rules; no independent adjudication is available.
2. Domain-disjoint evaluation reduces domain memorization but does not establish temporal or live-traffic generalization. Hosting platforms and URL construction patterns can still recur across domains.
3. The validation-selected 1% FPR target did not hold exactly on final test, and the abstention covered-error target was also exceeded slightly. Calibration metrics are benchmark-specific, not a guarantee of calibrated production probabilities.

Before deployment consideration, evaluate on a separately sourced, time-separated, independently reviewed dataset; inspect false positives with human adjudication; and agree on an acceptable false-positive cost. No threshold was changed to hide this tradeoff.

## Artifacts

`models/url_model_candidate_v2/` contains `candidate_model.json` (weights, scaler, calibration and decision policy), `feature_schema.json`, `training_config.json`, `provenance.json`, `evaluation.json`, and `manifest.json`. The manifest hashes every artifact file and the loader checks the file hashes, runtime feature schema, dimensions, parameter finiteness, and artifact version. The artifact records the production model SHA-256 as `08c76466a5d6ed1133296fe6f31bffce869b75d2280888b54a48c9dd8fffa959`; the production model itself was not modified.
