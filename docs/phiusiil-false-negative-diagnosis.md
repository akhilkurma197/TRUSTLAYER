# URL model false-negative diagnosis

## Scope and reproducibility

This is an offline diagnosis of the frozen model. It does not change inference, weights, rule thresholds, labels, or the earlier baseline report. The machine-readable companion is [phiusiil_false_negative_diagnostics.json](../data/benchmarks/phiusiil_false_negative_diagnostics.json); rerun it with `node ml/evaluation/diagnose_phiusiil_false_negatives.js --out data/benchmarks/<new-file>.json`. The script refuses to overwrite a result and emits no original URLs, paths, query values, or credentials.

It reads the pinned PhiUSIIL snapshot and the existing production parser, feature extractor, classifier and rule engine. The evaluation set is the existing deterministic PSL registrable-domain split, seed `trustlayer-phiusiil-uci967-v1`, after the same exclusion of legacy-corpus domains and exact-label conflicts. Source labels map UCI `0` to PHISHING and `1` to LEGITIMATE. The binary comparison threshold is 0.50; production also abstains for probabilities in the inclusive `[0.38, 0.62]` band.

The full source contains 235,795 rows; exact URL/label deduplication leaves 235,370 records. The fixed test split has **35,179 records: 20,222 legitimate and 14,957 phishing labels, from 30,012 registrable domains**. The classifier uses `models/url_model_v1/model.json`, `URL-TABULAR-V1` / `url_model_v1.0`, trained timestamp `2026-09-30T16:33:46.303Z`, with the 28-field `url_features_v1.0` schema.

The runtime feature path is `URLClassifier.predict()` -> `URLFeatureExtractor.extract()` -> `URLParser.parse()`, followed by standardized linear inference and a sigmoid in [url_classifier.js](../core/ml/url_classifier.js). Rule comparisons use `URLRuleEngine.evaluate()` with the same extracted observations. The evaluator recomputes features from each original URL; no precomputed UCI website features enter inference.

## Reproduced result

| Measure at P(phishing) >= 0.50 | Result |
| --- | ---: |
| TP / FP / TN / FN | 5,537 / 30 / 20,192 / 9,420 |
| Accuracy | 73.14% |
| Precision | 99.46% |
| Recall | 37.02% |
| F1 / macro F1 | 0.540 / 0.675 |
| False-positive / false-negative rate | 0.148% / 62.98% |

The diagnostic independently reproduced all four confusion counts and all 9,420 false negatives. These are disagreements with UCI labels, not proof each URL was malicious at collection or is malicious now.

False-negative probabilities have mean **0.188**, median **0.1645**, and 5th–95th percentile **0.0049–0.4495**. There are 3,209 below 0.10 and 982 in `[0.40, 0.50)`. Thus many missed rows score very low; this is not only a narrow threshold-boundary issue. Some low-scoring examples are long and path-deep (source IDs `uci-967-record-124034` and `uci-967-record-50306`, domains `fliedermond.myds.me` and `toertlichkeit.de`, probabilities 0.0001 and 0.0002); near-boundary examples include short root-like URLs (`uci-967-record-20162`, `nsxdczggybtkdukmyf.com`, 0.4998). Examples retain only a source-row locator, registrable domain, and safe numeric descriptors.

## Feature distributions and consistency

Every model input has zero missing values in both the 39-row recomputed training partition and the 35,179-row benchmark test split. The table reports mean / population standard deviation, benchmark mean shift in frozen training standard deviations, benchmark fraction outside the observed training min/max, and training constant/near-constant status. Near-constant means one value accounts for at least 95% of training observations. Full min, quantiles, max, value counts and per-feature flags are in the JSON companion.

| Runtime feature | Current trainer mean / SD | Benchmark mean / SD | Test minus frozen scaler mean (frozen SD) | Outside current training range | Training constant / near-constant |
| --- | ---: | ---: | ---: | ---: | --- |
| `url_length` | 41.95 / 9.522 | 35.18 / 60.39 | -0.71 | 5.6% | no / no |
| `hostname_length` | 22.64 / 10.64 | 21.22 / 8.679 | -0.13 | 3.2% | no / no |
| `path_length` | 11.33 / 7.219 | 3.334 / 38.74 | -1.11 | 1.5% | no / no |
| `query_length` | 0.487 / 2.098 | 2.653 / 30.05 | +1.03 | 2.0% | no / no |
| `num_dots` | 1.769 / 1.120 | 2.289 / 1.163 | +0.46 | 0.4% | no / no |
| `num_hyphens` | 1.103 / 1.336 | 0.259 / 0.729 | -0.63 | 0.1% | no / no |
| `num_digits` | 0.615 / 1.719 | 1.911 / 20.26 | +0.75 | 4.5% | no / no |
| `num_special_chars` | 7.744 / 1.463 | 6.985 / 7.402 | -0.52 | 2.8% | no / no |
| `num_slashes` | 1.590 / 0.741 | 1.117 / 0.628 | -0.64 | 0.8% | no / no |
| `num_at_symbols` | 0 / 0 | 0.0055 / 0.0758 | +0.01 | 0.5% | yes / yes |
| `num_percent_encoded` | 0 / 0 | 0.0324 / 1.455 | +0.03 | 0.3% | yes / yes |
| `num_subdomains` | 0.615 / 1.077 | 1.170 / 0.624 | +0.52 | 0.0% | no / no |
| `num_parameters` | 0.051 / 0.221 | 0.052 / 0.487 | 0.00 | 1.0% | no / no |
| `num_path_segments` | 1.385 / 0.665 | 0.191 / 0.763 | -1.80 | 1.1% | no / no |
| `has_ip_address` | 0.0256 / 0.158 | 0.0024 / 0.0488 | -0.15 | 0.0% | no / near |
| `has_punycode` | 0.0256 / 0.158 | 0.0005 / 0.0226 | -0.16 | 0.0% | no / near |
| `has_port` | 0 / 0 | 0.00009 / 0.0092 | 0.00 | 0.0% | yes / yes |
| `has_https` | 0.487 / 0.500 | 0.752 / 0.432 | +0.53 | 0.0% | no / no |
| `has_suspicious_tld` | 0.487 / 0.500 | 0.061 / 0.240 | -0.85 | 0.0% | no / no |
| `digit_ratio` | 0.0161 / 0.0482 | 0.0282 / 0.0717 | +0.25 | 1.9% | no / no |
| `special_char_ratio` | 0.1887 / 0.0286 | 0.2202 / 0.0451 | +1.10 | 24.3% | no / no |
| `hostname_entropy` | 3.520 / 0.490 | 3.462 / 0.392 | -0.12 | 4.3% | no / no |
| `path_entropy` | 2.811 / 0.851 | 0.316 / 0.995 | **-2.93** | 1.7% | no / no |
| `url_entropy` | 4.112 / 0.226 | 3.922 / 0.293 | -0.84 | 7.3% | no / no |
| `has_sensitive_keyword` | 0.590 / 0.492 | 0.0419 / 0.200 | -1.11 | 0.0% | no / no |
| `has_brand_token_mismatch` | 0.359 / 0.480 | 0.0109 / 0.104 | -0.40 | 0.0% | no / no |
| `is_url_shortener` | 0 / 0 | 0.0090 / 0.0947 | +0.01 | 0.9% | yes / yes |
| `has_homoglyphs` | 0.0256 / 0.158 | 0.0005 / 0.0226 | 0.00 | 0.0% | no / near |

Largest shifts are path entropy (-2.93 training SD), path segments (-1.80), sensitive keyword presence (-1.11), query length (+1.03), and special-character ratio (+1.10). `special_char_ratio` also has the largest range escape: 24.3% of test rows exceed its tiny observed training range. `path_entropy` differs in its overall distribution despite relatively few values falling outside the observed range.

There is **no feature-order or current train/inference extractor mismatch**: runtime schema equals the saved feature schema, and weight/mean/std vectors all have 28 entries. Training and inference both call `URLFeatureExtractor.extract()`. The shift column is computed against the frozen model scaler, while the displayed current training distribution is independently recomputed from the present corpus. Recomputing the trainer's present 39-row training partition does **not** reproduce the frozen model's scaler for two inputs: `has_brand_token_mismatch` (model mean/SD 0.153846/0.360801 vs current corpus 0.358974/0.479700) and `has_homoglyphs` (model mean/SD 0/1 vs 0.025641/0.158062). This points to stale or undocumented model-training data/provenance; the repository does not identify which historical corpus generated those scaler values. It is not evidence that current runtime inference applies features in the wrong order.

The training corpus is only 60 hand-curated rows, split into 39 training and 21 test rows across 57 source-domain groups; training contains 19 legitimate and 20 phishing labels. The training split in [train_url_model.js](../ml/training/train_url_model.js) is based on insertion-order `idx % 3` domain assignment despite a comment describing a stable hash, so reordering the file changes its split. The saved 100% metrics come from that 21-row test set and do not establish broad generalization. Several usable inputs have no training variation and frozen zero weights: `num_at_symbols`, `num_percent_encoded`, `has_port`, and `is_url_shortener`. Rare binary inputs such as IP, punycode, and homoglyph indicators have very few positive training examples.

## False-negative patterns and likely mechanisms

The strongest signal is a training shortcut mismatch. In the 39 training rows, suspicious-TLD and sensitive-keyword features are present in 48.7% and 59.0%; in the unseen-domain test they are present in 6.1% and 4.2%. Hyphens average 1.10 in training and 0.26 in test. On false negatives, the mean linear contributions from `has_suspicious_tld`, `has_sensitive_keyword`, and `num_hyphens` are -0.80, -0.50, and -0.49 logit units respectively. Their absence is common in the benchmark errors, so the fitted linear model often has little evidence to offset those negative contributions. These are dataset correlations, not proof those URL traits should be treated as malicious.

| URL characteristic | PhiUSIIL-labeled phishing records | False negatives | Miss rate within group |
| --- | ---: | ---: | ---: |
| Host length 0–19 | 5,891 | 5,087 | 86.4% |
| Host length 20–29 | 5,643 | 3,547 | 62.9% |
| URL length 0–49 | 12,228 | 8,538 | 69.8% |
| HTTPS | 6,222 | 4,170 | 67.0% |
| Non-HTTPS | 8,735 | 5,250 | 60.1% |
| No query parameters | 14,157 | 9,186 | 64.9% |
| Query present | 800 | 234 | 29.2% |
| No sensitive keyword feature | 13,652 | 8,949 | 65.6% |
| Sensitive keyword feature present | 1,305 | 471 | 36.1% |
| No suspicious-TLD feature | 12,943 | 8,845 | 68.3% |
| Suspicious-TLD feature present | 2,014 | 575 | 28.6% |
| Shortener feature present | 318 | 318 | 100.0% |

Groups overlap and are descriptive; the miss rate is calculated only among rows carrying the UCI phishing label. Short hostnames, short root-like URLs, no query string, and absent keyword/TLD features account for many misses. They are common-looking shapes, not inherently malicious. HTTPS does not prevent the model from missing a labeled phishing row: 4,170 such test rows were missed. Conversely, the model's learned negative weight for HTTPS can reduce its phishing logit, a pattern worth testing on better sourced data.

IP-literal hosts are 84/35,179 (0.24%), Punycode/IDN and homoglyph flags each 18/35,179 (0.05%), and percent-encoded sequences occur on 1,138/35,179 (3.24%). These sparse categories cannot support strong broad conclusions. The URL model has no learned effect for some encoding/port/shortener inputs because they were constant in its current training set. Of 9,420 model misses, the rule engine classified 4 as PHISHING, 425 as UNDER_REVIEW, and 8,991 as SAFE. Across the full holdout, rules classified 244 as PHISHING, 2,638 as UNDER_REVIEW, and 32,297 as SAFE; all 244 PHISHING verdicts align with UCI phishing labels in this sample, but this does not establish rule generalization or label truth. Its shortener rule triggers on the 318 shortener-feature misses, but that low-weight trigger does not make the overall rule verdict PHISHING. Rule-trigger counts overlap and are included in the JSON artifact.

The 10-bin Brier score is **0.1965** and ECE is **0.2282** against UCI labels. Predicted probabilities are far below observed positive rates in lower bins: for example, mean P(phishing) 0.034 versus 0.146 observed in `[0,0.1)`, and 0.143 versus 0.665 in `[0.1,0.2)`. The artifacts mark calibration as `Platt-Sigmoid` / calibrated, but the trainer fits logistic regression and applies its sigmoid directly; it contains no separate Platt calibration fit on held-out calibration data. The confidence claim is therefore not substantiated by the current training procedure or this holdout.

## Offline threshold sweep

The table uses a forced binary threshold for diagnosis. The 0.38 and 0.62 rows do not represent the production abstention behavior; the production model abstains throughout that inclusive band. The full 101-point precision-recall curve, confusion values, calibration bins, and production-band coverage are in the machine-readable JSON.

| Threshold | Precision | Recall | F1 | Macro F1 | FPR | FP | FN |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.10 | 89.12% | 78.55% | 0.835 | 0.863 | 7.09% | 1,434 | 3,209 |
| 0.15 | 94.96% | 70.86% | 0.812 | 0.850 | 2.78% | 563 | 4,359 |
| 0.20 | 97.07% | 63.30% | 0.766 | 0.820 | 1.41% | 286 | 5,489 |
| 0.25 | 97.98% | 57.50% | 0.725 | 0.792 | 0.88% | 177 | 6,356 |
| 0.30 | 98.62% | 52.54% | 0.686 | 0.767 | 0.54% | 110 | 7,099 |
| 0.38 | 99.00% | 45.01% | 0.619 | 0.724 | 0.34% | 68 | 8,225 |
| **0.50 current benchmark threshold** | **99.46%** | **37.02%** | **0.540** | **0.675** | **0.15%** | **30** | **9,420** |
| 0.62 | 99.69% | 27.67% | 0.433 | 0.611 | 0.064% | 13 | 10,818 |
| 0.85 | 99.96% | 15.24% | 0.264 | 0.513 | 0.005% | 1 | 12,678 |

At 0.15, the benchmark-label tradeoff is 5,061 fewer misses and 533 additional false positives versus 0.50. That may be a useful validation candidate, but is not a deployment recommendation: the labels, source, calibration and operational costs have not been independently validated. With the actual `[0.38, 0.62]` abstention band, 2,649 rows (7.53%) abstain, coverage is 92.47%, and binary recall among covered records is 33.47%.

## Model and data limitations

1. **Tiny and narrow training evidence.** Only 39 rows train the model, with 20 phishing-labeled rows; the benchmark has 14,957 positive rows across previously unseen domains. Several training traits (suspicious TLD, credential words, hyphens, HTTP) are overrepresented. This encourages a linear separator built around a small set of recurring cues.
2. **Restricted model/features.** The model is L2-regularized logistic regression over 28 hand-built features. It cannot learn nonlinear interactions unless explicitly encoded, has no path/host character n-grams or registrable-domain reputation/age, and several inputs were constant or rare in training. Runtime-only helper fields such as `sensitive_word_count` and `brand_token_count` are not model inputs.
3. **Training provenance and calibration gaps.** Current trainer-split scaler statistics do not match the frozen artifact for two features; the saved artifact does not identify the exact training snapshot/checksum. Its 21-row holdout is order-dependent. The reported calibration method is not implemented as a separate calibration stage, and observed holdout calibration is poor against these labels.

No direct target-label field is passed into feature extraction; inputs are computed from URLs. However, the lexical/TLD patterns are highly correlated with this small curated corpus and may act as shortcuts. The current data cannot establish whether benchmark labels, current maliciousness, or either model explanation is universally correct.

## Prioritized improvements

| Priority | Improvement | Evidence and expected benefit | Cost / measurement |
| --- | --- | --- | --- |
| 1 | Build a larger, provenance-backed and temporally pinned training corpus with independent labels, broad URL families, and domain-level train/validation/test splits. Preserve source IDs, acquisition time, and label evidence. | Directly addresses 39 training rows, stale scaler provenance, and severe class-conditional feature shift; likely the largest generalization benefit. | High data curation cost; label noise can raise false positives. Compare the frozen baseline and candidate on the same untouched external domain-disjoint holdout; report per-source and per-pattern results. |
| 2 | Evaluate richer URL representations and nonlinear interactions only after corpus expansion; ablate host/path/query features and include explicit IDN, encoding, shortener and URL-component signals. | Current 28-feature linear model has no variation for several available signals and misses many short, plain-looking URLs; better representations may reduce reliance on the suspicious-TLD/keyword shortcut. | Medium/high modeling and review effort; feature changes can create false positives. Run paired feature ablations and candidate models on validation, then one frozen holdout comparison including false-positive cost and subgroup coverage. |
| 3 | Refit probability calibration on a separate domain-disjoint calibration set and define an explicit operating policy with abstention and transparent rule evidence. | ECE 0.228, poor low-score reliability, and strong threshold tradeoffs show probability and decision policy need separate evaluation. Rules currently recover only 4 false negatives as PHISHING; 425 remain UNDER_REVIEW and most are SAFE. | Medium; improved recall at lower cutoffs increases false positives (e.g. +533 at 0.15). Measure calibration, coverage, recall at predeclared FPR bounds, and utility on validation; keep the final holdout sealed. Threshold lowering alone is insufficient. |

## Reproduction

```powershell
node ml/evaluation/diagnose_phiusiil_false_negatives.js --out data/benchmarks/phiusiil_false_negative_diagnostics_rerun.json
node --test tests/phiusiil_false_negative_diagnostics.test.js
node --test tests/phiusiil_benchmark.test.js
node --test tests/url_model_evaluation.test.js tests/url_rule_engine.test.js
node --test --test-name-pattern="URL Parser|Feature Extraction|Calibrated URL Model Inference" tests/golden_suite.test.js
```

The report and diagnostic result contain no raw URL, path, query value, or credential fields. All benchmark labels remain unchanged. Production inference, model weights, thresholds, QR Guardian, Page Intent, Identity analysis, and Mode C were not changed.
