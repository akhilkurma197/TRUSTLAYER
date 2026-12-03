# URL Intelligence: PhiUSIIL unseen-domain benchmark

## Summary

The frozen URL model was evaluated on a new, pinned UCI PhiUSIIL source snapshot using only each original URL and the source label. Runtime features were recomputed by Trust Layer's existing URL parser and feature extractor; the UCI precomputed URL/page features were not used. The fixed benchmark test split contains **35,179 deduplicated URLs from 30,012 previously unseen registrable domains**.

At a 0.50 phishing-probability threshold, the model achieved **73.14% accuracy, 37.02% recall, 99.46% precision, and 0.675 macro F1** against UCI's dataset labels. There were **9,420 false negatives and 30 false positives**. The high precision therefore comes with a high missed-phishing rate. ROC-AUC was 0.888 and PR-AUC was 0.908.

These are reproducible source-label agreement metrics, not adjudicated real-world accuracy. UCI provides a recognized dataset release and license, but its public record lacks row-level collection provenance and timestamps; 106 registrable domains have both source labels. The source label should not be treated as infallible ground truth.

## Source audit and provenance

The repository's prior URL corpus is still [data/processed/labeled_urls.json](../data/processed/labeled_urls.json): 60 records with 57 domains. Its metadata declares 120 records and names four sources, but the rows have no per-record source identifiers, acquisition timestamps, or label evidence. The training script is not a downloader and no larger raw URL corpus was present before this work.

This benchmark uses the [UCI PhiUSIIL Phishing URL (Website) Dataset, ID 967](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bwebsite%2Bdataset), created in 2024 and last updated by UCI on 2024-05-12. UCI reports 235,795 records, 134,850 legitimate and 100,945 phishing, and documents `1 = legitimate`, `0 = phishing`. The dataset is licensed CC BY 4.0; attribution and DOI are in the [source manifest](../data/benchmarks/phiusiil_uci_967_manifest.json). UCI describes the records as URLs and their corresponding webpages, but gives no per-record capture time, original feed identifier, or adjudication trail. Its abstract says the source URLs were considered recent but does not timestamp individual records.

PhishTank offers an hourly refreshed feed, but it is phishing-only and its terms state that its data is not warranted for accuracy. It could support a future snapshot-based phishing-only check, but it cannot alone provide the negative class. Tranco is a domain popularity ranking, not a per-URL benign label, so it should not be treated as ground truth. No local raw PhishTank or Tranco snapshots were found. [PhishTank developer data information](https://phishtank.org/developer_info.php), [PhishTank terms](https://phishtank.org/terms.php).

The pinned [Public Suffix List](../data/benchmarks/public_suffix_list.dat) is used solely to group registrable domains. Its source version, MPL-2.0 license, and SHA-256 are in the source manifest. The benchmark source CSV and derived compressed JSONL are separate files; neither replaces the prior corpus or report.

## Dataset construction and quality

| Check | Result |
| --- | ---: |
| Source CSV records | 235,795 |
| Source class counts | 134,850 legitimate; 100,945 phishing |
| Exact URL duplicates collapsed | 425 rows |
| Exact URL groups with conflicting source labels | 0 |
| Curated benchmark records | 235,370 |
| Unique source `Domain` values | 220,086 |
| Unique registrable domains (pinned PSL) | 197,301 |
| Registrable domains carrying both labels | 106 domains / 607 records |
| Near-duplicate candidate groups | 5,837 |
| Candidate groups carrying both labels | 51 |
| Malformed/missing URL records excluded | 0 |
| Source `Domain` disagrees with URL host | 36 records |
| URLs with userinfo or a sensitive-looking query key | 1,355 records |

Exact duplicates with the same label are represented once with every original source-row ordinal retained. Exact URL label conflicts, if present in a future pinned source, are kept as separate flagged records and excluded from evaluation; none occurred in this snapshot. Domain-level mixed labels and near-duplicate label differences are retained, never resolved by majority vote. They may represent different pages on one domain or label noise; this dataset alone cannot decide which.

Near-duplicate candidates are grouped by registrable domain, case-folded path, and sorted query parameter names; query values are omitted from the fingerprint. These are conservative string-structure candidates, not proof of semantically identical pages. They are not merged. All candidates remain with the same domain group and therefore cannot cross splits.

The benchmark preserves each original URL for inference and audit. **Do not print raw URLs**: the source contains userinfo and sensitive-looking query keys. Evaluation JSON and this report include only source row IDs and registrable domains for examples; query values, fragments, userinfo, and full URL strings are omitted.

## Label mapping and transformations

UCI's `0 = phishing`, `1 = legitimate` is mapped to Trust Layer's runtime convention `1 = PHISHING`, `0 = LEGITIMATE`. The record-level source label is also retained. Only URL, source `Domain`, source label, and source row ordinal are used. All UCI's precomputed HTML, title, redirect, and URL similarity features are excluded to prevent feature mismatch or target leakage; Trust Layer recomputes its own features from the original URL.

The source has no stable record ID, so the manifest assigns `uci-967-record-N`, the 1-based data-record ordinal in the source CSV pinned by SHA-256. This is a reproducible locator, not a source-provided identifier. `collectedAt` is null because UCI does not provide row-level timestamps. The source dataset version/update date and retrieval date live in the manifest.

The domain for split grouping is recomputed from the URL hostname using the pinned PSL, rather than trusting UCI's `Domain` field. Seven registrable domains from the previous 60-row corpus intersected the UCI snapshot; all **789** benchmark records on those domains were excluded from every split. There were no exact URL matches with the old corpus and no exact-label disagreements. This exclusion is conservative because it removes prior evaluation domains as well as the 38-domain model-training partition.

## Reproducible domain split and leakage checks

The split is fixed before inspecting model results. Within each domain label-profile stratum, domains are ordered by SHA-256 of `trustlayer-phiusiil-uci967-v1 + NUL + registrableDomain`; whole domain groups are allocated by weighted cumulative position into 70/15/15 train/validation/test partitions. This is independent of CSV row order and approximately preserves class proportions without moving a domain between splits. The seed and source hashes are recorded in the machine-readable evaluation report.

| Split | Records | Registrable domains | Legitimate | Phishing |
| --- | ---: | ---: | ---: | ---: |
| Train | 164,080 | 137,691 | 94,412 | 69,668 |
| Validation | 35,322 | 29,591 | 20,210 | 15,112 |
| Test | 35,179 | 30,012 | 20,222 | 14,957 |

Domain overlap across splits: **0**. Near-duplicate candidate group overlap across splits: **0**. Exact conflict groups excluded: **0**. The existing model was not trained or calibrated on this UCI corpus; only the fixed test partition is used for the reported baseline. The training and validation partitions are reserved for later development, not used to fit or tune this evaluation.

## Baseline comparison

| Evaluation | Records | Accuracy | Precision | Recall | Macro F1 | ROC-AUC | PR-AUC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Previous corpus, trainer-compatible holdout | 21 | 100.0% | 100.0% | 100.0% | 1.000 | 1.000 | 1.000 |
| UCI, unseen-domain test split | 35,179 | 73.14% | 99.46% | 37.02% | 0.675 | 0.888 | 0.908 |

The earlier perfect score is not contradicted as arithmetic; it describes a tiny, easily separated 21-record sample. The larger independent source exposes low phishing recall at the 0.50 threshold. Cross-source differences in labels and collection methods remain a limitation, but the current model does not generalize at its previous apparent level.

### UCI test metrics and uncertainty

At threshold 0.50, confusion matrix: **TP 5,537 / FP 30 / TN 20,192 / FN 9,420**. False-positive rate is **0.148%** and false-negative rate is **62.98%**. The intervals below are 95% percentile intervals from 1,000 deterministic bootstrap resamples of registrable-domain clusters, so they account for within-domain dependence. They do not account for label error or source bias.

| Measure | Estimate | Domain-cluster bootstrap 95% interval |
| --- | ---: | ---: |
| Accuracy | 73.14% | 71.45–74.72% |
| Precision | 99.46% | 99.15–99.69% |
| Recall | 37.02% | 31.44–44.60% |
| Macro F1 | 0.675 | 0.642–0.714 |
| False-positive rate | 0.148% | 0.094–0.209% |
| False-negative rate | 62.98% | 55.34–68.49% |

ROC-AUC and PR-AUC are 0.888 and 0.908, respectively. Their confidence intervals are not included in this report; the cluster-bootstrap interval implementation currently covers the threshold-based measures above. Thresholds were not changed.

### Thresholds and abstention

| Phishing threshold | Precision | Recall | Accuracy | FPR | FNR |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0.15 | 94.96% | 70.86% | 86.01% | 2.78% | 29.14% |
| 0.38 | 99.00% | 45.01% | 76.43% | 0.34% | 54.99% |
| 0.50 | 99.46% | 37.02% | 73.14% | 0.15% | 62.98% |
| 0.62 | 99.69% | 27.67% | 69.21% | 0.06% | 72.33% |
| 0.85 | 99.96% | 15.24% | 63.96% | 0.005% | 84.76% |

With the existing production abstention band [0.38, 0.62], the model abstained on **2,649 (7.53%)** test records, covered **92.47%**, and had **25.32% error among covered records**. Covered precision was 99.69% and covered recall 33.47%. Confidence labels were not calibrated or changed for this evaluation.

## Calibration

On the held-out test set, Brier score was **0.1965** and 10-bin expected calibration error was **0.2282**. The table is the reliability diagram data: a calibrated model would have mean predicted probability close to observed phishing rate in each bin.

| Mean predicted probability bin | Records | Mean predicted P(phishing) | Observed UCI phishing rate |
| --- | ---: | ---: | ---: |
| 0.0–0.1 | 21,997 | 0.0339 | 0.1459 |
| 0.1–0.2 | 3,428 | 0.1433 | 0.6651 |
| 0.2–0.3 | 1,786 | 0.2464 | 0.9015 |
| 0.3–0.4 | 1,386 | 0.3468 | 0.9661 |
| 0.4–0.5 | 1,015 | 0.4486 | 0.9675 |
| 0.5–0.6 | 1,041 | 0.5530 | 0.9846 |
| 0.6–0.7 | 1,288 | 0.6379 | 0.9922 |
| 0.7–0.8 | 631 | 0.7482 | 0.9952 |
| 0.8–0.9 | 688 | 0.8525 | 0.9985 |
| 0.9–1.0 | 1,919 | 0.9706 | 1.0000 |

The model is substantially underconfident against UCI labels across most bins, despite very high precision at high thresholds and poor recall. The apparent probability is not a validated calibration. No calibration parameters were fitted.

## Error and rule/model disagreement analysis

There are **30 UCI-label false positives and 9,420 UCI-label false negatives** at threshold 0.50. Examples below identify records by pinned source ordinal and registrable domain only; they intentionally omit raw paths, query values, credentials, and full URLs.

| Type | Source record | Registrable domain | UCI label | Model P(phishing) |
| --- | --- | --- | --- | ---: |
| False positive | `uci-967-record-130513` | `novotel-dubai-world-trade-centre.com` | Legitimate | 0.8831 |
| False positive | `uci-967-record-193107` | `ihr-immobilienmakler-in-heidelberg.de` | Legitimate | 0.7704 |
| False negative | `uci-967-record-481` | `is.gd` | Phishing | 0.0023 |
| False negative | `uci-967-record-948` | `mattiazambetti.com` | Phishing | 0.0063 |

These are disagreements with UCI's labels and need source-level adjudication before being called true model errors. In particular, the `is.gd` false negative is consistent with the current URL-only model having no learned destination after a shortener; the URL rules are the separate mechanism for identifying shorteners.

The rules and model disagreed on **4,300** test rows where the model made a decisive prediction and the rules returned a different classification or UNDER_REVIEW. This is not itself a false-positive count: neither component is ground truth. Structural slices show threshold behavior varies substantially: HTTPS rows (26,444) had 84.12% accuracy and 32.98% phishing recall; HTTP/other rows (8,735) had 39.90% accuracy and 60.10% FNR; suspicious-TLD rows (2,161) had 71.45% recall. IP, IDN, and userinfo slices did not meet the 100-row reporting minimum and are omitted from metric interpretation.

The three prior rule/model disagreement cases—Netflix billing, credential-bearing, and DHL delivery—have **no matching registrable-domain records** in this UCI snapshot and no exact URL matches. Their old labels cannot be independently confirmed or overturned with this source. No credentials or query values are included here.

## Reproduction

The source CSV and Public Suffix List snapshots are pinned by SHA-256 in the source manifest. The builder refuses to overwrite existing outputs or silently accept changed source bytes. It uses Python's standard library only.

```powershell
python ml/evaluation/build_phiusiil_benchmark.py --out data/benchmarks/phiusiil_uci_967_rebuilt.jsonl.gz --manifest data/benchmarks/phiusiil_uci_967_rebuilt_manifest.json
node --test tests/phiusiil_benchmark.test.js
node ml/evaluation/evaluate_phiusiil_benchmark.js --out data/benchmarks/phiusiil_url_model_v1_evaluation_rerun.json
node --test tests/url_model_evaluation.test.js
node --test tests/url_rule_engine.test.js
node --test --test-name-pattern="URL Parser|Feature Extraction|Calibrated URL Model Inference" tests/golden_suite.test.js
```

The builder's `--out` and `--manifest` paths must be new paths; it refuses to overwrite artifacts. The evaluator reads the pinned default benchmark and `--out` writes a UTF-8 report to a new path. The machine-readable result is [phiusiil_url_model_v1_evaluation.json](../data/benchmarks/phiusiil_url_model_v1_evaluation.json); it contains no raw URL fields. Existing outputs are never overwritten.

## Limitations and next step

This benchmark is substantially more useful for measuring domain transfer than the previous 21-row split, but it remains one 2024 source with dataset-level rather than record-level provenance. The mixed-label domains and collection/source skew need review. The next trustworthy extension is a separately pinned, temporally current feed with independent labeling—such as a PhishTank phishing snapshot paired with an independently verified benign URL source—kept as an external test and not used for training or threshold selection. Do not use popularity alone as benign truth, and do not change production thresholds until the label and source disagreements have been adjudicated.

## Addendum (2026-11-26): feature-definition drift since the original freeze

The figures above were frozen against the pre-Milestone-6 feature extractor. A side-by-side run of the committed (HEAD) extractor and the current `core/url/url_feature_extractor.js` over the same 35,179-row domain-disjoint holdout found:

- Feature schema (names and order) unchanged. **Only `num_subdomains` differs**, on 6,321 rows: it now excludes Public Suffix List labels (for example `*.web.app`, `*.github.io`), where HEAD counted them as subdomains.
- Model artifact (`url_model_v1`), 0.50 threshold, [0.38, 0.62] abstention band, labels, deduplication and split are unchanged.
- 44 predictions moved from legitimate to phishing; none moved the other way.

| Extractor | TP | FP | TN | FN | FPR | FNR |
|---|---|---|---|---|---|---|
| HEAD (original freeze) | 5,537 | 30 | 20,192 | 9,420 | 0.148% | 62.98% |
| Current | 5,580 | 31 | 20,191 | 9,377 | 0.153% | 62.69% |

This is a train/serve definition skew: V1 was trained with the older subdomain count. The new definition is semantically more correct and its effect here is small, so it is retained, and the diagnostic contract was re-frozen to the current numbers. V1 should be retrained under the current schema before any threshold work. The production model's central problem, a false-negative rate near 63%, is unchanged by this drift.
