# URL Intelligence: reproducible evaluation baseline

## Status

The repository can reproduce the checked-in model's historical holdout result, but the available corpus is too small and insufficiently sourced to establish a trustworthy estimate of real-world phishing detection accuracy. The reported numbers below are **descriptive results on the current 21-row holdout only**. They must not be presented as validated production performance.

Run the read-only evaluation with:

```powershell
node ml/evaluation/evaluate_url_model.js
```

The evaluator reads `data/processed/labeled_urls.json`, `data/metadata/dataset_info.json`, and the checked-in model; it writes only JSON to stdout. It mirrors the split in `ml/training/train_url_model.js` so the existing artifact can be compared reproducibly. The test file checks split and metric calculations using small **math-only synthetic examples**, not benchmark samples.

## Runtime architecture

`POST /api/cases` in `backend/server.js` calls `InvestigationEngine.investigate` asynchronously. In the URL path, `core/investigation_engine.js` parses input with `URLParser`, extracts the 28-value vector with `URLFeatureExtractor`, evaluates the deterministic `URLRuleEngine`, and calls `URLClassifier.predict`. It records rule and model outputs separately. At finalization it passes URL rule assessment, redirect assessment, page assessment, and model prediction to `OverallRiskAggregator` in `core/rules/risk_aggregator.js`. The frontend displays model probabilities and rule findings separately; the final case outcome has additional evidence and inspection-state logic.

`URLClassifier` imports `models/url_model_v1/model.json` directly. It applies training means and standard deviations, computes a weighted logit and sigmoid, then maps that output through fixed thresholds: 0.38–0.62 abstains, above 0.62 predicts phishing, otherwise legitimate. The output is called a probability, but the sigmoid is not a separate Platt calibration fit. The `confidenceLevel` names are threshold labels, not measured reliability bands.

The runtime feature extractor supplies 28 ordered features. The checked-in schema has 28 entries. `url_parser.js` uses WHATWG `URL` parsing, defaults missing schemes to HTTPS, and provides host/path/query structure to extraction. Features include lengths, character counts, entropy, HTTPS, suspicious TLD membership, sensitive keywords, and listed brand-token mismatch. The rule engine is a separate configured deterministic system; its score is not a model probability. The overall aggregator treats URL rules and model predictions as indicators, with independent page/redirect evidence and completeness affecting the case outcome.

## Data and model provenance

- Model: `URL-TABULAR-V1`, schema `url_features_v1.0`, artifact timestamp `2026-09-30T16:33:46.303Z`.
- Training script: `ml/training/train_url_model.js`; it reads `data/processed/labeled_urls.json`, extracts features through the same runtime `URLFeatureExtractor`, uses L2-regularized logistic regression, and writes model/metrics/metadata artifacts.
- Corpus file: 60 rows, 30 label 0 and 30 label 1, with 57 supplied `domain` groups and no exact duplicate URL strings. There are no per-record source identifiers, capture times, adjudication notes, or explicit categories.
- `data/metadata/dataset_info.json` claims 120 rows and names PhiUSIIL, PhishTank, Tranco/Alexa, and a banking advisory corpus, but provides no record-to-source mapping; its count contradicts the 60-row file.
- Training and runtime feature code are shared, so there is no separate feature implementation in the trainer. The `label` and supplied `domain` fields are not direct model inputs; URL-derived features are used. No direct target-label field is present in the feature vector. However, labels align with highly recognizable URL construction patterns in this tiny file, so source/collection artifacts and lexical proxies are confounded with the target.
- The corpus contains 30 legitimate examples drawn from 27 supplied domains, then 30 phishing examples, mostly one example per crafted-looking domain. Examples include `https://google.com/search?q=cybersecurity` (label 0) and `http://hdfc-netbanking-verify.xyz/login.php?verify=1` (label 1). These examples show label/style separation; they do not establish that the records came from the source feeds named in metadata.

## Split and baseline metrics

The trainer groups rows by the supplied `domain`, preserves first-seen order, and assigns every third distinct group (index 0, 3, 6, …) to test. This produces 38 training domains / 39 rows and 19 test domains / 21 rows, with zero domain overlap. The split is reproducible for the current file order but is not shuffled or class-stratified, and no split manifest or dataset hash is saved alongside the model. Reordering the corpus changes the split.

Running the current checked-in model on that held-out partition reproduces:

| Measure | Result |
| --- | ---: |
| Precision | 1.000 |
| Recall | 1.000 |
| F1 | 1.000 |
| Macro F1 | 1.000 |
| Accuracy | 21/21 = 1.000; Wilson 95% interval 0.845–1.000 |
| Confusion matrix | TP 10, FP 0, TN 11, FN 0 |
| False-positive rate | 0/11 = 0; Wilson 95% interval 0.000–0.259 |
| False-negative rate | 0/10 = 0; Wilson 95% interval 0.000–0.278 |
| ROC-AUC | 1.000 (both classes present; ties receive half credit) |
| PR-AUC | 1.000 (trapezoidal area over tied-score thresholds) |
| Exact duplicate URLs | 0 |

The wide uncertainty bounds alone prevent interpreting zero observed errors as zero risk. The current `models/url_model_v1/metrics.json` records the same 21-row confusion result but does not contain PR-AUC, macro F1, or confidence intervals. It records Brier 0.0003; current inference using the checked-in rounded coefficients gives Brier 0.000223 (the trainer computed its metric before rounding coefficients for artifact storage). There is no category field, so category-level performance cannot be calculated. The available unseen-domain set is only 19 domains and is not an independent external benchmark.

## Data quality, disagreement, and error analysis

There are no false positives or false negatives in this holdout, so it provides no representative error examples. That is not evidence the system has none. The data does not support an honest category breakdown or robust estimate on unseen domains. Near-duplicate templates have not been independently adjudicated; many positive URLs share explicit brand, account, login, verify, claim, or payment wording, while the benign URLs largely use HTTPS and familiar publisher/service domains.

On the same 21 rows, the URL model abstained on 0. It assigned HIGH confidence to 11 benign rows and CRITICAL confidence to all 10 phishing rows. This is a consequence of the fixed probability thresholds; the sample is too small and too easy to establish calibration or reliability of those labels.

The model and deterministic rules disagreed on 3 held-out phishing-labelled rows: `netflix-billing-alert.gq/login?session=exp` (model P=0.9847, rules UNDER_REVIEW, score 55), `user:pass@evil-phish-portal.pw/login` (P=0.9746, UNDER_REVIEW, 41), and `dhl-express-package-delivery-tax.racing/pay` (P=0.9961, UNDER_REVIEW, 50). On this small set, disagreements are rule score/classification lower than model prediction; no disagreement is an adjudicated rule false positive. The rules use explicit thresholds and category caps, while the model aggregates all 28 features. No learned arbitration layer combines these outputs.

The training code's comment says “stable hash” but the implementation is positional modulo-three assignment. It also calls gradient-descent logistic-regression output “Platt-Sigmoid” calibrated without fitting a separate calibrator. Its ROC-AUC routine sorts then assigns ordinal ranks without tie averaging, and reports 1.0 when either class is absent; the checked-in holdout includes both classes, so that edge case does not change the recorded result. The static model-research panel additionally displays PR-AUC 0.971 while the checked-in URL metrics artifact has no PR-AUC value; this report does not adopt that unsupported UI number.

## Three main causes of unreliable accuracy claims

1. **Unverifiable and internally inconsistent corpus provenance:** 60 actual rows versus 120 declared; broad source names are not tied to records or labels.
2. **Too little and too separable data:** 21 holdout rows from 19 domains, with crafted lexical phishing examples versus familiar HTTPS legitimate URLs. Domain disjointness does not compensate for source/style confounding.
3. **Misleading confidence/evaluation metadata:** sigmoid outputs are called calibrated probabilities without a separate calibration fit; confidence levels are fixed cutoffs; training metadata and the UI make stronger evaluation claims than the artifacts substantiate.

## Prioritized improvement plan

1. Obtain a versioned, auditable labeled corpus with per-record provenance, collection time, labeling criteria, and independent adjudication. Keep domain and campaign grouping keys; deduplicate exact and near-duplicate URL/template families before splitting.
2. Define a frozen, deterministic grouped holdout by registrable domain (using a maintained public-suffix source already vendored or otherwise pinned), stratify at group level where feasible, save split IDs and corpus/model hashes, and keep a separate external test set. Run repeated grouped evaluation only for development; use the untouched test once for final comparison.
3. Report per-class precision/recall/F1, macro F1, confusion matrix, FPR/FNR, ROC-AUC, PR-AUC, uncertainty intervals, coverage/abstention, and performance by adjudicated URL category. Evaluate calibration on a separate validation set with reliability plots and proper scores before calling outputs calibrated.
4. Audit feature robustness and rule/model disagreement on the newly adjudicated errors. Improve model or rules only after this baseline is frozen; retain an explicit abstention state and test production thresholds against false-positive costs.

## Limitations

The repository data supports a reproducible reconstruction of the current model's historical split result, not a defensible claim about production phishing accuracy. The report does not infer labels, add URLs, or change model/rule behavior. No category metrics or error exemplars are available from the current holdout because it has only binary labels and no classification errors.
