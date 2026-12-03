# URL detection: host model 3.0.0 evaluation and before/after

Measured 30 November 2026. The target of about 95% accuracy was **not reached**.

## Data and method

- Dataset: UCI PhiUSIIL Phishing URL (dataset 967), CC BY 4.0 (`data/benchmarks/phiusiil_uci_967_manifest.json`). Its labels were not re-adjudicated.
- Split: disjoint by registrable domain. Model training/validation/test: 137,970 / 29,165 / 30,087 distinct (host, label) rows. Mixed-label domains are excluded from training and validation.
- End-to-end decision measurement: the 15% test split, 35,248 samples (15,024 phishing, 20,224 legitimate), run through the application's own URL analysis (rules, model and decision policy).
- Reproduce: `node ml/evaluation/evaluate_url_decisions.js`; retrain with `ml/training/export_host_features.js` then `ml/training/train_host_model.py` (seed 20261130).

## A bias in the dataset, and what was done about it

Every legitimate URL in the dataset is a bare `https://www.` home page, and legitimate rows rarely have subdomains. A model given paths or subdomains learns "has a path or subdomain means phishing". The shipped model therefore reads only the **registrable domain**; subdomains, paths and queries are judged by written rules.

A full-host model scored higher on this dataset (accuracy 87.8%, precision 95%, recall 72.9%) but flagged 87.8% of synthetic legitimate subdomains (66% after augmentation; the shipped model: 4.3%). It was rejected.

## Before and after: what the user sees

"Flagged" means Caution or worse. Host-only view.

| Measure | Before (v1) | After (v3) |
|---|---|---|
| Accuracy | 64.8% | 81.9% |
| Precision | 97.2% | 90.3% |
| Phishing recall | 17.8% | 64.4% |
| Legitimate recall | 99.6% | 94.9% |
| Macro F1 | 0.533 | 0.805 |
| False-positive rate | 0.4% | 5.1% |
| False-negative rate | 82.2% | 35.6% |
| TP / FP / TN / FN | 2680 / 76 / 20148 / 12344 | 9680 / 1038 / 19186 / 5344 |

With the full original URLs, phishing recall went from 30.6% to 65.8%.

| State after the change | Phishing | Legitimate |
|---|---|---|
| No major indicators detected | 15.4% | 72.9% |
| Caution | 46.8% | 4.7% |
| High risk | 17.6% | 0.46% |
| Insufficient evidence | 20.2% | 22.0% |

Costs of the change: false positives rose from 0.4% to 5.1%. On a small probe of 40 legitimate deep links, 4 were flagged (before: 1). Most of the added recall is at Caution level, not High risk.

## Model comparison (validation split)

| Candidate | AUC | Recall at 5% FPR | Log loss |
|---|---|---|---|
| Logistic, numeric features | 0.765 | 48.7% | 0.454 |
| XGBoost, numeric features | 0.802 | 52.8% | 0.429 |
| Logistic, character n-grams | 0.887 | 66.1% | 0.345 |
| XGBoost, numeric + n-grams (chosen) | 0.892 | 67.8% | 0.333 |

## Model alone on the test split

| Threshold | Accuracy | Precision | Phishing recall | FPR |
|---|---|---|---|---|
| 0.5 | 85.7% | 92.8% | 63.3% | 2.6% |
| 0.403 (elevated) | 85.7% | 88.0% | 67.7% | 4.8% |
| 0.672 (high) | 85.1% | 97.2% | 58.3% | 0.9% |

ROC AUC 0.893, Brier 0.107, expected calibration error 0.013. Per-bin calibration and confusion counts: `models/url_model_host_v3/evaluation.json`.

## Policy

- The model alone can raise at most Caution; High risk needs rule evidence.
- Listed official domains override the model (reference data, not learned). User-published hosts (github.io, pages.dev, sites.google.com and similar) are no longer treated as trusted anchors.
- Reserved and private names (`.test`, `.local` and similar) are Insufficient evidence.
- No percentage or confidence score is shown to the user.

## Rollback

Set `TRUSTLAYER_URL_MODEL=v1`. The old model files are unchanged.

## Limitations

- About one phishing URL in six in this test shows "No major indicators detected", and one in five "Insufficient evidence". That label is not a statement of safety.
- Results describe this dataset. No independent, recent real-world sample was available to confirm them.
- The extension's offline fallback copy is still the earlier URL analysis; the improvement applies when the extension is paired with the backend.
