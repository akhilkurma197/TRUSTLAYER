# URL model 4.0.0: data, training and before/after

1 December 2026. It replaces model 3.0.0 (registrable domain only). The target of about 95% was **not reached**.

## Why the earlier model was capped

Every legitimate URL in the earlier dataset (UCI PhiUSIIL) is a bare `https://www.` home page, so nothing about paths or subdomains could be learned.

## Data (downloaded with your approval; URL, label and date only)

| Source | Use | Licence |
|---|---|---|
| PhreshPhish training split (498,255 rows) | training and validation | CC BY 4.0, anti-phishing research |
| UCI PhiUSIIL training domains | training and validation (balances bare home pages) | CC BY 4.0 |
| PhreshPhish test split (later in time, 168,060 rows) | test | CC BY 4.0 |
| UCI PhiUSIIL test domains | test | CC BY 4.0 |
| Mendeley "Web page phishing detection" c2gw7fy2j4 v3 (11,430 rows) | independent test only | CC BY 4.0 |

26 MB were transferred with `ml/training/fetch_url_datasets.py`; page HTML was not fetched. No URL in any dataset was visited.

Audit findings used in the design:

- PhreshPhish legitimate URLs almost never carry a query (16 of 272,540) and often carry `www.`; phishing rows seldom do. The model therefore does **not** read the query, scheme, `www.` or a trailing slash; written rules cover queries and redirects.
- Training rows: 451,776; validation: 62,045 (held-out domains). At most 25 rows per domain and label.
- Every test URL is from a registrable domain absent from training (79,152 PhreshPhish and 3,169 Mendeley rows were removed for this).

## Features and candidates

20 host features, 16 path features, and hashed character n-grams and words of host and path (`core/url/url_model_features.js`, used for both training and inference).

| Candidate (validation) | AUC | Recall at 1% FPR | Recall at 5% FPR | Log loss |
|---|---|---|---|---|
| Logistic regression, n-grams | 0.974 | 79.5% | 88.2% | 0.193 |
| XGBoost, numeric only | 0.943 | 69.8% | 79.4% | 0.275 |
| **XGBoost, numeric + n-gram score (chosen)** | **0.979** | **83.0%** | **90.4%** | **0.171** |
| Mean of the two | 0.978 | 81.8% | 89.8% | 0.177 |

LightGBM and CatBoost are not installed and were not added. The JavaScript inference reproduces the trainer to within 0.00001 on 200 rows.

## What the user is shown: before and after, same test sets

"Flagged" means Caution or worse. (PhreshPhish whole-decision figures use every third row.)

| | PhreshPhish later test | PhiUSIIL test | Mendeley independent |
|---|---|---|---|
| Accuracy | 84.4% → **90.9%** | 82.5% → **88.5%** | 67.4% → **85.1%** |
| Precision | 93.6% → 95.9% | 89.8% → 91.7% | 82.0% → 88.6% |
| Phishing recall | 81.6% → **89.8%** | 65.0% → **79.6%** | 53.5% → **84.1%** |
| Legitimate recall | 89.7% → 93.0% | 94.8% → 94.9% | 85.1% → 86.3% |
| Macro F1 | 0.837 → 0.903 | 0.809 → 0.879 | 0.672 → 0.850 |
| False-positive rate | 10.3% → **7.0%** | 5.2% → **5.1%** | 14.9% → **13.7%** |
| False-negative rate | 18.4% → 10.2% | 35.0% → 20.4% | 46.5% → 15.9% |
| TP / FP / TN / FN (new) | 16194 / 690 / 9130 / 1845 | 11377 / 1036 / 19188 / 2919 | 3535 / 455 / 2858 / 667 |

Model alone at the shipped threshold: PhreshPhish AUC 0.976 (n = 83,575; accuracy 91.2%, recall 89.2%, FPR 5.4%), PhiUSIIL AUC 0.934, Mendeley AUC 0.909. Calibration tables and precision-recall points per false-positive rate are in `models/url_model_v4/evaluation.json`; full counts in `data/benchmarks/url_v3_v4_comparison_20261201.json`.

## Combining model and rules

- The model's score is calibrated on held-out domains. "Elevated" is 4% false positives on validation, "high" 0.5%.
- High risk still needs something observed in the address (a critical rule, or a high score with rule evidence). A high model score alone now gives **Suspicious** (previously Caution), because it was 99% precise on the two larger test sets.
- Rules are never cancelled by a low score; disagreements are listed as conflicting signals.
- Listed official domains override the model. Reserved names give no score, not zero.

## Rollback

`TRUSTLAYER_URL_MODEL=v3` or `v1`.

## Limitations

- Of 40 legitimate deep links in the project probe, 3 are marked Caution (an uncommon university-payment path among them).
- Ordinary small sites with unusual names can score high (for example `example-bakery-shop.com/menu` gives Suspicious or Caution).
- Mendeley is older and its false-positive rate (13.7%) is the highest.
- Phishing changes; nothing later than December 2025 was tested.
- The model file is 9 MB. The extension's offline fallback is still the oldest analysis.
