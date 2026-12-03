# Candidate v2 URL decision-policy evaluation

## Scope and reproducibility

This report evaluates offline decision policies only. Production inference, the frozen candidate artifacts, URL rule configuration, and risk aggregation were not changed. The canonical machine-readable result is `reports/candidate_url_decision_policies_v5.json`; it includes ordered score and prediction fingerprints for reproducibility without storing all source URLs. Rerun it with:

```sh
node ml/evaluation/evaluate_url_candidate_policies.js
```

The evaluator refuses to overwrite its output. It checks candidate artifact hashes, benchmark and pinned Public Suffix List hashes, rebuilds the exact candidate partitions, checks their counts and zero overlap against candidate provenance, and verifies production and candidate binary confusion counts against the frozen evaluation artifact before writing results.

Final test remains untouched for policy selection. Thresholds and abstention margins are selected on the candidate validation partition. Calibration parameters remain those fitted on the separate candidate calibration partition. The final test has 19,908 URLs across 14,335 unseen registrable domains. Dataset labels are UCI reference labels, not independently adjudicated current outcomes.

The report treats a review as an unclassified case, not as a correct prediction. Precision is among direct phishing decisions; recall counts only direct phishing decisions over all phishing-labelled cases; FPR counts direct false alarms over all legitimate-labelled cases; FNR includes phishing-labelled cases classified legitimate or sent to review. The six-cell confusion matrix separates direct TP, FP, TN, FN and the phishing/legitimate review counts. Coverage is the share receiving a direct phishing or legitimate class. Macro F1 treats review as not correctly classified. This makes abstention costs visible; numbers differ from a covered-only metric that excludes review rows.

## Frozen reproduction

The rebuilt candidate binary result at its frozen threshold (0.758028), before abstention, exactly matches its artifact: precision 98.31%, recall 85.90%, F1 91.69%, macro F1 93.10%, FPR 1.090%, FNR 14.10%; TP/FP/TN/FN = 7,250/125/11,343/1,190.

Production at its 0.5 comparator also exactly matches the frozen artifact: precision 99.46%, recall 30.38%, F1 46.54%, macro F1 63.04%, FPR 0.122%, FNR 69.62%; TP/FP/TN/FN = 2,564/14/11,454/5,876. With the existing production abstention band, 1,540 records are UNDER_REVIEW; direct coverage is 92.26%, precision 99.82%, recall 25.68%, FPR 0.035%, and FNR 74.32% under the all-row definition above.

The candidate's frozen abstention margin is 0.172793. It produces 94.20% coverage and 1,154 reviews. Direct precision is 99.71%, direct recall 78.31%, FPR 0.166%, and all-row FNR 21.69%. Counts: 6,609 TP, 19 FP, 11,198 TN, 928 direct FN, 903 phishing-labelled reviews, 251 legitimate-labelled reviews. This is a strong test tradeoff relative to production, though its test recall and calibration remain source-dataset dependent.

## Threshold and abstention policies

The validation policy targets below are chosen before the final-test scoring. Their final-test results are not used to retune them.

| Profile | Validation FPR target | Threshold | Margin | Test precision | Test recall | F1 / macro F1 | Test FPR / FNR | Coverage / review | Test TP/FP/TN/FN; review P/L |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Conservative | 0.10% | 0.979383 | 0.020617 | 100.00% | 3.14% | 6.09% / 48.83% | 0.000% / 96.86% | 69.44% / 30.56% | 265/0/11,459/2,101; 6,074/9 |
| Balanced | 1.00% | 0.758028 | 0.172793 | 99.71% | 78.31% | 87.72% / 91.32% | 0.166% / 21.69% | 94.20% / 5.80% | 6,609/19/11,198/928; 903/251 |
| High sensitivity | 2.00% | 0.597429 | approximately 0 | 96.71% | 88.80% | 92.59% / 93.75% | 2.224% / 11.20% | 100% / 0% | 7,495/255/11,213/945; 0/0 |

The conservative profile's requested 3% validation covered-error target could not be met while retaining a usable symmetric margin. The uncapped margin would have made phishing decisions impossible. The evaluator therefore caps a symmetric margin below the threshold's distance to either probability boundary, preserves both decision regions, and reports the unmet target: validation covered error is 17.21%. The final-test result has no false positives but only 265 direct phishing decisions and sends 6,083 records to review. That is not a generally usable automatic decision policy.

At the frozen balanced threshold, fixed test sensitivity points show the cost of widening review: margin 0 yields 125 FP, 7,250 TP, 100% coverage; 0.10 yields 65 FP, 6,969 TP, 97.15% coverage; 0.15 yields 35 FP, 6,749 TP, 95.29% coverage; 0.172793 yields 19 FP, 6,609 TP, 94.20% coverage; 0.20 yields 9 FP, 6,334 TP, 92.45% coverage. Margins are fixed comparison points, not a claim of test-selected optimization.

The full threshold frontier, per-point confusion counts and review counts are in the JSON report. At validation FPR targets of 0.10%, 0.25%, and 0.50%, the validation-selected error-limiting margin could not meet its 5% covered-error target after the usability bound; those results explicitly carry `targetMet: false`. The high-sensitivity 2% target generalized to 2.224% FPR on the held-out test.

## Model and rule combinations

The combined policies use the frozen candidate threshold and margin. Existing deterministic URL rules are structural signals only; `SAFE` is not treated as proof of safety.

| Policy | Semantics | Precision | Recall | F1 / macro F1 | FPR / FNR | Coverage / review | TP/FP/TN/FN; review P/L |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| A. Production alone | Existing production probability and abstention behavior | 99.82% | 25.68% | 40.84% / 61.76% | 0.035% / 74.32% | 92.26% / 7.74% | 2,167/4/11,437/4,760; 1,513/27 |
| B. Candidate alone | Frozen candidate threshold and margin | 99.71% | 78.31% | 87.72% / 91.32% | 0.166% / 21.69% | 94.20% / 5.80% | 6,609/19/11,198/928; 903/251 |
| C. Candidate + rules, parallel context | Candidate decision is unchanged; rule result remains separately visible | 99.71% | 78.31% | 87.72% / 91.32% | 0.166% / 21.69% | 94.20% / 5.80% | 6,609/19/11,198/928; 903/251 |
| C. Positive rule override | A PHISHING rule can raise the output to PHISHING; otherwise candidate output | 99.71% | 78.31% | 87.72% / 91.32% | 0.166% / 21.69% | 94.20% / 5.80% | 6,609/19/11,198/928; 903/251 |
| D. Conservative corroboration | PHISHING only when both candidate and rules say PHISHING; LEGITIMATE only when both say LEGITIMATE/SAFE; other cases review | 100.00% | 0.62% | 1.22% / 48.04% | 0.000% / 99.38% | 61.06% / 38.94% | 52/0/11,180/924; 7,464/288 |
| E. Abstain on disagreement | Candidate's directional output is sent to review when a directional rule disagrees; rule UNDER_REVIEW remains non-directional | 99.28% | 14.77% | 25.72% / 60.32% | 0.078% / 85.23% | 67.22% / 32.78% | 1,247/9/11,198/928; 6,265/261 |

On this test, rules classified 52 rows PHISHING, 18,594 SAFE, and 1,262 UNDER_REVIEW. Candidate/rule directional disagreement occurred on 5,372 rows, all candidate PHISHING versus rule SAFE; there were no candidate LEGITIMATE/rule PHISHING cases. The candidate and rule engine agreed directionally on 12,156 rows. The candidate's 125 binary false positives were 104 rule SAFE and 21 rule UNDER_REVIEW; none had a PHISHING rule classification. A positive-rule override therefore added no detections in this sample. This does not establish that the rule engine is correct; the disagreement may reflect model errors, rule limits, or dataset label problems.

Under production's existing abstention behavior, there were 16,016 directional production/rule agreements, 1,166 directional disagreements, 1,540 production reviews, and 76 rows where both production and rules returned UNDER_REVIEW. Per-policy cross-tabs, including how review changes rule agreement, are retained in the machine-readable result.

Policy D achieves zero false positives only by withholding almost all phishing decisions. Policy E reduces candidate false positives from 19 to 9 at the frozen abstention point, but recall falls to 14.77% and 32.78% of the test goes to review. These tradeoffs do not justify using rules as an automatic ground-truth gate.

## False-positive analysis

At the frozen binary threshold, 125 test records labeled legitimate are flagged as phishing. No raw URLs or hostnames are included. Common structural patterns were short host/path forms: all 125 had zero path segments and zero query parameters; 117 had fewer than two subdomains. The most frequent TLD groups were `.com` (53) and `.info` (34), counts only. Of the 125 false positives, 77 had hostname entropy above 3.75 (61.6%), compared with 11.2% of all legitimate-labelled test records (5.5x prevalence); 44 had a suspicious-TLD feature (35.2% vs 0.84%, 42.0x); and 25 had a sensitive-keyword feature (20.0% vs 0.91%, 22.1x). These overlapping associations are descriptive, not causal.

All 125 false positives used HTTPS, but HTTPS also occurred in every legitimate-labelled test row, so that feature alone does not discriminate within this test set. The largest absolute standardized weights include `has_https` (-0.568), `digit_ratio` (0.246), `path_entropy` (0.214), and `has_suspicious_tld` (0.189). The HTTPS coefficient is negative for the phishing class; other URL structure features can still raise scores. 104 cases had no suspicious deterministic rule result (`SAFE`), and the other 21 were rule UNDER_REVIEW. This points to generalization/feature-combination differences and potential source label noise as plausible contributors, but the data cannot identify the true cause without adjudication.

The JSON contains redacted examples by source record ordinal, probability, rule class, and structural feature summary; it does not expose a domain or raw URL. Example `uci-967-record-638` scored 0.776, was rule SAFE, had URL/hostname lengths 30/21, no path or query, and high hostname entropy. It is a dataset false positive, not proof that the record is truly benign.

## Operating profile guidance

- **Conservative:** use the candidate as a review prioritizer, with the corroboration policy only if very few automatic phishing decisions are acceptable. In this sample it generated 52 positive decisions and 7,752 reviews, with 0 false positives but only 0.62% recall. The validation target was infeasible after preserving both decision regions. Do not present the resulting LEGITIMATE category as a safety assurance.
- **Balanced:** the frozen candidate threshold and margin gave 94.20% coverage, 19 false positives, 6,609 direct phishing decisions, and 1,154 reviews. This offers a more useful measured tradeoff on this dataset, but the held-out data is still from the same source and label process.
- **High sensitivity:** validation-selected threshold 0.597429 with near-zero margin gave 88.80% recall and 255 false positives (2.224% FPR) at full coverage. Use only as a high-volume investigator triage queue if the false-alarm cost is acceptable.

None of these profiles is validated for real-world deployment. The most defensible next step is human adjudication of a fresh, time-separated sample focused on candidate/rule disagreements and false-positive feature patterns, then policy selection on separate development data. Production remains unchanged and the candidate remains offline.
