# URL model 4.0.0: hyphenated and authentication-style names

Question: does the model unfairly flag legitimate hyphenated names (for example `sso-app.org`)? Evaluation only; nothing was trained or changed.

Reproduce:

```
node scripts/eval_url_model_hyphens.mjs
node scripts/eval_url_model_hyphens_heldout.mjs
```

## Held-out corpora (domains seen in any training source excluded)

False-positive rate on legitimate URLs:

| Corpus | Legit hyphenated (n) | Legit unhyphenated (n) | Ratio |
|---|---|---|---|
| PhiUSIIL test partition | 10.4% (1,463) | 4.2% (18,761) | 2.45× |
| PhreshPhish later split | 10.5% (1,970) | 5.3% (25,126) | 2.00× |
| Mendeley | 23.2% (293) | 12.1% (2,916) | 1.92× |

Recall on phishing is also higher for hyphenated names (PhiUSIIL: 75.7% with no hyphen, 90.2% with one, 98.4% with two or more).

Calibration for hyphenated domains (mean score against the actual phishing share in each score band):

| Score band | PhiUSIIL | PhreshPhish | Mendeley |
|---|---|---|---|
| 0.00–0.20 | 0.10 / 0.09 | 0.05 / 0.23 | 0.06 / 0.17 |
| 0.20–0.43 | 0.29 / 0.27 | 0.31 / 0.68 | 0.30 / 0.45 |
| 0.43–0.89 | 0.68 / 0.68 | 0.70 / 0.89 | 0.69 / 0.74 |
| 0.89–1.00 | 0.99 / 1.00 | 0.99 / 1.00 | 0.98 / 0.95 |

## Controlled and curated checks

- 40 matched pairs (`a-b.org` against `ab.org`): the hyphenated form scores higher in 80% of pairs, by 0.037 on average (median 0.023). Flagged: 10% hyphenated, 2.5% joined.
- Curated set (`tests/fixtures/url_hyphen_eval_set.json`, 55 benign, 20 phishing): false positives 12.7%, phishing recall 95% (model alone: 16.4% and 85%). Small and hand-picked, so indicative only.
- `https://sso-app.org/login` is rated CAUTION (index 36) from the model alone, with no rule hit; `ssoapp.org/login` is not flagged.

## Conclusion

The higher false-positive rate on hyphenated names is real and consistent. It is not shown to be a calibration fault: on all three corpora the score does not overstate the phishing share of hyphenated domains in any band by more than a few points, and on two corpora it understates it. Hyphenated names are more often phishing in this data, and the model reflects that.

**Decision: no retraining and no change to the model or thresholds.** A model-only CAUTION on a hyphenated name should be read as "worth a second look", not as evidence of phishing. The Scam Oracle treats a deceptive-address signal accordingly: it is one kind of evidence and cannot raise a scam warning by itself.

## Limits

The corpora are public snapshots with their own collection biases; the legitimate hyphenated samples in the two-or-more group are small (139 to 200).
