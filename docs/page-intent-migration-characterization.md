# Page Intent migration characterization

This document records behavior observed by `tests/page_intent_migration_characterization.test.js`. It compares the legacy `PageIntentEngine.analyze(pageExtraction, urlParsed)` result with `InvestigationIntelligence.analyze({ caseSchema })`. The fixture generator builds separate inputs in each API's shape from the same synthetic scenario. These fixtures characterize implementation behavior; they do not measure real-world accuracy, establish calibrated confidence, or prove that an action occurred.

## Fixture results

| Scenario | Legacy primary purpose | Investigation Intelligence primary purpose | Characterized difference |
|---|---|---|---|
| Login with email and password | LOGIN | LOGIN | Both identify a login purpose. |
| Banking login | LOGIN | BANKING (LOGIN secondary) | New output retains the banking context alongside login. |
| Checkout with card fields | PAYMENT | PAYMENT (LOGIN secondary; ambiguous) | Primary label agrees, while new output exposes overlapping signals. |
| OTP verification | OTP_VERIFICATION | OTP_VERIFICATION (LOGIN secondary; ambiguous) | Primary label agrees; new output also reports overlap. |
| Account registration | LOGIN | ACCOUNT_CREATION (LOGIN secondary; ambiguous) | Legacy password-driven label differs from the registration purpose. |
| Search page | SEARCH | SEARCH | Purpose agrees; requested-information categories differ. |
| Contact form | CONTACT_FORM | CONTACT_FORM | Purpose agrees. |
| Informational content | CONTENT_READING | UNKNOWN | New interpreter does not infer a listed purpose from these weak informational cues. |
| Banking login with overlapping purpose cues | LOGIN | BANKING (LOGIN secondary) | New output retains both purpose labels without marking this combination ambiguous. |
| Conflicting banking and payment cues | BANKING | PAYMENT (BANKING secondary; ambiguous) | Primary precedence differs; new output marks overlap as ambiguous. |
| External configured form destination | CONTACT_FORM | CONTACT_FORM | Configured form destination does not establish transmission in either comparison. |
| Blocked non-GET request | CONTENT_READING | UNKNOWN | Legacy purpose does not characterize the blocked request; new behavior output records it as blocked. |
| Observed third-party network destination | CONTENT_READING | UNKNOWN | Legacy Page Intent has no actual network-destination observation contract. |
| Displayed brand claim without ownership evidence | HOMEPAGE_PORTAL | UNKNOWN | New output retains a brand claim and leaves ownership unverified. |

## Equivalence labels

Use these labels when planning migration:

- **EQUIVALENT** — same semantic result and evidence scope for the exercised scenario.
- **PARTIALLY_EQUIVALENT** — overlapping concept, but taxonomy, provenance, completeness, or evidence scope differs.
- **NOT_EQUIVALENT** — outputs differ in meaning or behavior for the exercised scenario.
- **NOT_AVAILABLE** — one side has no corresponding observation or output contract.
- **NOT_APPLICABLE** — comparison does not apply to that scenario.

The fixtures support **partial equivalence** for broad page purpose, requested action, and requested information. They do not establish full equivalence for any entire category. New evidence provenance, evidence strength, completeness, observed network destinations, blocked requests, and operation outcomes are **NOT_AVAILABLE** in the legacy Page Intent result. Legacy model confidence is numeric; new evidence strength is qualitative and must not be interpreted as a probability.

## Purpose and mismatch semantics

The tested legacy purpose output has one `primary` value, even when its rules and model derive different cues. The new result can retain a primary purpose, secondary purposes, and an ambiguity flag. Its behavior is therefore not a one-to-one replacement for the legacy label.

Legacy `purposeMismatch` is a rule-derived result. In the tested implementation, a benign-looking claimed purpose combined with sensitive input can set the flag; an external sensitive form can also set it. A generic page with sensitive input may instead receive `POTENTIAL_MISMATCH` with the boolean flag false. These are inferences from configured page metadata and classification rules, not proof of successful submission or transmission. The legacy content assessor can turn the flag into an inferred `PAGE_PURPOSE_MISMATCH` signal with a `PAGE_INTENT` source reference.

The new claim comparison concerns displayed claims and available observation evidence. It is not a direct equivalent of legacy `purposeMismatch`, and incomplete evidence must not be upgraded into a discrepancy finding. Displayed organization or brand text does not prove site ownership.

## Data-flow comparison

Legacy Page Intent exposes per-field records with labels such as field name/type/category, form action and destination host, method, external/sensitive/editable flags, routing/risk metadata, and `transmissionObserved: false` for these configuration-only fixtures. This can look more definitive than its evidence warrants: the fields characterize observed markup and inferred routing, not completed network transmission.

The new pipeline preserves raw observed form/input metadata through the adapter and reports requested-information classifications with provenance. Separately, it distinguishes configured form destinations from actual observed network destinations, blocked requests, attempted actions, navigation summaries, and operation outcomes. In these fixtures, an external configured action remains `CONFIGURED_ONLY`; absent network evidence is `UNAVAILABLE`, and operation outcomes remain `UNKNOWN`. The new pipeline does not produce a legacy-compatible per-field route-risk projection. These data-flow views are **PARTIALLY_EQUIVALENT** at the level of observed form configuration and **NOT_EQUIVALENT** as outcome claims.

## Migration guidance and limits

Broad concepts such as login, payment, search, contact, and requested credentials can be migrated only with an explicit mapping and an `UNKNOWN`/ambiguous fallback. Do not copy legacy numeric confidence into new evidence strength, treat secondary purposes as contradictions automatically, or equate legacy mismatch flags with new claim comparisons. Preserving legacy mismatch behavior, its inferred evidence and breakpoint effects, and the old per-field data-flow/risk contract requires a separate compatibility decision.

These synthetic fixtures do not characterize every taxonomy combination, malformed capture, live network condition, Mode C behavior, or runtime integration path. They do not verify organization ownership, successful login/payment/submission, or actual transmission for configuration-only forms. No production behavior is changed by this characterization suite.
