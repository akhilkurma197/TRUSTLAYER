# Claimed vs Observed Analyzer

`ClaimedVsObservedAnalyzer` accepts a normalized `LiveObservationAdapter` result and its corresponding `PageIntentInterpreter` result. It is independent of the investigation engine and UI and produces no malicious/safe verdict.

## What counts as a claim

Claims are emitted only from non-empty title, heading, button, observed link text, and form placeholder strings carried by the adapter. URLs, host names, domain keywords, and form actions are never used to invent page claims. The claim retains its exact displayed text, source field, normalized provenance path, category, and rule-derived interpretation. Text is marked `DIRECTLY_DISPLAYED_TEXT`; normalized topics and categories are marked as derived from that wording.

The current rule categories are:

- `ORGANISATION_OR_BRAND`: explicit wording such as “official”, “welcome to”, “powered by”, or “government portal”. This records the displayed identity wording; it does not verify the named organization.
- `SERVICE`: explicit service/offering language, separated into mapped and unmapped services.
- `PAGE_PURPOSE`: purpose terms such as login, payment, application, identity verification, search, and contact.
- `REQUEST_REASON`: wording such as “for verification” or “for delivery”.
- `TRANSACTION_OR_DESTINATION`: payment-required or no-payment wording, submission outcomes, and statements about sending/redirecting/transferring information to a destination. Explicit named-domain statements about where form information is sent also receive the narrower `FORM_DESTINATION_PROMISE` topic.
- `SECURITY_OR_PRIVACY`: security, encryption, privacy, confidentiality, and protection promises.
- `THIRD_PARTY`: statements mentioning partners, providers, third-party or external services.
- `DATA_HANDLING`: statements about collecting, storing, retaining, sharing, selling, deleting, or using data, including explicit password-request denials.

These rules are intentionally narrow. An unrecognized phrase produces no claim. No organization name or claim is inferred from a URL.

## What counts as an observation

The analyzer preserves separately interpreted page purpose, requested actions, requested information, configured form destinations, observed network destinations, blocked requests, navigation summaries, attempted interactions, and operation outcomes. Field values are excluded. A configured destination is not a submission; a blocked request is not successful transmission; an action acknowledgement is not a successful operation.

## Comparison statuses

| Status | Meaning |
| --- | --- |
| `CONSISTENT` | Relevant observed evidence supports the displayed claim. This does not prove the claim is true outside the observed page. |
| `DISCREPANCY` | Direct evidence contradicts a claim, such as a password field against “we never ask for passwords”, or payment fields against “no payment is required”. |
| `UNVERIFIED` | Some relevant observations exist, but they cannot establish the claim, such as displayed official identity, a security promise, or the role of an external host. |
| `INSUFFICIENT_EVIDENCE` | Relevant observations are missing, incomplete, or ambiguous. |
| `NOT_APPLICABLE` | The claim has no corresponding observable category in the current model, such as an unmapped service description. |

No absence of an observed field establishes that a site never requests it. Matching page-purpose language does not verify ownership. A discrepancy is an evidence mismatch, not proof of maliciousness.

`FORM_DESTINATION_PROMISE` is emitted only when displayed text describes sending, submitting, routing, or transferring information to one explicit domain (or explicitly says “our domain”). Only explicit, configured form actions from observed page extraction are compared; network origins and inferred summaries are not substitutes. Named-domain comparison matches the exact hostname or a subdomain on a DNS label boundary. Explicit relative form actions are normalized by the adapter against the inspected page URL. Missing/implicit or malformed actions remain unverified or insufficient, and multiple forms with conflicting destinations remain insufficient when the claim does not identify a form. Multiple named domains in one claim are ambiguous. “Our domain” wording remains unverified because the observation does not verify ownership. Generic security or privacy claims do not create this destination comparison.

A `FORM_DESTINATION_PROMISE` comparison describes only the configured destination. It does not establish user submission, request transmission, server receipt, maliciousness, or domain ownership. The qualifying discrepancy's evidence reference points to the exact same-case observed DOM Analysis extraction row and the specific `pageExtraction.forms[index]` source path.

## Evidence strength

`evidenceStrength` is a support measure, not a probability. It counts distinct provenance `source` groups supporting the comparison; fields sharing a source group are not counted as independent merely because their field names differ.

| Strength | Rule |
| --- | --- |
| `INSUFFICIENT` | Comparison is `UNVERIFIED`, `INSUFFICIENT_EVIDENCE`, or `NOT_APPLICABLE`, or has no supporting observation provenance. |
| `LOW` | One observed provenance source group supports a `CONSISTENT` or `DISCREPANCY` result. |
| `MODERATE` | Two distinct observed provenance source groups support the result. |
| `STRONG` | Three or more distinct observed provenance source groups support the result. |

Current page-extraction fields usually share one source group. The analyzer does not assert statistical independence between different collection channels.

## Limitations

The adapter does not provide full rendered text, a complete DOM/accessibility tree, complete navigation history, data-retention evidence, or verified transaction outcomes. Link paths are redacted, so host/path coincidence cannot match a textual destination claim. External authentication providers, payment processors, CDNs, analytics, hosting, scripts, and storage are not automatically suspicious; the observed host role may remain unknown. Security and privacy promises cannot be verified from the current observation fields.
