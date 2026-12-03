# Page Intent Interpreter

`PageIntentInterpreter` consumes normalized `LiveObservationAdapter` output and remains independent of the investigation engine and frontend. Its output keeps page evidence, purpose interpretation, requested actions, requested information, and actual observed behaviour in separate properties. It does not establish site identity or ownership.

## Purpose taxonomy

| Category | Meaning |
| --- | --- |
| `LOGIN` | Observed content supports signing in to an existing account. |
| `PAYMENT` | Observed content or fields support making a payment. |
| `BANKING` | Observed content or fields support a banking function. |
| `CHECKOUT` | Observed content supports completing an order. |
| `ACCOUNT_CREATION` | Observed content supports registering an account. |
| `IDENTITY_VERIFICATION` | Observed content or fields support identity verification. |
| `OTP_VERIFICATION` | Observed content or fields support verification-code entry. |
| `DOWNLOAD` | Observed content supports obtaining a file. |
| `SEARCH` | Observed content or fields support searching. |
| `CONTENT_READING` | Observed content supports reading articles or documentation. |
| `CONTACT_FORM` | Observed content supports sending a contact inquiry. |
| `APPLICATION` | Observed content supports submitting an application. |
| `INFORMATIONAL` | An observed heading or button describes information about a service. |
| `ERROR_PAGE` | Observed content indicates an error, denial, or unavailable page. |
| `UNKNOWN` | No purpose is supported by sufficient observed metadata. |

Purpose matching uses headings, buttons, and observed form-field metadata. A title alone never establishes a purpose. Purpose-specific rules choose a primary category; other independently supported categories remain in `secondary`. Banking/login, checkout/payment, application/identity verification, and account creation/OTP are recognized workflow pairs. Other simultaneous purpose signals set `ambiguity: true` and reduce evidence strength to `INSUFFICIENT`. `UNKNOWN` is used when no supported signal exists.

## Action taxonomy

Supported actions are `SIGN_IN`, `REGISTER`, `SUBMIT_APPLICATION`, `MAKE_PAYMENT`, `VERIFY_IDENTITY`, `ENTER_OTP`, `UPLOAD_DOCUMENT`, `DOWNLOAD_FILE`, `SEARCH`, `CONTACT`, `NAVIGATE`, and `UNKNOWN`.

Button labels and observed link labels can support specific actions. A link with a destination but no informative label supports `NAVIGATE` only. The adapter redacts URL paths, so a destination path cannot currently be used to infer a specific action. A form with an explicitly configured action plus matching observed field/context metadata can support a form action interpretation; fields without an explicit action do not imply submission. All such results describe a request/configuration only, never completion.

## Requested-information taxonomy

Categories are `NAME`, `EMAIL`, `PHONE`, `PASSWORD`, `OTP`, `GOVERNMENT_ID`, `BANK_ACCOUNT`, `CARD_DETAILS`, `UPI_IDENTIFIER`, `ADDRESS`, `DOCUMENT_UPLOAD`, and `UNKNOWN`. Classification uses observed field names and placeholders plus input types (`password`, `email`, `tel`, and `file`). If label and type evidence conflict, the category is `UNKNOWN` with an explicit conflict limitation. Unlabelled or ambiguous fields stay `UNKNOWN`. Hidden, disabled, read-only, submit, and system-parameter controls are excluded when the adapter identifies them.

The output preserves observed field name, type, placeholder, and available control flags for investigation. It never includes entered field values; the evidence projection uses `NOT_COLLECTED`.

## Evidence strength and provenance

Each derived result includes supporting evidence and adapter provenance. Unknown purpose/action results retain provenance for usable observations that were insufficient; if no usable observation exists, provenance is empty. Evidence strength is not a probability or calibrated confidence:

| Strength | Rule |
| --- | --- |
| `INSUFFICIENT` | The result is `UNKNOWN`, has no usable provenance, or has contradictory/ambiguous evidence. |
| `LOW` | One distinct source path supports the result. |
| `MODERATE` | At least two distinct source paths support the result, but the conditions for `STRONG` are not met. |
| `STRONG` | At least three distinct source paths support the result and adapter completeness is `COMPLETE`. |

No ML weights, model metrics, host identity, or external dependencies are used.

## Behaviour and limitations

Displayed title/headings/buttons, requested actions, requested information, configured form destinations, observed network destinations, blocked requests, attempted actions, navigation summaries, and operation outcomes remain separate. Configured destinations are marked `CONFIGURED_ONLY` and are not successful submissions. Blocked requests are policy-blocked attempts, not successful transmission. Action acknowledgements do not establish login, payment, application, or submission success. Navigation is a partial summary, not complete history. The adapter does not provide full rendered text, complete DOM/accessibility snapshots, or complete post-interaction state; it also does not currently expose associated form labels or unredacted link paths.
