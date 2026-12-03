# Behavioural pattern discovery: final report (extension 1.8.0)

Date: 2026-12-02. Nothing is committed or pushed. URL Model 4.0.0 is unchanged. No permission was added. No AI model is used.

## Read this first

The new layer can warn about pages that match none of the five playbooks. It is **not** AI and it does not learn what is malicious. It reasons over general observations whose definitions and relationship policy were written by hand, and it remembers what has recurred.

On a held-out set run once after the engine was frozen (written by the same author, so this is not real-world accuracy):

| | Result |
|---|---|
| Suspicious scenarios warned | 9 of 11 |
| Missed | a payment demand with a threat that stays on its own ordinary-looking site; a personal "message me, keep this between us" lure with nothing to click or enter |
| Legitimate or harmless scenarios warned (false positive) | 1 of 10: a library fine paid through an unrecognised payment gateway |
| Same suspicious pages moved to ordinary-looking `.com` addresses | **5 of 11** warned |

The last row matters most. Much of the detection leans on the address looking deceptive. A scam on a clean-looking domain that keeps its wording mild is often only a hypothesis in the side panel.

## 1. Architecture

```
page: oracle_scan  ->  concept ids, field-kind counts, destination and download origins
                        |
service worker:   journey (evidence ids, times, page steps)
                        |-- known layer:     five playbooks          (oracle_core + oracle_playbooks)
                        |-- discovery layer: general relationships   (oracle_discovery)
                        |                         ^ pattern_memory (recall and remember)
                        v
page: one warning banner at the top (guard_ui), pause before submit or download (guard_intercept)
```

Why 1.6.0 depended on playbooks: findings were produced only from each playbook's indicator list, so any other combination was stored and ignored.

## 2. Learned, deterministic and predefined

- **Predefined:** the observations; four roles (request, pressure, mismatch, diversion); the policy relating them; wording patterns for general speech acts in English, with a small Spanish and Hindi set.
- **Discovered at run time:** which observations occurred together and in what order, the relationship sentences, and a fingerprint of the combination.
- **Learned locally:** which fingerprints recur, on how many distinct sites, what followed them, and how rare each kind of observation is on this device.
- **Not learned:** what is malicious. Memory never raises or lowers a severity.

## 3. How an unseen pattern is found

A request must be real (a field, a program offered, a command), not only talked about. A warning needs it to be related to pressure plus a mismatch or diversion, or to a strong mismatch plus diversion (this path needs no wording). Several agreeing relationships make it high. A copied command raises it to immediate. Safety advice, documentation or an official address holds it at hypothesis. Hypotheses show only in the side panel.

It is reported as "Unfamiliar suspicious behavioural pattern". A playbook that explains the evidence at least as strongly is shown instead.

## 4. Representation and memory

A fingerprint is a hash of the set of role-and-kind observations. Memory holds the fingerprint, its kind sequence, first and last time, and up to eight 6-hex-character salted site tags. It is "provisional" until seen on three sites, then "recurring". One site counts once and can introduce at most three new patterns a day. Entries expire after 30 days; at most 150 are kept. The side panel shows the counts and can erase it.

## 5. False-positive controls

Distinct observations count once; wording alone cannot warn; a time limit by itself is weak pressure; a mild address caution is weak; recognised payment and sign-in providers are not a diversion; contradictions cap the level; moving between sites counts only after pressure on an earlier page.

## 6. Predictions

Marked "Possible next step". Either a general expectation for the last request, or, when two or more other sites showed a longer version of the same sequence, what came next there. Never counted as evidence.

## 7–9. Top warning, forms, downloads, clipboard

One banner at the top, showing the strongest finding and naming the others; the rest fold behind a button. It moves to the bottom only if it would cover the field being used. A stronger finding replaces the weaker one. Controls: Go back, inspect evidence, Peek safely, dismiss.

| Interaction | Behaviour |
|---|---|
| Focusing a field on a flagged page | banner shown or moved to the top |
| Submitting a form with a sensitive field on a warned page | paused: Stop, Go back, Submit anyway |
| Clicking a download on a warned page, or a warned download link | paused before the request |
| Copying a suspicious command | immediate banner (after the copy; it cannot be prevented, and the clipboard is not replaced) |

Cannot be intercepted: `form.submit()` from a script, data sent by page scripts without a form submission, script-started downloads, middle-click, "Save link as", the browser's menus and address bar, embedded frames. A page script that registered its own capture listener on the window earlier runs first. Ordinary links on a warned page are not paused unless that link was itself warned about. Link Lens verdicts do not trigger the pause.

## 10. Integration

The discovery layer reads the same journey the playbooks use, which already includes URL intelligence, brand claims, link mismatches, clipboard categories and remote-access signals. Credential Guard cards share the one banner. Puppet Alarm, My Sites, Peek consent and the Console are unchanged. Everything works with the server offline.

## 11. Privacy

No field value, clipboard text, page wording or address is held by the Oracle or pattern memory. The pause reads field attributes only. A short salted site tag is a deliberate compromise: it allows counting distinct sites, and someone with access to the profile could test a guessed site against it.

## 12. Permissions

Unchanged.

## 13–16. Test results

| Run | Result |
|---|---|
| Discovery unit and integration tests (real service-worker code, imitated page reading) | 27 of 27 |
| Development scenarios (16) | all as expected; the engine was adjusted against these |
| Held-out scenarios (22) | table above |
| Full regression, concurrency 2 | 1325 tests, 1315 passed, 0 failed, 10 skipped (opt-in Chrome and Docker suites) |
| Oracle and discovery, packaged build, real Chrome | 61 of 61 |
| Existing guard features and top warnings, packaged build, real Chrome | 22 of 22 |
| Docker Mode C suites | not run |

A screenshot review found the banner at the bottom on page load while all tests passed; fixed, with a position check added.

## 17. Performance (Node, this laptop)

Scanning 24,000 characters: 3.3 ms median, 5.4 ms p95. One discovery assessment: 0.04 ms. Background handling per page: about 17 ms median. Chrome page-load overhead, memory use and cold start were **not** re-measured.

## 18. Capability status and limits

| Capability | Unit / integration | Packaged Chrome |
|---|---|---|
| Discovery levels, contradictions, repeats | yes | development scenarios |
| Multi-page discovery | yes | yes |
| Pattern memory: recall, recurrence, bounds, expiry, erase | yes | only that it is written without addresses |
| Memory across a browser restart; panel erase button | no | no |
| Remembered next-step prediction | yes | no |
| Submit pause, download pause, synthetic-click resistance | static | yes |
| Pause before a warned non-download link | no | no |
| Held-out scenarios as real pages | no | no |
| Spanish and Hindi | yes | Spanish only |

Other limits: text in images, frames and shadow roots is not read; wording outside the listed languages is invisible, leaving only structure and address; a scam with nothing to enter, download or copy is not warned about.

## 19. Package

`trust-layer-chrome-extension-v1.8.0.zip` in the repository root. Extract it, open `chrome://extensions`, remove or switch off the older version, choose **Load unpacked**, select the inner folder `trust-layer-chrome-extension-v1`, and reload open tabs.

## The AI question

For judging meaning rather than wording, the realistic next step is Chrome's built-in on-device model as an optional reader of page wording, feeding the same observations, with this policy still deciding. It would address reworded and other-language pages, not clean-domain structure. It was not built: it needs a model download managed by Chrome, it was not verified on this machine's Chrome, and it changes the earlier decision to keep AI out of the extension.
