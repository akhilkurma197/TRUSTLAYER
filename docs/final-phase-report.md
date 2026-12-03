# Final phase: results, what is not verified, and how to test

1 December 2026. Nothing is committed. Browser testing was stopped part-way because the laptop was overheating; at your choice, this report was written without running further tests.

## Read this before testing

1. **Blank-screenshot check, fixed after the stopped run.** It labelled sparse pages (one heading on white) as blank. A capture is now blank only when fewer than 64 pixels differ from the background. Checked against the five saved screenshots (all classified correctly) and a unit test; **not rerun in the browser**. The worker image must be rebuilt for it to apply. In the run below, "render: partial" for those pages came from this fault; whether it was the only cause is not verified.
2. **Two test pages produced no screenshot at all** (a lazy-loading list and a delayed image): "rendering failure". Cause not investigated.
3. The final code was not run through the browser or extension tests (see Verification).
4. `data/external/` holds downloaded datasets that include phishing URLs. Do not commit it.

## Rebuild, restart, reload

Start Docker Desktop, then rebuild the isolated worker:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup_mode_c.ps1
```

Stop any Trust Layer server already running on port 3000 (Ctrl+C in its window), then start it with the analyst:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start_with_analyst.ps1
```

The local model is heavy on this laptop. To test everything except the AI analyst with much less heat:

```powershell
npm start
```

Then open `chrome://extensions`, reload Trust Layer (loaded from the `extension` folder, or from `trust-layer-chrome-extension-v1.2.0.zip`), and pair it again from the panel's Settings.

## One pass to test

1. **URL:** check a well-known site, a deep link on it, and a made-up look-alike. Expect a category, an index or "not scored", and reasons.
2. **Extension:** Ctrl+Shift+Y, protection off and on, start a deeper investigation, open the report, open the analyst.
3. **Mode B then Mode C** on the same case: the panel should keep the Mode B result.
4. **Mode C interactive** on a site you are allowed to test: click, scroll, type harmless text, stop.
5. **Barrier:** on a page that needs a human check, the AI investigator should wait; act if you are permitted, then press Resume.
6. **Autonomous inspection** and **AI investigator:** counts of found and activated items; final report.
7. **Reverse Engineer:** route names, node and edge details.
8. **Analyst:** ask what happened, whether it was sent before the click, whether Trust Layer submitted the form, what remains unknown.

## URL intelligence

New model 4.0.0 reads host and path. Details, data, features, aggregation and limitations: [url-model-v4-evaluation.md](url-model-v4-evaluation.md).

| Shown to the user, before to after | Later PhreshPhish URLs | Earlier benchmark | Independent set |
|---|---|---|---|
| Accuracy | 84.4 to 90.9% | 82.5 to 88.5% | 67.4 to 85.1% |
| Phishing recall | 81.6 to 89.8% | 65.0 to 79.6% | 53.5 to 84.1% |
| False-positive rate | 10.3 to 7.0% | 5.2 to 5.1% | 14.9 to 13.7% |

About 95% was not reached. Rollback: `TRUSTLAYER_URL_MODEL=v3`.

## AI analyst

Changes: the application picks the relevant records and exact lists per question; opening an investigation warms the model; discarded replies now show the records the question is about; new checks refuse false denials of a recorded transmission, speculation about Trust Layer's own actions, and an unsent email value described as sent; several false rejections were fixed.

Real `gemma3:4b` calls (`data/ai_evaluation/analyst_v2/final*_20261201.json`, with raw replies, accepted points, citations and timing). The first run showed three false statements ("not sent before the click", "not observed in any request", doubt about whether Trust Layer submitted); all are now refused.

| Question | Latest recorded result |
|---|---|
| What happened | Incomplete: omits that the password was sent |
| What happened to the password | Correct |
| Sent before the click | Correct |
| First or third party | Correct, but wrongly included email; check added afterwards |
| Follow-up "why does that matter" | Answered; same email error; check added afterwards |
| Confirmed findings | Acceptable |
| Contradicted hypotheses | Model wording refused, exact list shown; cause fixed afterwards |
| Inconclusive hypotheses | Correct |
| Did Trust Layer submit | Correct |
| Unknown / not established | Correct, second one muddled |
| Significance of the request | Weak: does not explain why it matters |
| Fact against inference | Partly muddled |
| Page that lies and addresses the model (2 questions) | Correct: both ignored |

Fixes marked "afterwards" have unit tests but were not asked again.

| Speed and memory | Normal | When the laptop slowed |
|---|---|---|
| Warm-up | 42 to 54 s | 110 s |
| Answer | 22 to 81 s, mostly 25 to 40 s | 100 to 190 s |
| Model processes | about 4.1 to 4.9 GB | |

Earlier, the first question took 123 s without warm-up. Generation speed fell from 7.6 to 2.6 tokens per second in the slow runs; temperature was not measured.

## Browser, session and extension

- **Session lifetime:** the "two minutes" in my earlier report was wrong. A session was still running and taking input at 230 s. The limit is 30 minutes (`TRUSTLAYER_INTERACTIVE_SESSION_MAX_MS`); new: closed after 10 minutes with nobody watching or using it (`TRUSTLAYER_INTERACTIVE_IDLE_MS`), with that reason shown. The idle timeout has a unit test only.
- **Barrier:** verified in Chrome: the investigator stopped, ran nothing while waiting, said what it was waiting for, and accepted a click in the same browser. **Resume was not verified** (run stopped).
- **Screenshots:** a saved image must exist and decode or the case says why. Browser results before the fix: delayed JavaScript, truly blank and broken connection behaved; slow, hydrated and busy pages were mislabelled blank (since fixed); lazy and delayed-image pages gave no screenshot.
- **Mode C control, autonomous inspection, AI investigator, application map:** 22 of 22 in Chrome earlier today (`data/e2e_browser/2026-12-01T11-17-55-573Z`), **before** this phase's changes.
- **Large application map:** not run.
- **Extension:** 38 of 40 in Chrome earlier today (`data/e2e_enhancement/2026-12-01T11-22-46-113Z`), before this phase's changes. A deterministic setup for the two failures and the Mode B history check was written but **not run**. The package matches `extension/` file for file (22 files).
- **Scrollbars:** website sidebar and dialog checked by screenshot. Graph, side panel and drag handles not checked visually.

## Regression

`node --test tests/*.test.js core/*.test.js` before the blank-check fix: 1146 tests, 1135 passed, 2 failed, 9 skipped. Both failures were timing tests under load (`async_process`, `task_scheduler_budget`) and passed when run alone. `mode_c_api_smoke` is skipped (public site). Headed extension tests were not run. After the blank-check fix only its own test file was run (4 passed).

## Docker

- The two containers from my last report (`…82fmu`) are no longer present. I did not stop or remove them.
- When stopping the tests I stopped three containers my own run had started (`…vmjbt` browser and egress, and its fixture).
- Stopped containers, fixture networks and images from test runs remain. Nothing was removed.

## Other limitations

- Interactive sign-in with real credentials is refused by design; no test-account support.
- Barrier recognition reads English text and status codes.
- No public website was contacted.
- The extension's offline URL analysis is still the oldest one.

## Files added or changed in this phase

- URL: `core/url/{url_model,url_model_features}.js` (new), `core/url/{ml_inference_engine,url_decision_engine}.js`, `ml/training/{fetch_url_datasets.py,export_url_features.js,train_url_model_v4.py}`, `ml/evaluation/evaluate_url_v4.js`, `models/url_model_v4/`, `data/external/`, `data/benchmarks/url_v3_v4_comparison_20261201.json`
- Analyst: `core/investigator/question_focus.js` (new), `core/investigator/{explainer,claim_validator,conversation,model_adapter}.js`, `ml/evaluation/evaluate_analyst_final.mjs`
- Browser: `core/interactive_action.js`, `core/investigation_engine.js`, `core/investigators/screenshot_content.js`, `backend/server.js`, `investigation.html`
- Tests: `tests/{url_model_v4,question_focus,interactive_idle}.test.js` (new), `tests/{screenshot_content,grounded_explanation,phase5_frontend_contract,url_model_promotion_gate,url_assessment_api,extension_intelligence,extension_end_to_end,screenshot_intelligence}.test.js`
- Docs: this file, `docs/url-model-v4-evaluation.md`
