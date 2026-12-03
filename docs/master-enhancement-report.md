# Enhancement work: results, limits and what was verified

30 November to 1 December 2026. Nothing is committed. Related: [url-model-host-v3-evaluation.md](url-model-host-v3-evaluation.md), [ai-analyst-setup.md](ai-analyst-setup.md).

## Verdict

The analyst, side panel and URL changes work in the tested paths. **Not ready to present as accurate or fast**: URL accuracy is 81.9% (target about 95%), local answers take 40 to 120 s (target 10 to 30 s), and wrong model statements still get through.

## What changed, before and after

| Area | Before | After |
|---|---|---|
| Extension side panel | Had a question box answered by the model | No AI chat, input or request; opens the website analyst |
| Website analyst | Template-heavy answers; several known factual defects | A local model words the answer; the application writes facts and lists and checks each point; saved investigations can be selected |
| URL detection, phishing recall | 17.8% | 64.4% (false positives 0.4% to 5.1%) |
| Panel stages | Mode B and stopped runs reported wrongly | Blocked, Stopped, Interrupted and Disconnected shown; history and last finished report kept |

## Tests

- Final suite (`node --test tests/*.test.js core/*.test.js`): 1120 tests, 1111 passed, 0 failed, 9 skipped. Earlier runs the same day had 1 to 3 timeouts under load that passed when run alone, so some UI and OCR tests are timing-sensitive.
- `tests/mode_c_api_smoke.test.js` was not run: it contacts a public site.
- Headed extension browser tests (`RUN_EXTENSION_*`): **not passing**. The failing set differed between runs (5 to 9 failures), and the copy of the extension taken before this work failed more (12 of 13). The background and content scripts are unchanged by this work. One dynamic-form failure was already known.

## Chrome end-to-end (Chrome 158, local Docker fixture)

Results and screenshots: `data/e2e_enhancement/`.

- Run 1 (`2026-11-30T18-00-29-504Z`): 22 passed, 4 failed. It found that "Open the AI analyst" opened Command Center instead of the analyst. Fixed. Two other failures were mistakes in the test script and one followed from the first.
- Run 2 (`2026-11-30T18-07-12-204Z`): 38 passed, 2 failed.
  - Mode C inspection reported the fixture host unreachable. It succeeded in run 1; the cause was not investigated.
  - The driver had no saved investigation to switch to. Switching was then checked separately (`saved_investigations.json`, 5 of 5 passed, no Docker).
- Covered: pairing, protection, URL analysis, consent for Mode B, Mode C and autonomous runs, report, history, opening the analyst, five questions, stop, switching, return, protection off and on, stopped and ended runs, backend disconnection, Esc.

## Real-model behaviour (gemma3:4b)

| Call | Time | Result |
|---|---|---|
| First password question | 121 s | Timed out; recorded evidence shown instead |
| "Did that happen before I clicked Login?" | 46 s | Correct |
| "Does that mean they stole my password?" | 42 s | Correct but gives no explanation |
| "Did Trust Layer actually submit the form?" | 70 s | Correct, with an irrelevant point about email |
| "What does the evidence not establish?" | 51 s | Mostly correct, one muddled phrase |
| Saved investigation, first question (cold) | 102 s | Answered; copied internal markup into the text |
| After switching | 95 s | Correct site; one unsupported statement that Trust Layer was testing how it blocks automated actions |

Fixed after these calls: the 120 s limit (now 240 s), literal underscores around labels, and copied markup.

Screening records for gemma3:4b, qwen3.5:4b and qwen3.5:2b are in `data/ai_evaluation/analyst_v2/`. The planned 17-question run was stopped at your request. With the same checks, qwen3.5:4b answered all six screening questions in 62 to 91 s, more accurately than gemma3:4b, with one wrong hypothesis summary (that case is now checked). CPU and RAM were sampled only for the partial qwen3.5:2b run.

## Not verified

- These last changes were tested with stand-ins only, not in Chrome with a real model: the HTTP-stage fix, markup removal, and the checks for reassurance, hypothesis ranges and cut sentences.
- No hosted provider was called; no key was available.
- The URL model was not tested on an independent recent sample.

## Known limitations

- The checks are fixed English rules. Wording they do not anticipate can pass.
- Local models on this CPU are slow, and the first question is the slowest.
- The extension's offline URL analysis is still the earlier model.
- The extension package is `trust-layer-chrome-extension-v1.1.0.zip`; the older zip files were left untouched.
- The end-to-end runs left stopped fixture containers, networks and images in Docker; nothing was removed.

## Files added or changed

- Analyst: `core/investigator/{explainer,claim_validator,evidence_context,evidence_sections,conversation,model_adapter,restore_report}.js`, `investigation.html`, `backend/server.js`, `ml/evaluation/evaluate_analyst.mjs`, `scripts/start_with_analyst.ps1`
- Side panel: `extension/sidepanel/*`, `extension/shared/panel_view.js`, `extension/README.md`, `core/investigator/panel_status.js`
- URL engine: `core/url/{host_features,host_model,user_content,ml_inference_engine,url_rule_engine,url_decision_engine,url_contracts}.js`, `core/investigation_engine.js`, `core/rules/risk_aggregator.js`, `models/url_model_host_v3/`, `ml/training/{export_host_features.js,train_host_model.py}`, `ml/evaluation/evaluate_url_decisions.js`, `data/benchmarks/url_decisions_*.json`
- Tests: `tests/{grounded_explanation,analyst_access,url_host_model,extension_sidepanel,extension_end_to_end}.test.js` and expectation updates where the model name changed
- Docs: this file, `docs/url-model-host-v3-evaluation.md`, `docs/ai-analyst-setup.md`

## Setup

Without the analyst: `npm start`. With it:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start_with_analyst.ps1
```

Then load `extension/` (or the extracted zip) unpacked in Chrome and pair it from the panel's Settings. To return to the old URL model, set `TRUSTLAYER_URL_MODEL=v1`.
