# Release-candidate verification (stopped early at your request)

Date: 2026-12-01. Branch `total-package-browser-interactions`. Nothing committed. Local fixtures only.

## Verdict

**Not ready to call a release candidate.** Three things are unfinished:

1. The `docker_ai_workspace` acceptance test was stopped part way. No pass or fail.
2. The full regression was not run after this phase's code changes. The last full run (1148 pass, 0 fail, 9 skipped) is older than them.
3. The packaged extension zip was not installed and tested.

## Acceptance criteria

| # | Criterion | Status |
|---|---|---|
| 1 | Manual mode runs no AI | Met (Chrome + Docker) |
| 2 | Autonomous mode controls its own browser | Met (Chrome + Docker) |
| 3 | Takeover and return | Met after a bug fix (Chrome + Docker) |
| 4 | Map generated automatically | Met (Chrome + Docker) |
| 5 | Saved maps open in Console | Met after a bug fix (Chrome + Docker) |
| 6 | Real local model gives grounded answers | Partly: works, but still words some things badly or wrongly |
| 7 | Extension has URL model 4.0.0 | Met (parity tests; zip matches source) |
| 8 | Packaged extension verified in Chrome | **Not met** |
| 9 | Docker acceptance tests | Investigator: pass. Workspace: **stopped, unknown** |
| 10 | Final regression clean | **Not run** |

## Bugs found and fixed

| Bug | Fix | Checked by |
|---|---|---|
| Typing or clicking a selector not on the page killed the whole browser session, recorded as "you stopped it" | Missing selector refused at once; worker timeout shorter than supervisor's; reason now `SUPERVISOR_TIMEOUT` | Unit test, Chrome + Docker |
| A session that ended could still read "handed over" or "completed" | State machine marks it stopped | Unit test |
| "Open application map" was hidden again for a saved investigation | Button stays | Chrome + Docker |
| Dense lines made large maps hard to read | Lines hidden above 12 until a box is selected | Chrome + Docker (8/8) |
| My first version of that change crashed on large maps | Fixed | Same run |
| Analyst left out the password finding, invented a cookie count, overclaimed about third parties, reversed a hypothesis status | Recorded finding shown first; new claim checks; typed tests added to "what Trust Layer did" | Unit tests, real model (see below) |

## Execution modes

- Manual cases: 0 investigators, 0 investigator actions, 0 model requests (three cases, including after refresh and after an autonomous run).
- Autonomous case: 1 investigator, 1 browser session; a second start refused.
- Takeover: 0 investigator actions while you held control; return needed confirmation; same investigator and session resumed; earlier evidence intact.
- Mode scenarios: 41 of 42. The one miss was my test looking for brackets the Console does not show; the model did answer, in 74 s.
- That run came before the large-map link change; the link change was checked separately.

## Reverse Engineer (small fixture)

6 pages, 7 states, 5 routes, 1 template, 6 workflows, 3 forms, 21 controls. Map generated with the report, hash matched, every cited record existed. Saved map showed the same 22 labels as the live one, and another saved investigation did not show it.

## Real model: gemma3:4b

- Real inference, no mocks. Answers 18–66 s (74 s once in the Console); first load 35–45 s.
- Ollama memory 4.6–5.5 GB; CPU about 90% average, 100% peak. Unloaded afterwards.
- Stop cancelled the model request within about 10 ms and no late answer appeared. Timeout, missing model and unreachable server fell back to recorded evidence.
- The 12 questions were asked twice. Second run: the password finding led where relevant, and lists of hypotheses, actions and unknowns were correct.
- Still wrong in the second run: "H-003 was NOT contradicted" (it was), "the website only ever sent information to itself", a cut-off sentence in the follow-up, "rejecting had the same effect as accepting". Checks for these were added and unit-tested, **but the model was not re-run after them**.
- The checks are pattern rules. Other wrong wording can still pass, and a cited record can be a real but imprecise one.
- Raw answers: `data/e2e_release/llm/llm1.json`, `llm2.json` (both predate the last checks).

## Extension

Version 1.3.0, offline URL model 4.0.0. `trust-layer-chrome-extension-v1.3.0.zip`: 22 files, identical to `extension/`. Extension source did not change in this phase, so no new package was made. The earlier Chrome run (44 of 45) loaded the unpacked folder, not the zip, and predates this phase's server changes.

## Tests run in this phase

- Analyst related: 73 pass, then 40 pass after the last checks.
- Execution and browser-interaction related: 76 pass.
- `docker_ai_investigator`: pass (needs `NODE_ENV=test`).

## Changed files

- Analyst: `core/investigator/{evidence_sections,question_focus,explainer,claim_validator,conversation}.js`
- Session fix: `core/interactive_browser_actions.js`, `worker/browser_worker.js`, `core/investigators/live_job_controller.js`, `core/execution_mode.js`
- Console and map: `investigation.html`, `workspace/reverse_engineer.js`
- Tests: `tests/{grounded_explanation,application_map,execution_mode}.test.js`
- New: this report, `data/e2e_release/` (evidence and screenshots)

URL model 4.0.0, its features and its evaluation record are byte-identical to the start of the phase.

## On your machine

- `trustlayer-worker:latest` was rebuilt with the session fix.
- I removed 27 leftover test networks (Docker had no address space left); names in `data/e2e_release/removed_networks.txt`.
- Stopped test containers and fixture images remain. Test runs added reports under `data/investigator_reports/`.

## Start, install, pair

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start_with_analyst.ps1
```

Extract `trust-layer-chrome-extension-v1.3.0.zip`, open `chrome://extensions`, choose **Load unpacked** on the `trust-layer-chrome-extension-v1` folder, then in the side panel: Settings, **Pair with Console**, create the one-time code, paste it, **Connect**.

## To finish later

```powershell
node --test --test-concurrency=2 tests/*.test.js core/*.test.js
```

Then the workspace acceptance test (up to 30 minutes, with `NODE_ENV=test`, `DOCKER_CONTEXT=desktop-linux`, `TRUSTLAYER_DOCKER_AI_WORKSPACE=1`), and one packaged-zip check in Chrome.
