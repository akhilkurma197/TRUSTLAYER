# Execution mode separation, automatic application map, extension 1.3.0

Date: 2026-12-01. Branch `total-package-browser-interactions`. Nothing committed.

## What caused AI to appear in manual sessions

Creating a manual case did not start the investigator. Three other things produced the symptom:

1. The AI panel was not cleared when you switched case, so an earlier run's "RUNNING" and "AI OPERATOR · VIEW ONLY" overlay stayed and blocked the manual browser.
2. The backend allowed an AI investigation to be started on a manual session.
3. A previous case's investigator was not cancelled on the server.

All three are fixed.

## What changed in behaviour

- A case is created `MANUAL` or `AUTONOMOUS`. An interactive case with no mode given is `MANUAL`. Autonomous needs explicit consent.
- One controller at a time (user, investigator or nobody), enforced by the server, with a recorded state history.
- **Take control** pauses the investigator and hands you the browser; **Return control** needs confirmation.
- An autonomous run builds the application map before publishing its report. The report holds the map's hash. A saved map is served only if it matches.
- Map items without recorded evidence are dropped and counted. A route is called a template only when two or more paths showed it.
- Groups of more than 8 pages start collapsed; search by path opens them.
- Extension 1.3.0 carries URL model 4.0.0 offline. Offline it still says **No verdict** and adds a labelled estimate.

## Problems found during verification, and fixed

| Found by | Problem |
|---|---|
| Full test run | The new map step announced a finished status before the report was attached. |
| Chrome screenshots | The manual-mode note stayed on screen over another case's map. |
| Chrome screenshots | A large map was drawn too small to read. |
| Chrome test | Map search did not match the exact path shown on a box. |
| Extension in Chrome | A revisited page lost its risk category and model version (cached result). |
| Code reading | The URL explanation still said the model reads only the registrable domain. |

## Test evidence

| Check | Environment | Result |
|---|---|---|
| Full suite, `node --test tests/*.test.js core/*.test.js` | Mocks and local stand-ins; no Docker acceptance | 1157 tests: 1148 pass, 0 fail, 9 skipped |
| `tests/execution_mode.test.js`, `tests/application_map.test.js` | Real server and investigator, mock browser | Pass |
| Console: manual, autonomous, take over and return, case switching, access barrier, small and large map | Real Chrome (headless), real Docker worker, local fixture, no language model | 30/30 |
| Large map after the readability fixes | Same | 7/7 |
| Extension end to end, version 1.3.0 | Installed Google Chrome 158, real Docker, local fixture, no language model | 44/45 |
| Package | Zip compared file by file with `extension/` | 22 files, no mismatch |

The one extension failure is "stop cancels an answer in progress": with no model, answers finish instantly, so there was nothing to stop. It was not verified in this run.

## Not verified

- The opt-in Docker acceptance tests (`docker_ai_investigator`, `docker_ai_workspace`) were updated for the new modes but not run.
- Opening a **saved** investigation's map in the Console was tested through the API only.
- Nothing was run with a language model or against a public site.
- The extension run used a build made before packaging; the zip was built from the same files afterwards.

## Limitations

- The map is generated automatically but the Console does not jump to it; use **Open application map** or the Reverse Engineer view.
- Relationship lines in a large map are still dense.
- The extension bundle is about 9.9 MB (2.5 MB zipped) because it holds the model and public-suffix list.
- Offline estimates have no server brand or reputation checks.
- URL model 4.0.0 and its evaluation records are unchanged (`docs/url-model-v4-evaluation.md`). The v3 and v1 rollbacks remain on the server.
- Lazy-loading and delayed-image pages producing no screenshot (found earlier) were not revisited.

## Files changed in this phase

New: `core/execution_mode.js`, `core/investigator/application_map.js`, `tests/execution_mode.test.js`, `tests/application_map.test.js`, `tests/extension_offline_model_parity.test.js`, `trust-layer-chrome-extension-v1.3.0.zip`, this report.

Changed: `backend/server.js`, `core/investigator/autonomous_investigator.js`, `core/url/url_decision_engine.js`, `investigation.html`, `workspace/reverse_engineer.js`, `.gitignore`, `scripts/sync_extension_url_intel.mjs`, `extension/manifest.json`, `extension/README.md`, `extension/shared/analysis.js`, `extension/shared/panel_view.js`, `extension/shared/url_intelligence_v2.js`, `extension/sidepanel/sidepanel.js`, `extension/background/service_worker.js`, `tests/extension_sidepanel.test.js`, `tests/phase5_frontend_contract.test.js`, `tests/docker_ai_investigator.test.js`, `tests/docker_ai_workspace.test.js`.

## Run and install

Restart any server that is already running, so it loads the new code:

```powershell
node backend/server.js
```

Rebuild the worker image only if it is missing or older than `worker/` (today's image is current):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/setup_mode_c.ps1
```

Rebuild the extension's URL bundle after any change under `core/url/` or the model:

```powershell
node scripts/sync_extension_url_intel.mjs
```

Install: extract `trust-layer-chrome-extension-v1.3.0.zip`, open `chrome://extensions`, remove or reload the old version, choose **Load unpacked**, select the `trust-layer-chrome-extension-v1` folder, then pair again under Settings.

## Left on this machine

Evidence is under `data/e2e_modes/` and `data/e2e_enhancement/` (untracked). Test runs added signed reports under `data/investigator_reports/` (ignored by git). This run's fixture containers are stopped, not removed; fixture images and networks from test runs also remain.
