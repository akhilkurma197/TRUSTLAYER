# Browser intelligence upgrade: results, limits and what was verified

1 December 2026. Nothing is committed. Earlier work: [master-enhancement-report.md](master-enhancement-report.md), [url-model-host-v3-evaluation.md](url-model-host-v3-evaluation.md).

**Rebuild the Mode C worker image before using this** (`powershell -ExecutionPolicy Bypass -File scripts\setup_mode_c.ps1`). The route templates and blank-screenshot check run inside the worker. The tests used a fixture image built from the new code; `trustlayer-worker:latest` was not rebuilt.

## 1. URL intelligence

**Cause of "Suspicious, score 0".** The website case used one rule engine (`core/rules`, 12 rules) and the extension and backend another (`core/url`, 18 rules plus the model). The case showed rule points as the score, so a model-only finding read "suspicious" with 0.

**Now.** One assessment (`URLDecisionEngine`) for all three. It keeps model, rules and combined result separate, with reasons, conflicting signals, what was not checked, and content notes.

**Score contract.** A *risk index* places the result inside its category band by strength of evidence, `1 - (1 - model)(1 - rule points / 100)`. It is not a probability. Bands: High risk 70-100, Suspicious 50-69, Caution 25-49, No major indicators 0-24. Insufficient evidence and failed analysis have no number.

**New rules:** look-alike letter sequences (`arnazon`), ten or more query parameters, redirect to a sign-in page elsewhere. Piracy-looking names get a note and no added risk.

**Evaluation** (domain-disjoint test split, 35,248 samples, `data/benchmarks/url_decisions_unified_20261201.json`): accuracy 81.9%, precision 90.3%, phishing recall 64.4%, legitimate recall 94.9%, macro F1 0.805, false-positive rate 5.1%, false-negative rate 35.6%. TP 9680, FP 1038, TN 19186, FN 5344. **Unchanged from the previous run**: the new rules and the unification fix consistency and specific cases, not benchmark accuracy. The 95% target is not met. The model was not retrained; the available dataset only supports learning from the registrable domain.

## 2. Mode C

| Defect found | Fix |
|---|---|
| After creating an interactive case the Console stayed on Command Center | Opens the live browser |
| The Autonomous AI view covered the browser with "AI operator, view only" even with no AI running, blocking clicks and scrolling | Covered only while the AI is driving |

**Barriers.** CAPTCHA, human verification, bot protection, sign-in, registration, second factor, access denied and rate limit are recognised from rendered text and status. They are recorded and shown. An AI investigation started from the Console waits; you may act in the live browser, then press Resume. Nothing is solved or bypassed, and passwords and codes are still refused.

## 3. Autonomous inspection and AI investigator

Both launched and ran when selected; no launch defect was found. The inspection card now shows what was found (links, forms, buttons, elements) apart from what was activated (none).

## 4. Reverse Engineer

- **Cause of `{seg}`:** only about 70 fixed route words were kept. Routes are now templates (`/products/:id/details`) that keep ordinary words; each page keeps the paths seen. Tokens, names, addresses and long numbers stay hidden. This keeps more of each path than before.
- The map follows the path structure, groups third parties by site, draws selectable relationships with evidence, and adds route counts.

## 5. Screenshots

The final capture is checked for a flat single colour, retried twice (1.5 s, 3 s), and labelled blank if still so. I did not reproduce your blank screenshots, so their cause is not established.

## 6. Visual consistency

Dark scrollbars and resize corners on the website and side panel; the split divider can be moved with arrow keys.

## Verification

- `node --test tests/*.test.js core/*.test.js`: 1132 tests, 1123 passed, 0 failed, 9 skipped (final tree).
- Extension end-to-end in Chrome 158 (`data/e2e_enhancement/2026-12-01T11-22-46-113Z`): 38 passed, 2 failed. One check read the panel while the AI session was still starting; one needs a second saved investigation, which this script does not have. With `gemma3:4b` the five website questions took 123 s (first, cold), then 20-25 s.
- That run showed the panel losing a blocked Mode B result once the same case was upgraded to Mode C. Fixed in `backend/server.js` and `core/investigator/panel_status.js`; covered by a unit test, not rerun in Chrome.
- Console in real Chrome against a local Docker fixture (`data/e2e_browser/2026-12-01T11-17-55-573Z`): 22 of 22 passed: interactive control (click, scroll, typing, stop), autonomous inspection, AI investigation (27 experiments), application map, node and edge details. Screenshots are in that folder. One later change to page labels on the map was syntax-checked only.
- `tests/mode_c_api_smoke.test.js` was not run (public site). Headed extension tests were not rerun; they were unreliable on 30 November.
- Not exercised in a browser: barrier pause and resume (unit test only), blank-screenshot retry (unit test only), arrow-key resizing.

## Limitations

- Interactive sessions still end after their fixed time limit (about two minutes), which also bounds how long you have at a barrier.
- Barrier detection reads English text and status codes; it will miss some pages and can misread a short page.
- Overlays are not dismissed automatically beyond the existing consent experiments.
- No sign-in with test accounts is supported.
- The map draws at most 40 children per node and 120 relationships.
- Extension offline URL analysis is still the older model.
- No arbitrary public website was contacted.

## Changed files

Added: `core/investigator/access_barriers.js`, `core/investigators/screenshot_content.js`, `tests/{url_unified_assessment,access_barriers,route_shape,screenshot_content}.test.js`, `data/benchmarks/url_decisions_unified_20261201.json`, `trust-layer-chrome-extension-v1.2.0.zip`, this report.

Changed: `backend/server.js`, `core/investigation_engine.js`, `core/rules/risk_aggregator.js`, `core/url/{url_decision_engine,url_rule_engine,url_contracts}.js`, `core/investigator/{autonomous_investigator,exploration,route_shape,world_model}.js`, `worker/browser_worker.js`, `workspace/reverse_engineer.js`, `investigation.html`, `index.html`, `extension/{manifest.json,README.md,sidepanel/sidepanel.css,sidepanel/site.css}`, `tests/{phase5_frontend_contract,screenshot_intelligence}.test.js`.
