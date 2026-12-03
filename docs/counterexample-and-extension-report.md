# Extension URL detection fix and broken-website counterexamples

Date: 2026-12-02. Branch `total-package-browser-interactions`. Nothing committed. No language model was used. No public site was contacted: the extension tests map host names such as `chatgpt.com` to a local server, so the extension sees the real URLs while nothing leaves the machine.

## Part 1. Extension: why it showed "No verdict"

**Root cause.** The offline model did run and did score `https://chatgpt.com/` ("no major indicators", URL model 4.0.0). Two things then hid it:

1. `assessUrlLocally` turned every quiet offline result into "insufficient information".
2. `panel_view.quickView` treated every result that did not come from the server as a failure and printed "URL analysis incomplete. No verdict available." The offline category appeared only as a small note.

The panel header said "Offline URL model 4.0.0" because the model version was found. Showing the result was the part that was missing.

**Pairing message.** Not a defect. "The extension is not connected to the Console" was true. It was worded as the reason for having no result, when it should only say the server part is missing. One real fix: if the Console is not running, pairing now says so and what to do, instead of "Failed to fetch".

**Other defects found by the Chrome test and fixed**

| Defect | Fix |
|---|---|
| After navigating, the previous site's result stayed on screen under the new site's name for a moment | The assessment area switches to "Checking" at once when the page changes |
| A cached server answer lost its risk category and model version | Both kept in the cached copy |
| A doubled full stop in the server note | Removed |
| The explanation said the model reads "the registrable domain only" (true of v3, not v4) | Now says host name and path |

**What the panel now shows.** Host, category, "Source: offline estimate on this device · URL model 4.0.0" or "Source: Trust Layer server · URL model 4.0.0", the warning signals (each tagged "Offline estimate"), the limits, and a separate line for what the server did or did not add. When both exist the server result is shown with the offline estimate beside it, and any difference is stated. A failed or empty server answer never replaces the offline estimate. Categories and thresholds are unchanged.

## Part 2. Verification

| Check | Environment | Result |
|---|---|---|
| Extension tests (side panel, parity, end to end, backend unavailable, hardening) | Unit, stand-in service worker | pass |
| Offline versus server on 80+ URLs: same category, index, model version, probability, rules | Unit | identical |
| Package 1.4.2 contents versus `extension/` | 22 files compared | no differences |
| Package 1.4.2 loaded from the **extracted zip** in installed Google Chrome 158 | Real Chrome, local stand-ins | **22 of 22** |
| Full regression | Mixed | **1196 tests: 1187 pass, 0 fail, 9 skipped** |

The 22 Chrome checks cover: `Ctrl+Shift+Y` (worked this run), unpaired ordinary navigation, chatgpt.com, google.com, github.com, microsoft.com, a deep chat URL, a single-page route change, a lookalike sign-in URL (High risk, signals listed), a seven-subdomain URL (insufficient evidence, with reason), multiple tabs, protection OFF (no automatic check, manual "Check this URL" works), protection ON again, pairing, server beside offline, cached revisit, backend down (offline remains, suspicious URL still flagged), service worker stopped, and no service-worker or panel errors.

Evidence: `data/e2e_extension/2026-12-02T10-50-54-381Z/` (results and screenshots).

## Part 3. Adversarial URLs (`tests/adversarial_urls.test.js`, 46 tests with related)

- **Defect fixed.** `ftp://`, `mailto:`, `wss://` and similar were scored as if they were host names. They are now refused by name ("Unsupported URL scheme"), with no model score. Malformed, `javascript:`, `data:` and `file:` were already refused.
- Flagged correctly: lookalike letters, homoglyph/punycode, brand-in-subdomain, raw IP (decimal, hex, IPv6), `user@host` trick, abused TLD, URL shortener.
- Not called suspicious: chatgpt.com, github.com, gov, Microsoft login, AWS console, a 60-parameter query, tracking parameters, OAuth redirect, explicit port 443, encoded host, case and whitespace variants.
- Model "cannot separate from legitimate": `chatgpt.com/c/abc`, `example-bakery.com/menu/lunch`: reported as insufficient evidence with the reason.
- **Known false positives of model 4.0.0, recorded and not corrected** (no thresholds changed): `docs.google.com/document/d/<long id>/edit` is Caution; `onlinesbi.sbi/...` is Caution; a private LAN address `http://192.168.0.10:8080/admin` is High risk like a public raw IP.

## Part 4. Broken-website fixtures A to L

Files: `tests/fixtures/broken_sites/server.cjs` (one dependency-free server for all twelve; runs locally and inside the isolated Docker container) and `tests/broken_sites_fixture.test.js` (6 tests of the fixtures themselves). They are kept for regression testing.

Pipeline run for each: URL assessment, Mode B, isolated Mode C with the autonomous investigator (real backend, Docker worker, investigator, map, report), then the Console. Manual mode was also run for A, D, I and L.

| Fixture | URL (exact fixture URL / same path on a realistic name) | HTTP | Browser | Investigation | Reconstruction and map | Expected vs actual |
|---|---|---|---|---|---|---|
| A Blank `/blank/` | Caution / No major indicators | 200 | empty document | completed, 4 experiments | **Not observable; map EMPTY; concern "insufficient information"** | Match. Before the fix: "completed with coverage", map "completed", "low concern" |
| B Script crash `/jscrash/` | Caution / Insufficient | 200 | nothing rendered; script error recorded | completed, 5 | **Not observable; EMPTY**; failure says `undefinedFunction is not defined` | Match |
| C Broken SPA `/spa/` | Caution / Insufficient | 200 | shell and one route render; one route crashes, one is blank | completed, 9 | **Partial, INCOMPLETE**; 2 pages observed, 2 failed, with reasons | Match; no invented routes |
| D Infinite loading `/loading/` | Caution / Insufficient | 200 | stays on a loading message | completed, 5 | **Not observable; EMPTY**; the unanswered API call is listed | Match; bounded wait |
| E Broken navigation `/nav/` | Caution / Insufficient | 200 | home renders | completed, 14 | **Partial, INCOMPLETE**; 2 observed, 3 failed (HTTP 404 ×3) kept apart | Match |
| F Missing resources `/resources/` | Caution / No major indicators | 200 | renders; stylesheet, script, image 404 | completed, 5 | **Observed with limits, INCOMPLETE**; the three failed resources named; "still said loading" noted | Match |
| G Server error after success `/flaky/` | Caution / Insufficient | 200, then 503 | home renders | completed, 8 | **Partial, INCOMPLETE**; 503 attempts separate; a fresh session saw a different result | Match |
| H Authentication barrier `/auth/` | Caution / Caution | 200, links redirect to sign-in | home and sign-in render | completed, 13 | **Observed with limits, INCOMPLETE**; "led to a sign-in page, no credentials entered" | Match; nothing bypassed |
| I Redirect loop `/loop/start` | Caution / No major indicators | 302 | browser error page | completed, 5 | **Unreachable at HTTP access; EMPTY**; "redirects in a loop" | Match |
| J Delayed rendering `/delayed/` | Caution / Insufficient | 200 | empty first, then content | completed, 7 | **Observed with limits, INCOMPLETE**; delayed content distinguished from the placeholder that never filled | Match |
| K Session-dependent `/session/` | Caution / Insufficient | 200 | renders | completed, 11 | **Observed, COMPLETED**; "1 fresh session saw a different structure; one session is not the whole website" | Match |
| L Broken nested routes `/nested/` | Caution / Insufficient | 200 | renders | completed, 9 | Observed, COMPLETED, with "3 route changes happened inside the page… not tested when opened directly" | **Partial match**: the direct-open failure is not detected (see limits) |

Mode B was blocked for every fixture by the SSRF guard ("SSRF blocked: DNS resolution error"), because the fixtures sit on a private network. That is the intended protection and was not weakened.

Manual mode (A, D, I, L): browser opened, no investigator, AI refused (`MANUAL_MODE`), no map, interaction worked.

### Bugs found and fixed

1. Unobservable or unreachable sites were reported as a completed reconstruction with a populated-looking map and "low concern". New `core/investigator/reconstruction_outcome.js` classifies each outcome and stage; the map, completion, report and Console use it.
2. The worker did not see the page's first load (status, failed resources, script errors, redirect-loop reason). Tracking now starts when the page is created.
3. A blank page was reported as "did not finish loading" (case level). Now "empty document".
4. Redacted addresses made every page look like the same route, so failed pages were hidden. The route shape is used instead.
5. "Loading" detection fired on ordinary text containing the word.
6. Pages seen only in separate fresh sessions were counted as failed navigations.
7. Failure wording said "HTTP 200" for crashed pages and "(undefined)" for resources.
8. New: a link that ends at a sign-in page is recorded as a boundary; in-page route changes are noted as untested when opened directly; failed pages are drawn as failed in the map and not counted as observed.

### Answer to the main question

Yes, for the cases here. A suspicious URL (lookalike, raw IP, abused TLD) is flagged from the address alone, while every broken site above got a URL result unrelated to its health (all twelve "Caution" or lower), and a broken site never became a malicious verdict: blank and loop sites have "insufficient information" and an explicit "not a finding about whether the address is safe". The report states what was observed, what failed, at which stage, and what is unknown, and no node or route was invented.

## Remaining limitations

- Fixture L: the investigator never opens a discovered route directly, so "works when clicked, fails when opened directly" is reported only as "not tested". A direct-open experiment would need a new investigator action and policy rule.
- The case-level browser message for B and F ("did not finish loading") is coarser than the investigator's outcome.
- Mode B on the fixtures is blocked by design, so HTTP tracing of these fixtures is untested.
- Link-hiding on a sign-in boundary lists only the first link that reached the sign-in page.
- Model 4.0.0 false positives above remain.
- The `docker_ai_workspace` acceptance test was not run this phase.

## Files

New: `core/investigator/reconstruction_outcome.js`, `tests/fixtures/broken_sites/server.cjs`, `tests/broken_sites_fixture.test.js`, `tests/reconstruction_outcome.test.js`, `tests/adversarial_urls.test.js`, `trust-layer-chrome-extension-v1.4.2.zip` (the 1.4.0 and 1.4.1 zips are earlier builds made for testing and are superseded), this report.

Changed: `extension/{manifest.json,README.md,background/service_worker.js,shared/analysis.js,shared/panel_view.js,shared/url_intelligence_v2.js,sidepanel/sidepanel.html,sidepanel/sidepanel.js}`, `core/url/url_decision_engine.js`, `core/investigator/{autonomous_investigator,application_map}.js`, `core/investigators/worker_result_status.js`, `worker/{browser_worker,investigator_probes}.js`, `backend/server.js`, `workspace/reverse_engineer.js`, `tests/extension_sidepanel.test.js`.

Evidence and screenshots: `data/e2e_counterexamples/` (two full runs), `data/e2e_counterexamples_final/`, `data/e2e_extension/`. Screenshots of each fixture's map and AI view are in each run's `screenshots/` folder.

## Install

Extract `trust-layer-chrome-extension-v1.4.2.zip`, open `chrome://extensions`, remove or reload the old version, choose **Load unpacked** on the `trust-layer-chrome-extension-v1` folder. Offline checks work immediately. To add server checks, start the server (`npm start`), open Settings in the panel, **Pair with Console**, and paste the one-time code.

## Left on this machine

`trustlayer-worker:latest` was rebuilt. Idle test networks and stopped fixture containers remain (a bulk clean-up of networks was declined by the permission check and not repeated). Test runs added signed reports under `data/investigator_reports/`.
