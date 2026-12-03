# Unified AI investigation, read-only browser, content intelligence and HTTP forensics

## What the website now does

Two browser modes at case start, and only two:

1. **Manual Live Browser.** The person drives the isolated Mode C browser. No investigator exists for the case; the AI area says so.
2. **Autonomous AI Investigation** (replaces both earlier autonomous options). One investigator, one browser controller. The browser is **read-only for the person**: the interactive controls are disabled (not covered), the label reads `AI CONTROLLED · READ ONLY`, and the backend refuses user input (`NOT_IN_CONTROL`) and the retired take-over routes (`409 AUTONOMOUS_READ_ONLY`). The only way to a hands-on browser is to stop the investigation and open a Manual case (a button does exactly that).

Everything is one record: Mode B's result, the browser's observed requests, page content, the application map and the report share evidence ids (`http_recon` evidence, request rows pointing at the observation that saw them).

## Components added or changed

| Area | Files |
|---|---|
| Request inventory in the isolated browser | `worker/browser_worker.js`, `worker/investigator_probes.js` (request facts, initiators via CDP, overlay probe), `core/investigators/egress_proxy.js` (upstream-error hint) |
| HTTP intelligence (categories, grouping, privacy levels 1–5, privacy graph, workflow impact) | `core/investigator/http_intelligence.js` (new) |
| Content and behaviour intelligence, explanations, separate assessment components | `core/investigator/content_intelligence.js` (new) |
| Wiring into the investigator, map and API | `core/investigator/autonomous_investigator.js`, `core/investigator/application_map.js`, `backend/server.js` |
| Read-only lifecycle | `core/execution_mode.js`, `backend/server.js` |
| Console | `investigation.html` (two-mode intake, read-only UI, copy button, Overview from the assessment, Deception Path behavioural table, Privacy Exposure Graph in place of the Relationship Graph), `workspace/reverse_engineer.js` (HTTP intelligence tab, page-inspector HTTP section, workflow annotation) |
| Tests and fixtures | `tests/http_intelligence.test.js`, `tests/content_intelligence.test.js`, `tests/unified_investigation.test.js`, `tests/dashboard_copy.test.js`, `tests/docker_unified_investigation.test.js`, `tests/fixtures/forensics_site/server.cjs`, updated `tests/execution_mode.test.js`, `tests/phase5_frontend_contract.test.js` |

Design points: the HTTP inventory comes from requests the browser itself made during authorised inspection. Nothing is crawled; discovered addresses are never fetched (verified in Docker). Only origin and route shape are kept; sensitive parameter *names* are recorded, never values, bodies, cookies or tokens. Privacy level 5 (confirmed incident) is never assigned, because Trust Layer cannot see the receiving side. Content findings are separate components (URL risk, domain, HTTP, content, interaction, data flow); the URL Model 4.0.0 result is shown unchanged and is not retrained or re-thresholded.

## Verification

| Level | Result |
|---|---|
| Unit and integration | `http_intelligence` (9), `content_intelligence` (10), `unified_investigation` (2, through the real investigator and map builder) all pass |
| Full regression before the last fixes | 1219 tests: 1206 pass, 10 skipped (opt-in Docker), 3 failed; the 3 were caused by this work (a console 404/401 from fetching AI state for non-AI cases, and a source-pattern test matching `message.text()`), fixed, and the four affected files re-ran clean (75 of 75). The full suite was not re-run after those two small fixes |
| Real Chrome | `dashboard_copy` passes: exact long URL copied, confirmation shown, correct after switching case, keyboard Enter works, layout and header height hold |
| Docker (real isolated stack, local fixture only) | `docker_unified_investigation` passes: 404 script, 410 image, 500/502/503 API calls, redirect loop, a working API beside broken ones, other-site request blocked by policy and kept distinct from a server error, initiator attribution, parameter name kept but not value, deceptive page raised to HIGH with an inference clearly marked as inference, honest free-download page stays at NONE, no POST/PUT/DELETE reached the fixture, no download started, no discovered address fetched |
| Chrome plus Docker UI run | Screenshots in `data/e2e_unified/2026-12-02T13-46-18-147Z/screenshots/` (intake, header copy, Overview, Deception Path, Privacy Exposure Graph, AI read-only tab, Reverse Engineer HTTP sub-tabs). That run was before the final console-fetch guard and worker one-liner; the guard was checked by the regression files above, not by a third UI run |

## Limitations (stated plainly)

- DNS failure, TLS failure, timeout and CORS categories are verified by unit tests only. The isolated network cannot produce them honestly, and the proxy marks upstream failures coarsely.
- Mode B cannot reach a private-network fixture by design (SSRF guard); for Mode C cases it is recorded as "not run" with a reason, not invented. A real Mode B result is consumed when present.
- Popups: the worker records popup events, but the fixture did not exercise them in Docker.
- Content wording is read as text with deterministic patterns (English); text inside images is not read. Countdown authenticity is not tested.
- The Reverse Engineer page-inspector HTTP section and workflow annotation are exercised by data (a workflow impact appeared in the Docker run) but not individually screenshot-verified.
- Domain and reputation show "not assessed" in the investigation assessment; no new lookup was added.

## Engineering suggestions

1. **HTTP failures as deployment-health signals.** *What:* flag a site whose scripts, stylesheets or APIs are missing as incomplete, and separately flag a mix of 404 assets and a working login as possible partial takeover or abandoned deployment. *Why:* it explains broken sites without calling them malicious. *Needs:* per-resource categories (done); a baseline of what a healthy page of the same template loads. *Safety/cost:* read-only; low.
2. **Initiators rebuild the dependency graph.** *What:* use the browser-reported initiator chain to show which script pulled in which third party. *Why:* shows supply-chain exposure and who is responsible for a tracker. *Needs:* full initiator stacks (only the first frame is kept now). *Cost:* medium; no new requests.
3. **Measure repeated popup and redirect behaviour over time.** *What:* count windows and cross-site hops per page across revisits and variants. *Why:* separates a single ad from an aggressive chain. *Needs:* the existing revisit and variant observations. *Cost:* low.
4. **Compare content claims with observable behaviour.** *What:* extend promise-versus-action beyond links (a "scan" that produces no scan activity; a "Close" that opens windows). *Why:* the strongest, least ambiguous deception evidence. *Needs:* safe trace of a control without committing (the existing element-trace policy). *Cost:* medium.
5. **Page-plus-request explanations.** *What:* every claim in the Overview already carries where, why, what is unknown; add the matching request rows and evidence ids inline. *Why:* lets a reader verify in one click. *Cost:* low.
6. **Reverse Engineer as a security reconstruction.** *What:* colour map nodes by HTTP health and exposure level, and add a "what changed since last visit" HTTP diff. *Why:* turns the map from structure into risk. *Cost:* medium.
