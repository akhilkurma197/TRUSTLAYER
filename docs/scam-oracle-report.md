# Scam Oracle: final report (extension 1.6.0)

Date: 2026-12-02. Nothing is committed or pushed.

## 1. Summary

Scam Oracle is a local, deterministic, multi-stage scam recogniser added to the Trust Layer extension. It covers five playbooks, a Clipboard Bomb Defuser and a Puppet Alarm. It uses no AI, makes no network request and adds no permission. It also carries the 1.5.1 work: quiet badge, faster cold start, frame-aware credential detection, local false-alarm export, hyphen evaluation and the redesigned warning cards.

## 2. Version

1.6.0.

## 3. New files (this upgrade)

- `extension/shared/oracle_lexicon.js`, `oracle_playbooks.js`, `oracle_core.js`, `oracle_command.js`
- `extension/content/oracle_scan.js`, `oracle_clipboard_main.js`
- `extension/background/oracle_background.js`
- `extension/sidepanel/oracle_panel.js`
- `tests/oracle_engine.test.js`, `tests/extension_oracle_e2e.test.js`, `tests/url_hyphen_eval.test.js`
- `tests/fixtures/oracle_site/scenarios.cjs`, `server.cjs`
- `docs/url-model-hyphen-evaluation.md`, `docs/scam-oracle-report.md`

## 4. Modified files (this upgrade)

`extension/manifest.json`, `extension/background/service_worker.js`, `guard_background.js`, `extension/content/guard_ui.js`, `guard_credential.js`, `extension/sidepanel/sidepanel.html`, `sidepanel.css`, `guard_panel.js`, `tests/extension_guard_privacy.test.js`, `.gitignore`.

Many other files in the working tree were already modified or untracked from earlier phases.

## 5. Architecture and data flow

1. `oracle_scan.js` (page) reads visible wording and form structure in bounded passes and sends only concept ids, field-kind counts, organisation ids and action origins.
2. `oracle_clipboard_main.js` (page's own world, top frame) classifies a copied command in memory, drops the text and emits category names only.
3. `oracle_background.js` validates the message, adds the URL engine's verdict, updates the tab's journey, evaluates the playbooks and returns at most the cards to show.
4. `guard_ui.js` draws the card; `oracle_panel.js` shows stages, evidence and sources.

State is held in memory and mirrored to `chrome.storage.session` under `tlOracle`.

## 6. Playbook engine

Playbooks are versioned data: weighted indicators, stages with requirements, predictions, contradictions, suppression rules, dangerous actions and thresholds. `validatePlaybook` checks each. A journey stores evidence ids, times and counts. It expires after 30 minutes idle. A typed or bookmarked navigation starts a new journey; links, forms and redirects continue it.

## 7. Playbooks and stages

| Playbook | Stages |
|---|---|
| Parcel fee | delivery problem, urgent deadline, small fee, payment requested, then verification steps |
| Fake KYC | account threat or KYC demand, identity or credential collection, payment or code request |
| Fake CAPTCHA (ClickFix) | fake check, told to open Run or a terminal and paste, command placed on clipboard |
| Tech support / refund | warning or refund claim, call a number, install remote access, share a code, payment |
| Job deposit | offer, fee demanded, bank or identity details |

The exact stage definitions are in `extension/shared/oracle_playbooks.js`.

## 8. Prediction

Each observed stage lists likely next steps. They are shown as "Possible next step", marked as predicted in the panel, and never add to confidence.

## 9. Confidence

Noisy-OR over distinct indicators (weight × strength); a diversity factor for the number of evidence kinds; a bonus for observed sequence; multiplicative penalties for contradictions; suppression rules. Repeats count once. One kind of evidence alone is capped (0.44, with a stated exception for ClickFix instructions). Thresholds: informational 0.30, suspicious 0.50, high 0.72. High needs two kinds and two observed stages. Immediate means a dangerous action on top of at least a suspicious pattern. The score is a rule-based match score, not a probability.

## 10. Clipboard detection

Detected: `writeText`, `setData` on a copy event, `execCommand` copy and cut, and a real user copy of ordinary page text. Categories: PowerShell, cmd, script, encoded, download-and-run, remote access, stealth. The command is never run, stored, sent or replaced.

Not covered: clipboard reads, `ClipboardItem` blob writes, copies from inputs or editable regions (reported only as a programmatic copy), embedded frames, text drawn in images. A page that captures the original clipboard functions before the hook, or uses another frame's, can avoid it.

## 11. Puppet Alarm

Signals: support-scam pressure, an instruction to install remote access, a session-code request, a visit to a remote-access vendor. It asks its question only on a banking page with at least two kinds, one of which is more than a vendor visit. Signals expire after 20 minutes. Only kind and time are kept. "No" silences it until the signals expire. On a vendor's own site, only the visit counts.

Fake-balance detection is not offered: it would require reading financial content.

## 12. Integration

URL Model 4.0.0 and the URL rules supply one kind of evidence; the model is unchanged. Credential Guard field focus and Link Lens mismatches feed the journey. Findings raise the toolbar badge and enter the false-alarm export list. A site mute quiets only suspicious-level cards. When the address warning is part of a finding, the two are shown as one card. "Peek safely" hands off to the Console's existing consent step.

## 13. Privacy and security

Field values, clipboard text, page wording and addresses are not held by the Oracle. Page messages are validated against known ids. Card text is built from fixed labels. The service worker's existing per-tab state (separate from the Oracle) still holds addresses in session storage, as before.

## 14. Permissions

None added: `activeTab`, `storage`, `webNavigation`, `sidePanel`, `scripting`, plus http/https access. One new registered script runs in the page's own world at document start; it is needed to observe a page's clipboard writes.

## 15–18. Test results

| Run | Result |
|---|---|
| Oracle unit tests (`oracle_engine`) | pass (part of the full run) |
| Privacy static tests | pass (part of the full run) |
| Full regression, concurrency 2 | 1296 tests, 1286 passed, 0 failed, 10 skipped (opt-in Chrome and Docker suites among them) |
| Oracle in real Chrome 158, packaged build | 39 of 39 |
| Existing guard suite in real Chrome, packaged build | 18 of 18 |
| Docker Mode C suites | not run |

There is no separate Node integration test of `oracle_background.js`; its behaviour is covered by the Chrome suite.

Defects found by the Chrome runs and fixed:

- An escalation did not replace the milder card on screen.
- A visit to a remote-access vendor's own site followed by a bank raised the Puppet Alarm.

## 19. Package verification

Both Chrome suites build the zip with `scripts/pack_extension.ps1`, unzip it and load that folder. The final zip: 39 files, manifest version 1.6.0, the permissions above.

## 20. Screenshots

`data/e2e_extension_oracle/` (scam pages, ClickFix immediate card, Puppet question and advice, side panel with a finding) and `data/e2e_extension_guard/`. Both folders are git-ignored.

## 21. Capability table

| Capability | Implemented | Unit | Real Chrome, packaged |
|---|---|---|---|
| Five playbooks: scam, lookalike, partial, contradictory | yes | yes | yes |
| Stage progression across pages | yes | yes | yes |
| Out-of-order and skipped stages | yes | yes | no |
| Journey and evidence expiry | yes | yes | no |
| Clipboard `writeText` warning | yes | classifier | yes |
| `setData`, `execCommand`, user-copy paths | yes | static only | no |
| Puppet Alarm across tabs, yes and dismiss | yes | yes | yes |
| Puppet Alarm expiry after 20 minutes | yes | yes | no |
| Single-page updates, large page, rapid navigation, tab isolation | yes | no | yes |
| Service-worker stop and recovery | yes | no | yes |
| Feature switch and master switch | yes | no | yes |
| Side panel finding view | yes | no | yes |
| New tab opened from a link inherits the journey; redirects | yes | no | no |
| Credential Guard and Link Lens feeding the Oracle | yes | no | not specifically |
| Peek and false-alarm export from an Oracle finding | yes | no | not specifically |
| Fake-balance detection | no | | |

Further limits:

- All Chrome tests use local fixture sites written alongside the rules. They show the rules do what was designed, not how well they detect scams in the wild. No detection rate is claimed.
- Wording is matched in English only.
- The Oracle reads the top frame only.
- Cold-start and memory cost were not re-measured after the Oracle scripts were added.
- Your own demo phishing sites were not re-tested.

## 22. Package and installation

`trust-layer-chrome-extension-v1.6.0.zip` in the repository root.

1. Extract the zip.
2. Open `chrome://extensions` and turn on Developer mode.
3. Remove or switch off the older Trust Layer.
4. Choose **Load unpacked** and select the inner folder `trust-layer-chrome-extension-v1`.
5. Reload any tabs that were already open.
