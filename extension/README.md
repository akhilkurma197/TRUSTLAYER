# Trust Layer Chrome Extension

Trust Layer is a quiet browser security guard. While protection is on it checks each page's URL in the background (URL analysis only) and stays silent for ordinary pages. It speaks up at the moment it matters: when you point at a misleading link, or focus a password, one-time-code or payment field on a deceptive page. It never starts an HTTP, isolated-browser or AI investigation by itself, and sends no notifications.

- **Open or close the side panel:** `Ctrl+Shift+Y` (`Command+Shift+Y` on macOS) or the toolbar icon. `Esc` closes it. Change the shortcut at `chrome://extensions/shortcuts`.
- **Protection** is a separate switch inside the panel. Closing the panel does not change it.
- **Deeper investigation** opens a case in the Console, where you choose and consent to HTTP or isolated-browser checks. The panel shows the status of each stage, the case history and the report link.
- **AI analyst** is not part of the extension. The panel has no chat, model input or model output and makes no AI request; **Open the AI analyst for this website** opens the Console's Autonomous AI Investigation tab on the same case and investigation.
- **Result labels** are No major indicators detected, Caution, Suspicious, High risk or Insufficient evidence. None of them is a statement that a site is safe.
- **Hover cards** (the earlier on-page overlay) are off by default; turn them on under Settings. They distinguish **LOCAL ONLY**, **ANALYSIS PENDING**, **SERVER UNAVAILABLE** and **SERVER ANALYSIS**.
- Needs Chrome 116 or newer. The panel's styles are generated from the website: run `node scripts/build_extension_theme.mjs` after changing `index.html` or `vendor/matrix-rain.*`.

## Guard (version 1.5)

Everything below runs on this device with the built-in URL model 4.0.0 and rules. **None of it makes a network request.**

- **Quiet by default.** No visible change on ordinary pages. A caution-level finding adds a small toolbar mark. A significant finding shows a warning bar. A critical finding (for example a page that claims to be a known brand, is hosted elsewhere and sends a login form to another site) shows a strong bar that is never muted; closing it only hides it until you use the field again. Per-site mute quietens ordinary notices only. The panel shows today's counts of URLs checked, links flagged and credential warnings. Only those counts are stored, with no sites or addresses.
- **Link Lens.** Hover over or tab to a link that deserves attention and a card shows what the text says, where it really goes (the true site highlighted, a misleading prefix struck through), the URL assessment, rule engine score, the top rule and why, and any text/destination mismatch. Hold **Alt** while hovering to inspect any link (pointer only; the guard does not listen to the keyboard). It never clicks, fetches or follows the link.
- **Credential Guard.** When you focus a password, one-time-code or payment field, it compares the page's address, HTTPS status, form destination and the brand the page claims to be. Ordinary situations (same-site forms, single sign-on to a known provider, payment providers) stay silent. It reads attributes and wording only: **never a field's value**, never typing, never submission.
- **My Sites.** Pin a site from the panel. Trust Layer shows what it will record (each login form's method, where it sends data, the kinds of its fields) and records it only when you approve. It then warns on look-alike domains and when a pinned site's login form sends data somewhere you did not approve. Nothing is learned or trusted automatically, and a pin is not a statement that the site is safe.
- **Peek Safely.** In the panel or a Link Lens card, choose Peek. You see the exact address (credentials and sensitive query values removed), then the Console opens and asks for its usual consent before it starts an isolated browser session. The panel shows the screenshot status, HTTP health, content findings and whether reconstruction was run. The AI investigator stays in the Console.

Settings can turn each guard feature off. The guard's page scripts are registered only while protection is on.

## Install and test in Chrome

1. Extract `trust-layer-chrome-extension-v1.5.0.zip` if using the ZIP.
2. Open `chrome://extensions`.
3. Enable **Developer mode**.
4. Select **Load unpacked** and choose the extracted `trust-layer-chrome-extension-v1` folder containing `manifest.json`.
5. Pin Trust Layer to the browser toolbar.
6. Open a normal website and press `Ctrl+Shift+Y`.

## Connect to the Trust Layer backend

The default application address is `http://127.0.0.1:3000`. Start the backend, then:

1. In the side panel under **Settings**, select **Pair with Console**.
2. In the Console tab, select **Create one-time pairing code**. Authenticate to the Console if requested.
3. Paste the displayed code into the panel and select **Connect**.

Pairing codes expire after two minutes and are bound to this extension's ID. The backend returns a scoped token for URL intelligence, passive action intelligence, URL-only case creation, and reading the progress of the cases this extension created (each also requires that case's own token). It cannot start Mode B or C or authorise actions. The token stays in extension storage, is sent only to the configured application origin, and is cleared when that origin changes. Pair again after expiry.

With protection on, each page's URL is sent to your Console after removing credentials, fragments and commonly sensitive query parameters. With hover cards on, link hovers send the destination URL to the backend after removing URL credentials, fragments, and commonly sensitive query parameters. The server runs the URL model and deterministic URL rules. Without a server the extension runs its built-in copy of the same URL model (4.0.0) with the same features and public-suffix list, regenerated by `node scripts/sync_extension_url_intel.mjs`. The panel still says **No verdict** and adds an offline estimate naming the model version; it has no server brand or reputation checks and never presents a quiet result as safe. A backend failure leaves local observations available and does not create a server verdict. Requests are deduplicated and backend retries are briefly backed off after a connection failure.

Paired action analysis sends bounded metadata for the hovered control: its visible/accessibility label and type, page and destination origins, and associated form method, configured destination origin, and field labels/types. It does not send entered field values, the full page URL, unrelated page text, cookies, page contents, or browsing history. Selecting **Investigate further** sends the current destination/page URL and the bounded source metadata to create the URL-only case.

## Permissions and limits

- `storage`: save the protection and hover-card switches, guard settings, today's four counters, per-site mutes and the sites you pin, plus the application origin, scoped grant and (for the browser session only) case tokens.
- `sidePanel`: the side panel. `scripting`: register the guard's page scripts while protection is on, and hover cards only when you turn them on. `webNavigation`, `activeTab`: know which URL to check.
- `http://*/*`, `https://*/*` host access: read the current tab's URL, show optional hover cards and call the configured Trust Layer backend.

Chrome internal pages, the Web Store, and other restricted pages are unsupported. Hovering does not click links or buttons, submit forms, download files, inspect page network traffic, or start a browser investigation. The extension has no remote code, `eval`, history permission, backend secret, language model, or privileged API key. It does carry the small URL classifier's weights for offline estimates.

The ZIP contains one top-level `trust-layer-chrome-extension-v1` folder. Extract it and load that folder in Chrome's Developer mode.
