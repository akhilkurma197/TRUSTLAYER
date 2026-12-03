import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

const home = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const consoleHtml = fs.readFileSync(new URL('../investigation.html', import.meta.url), 'utf8');
const matrixScript = fs.readFileSync(new URL('../vendor/matrix-rain.js', import.meta.url), 'utf8');
const matrixStyles = fs.readFileSync(new URL('../vendor/matrix-rain.css', import.meta.url), 'utf8');

test('URL Intelligence assesses on the landing page and hands off to the Console on request', () => {
  assert.match(home, /id="url-intelligence-form"/);
  assert.match(home, /id="url-intelligence-input"/);
  assert.match(home, /id="url-intelligence-submit"[^>]*type="submit"/);
  assert.match(home, /id="url-intelligence-clear"[^>]*type="button"/);
  assert.match(home, /Enter an HTTP or HTTPS website URL/);
  assert.match(home, /new URL\(\/\^https\?:/);
  // The first result is rendered here from the canonical backend assessment.
  assert.match(home, /trustLayerApiFetch\('\/api\/url-assessment'/);
  assert.match(home, /id="url-assessment-result"/);
  for (const id of ['ua-security', 'ua-identity', 'ua-indicators', 'ua-unknowns', 'ua-evidence', 'ua-deeper', 'ua-new']) {
    assert.match(home, new RegExp(`id="${id}"`));
  }
  // Stale responses must never overwrite a newer analysis.
  assert.match(home, /if \(sequence !== uaSequence\) return;/);
  // Results are inserted as text nodes, never parsed as HTML.
  assert.match(home, /document\.createTextNode\(String\(child\)\)/);
  // Deeper investigation uses the existing Console intake; credentials are never handed off.
  assert.match(home, /investigation\.html\?target=\$\{encodeURIComponent\(deeperTarget\)\}/);
  assert.match(home, /\/REDACTED\/\.test\(header\.normalizedUrl\)/);
  assert.match(consoleHtml, /params\.get\('target'\)/);
  // URLSearchParams.get already decodes; decoding twice would corrupt %-encoded URLs.
  assert.match(consoleHtml, /triggerCase\(targetParam\)/);
  assert.doesNotMatch(consoleHtml, /triggerCase\(decodeURIComponent\(targetParam\)\)/);
});

test('implementation-level API token controls are not exposed in the product headers', () => {
  for (const page of [home, consoleHtml]) {
    assert.doesNotMatch(page, />Replace API token</);
    assert.doesNotMatch(page, />Clear API session</);
    assert.match(page, /\/vendor\/trustLayerAuth\.js/);
  }
});

test('distinct navigation exposes URL Intelligence, QR Guardian, the Console and Security Philosophy', () => {
  for (const id of ['mod-url', 'mod-qr', 'mod-docs']) assert.match(home, new RegExp(`id="${id}"`));
  for (const label of ['URL Intelligence', 'QR Guardian', 'Investigation Console', 'Security Philosophy']) {
    assert.ok(home.includes(label), `missing navigation destination ${label}`);
  }
  assert.match(home, /function activateModule\(targetId, updateHash = false\)/);
  assert.match(home, /window\.addEventListener\('popstate'/);
  assert.match(home, /href="investigation\.html"/);
});

test('Autonomous AI Investigation is an active entry point into the console workspace, with no outdated SOON labels', () => {
  assert.match(home, /Autonomous AI Investigation/);
  assert.match(home, /href="investigation\.html\?view=autonomous"/);
  assert.match(home, /href="investigation\.html\?view=website"/, 'Reverse Engineer remains a distinct journey in Website Intelligence');
  assert.doesNotMatch(home, /Auto Website Inspection/);
  assert.doesNotMatch(home, /COMING SOON · UNAVAILABLE|<span class="coming-soon">SOON<\/span>/);
});

test('QR Guardian retains local upload, drag-and-drop, camera, samples and Console routing', () => {
  assert.match(home, /id="dash-qr-input" accept="image\/\*"/);
  assert.match(home, /addEventListener\('drop'/);
  assert.match(home, /QRGuardian\.scanAndAnalyzeQR\(file\)/);
  assert.match(home, /id="dash-qr-cam-btn"/);
  assert.match(home, /navigator\.mediaDevices\.getUserMedia/);
  for (const id of ['dash-qr-bad', 'dash-qr-upi-scam', 'dash-qr-wifi', 'dash-qr-vcard', 'dash-qr-good']) {
    assert.ok(home.includes(`id="${id}"`), `missing existing QR sample ${id}`);
  }
  assert.match(home, /investigation\.html\?target=/);
});

test('Matrix background stays behind controls, throttles work, pauses appropriately and cleans up', () => {
  for (const page of [home, consoleHtml]) {
    assert.match(page, /href="\/vendor\/matrix-rain\.css"/);
    assert.match(page, /src="\/vendor\/matrix-rain\.js"/);
  }
  assert.doesNotMatch(home, /<canvas[^>]+id="matrix-bg"/);
  assert.match(matrixScript, /if \(window\.__trustLayerMatrixRain\) return/);
  assert.match(matrixScript, /requestAnimationFrame\(draw\)/);
  assert.match(matrixScript, /1000 \/ 30/);
  assert.match(matrixScript, /Math\.min\(window\.devicePixelRatio \|\| 1, maxDpr\)/);
  assert.match(matrixScript, /document\.hidden/);
  assert.match(matrixScript, /prefers-reduced-motion/);
  assert.match(matrixScript, /addEventListener\('pagehide'/);
  assert.match(matrixScript, /removeEventListener\('resize'/);
  assert.match(matrixStyles, /pointer-events:\s*none/);
  assert.match(matrixStyles, /\.view-pane \.card \{ background: rgba\(8, 14, 11, \.66\)/);
  for (const token of [
    '--text-primary: #E8F2EC', '--text-secondary: #A4B8AA', '--text-muted: #8A9C8F',
    '--blue: #39E879', '--bg-panel: rgba(5, 14, 10, .88)'
  ]) assert.ok(matrixStyles.includes(token), `the shared Matrix palette should define ${token}`);
  assert.doesNotMatch(matrixStyles, /--(?:red|amber|yellow|purple)\s*:/,
    'the shared theme should not redefine semantic risk colors');
});

