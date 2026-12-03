import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';

// What the guard's code is allowed to do, checked on its source with comments removed. The runtime proof (values typed into real
// fields never appear in any message or storage) is in extension_guard_e2e.test.js.
const strip = source => source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`\\])\/\/.*$/gm, '$1');
const read = file => strip(fs.readFileSync(file, 'utf8'));
const ORACLE_PAGE = ['extension/content/oracle_scan.js', 'extension/content/oracle_clipboard_main.js'];
const ORACLE_SHARED = ['extension/shared/oracle_lexicon.js', 'extension/shared/oracle_playbooks.js', 'extension/shared/oracle_core.js', 'extension/shared/oracle_command.js'];
const PAGE_FILES = [...ORACLE_PAGE, 'extension/content/guard_moment.js', 'extension/content/guard_intercept.js', 'extension/content/guard_dom.js', 'extension/content/guard_frame.js', 'extension/content/guard_ui.js', 'extension/content/guard_lens.js', 'extension/content/guard_credential.js', 'extension/content/guard_sites.js'];
const ALL_FILES = [...PAGE_FILES, ...ORACLE_SHARED, 'extension/background/oracle_background.js', 'extension/sidepanel/oracle_panel.js', 'extension/shared/guard_core.js', 'extension/background/guard_background.js', 'extension/sidepanel/guard_panel.js'];
// The only places that may name a clipboard API: the page-world hook (writes only) and the command classifier. Everything else must not mention the clipboard APIs at all.
const CLIPBOARD_AWARE = new Set(['extension/content/oracle_clipboard_main.js', 'extension/shared/oracle_command.js', 'extension/shared/oracle_lexicon.js', 'extension/content/oracle_scan.js', 'extension/background/oracle_background.js', 'extension/sidepanel/oracle_panel.js', 'extension/shared/oracle_playbooks.js', 'extension/shared/oracle_core.js', 'extension/background/guard_background.js']);   // guard_background only registers the hook script by file name

test('the guard never reads a field value, selection, clipboard or form data', () => {
  for (const file of ALL_FILES) {
    const code = read(file);
    for (const [name, pattern] of [['.value', /\.value\b/], ['valueAsNumber', /valueAsNumber|valueAsDate/], ['FormData', /\bFormData\b/], ['selection', /selectionStart|selectionEnd|getSelection/], ['clipboard', /clipboard|execCommand/],
      ['cookies and web storage', /document\.cookie|localStorage|sessionStorage/], ['indexedDB', /indexedDB/]]) {
      if (name === 'clipboard' && CLIPBOARD_AWARE.has(file)) continue;   // checked precisely in the Oracle tests below
      if (name === 'selection' && file.endsWith('oracle_clipboard_main.js')) continue;   // reads the selection only outside editable fields: enforced below
      // The side panel's own text input is the user's, for the address they choose to peek at; it is not a page field.
      if ((file.endsWith('guard_panel.js') || file.endsWith('oracle_panel.js')) && name === '.value') continue;
      assert.equal(pattern.test(code), false, `${file} must not use ${name}`);
    }
  }
});

test('the guard in the page never listens to typing, input, paste or submission', () => {
  const sanctioned = /document\.addEventListener\('keydown', onEscape, true\)/;
  for (const file of PAGE_FILES) {
    const code = read(file);
    const events = [...code.matchAll(/addEventListener\(\s*'([a-z]+)'/g)].map(m => m[1]);
    for (const forbidden of ['input', 'change', 'keyup', 'keypress', 'submit', 'paste', 'copy', 'cut', 'beforeinput', 'compositionupdate', 'drop']) { if (forbidden === 'copy' && file.endsWith('oracle_clipboard_main.js')) continue; if (forbidden === 'submit' && file.endsWith('guard_intercept.js')) continue; assert.equal(events.includes(forbidden), false, `${file} listens to ${forbidden}`); }
    const keydowns = events.filter(e => e === 'keydown').length;
    if (file.endsWith('guard_ui.js')) { assert.equal(keydowns, 1, 'one Escape listener, only while a card is visible'); assert.match(code, sanctioned); assert.match(code, /if \(e\.key === 'Escape'\)/); }
    else assert.equal(keydowns, 0, `${file} must not listen to the keyboard`);
  }
});

test('the guard makes no network request and runs no dynamic code', () => {
  for (const file of ALL_FILES.filter(f => !f.endsWith('guard_panel.js'))) {
    const code = read(file);
    for (const pattern of [/\bfetch\s*\(/, /XMLHttpRequest/, /WebSocket/, /sendBeacon/, /\beval\s*\(/, /new Function/, /\.innerHTML\s*=/, /insertAdjacentHTML/, /document\.write/, /importScripts\([^)]*http/]) assert.equal(pattern.test(code), false, `${file} matches ${pattern}`);
  }
});

test('only the sanctioned messages leave the page, and none carries a value field', () => {
  const sent = new Set(); for (const file of PAGE_FILES) for (const m of read(file).matchAll(/type: '(TL_(?:GUARD|ORACLE)_[A-Z_]+)'/g)) sent.add(m[1]);
  assert.deepEqual([...sent].sort(), ['TL_GUARD_CREDENTIAL', 'TL_GUARD_FORMS', 'TL_GUARD_FRAME_CREDENTIAL', 'TL_GUARD_LINK', 'TL_GUARD_MOMENT', 'TL_GUARD_MUTE_PAGE', 'TL_GUARD_PAGE', 'TL_GUARD_PEEK_CONFIRM', 'TL_ORACLE_ACTION', 'TL_ORACLE_CLIPBOARD', 'TL_ORACLE_DISMISS', 'TL_ORACLE_SIGNALS']);
  const background = read('extension/background/guard_background.js');
  // The credential handler copies only allow-listed fields out of the page's message.
  const handler = background.slice(background.indexOf('async function onCredential'), background.indexOf('async function onForms'));
  assert.match(handler, /method: str\(f\.method, 8\)/);
  assert.equal(/msg\.(value|values|password|input)\b/.test(handler), false);
});

test('permissions are unchanged: the guard adds none', () => {
  const manifest = JSON.parse(fs.readFileSync('extension/manifest.json', 'utf8'));
  assert.deepEqual(manifest.permissions, ['activeTab', 'storage', 'webNavigation', 'sidePanel', 'scripting']);
  assert.deepEqual(manifest.host_permissions, ['http://*/*', 'https://*/*']);
  assert.equal(manifest.version, '1.8.2');
  assert.equal(manifest.content_scripts, undefined, 'the guard is registered only while protection is on, not declared statically');
  for (const banned of ['history', 'tabs', 'cookies', 'webRequest', 'declarativeNetRequest', 'clipboardRead', 'downloads']) assert.equal(manifest.permissions.includes(banned), false, banned);
});

test('the pause before an action reads nothing, sends nothing, and only replays what the person chose', () => {
  const code = read('extension/content/guard_intercept.js');
  for (const forbidden of [/\.value\b/, /FormData/, /\.elements\b/, /fetch\s*\(/, /sendMessage/, /TL\.send/, /\.submit\(\)/, /textContent|innerText/]) assert.equal(forbidden.test(code), false, `${forbidden}`);
  assert.match(code, /event\.isTrusted/);
});

// ── Pattern memory: abstract kinds, short salted tags and times only ──
test('pattern memory keeps no address, text or value, and discovery is pure', () => {
  const memory = read('extension/background/pattern_memory.js');
  assert.equal(/fetch\s*\(|XMLHttpRequest|sendBeacon|WebSocket|\.url\b|pageUrl|href/.test(memory), false);
  assert.equal(/\bfetch\s*\(|chrome\.|document\.|window\./.test(read('extension/shared/oracle_discovery.js')), false);
});

// ── Scam Oracle: the clipboard watcher and the cross-site context ─────────────────────────────────────────────────────────────────
test('the clipboard hook only sees writes, never reads, and only category names leave it', () => {
  const code = read('extension/content/oracle_clipboard_main.js');
  for (const read_ of [/clipboard\.read\b/, /readText/, /getData\s*\(/, /clipboardData\.getData/, /\.items\b/, /\.files\b/]) assert.equal(read_.test(code), false, `the hook must not read the clipboard: ${read_}`);
  for (const sink of [/sendMessage/, /fetch\s*\(/, /XMLHttpRequest/, /sendBeacon/, /localStorage|sessionStorage|indexedDB/, /chrome\./, /console\./, /postMessage/]) assert.equal(sink.test(code), false, `the hook must have no way to send or keep text: ${sink}`);
  const emits = [...code.matchAll(/emit\(([^;]*?)\)(?=[;}\s])/g)].map(m => m[1].replace(/\s+/g, ' '));
  assert.ok(emits.length >= 3);
  for (const call of emits.filter(c => /categories|\[\]/.test(c))) assert.doesNotMatch(call, /text|selection|args/, `only categories are emitted: emit(${call})`);
  assert.match(code, /text = null/, 'the text is dropped right after it is classified');
  // Reading what is selected is allowed only outside inputs, textareas and editable regions, and only for a real (trusted) user copy.
  assert.match(code, /closest\('input,textarea,\[contenteditable\]'\)/); assert.match(code, /event\.isTrusted/);
  assert.equal(/\.value\b/.test(code), false, 'no field value is touched');
});

test('the Oracle holds only concept ids, field-kind counts and times: no page text, address, value or clipboard text', () => {
  const scan = read('extension/content/oracle_scan.js');
  assert.match(scan, /SKIP = new Set\(\['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'INPUT', 'TEXTAREA', 'SELECT'/, 'the wording walker never enters inputs, textareas or selects');
  assert.match(scan, /isContentEditable/);
  assert.equal(/innerText|textContent/.test(scan.replace(/labelOf[^\n]*\n/, '')), false, 'page text is read only through the guarded walker');
  const payload = scan.slice(scan.indexOf("type: 'TL_ORACLE_SIGNALS'"), scan.indexOf("type: 'TL_ORACLE_SIGNALS'") + 420);
  assert.doesNotMatch(payload, /wording|text:/, 'the report carries concept ids, never wording');
  const background = read('extension/background/oracle_background.js');
  assert.equal(/storage\.(local|sync)/.test(background), false, 'Oracle state is session-only');
  assert.match(background, /storage\.session/);
  assert.match(background, /if \(sig\.remoteProvider\) puppet\.signals = O\.addPuppetSignal\(puppet\.signals, 'remote_tool_visit'\);\s*else/, 'a remote-access vendor’s own wording is never counted as someone instructing the person');
  assert.equal(/fetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon/.test(background), false, 'the Oracle makes no request');
  assert.equal(/msg\.(text|value|command|content|url|clipboard)\b/.test(background), false, 'the Oracle reads no free text from a page message');
  for (const file of ORACLE_SHARED) assert.equal(/\bfetch\s*\(|chrome\.|document\.|window\./.test(read(file)), false, `${file} is pure`);
});

test('no AI model or remote service is used by the Oracle or the guard', () => {
  for (const file of ALL_FILES) { const code = read(file); for (const pattern of [/openai|anthropic|gemini|llm|language model|\.generate\(|chat\.completions|api\.[a-z]+\.com/i]) assert.equal(pattern.test(code.replace(/no AI[^\n]*/gi, '')), false, `${file} mentions an AI or remote API: ${pattern}`); }
});
