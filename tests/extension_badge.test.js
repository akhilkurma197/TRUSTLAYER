import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { test } from 'node:test';

// Loads the real service worker in a sandbox with a recording chrome.action.
function load() {
  const calls = [];
  const sandbox = { chrome: { runtime: { id: 'a'.repeat(32), getURL: p => `chrome-extension://${'a'.repeat(32)}/${p}`, onMessage: { addListener() {} } },
    storage: { local: { get: async d => d, set: async () => {} }, session: { get: async d => d, set: async () => {} } },
    action: { setBadgeText: i => calls.push(['text', i.tabId, i.text]), setBadgeBackgroundColor: i => calls.push(['color', i.tabId, i.color]), setTitle: i => calls.push(['title', i.tabId, i.title]) },
    webNavigation: { onCommitted: { addListener() {} }, onHistoryStateUpdated: { addListener() {} } }, tabs: { onRemoved: { addListener() {} }, sendMessage: async () => {} } },
    fetch: async () => { throw new Error('offline'); }, URL, URLSearchParams, TextDecoder, AbortController, AbortSignal, setTimeout, clearTimeout, console, Date, Math, Map, Set, Array, Object, Number, String, Boolean, Promise, Error, TypeError, RegExp, JSON, Uint8Array };
  sandbox.globalThis = sandbox; vm.createContext(sandbox);
  for (const f of ['shared/url_intelligence_v2.js', 'shared/analysis.js', 'background/service_worker.js']) vm.runInContext(fs.readFileSync(`extension/${f}`, 'utf8'), sandbox);
  return { sandbox, calls, sw: sandbox.__trustLayerSW };
}
const last = (calls, kind, tab) => calls.filter(c => c[0] === kind && c[1] === tab).at(-1)?.[2];

test('no verdict, checking and a failed check are neutral: nothing on the icon, an explanatory tooltip, never "?"', () => {
  const { calls, sw } = load();
  for (const state of ['ANALYZING', 'INSUFFICIENT_INFORMATION', 'ANALYSIS_FAILED', 'UNKNOWN', 'OFF', undefined, 'SOMETHING_NEW']) {
    sw.updateTabBadge(7, state);
    assert.equal(last(calls, 'text', 7), '', `${state} leaves the icon clean`);
    assert.match(last(calls, 'title', 7), /^Trust Layer: /);
  }
  sw.updateTabBadge(7, 'INSUFFICIENT_INFORMATION'); assert.match(last(calls, 'title', 7), /no verdict/i);
  sw.updateTabBadge(7, 'ANALYSIS_FAILED'); assert.match(last(calls, 'title', 7), /could not be checked/i);
  assert.equal(calls.some(c => c[0] === 'text' && ['?', '...', 'ERR'].includes(c[2])), false, 'the alarming placeholders are gone');
});

test('a low-concern result is quiet and says it is not a guarantee; no verdict is never described as safe', () => {
  const { calls, sw } = load();
  sw.updateTabBadge(3, 'LOW_CONCERN'); assert.equal(last(calls, 'text', 3), ''); assert.match(last(calls, 'title', 3), /not a guarantee of safety/);
  sw.updateTabBadge(3, 'INSUFFICIENT_INFORMATION'); assert.doesNotMatch(last(calls, 'title', 3), /safe\b(?! ?ty)|no risk|no concern|clean/i);
});

test('caution and high risk keep their meaningful marks', () => {
  const { calls, sw } = load();
  sw.updateTabBadge(4, 'CAUTION'); assert.equal(last(calls, 'text', 4), 'WARN'); assert.equal(last(calls, 'color', 4), '#f59e0b');
  sw.updateTabBadge(4, 'HIGH_RISK'); assert.equal(last(calls, 'text', 4), 'RISK'); assert.equal(last(calls, 'color', 4), '#ef4444');
});

test('the page guard\'s mark and the page result merge by severity, and a later check cannot erase a stronger mark', () => {
  const { calls, sw, sandbox } = load(); const guard = new Map();
  sandbox.__trustLayerGuardBackground = { guardSeverity: tab => guard.get(tab) || 0 };
  sw.updateTabBadge(5, 'INSUFFICIENT_INFORMATION'); guard.set(5, 3); sandbox.trustLayerRefreshBadge(5);
  assert.equal(last(calls, 'text', 5), '!!', 'a critical guard finding shows even with no verdict');
  sw.updateTabBadge(5, 'LOW_CONCERN'); assert.equal(last(calls, 'text', 5), '!!', 'a later quiet result does not erase it');
  guard.set(5, 1); sw.updateTabBadge(5, 'LOW_CONCERN'); assert.equal(last(calls, 'text', 5), '•');
  guard.set(5, 2); sw.updateTabBadge(5, 'HIGH_RISK'); assert.equal(last(calls, 'text', 5), 'RISK', 'on a tie the page result keeps the icon');
  guard.set(5, 3); sw.updateTabBadge(5, 'HIGH_RISK'); assert.equal(last(calls, 'text', 5), '!!', 'a critical finding outranks high risk');
  guard.set(5, 0); sandbox.trustLayerRefreshBadge(5); sw.updateTabBadge(5, 'LOW_CONCERN'); assert.equal(last(calls, 'text', 5), '', 'a new view with no finding clears the mark');
  // Tabs do not affect each other.
  guard.set(9, 3); sandbox.trustLayerRefreshBadge(9); assert.equal(last(calls, 'text', 9), '!!'); assert.equal(last(calls, 'text', 5), '');
});
