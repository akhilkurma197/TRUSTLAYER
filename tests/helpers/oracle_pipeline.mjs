// Runs the extension's real service-worker Oracle (playbooks, discovery, pattern memory) in Node, with a small chrome stub, and feeds it
// the same messages the page scanner sends. Only the DOM reading is imitated here; real pages are covered by the Chrome test.
import fs from 'node:fs';
import vm from 'node:vm';

export function createPipeline({ storage = { local: {}, session: {} } } = {}) {
  const listeners = { message: [], committed: [] };
  const area = bag => ({
    get: async keys => { if (keys === null || keys === undefined) return structuredClone(bag); if (typeof keys === 'string') return keys in bag ? { [keys]: structuredClone(bag[keys]) } : {};
      const out = {}; for (const [k, d] of Object.entries(keys)) out[k] = k in bag ? structuredClone(bag[k]) : d; return out; },
    set: async obj => { Object.assign(bag, JSON.parse(JSON.stringify(obj))); }, remove: async k => { delete bag[k]; }
  });
  const ctx = { console, URL, TextEncoder, TextDecoder, Intl, crypto: globalThis.crypto, setTimeout, clearTimeout, structuredClone };
  ctx.globalThis = ctx; vm.createContext(ctx);
  ctx.chrome = {
    runtime: { id: 'x', getURL: p => `chrome-extension://x/${p}`, onMessage: { addListener: f => listeners.message.push(f) } },
    storage: { local: area(storage.local), session: area(storage.session) },
    webNavigation: { onCommitted: { addListener: f => listeners.committed.push(f) } }, tabs: { onRemoved: { addListener() {} }, sendMessage: async () => {} }
  };
  const load = f => vm.runInContext(fs.readFileSync(`extension/${f}.js`, 'utf8'), ctx);
  for (const f of ['shared/url_intelligence_v2', 'shared/guard_core', 'shared/oracle_lexicon', 'shared/oracle_playbooks', 'shared/oracle_core', 'shared/oracle_command', 'shared/oracle_discovery', 'background/pattern_memory']) load(f);
  const engine = ctx.TrustLayerUrlIntelligenceV2, G = ctx.TrustLayerGuard, Lex = ctx.TrustLayerOracleLexicon;
  ctx.__trustLayerGuardBackground = { localAssessment: u => G.assessUrl(engine, u), isMuted: async () => false, recordFinding() {}, raiseSeverity() {}, features: async () => ({}) };
  load('background/oracle_background');

  const send = (message, sender) => new Promise(resolve => { for (const f of listeners.message) if (f(message, sender, r => resolve(JSON.parse(JSON.stringify(r))))) return; resolve(null); });
  const panel = message => send(message, { id: 'x', url: 'chrome-extension://x/sidepanel/sidepanel.html' });
  const pageSender = (tabId, url) => ({ id: 'x', url, tab: { id: tabId, url }, frameId: 0 });

  /** What the scanner would report for a described page. */
  function report(page) {
    const url = page.url; const fields = (page.forms || []).flatMap(f => f.fields);
    const text = [page.title, page.h1, ...(page.text || []), ...(page.links || []).map(l => l.text), ...fields.map(f => f.label || f.name)].filter(Boolean).join(' . ');
    const origins = new Set();
    for (const f of page.forms || []) { if (!f.fields.some(x => ['payment', 'otp', 'password', 'identity'].includes(Lex.fieldBucket(x)))) continue; origins.add(new URL(f.action || url, url).origin); }
    const programs = (page.links || []).map(l => new URL(l.href, url)).filter(u => /\.(exe|msi|scr|bat|apk|dmg|jar|iso)$/i.test(u.pathname));
    return { type: 'TL_ORACLE_SIGNALS', pageUrl: url, concepts: Lex.scanText(text).concepts, forms: Lex.formCounts(fields), actionOrigins: [...origins], orgClaims: Lex.organisationsClaimed([page.title, page.h1]),
      knownCaptcha: false, downloads: { count: programs.length, origins: [...new Set(programs.map(u => u.origin))] }, lateField: page.lateField === true };
  }
  let nextTab = 1;
  /** Visits a scenario's pages in one tab, following links, and returns the findings after each page. */
  async function run(scenario) {
    const tabId = nextTab++; const levels = []; let last = null; const cards = [];
    for (const [i, page] of scenario.pages.entries()) {
      for (const f of listeners.committed) f({ frameId: 0, tabId, transitionType: i === 0 ? 'typed' : 'link', transitionQualifiers: [] });
      const res = await send(report(page), pageSender(tabId, page.url)); cards.push(...(res?.cards || []));
      last = await panel({ type: 'TL_ORACLE_STATE', tabId }); levels.push(Math.max(0, ...last.findings.map(f => f.level)));
    }
    return { levels, level: levels.at(-1), findings: last.findings, cards, tabId };
  }
  return { ctx, run, panel, send, report, pageSender, storage };
}
