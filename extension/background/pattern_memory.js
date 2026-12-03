/**
 * Local pattern memory (service worker). Holds only what oracle_discovery.js describes: pattern fingerprints made of abstract observation kinds,
 * short salted site tags (to count distinct sites without keeping their names), times, and per-kind counts. No address, no page text, no values.
 * Entries expire after 30 days unseen, the store is bounded, and the person can erase all of it from the side panel.
 */
(() => {
  const D = globalThis.TrustLayerOracleDiscovery; if (!D || typeof chrome === 'undefined' || !chrome.storage?.local) return;
  let memory = null, salt = null, loading = null, timer = null;
  function load() {
    if (loading) return loading;
    loading = (async () => {
      const d = await chrome.storage.local.get({ tlPatterns: null, tlPatternSalt: null });
      salt = typeof d.tlPatternSalt === 'string' ? d.tlPatternSalt : crypto.randomUUID(); if (salt !== d.tlPatternSalt) await chrome.storage.local.set({ tlPatternSalt: salt });
      memory = d.tlPatterns?.v === 1 && d.tlPatterns.patterns ? D.prune(d.tlPatterns) : D.emptyMemory();
    })().catch(() => { memory = D.emptyMemory(); salt ||= 'unsaved'; });
    return loading;
  }
  const save = () => { clearTimeout(timer); timer = setTimeout(() => { chrome.storage.local.set({ tlPatterns: memory }).catch(() => {}); }, 500); };
  /** A short tag for a site: enough to tell two sites apart, too short and salted to be a record of where the person went. */
  async function siteTag(registrable) {
    await load(); const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${salt}|${registrable}`)));
    return [...bytes.slice(0, 3)].map(b => b.toString(16).padStart(2, '0')).join('');
  }
  globalThis.__trustLayerPatternMemory = {
    siteTag,
    async page(keys) { await load(); D.countPage(memory, keys); save(); },
    /** Recall first (what was already known), then remember this sighting. */
    async see(finding, tag) { await load(); const known = D.recall(memory, finding, tag); known.rare = D.rarity(memory, finding.sequence); D.remember(memory, finding, tag); save(); return known; },
    async recall(finding, tag) { await load(); const known = D.recall(memory, finding, tag); known.rare = D.rarity(memory, finding.sequence); return known; },
    async summary() { await load(); return D.summary(memory); },
    async clear() { await load(); memory = D.emptyMemory(); clearTimeout(timer); await chrome.storage.local.remove('tlPatterns'); }
  };
})();
