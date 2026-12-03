/**
 * Clipboard command classifier for the Clipboard Bomb Defuser. It answers one question about a piece of text that a page placed on the clipboard:
 * which KINDS of command does it look like? It returns category names only.
 *
 * Privacy and safety: the text is examined in memory by pattern matching and is not returned, stored, logged or sent. Nothing is executed, evaluated,
 * fetched or decoded (an encoded blob is recognised by its shape, never decoded). The caller must discard the text immediately after the call.
 * Ordinary developer snippets (npm, git, a plain curl) match nothing here; a piped installer does match, and the engine only acts on a match when the page
 * is also instructing the person to run what it copied.
 */
(() => {
  const MAX = 4000;
  const RULES = [
    ['powershell', /\b(?:powershell|pwsh)(?:\.exe)?\b/i],
    ['cmd', /\bcmd(?:\.exe)?\s+\/[ck]\b|\b(?:mshta|regsvr32|rundll32|certutil|bitsadmin|wmic)(?:\.exe)?\b/i],
    ['script', /\b(?:wscript|cscript)(?:\.exe)?\b|\bpython[23]?\s+-c\b|\bnode\s+-e\b|\b(?:bash|zsh|sh)\s+-c\b|\bperl\s+-e\b|\bosascript\b|\bpowershell\b.{0,40}-(?:file|f)\s/i],
    ['encoded', /-(?:e|ec|enc|encodedcommand)\s+[a-z0-9+/=]{24,}|\bfrombase64string\b|\bbase64\s+-d\b|\[convert\]::frombase64/i],
    ['download_execute', /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget|downloadstring|downloadfile|start-bitstransfer)\b[^\n]{0,240}(?:\|\s*(?:iex|invoke-expression|bash|sh|zsh|powershell)|;\s*(?:iex|start|invoke-expression)|&&\s*(?:start|\.\\|chmod))|\b(?:iex|invoke-expression)\b[^\n]{0,120}\b(?:downloadstring|iwr|irm|webclient|net\.webclient)\b|\bcertutil\b[^\n]{0,80}-urlcache/i],
    ['remote_access', /\b(?:anydesk|teamviewer|rustdesk|screenconnect|ultraviewer|supremo|connectwise)\b/i]
  ];
  const HIGH = new Set(['encoded', 'download_execute', 'remote_access', 'stealth']);
  const HIDDEN = /-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?\b|-(?:executionpolicy|ep)\s+bypass|-noni\b/i;

  /** @returns {{ categories: string[], high: boolean, lengthBucket: string }} */
  function classify(text) {
    const t = String(text ?? '').slice(0, MAX); const categories = [];
    if (t.length >= 6) for (const [name, re] of RULES) if (re.test(t)) categories.push(name);
    if (categories.includes('powershell') && HIDDEN.test(t)) categories.push('stealth');
    const high = categories.some(c => HIGH.has(c));
    return { categories, high, lengthBucket: t.length === 0 ? 'empty' : t.length < 120 ? 'short' : t.length < 600 ? 'medium' : 'long' };
  }
  /** Category names to evidence ids. */
  const evidenceIds = result => [...new Set(result.categories.map(c => ({ powershell: 'clipboard.command_powershell', cmd: 'clipboard.command_cmd', script: 'clipboard.command_script', encoded: 'clipboard.command_encoded', download_execute: 'clipboard.command_download_execute', remote_access: 'clipboard.command_remote_access', stealth: 'clipboard.command_stealth' })[c]).filter(Boolean))];

  globalThis.TrustLayerOracleCommand = Object.freeze({ classify, evidenceIds, MAX });
})();
