/**
 * Behavioural pattern discovery. A second detection layer beside the playbooks, with no scam categories in it.
 *
 * PREDEFINED (written by hand): the general observations ("atoms"), the four roles an observation can play, and the policy that says which
 * relationships between roles are worth mentioning:
 *     REQUEST    something of value is asked for (a secret, money, identity, running a command, installing software, remote access)
 *     PRESSURE   a reason to act without thinking (a time limit, a loss, a problem, a reward, secrecy)
 *     MISMATCH   something is not what it appears (deceptive address, a name the address does not belong to, a misleading link, no encryption)
 *     DIVERSION  it goes somewhere unexpected (what is entered or downloaded comes from or goes to another, unrecognised site)
 * DISCOVERED (at run time): which atoms actually occurred together and in what order, the relationship statements and the pattern fingerprint.
 * LEARNED (kept locally, see the pattern memory functions): which fingerprints recurred, on how many distinct sites, and what followed them.
 * Learning only ever describes. It never raises or lowers a severity, so repetition and poisoning cannot change a verdict.
 *
 * Pure: no DOM, no network, no storage, no chrome APIs, no model. Input is the journey's evidence ids; no page text and no address.
 */
(() => {
  const LEVEL = Object.freeze({ NONE: 0, HYPOTHESIS: 1, SUSPICIOUS: 2, HIGH: 3, IMMEDIATE: 4 });
  const A = (role, kind, label, extra = {}) => ({ role, kind, label, ...extra });
  const COMMANDS = ['powershell', 'cmd', 'script', 'encoded', 'download_execute', 'remote_access', 'stealth'];
  /** evidence id -> atom. `structural` means the page or the person actually did it, rather than only wording about it. */
  const ATOMS = {
    'form.password_field': A('REQUEST', 'secret', 'A password is asked for', { structural: true }),
    'form.otp_field': A('REQUEST', 'secret', 'A one-time code is asked for', { structural: true }),
    'otp.request_text': A('REQUEST', 'secret', 'The wording asks for a code'),
    'financial.credentials_request': A('REQUEST', 'secret', 'The wording asks for account credentials'),
    'form.payment_field': A('REQUEST', 'money', 'Payment details are asked for', { structural: true }),
    'act.pay': A('REQUEST', 'money', 'The wording asks for money'),
    'act.unrecoverable_payment': A('REQUEST', 'money', 'Payment by a hard-to-reverse method is asked for', { structural: true }),
    'form.identity_field': A('REQUEST', 'identity', 'Identity numbers or documents are asked for', { structural: true }),
    'identity.document_request': A('REQUEST', 'identity', 'The wording asks for identity documents'),
    'instruction.clickfix_sequence': A('REQUEST', 'execute', 'You are told to open a terminal, paste and run', { structural: true }),
    'offer.program_download': A('REQUEST', 'install', 'A program download is offered', { structural: true }),
    'act.install': A('REQUEST', 'install', 'You are told to install or run something'),
    'remote.install_instruction': A('REQUEST', 'remote', 'You are told to install remote-access software', { structural: true }),
    'remote.session_code': A('REQUEST', 'remote', 'A remote-access code is asked for', { structural: true }),
    'form.personal_field': A('WEAK_REQUEST', 'personal', 'Personal details are asked for', { structural: true }),
    'act.contact': A('WEAK_REQUEST', 'contact', 'You are told to call or message a number'),
    'act.time_limit': A('PRESSURE', 'time', 'A time limit is set'),
    'pressure.deadline': A('PRESSURE', 'time', 'A deadline is set'),
    'act.loss': A('PRESSURE', 'loss', 'A loss or penalty is threatened'),
    'pressure.consequence': A('PRESSURE', 'loss', 'A consequence is threatened'),
    'account.suspension_claim': A('PRESSURE', 'loss', 'Access is said to be restricted'),
    'act.problem': A('PRESSURE', 'problem', 'A problem is claimed'),
    'support.infection_warning': A('PRESSURE', 'problem', 'An infection or fault is claimed'),
    'support.browser_lock': A('PRESSURE', 'problem', 'The device is said to be locked'),
    'act.reward': A('PRESSURE', 'reward', 'Money or a reward is promised'),
    'refund.claim': A('PRESSURE', 'reward', 'A refund is claimed'),
    'job.unrealistic_income': A('PRESSURE', 'reward', 'Unusually easy income is promised'),
    'act.secrecy': A('PRESSURE', 'secrecy', 'You are told to keep it to yourself'),
    'url.deception': A('MISMATCH', 'address', 'The address shows signs of deception'),
    'brand.org_mismatch': A('MISMATCH', 'brand', 'The page uses a name its address does not belong to'),
    'link.mismatch': A('MISMATCH', 'link', 'A link’s text and destination disagree'),
    'address.insecure': A('MISMATCH', 'insecure', 'The page is not encrypted'),
    'form.insecure_destination': A('MISMATCH', 'insecure', 'What you enter is sent without encryption'),
    'address.raw_ip': A('MISMATCH', 'numeric', 'The address is a bare number, not a name'),
    'form.unknown_destination': A('DIVERSION', 'entry', 'What you enter goes to another, unrecognised site'),
    'offer.cross_site_program': A('DIVERSION', 'download', 'The program comes from another, unrecognised site'),
    'nav.moved_after_pressure': A('DIVERSION', 'moved', 'After the pressure you were taken to a different site'),
    'form.late_sensitive_field': A('SUPPORT', 'late', 'A sensitive field appeared after the page had loaded')
  };
  for (const c of COMMANDS) ATOMS[`clipboard.command_${c}`] = A('REQUEST', 'execute', 'A command was placed on your clipboard', { structural: true, copied: true });
  const CONTRADICTIONS = { 'act.safety_advice': 'The page gives safety advice', 'kyc.legit_informational': 'The page explains rather than demands', 'support.documentation': 'The page reads as documentation', 'job.no_fee_policy': 'The page says no fee is charged', 'context.official_domain': 'The address belongs to the organisation named' };
  const REQUEST_WORDS = { secret: 'a password or code', money: 'payment', identity: 'identity details', execute: 'running a command', install: 'installing software', remote: 'remote access' };
  const PRESSURE_WORDS = { time: 'a time limit', loss: 'a threatened loss', problem: 'a claimed problem', reward: 'a promised reward', secrecy: 'a demand for secrecy' };
  const NEXT = {
    secret: ['A request for a one-time code or payment details.', 'After a password, the next thing needed to use an account is usually a code or a payment.'],
    money: ['A request for a code to approve the payment.', 'Card payments commonly need a second step.'],
    identity: ['A request for payment or sign-in details.', 'Identity details are often gathered before money or access.'],
    execute: ['Being asked to paste and run what was copied.', 'The copied command does nothing until it is run.'],
    install: ['A request to open or run the downloaded file.', 'A downloaded program does nothing until it is opened.'],
    remote: ['A request to sign in to a bank or pay while someone watches.', 'Remote access is usually wanted for what you do next.']
  };
  const ACTION = { secret: 'Do not sign in here. Go to the organisation’s own app or an address you type yourself.', money: 'Do not pay here until you have confirmed the request through a route you already trust.', identity: 'Do not send identity details until you have confirmed who is asking.', execute: 'Do not paste or run anything. Close this page.', install: 'Do not download or run the file unless you went looking for it from a source you trust.', remote: 'Do not install or share remote access. End any call that asked you to.' };

  const fingerprintOf = keys => { const text = [...keys].sort().join('|'); let h = 2166136261; for (let i = 0; i < text.length; i++) { h ^= text.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; } return h.toString(16).padStart(8, '0'); };

  /** Observed atoms of a journey, in the order they first appeared. */
  function atomsOf(journey) {
    return Object.values(journey?.evidence || {}).filter(e => ATOMS[e.id]).map(e => ({ id: e.id, ...ATOMS[e.id], key: `${ATOMS[e.id].role}:${ATOMS[e.id].kind}`, hop: e.hop || 0, at: e.firstAt, lastAt: e.lastAt, type: e.type, sources: [...e.sources], strength: e.strength }))
      .sort((a, b) => a.hop - b.hop || a.at - b.at);
  }

  /** @returns {null | object} an assessment in the same shape as a playbook finding, or null when nothing relates to anything. */
  function assess(journey) {
    const atoms = atomsOf(journey); if (!atoms.length) return null;
    const has = id => Boolean(journey.evidence[id]);
    const contradictions = Object.keys(CONTRADICTIONS).filter(has).map(id => ({ id, label: CONTRADICTIONS[id] }));
    const official = has('context.official_domain'), advice = contradictions.some(c => c.id !== 'context.official_domain');
    const by = role => atoms.filter(a => a.role === role && !(official && role === 'MISMATCH' && a.kind !== 'insecure'));
    const requests = by('REQUEST'), weak = by('WEAK_REQUEST'), pressure = by('PRESSURE'), mismatch = by('MISMATCH'), diversion = by('DIVERSION');
    const kinds = list => new Set(list.map(a => a.kind));
    const R = kinds(requests), P = kinds(pressure), strongP = [...P].some(k => k !== 'time');
    const M = mismatch.length > 0, D = diversion.length > 0;
    const strongM = mismatch.some(a => a.kind !== 'address' || a.strength >= 0.6);       // a mild address caution alone is not a strong mismatch
    const grounded = requests.some(a => a.structural);                                      // something is really asked for, not only talked about
    let level = LEVEL.NONE; const why = [];
    if (R.size) {
      if (M || D || P.size) level = LEVEL.HYPOTHESIS;
      if (grounded) {
        if (strongP && (M || D)) { level = LEVEL.SUSPICIOUS; why.push('pressure and an unexpected address or destination accompany the request'); }
        else if (P.size && M) { level = LEVEL.SUSPICIOUS; why.push('a deadline and a mismatch accompany the request'); }
        else if (strongM && D) { level = LEVEL.SUSPICIOUS; why.push('the request is both mismatched and diverted elsewhere'); }
        else if (R.has('execute') && (strongP || M)) { level = LEVEL.SUSPICIOUS; why.push('running a command is asked for under pressure or from a mismatched page'); }
        if (level === LEVEL.SUSPICIOUS && strongP && ((M && D) || (R.size >= 2 && (strongM || D)))) { level = LEVEL.HIGH; why.push('several independent relationships agree'); }
      }
    } else if ((weak.length || P.size) && (M || D) && (P.size || weak.length)) level = LEVEL.HYPOTHESIS;
    if (level === LEVEL.NONE) return null;
    if (contradictions.length) level = Math.min(level, LEVEL.HYPOTHESIS);                  // a legitimate explanation keeps it a hypothesis
    const copied = requests.some(a => a.copied);
    if (copied && level >= LEVEL.SUSPICIOUS) level = LEVEL.IMMEDIATE;

    const used = [...requests, ...weak, ...pressure, ...mismatch, ...diversion, ...by('SUPPORT')].sort((a, b) => a.hop - b.hop || a.at - b.at);
    // A mild address caution varies from one throwaway name to the next, so it is not part of what makes two patterns the same.
    const sequence = []; for (const a of used) if (!sequence.includes(a.key) && !(a.id === 'url.deception' && a.strength < 0.6)) sequence.push(a.key);
    const relationships = [];
    for (const r of requests.slice(0, 3)) {
      const before = pressure.find(p => p.hop < r.hop), together = pressure.find(p => p.hop === r.hop);
      if (before) relationships.push(`${REQUEST_WORDS[r.kind]} is asked for after ${PRESSURE_WORDS[before.kind]} on an earlier page`);
      else if (together) relationships.push(`${REQUEST_WORDS[r.kind]} is asked for together with ${PRESSURE_WORDS[together.kind]}`);
    }
    if (requests.length && mismatch.length) relationships.push(`the request comes from a page where ${mismatch[0].label.charAt(0).toLowerCase()}${mismatch[0].label.slice(1)}`);
    for (const d of diversion.slice(0, 2)) relationships.push(d.label.charAt(0).toLowerCase() + d.label.slice(1));
    const unique = [...new Set(relationships)].slice(0, 5);
    const main = requests[requests.length - 1] || weak[weak.length - 1] || used[used.length - 1];
    const predictions = level >= LEVEL.SUSPICIOUS && NEXT[main.kind] ? [{ stage: `next_${main.kind}`, kind: 'PREDICTED', phrase: 'Possible next step', text: NEXT[main.kind][0], why: `A general expectation, not something observed. ${NEXT[main.kind][1]}` }] : [];
    const types = [...new Set(used.map(a => a.type))];
    const fingerprint = fingerprintOf(new Set(sequence));
    const unsure = level === LEVEL.HYPOTHESIS;
    return {
      playbookId: 'unfamiliar', playbookVersion: 1, category: 'DISCOVERED_PATTERN', title: unsure ? 'Unusual combination (unverified)' : 'Unfamiliar suspicious behavioural pattern', level, levelName: ['NONE', 'INFORMATIONAL', 'SUSPICIOUS', 'HIGH_CONFIDENCE', 'IMMEDIATE'][level], confidence: level / 4,
      fingerprint, sequence,
      observed: { stages: used.map(a => ({ id: a.id, label: a.label, evidence: [a.id] })).slice(0, 8), current: main.label, mentioned: [] },
      evidence: used.map(a => ({ id: a.id, label: a.label, type: a.type, sources: a.sources, strength: +a.strength.toFixed(2), firstAt: a.at, lastAt: a.lastAt, provenance: 'OBSERVED' })),
      inferences: [{ kind: unsure ? 'HYPOTHESIS' : 'INFERRED', text: unsure ? 'These observations are unusual together, but that is not enough to call it suspicious.' : `This matches no named scam, but ${why.join('; ')}.`, basis: unique.length ? `Relationships found: ${unique.join('; ')}.` : 'No relationship beyond occurring together.' }],
      relationships: unique,
      predictions, risk: 'What is asked for could be misused.', action: ACTION[main.kind] || 'Check through a route you already trust before continuing.',
      danger: copied ? ['A command was placed on your clipboard'] : [], contradictions,
      support: `${types.length} independent kind${types.length === 1 ? '' : 's'} of observation. This is a rule-based assessment, not a probability.`,
      model: { independentKinds: types.length }
    };
  }

  // ── Pattern memory: what has recurred. Abstract fingerprints, short site tags and times only. ──────────────────────────────────────
  const MEMORY_TTL_MS = 30 * 24 * 3600_000, MAX_PATTERNS = 150, MAX_TAGS = 8, NEW_PER_SITE_PER_DAY = 3, RECURRING_SITES = 3;
  const emptyMemory = () => ({ v: 1, patterns: {}, quota: {}, pages: 0, seen: {} });
  function prune(memory, now = Date.now()) {
    for (const [id, p] of Object.entries(memory.patterns)) if (now - p.last > MEMORY_TTL_MS) delete memory.patterns[id];
    const ids = Object.keys(memory.patterns); if (ids.length > MAX_PATTERNS) for (const id of ids.sort((a, b) => memory.patterns[a].last - memory.patterns[b].last).slice(0, ids.length - MAX_PATTERNS)) delete memory.patterns[id];
    const day = Math.floor(now / 86_400_000); for (const [tag, q] of Object.entries(memory.quota)) if (q.day !== day) delete memory.quota[tag];
    return memory;
  }
  /** Remembers a suspicious pattern. One site counts once however often it repeats, and may introduce only a few new patterns a day. */
  function remember(memory, finding, siteTag, now = Date.now()) {
    prune(memory, now); if (!finding || finding.level < LEVEL.SUSPICIOUS || !/^[0-9a-f]{8}$/.test(finding.fingerprint) || typeof siteTag !== 'string') return memory;
    let p = memory.patterns[finding.fingerprint];
    if (!p) {
      const day = Math.floor(now / 86_400_000); const q = memory.quota[siteTag] || { day, n: 0 }; if (q.n >= NEW_PER_SITE_PER_DAY) return memory; q.n++; memory.quota[siteTag] = q;
      p = memory.patterns[finding.fingerprint] = { sequence: finding.sequence.slice(0, 12), first: now, last: now, tags: [] };
    }
    p.last = now; if (!p.tags.includes(siteTag) && p.tags.length < MAX_TAGS) p.tags.push(siteTag);
    return prune(memory, now);
  }
  const statusOf = p => (p.tags.length >= RECURRING_SITES ? 'recurring' : 'provisional');
  /** What memory can say about a finding. It describes; it never changes the level. Only other sites' experience is quoted. */
  function recall(memory, finding, siteTag, now = Date.now()) {
    prune(memory, now); const mine = memory.patterns[finding.fingerprint];
    const elsewhere = mine ? mine.tags.filter(t => t !== siteTag).length : 0;
    const here = new Set(finding.sequence); let next = null, similar = null;
    for (const [id, p] of Object.entries(memory.patterns)) {
      if (id === finding.fingerprint || p.tags.filter(t => t !== siteTag).length < 2) continue;
      const there = new Set(p.sequence); const shared = [...here].filter(k => there.has(k)).length; const overlap = shared / new Set([...here, ...there]).size;
      if (shared === here.size && there.size > here.size) { const k = p.sequence.find(x => !here.has(x)); if (k && !next) next = k; }
      if (overlap >= 0.7 && (!similar || overlap > similar.overlap)) similar = { id, overlap: +overlap.toFixed(2), sites: p.tags.length };
    }
    return { known: Boolean(mine), status: mine ? statusOf(mine) : 'new', otherSites: elsewhere, firstSeen: mine?.first || null, similar, next };
  }
  const nextLabel = key => { const [role, kind] = String(key).split(':'); const a = Object.values(ATOMS).find(x => x.role === role && x.kind === kind); return a ? a.label : null; };
  /** Everyday frequency of each role-and-kind on this device, used only to say how unusual an observation is here. */
  function countPage(memory, keys) { memory.pages = Math.min(1e6, memory.pages + 1); for (const k of new Set(keys)) memory.seen[k] = Math.min(1e6, (memory.seen[k] || 0) + 1); return memory; }
  function rarity(memory, keys, minPages = 50) { if (memory.pages < minPages) return []; return [...new Set(keys)].filter(k => (memory.seen[k] || 0) / memory.pages < 0.02).map(k => ({ key: k, label: nextLabel(k), seen: memory.seen[k] || 0, pages: memory.pages })).slice(0, 3); }
  const summary = memory => { const all = Object.values(memory.patterns); return { patterns: all.length, recurring: all.filter(p => statusOf(p) === 'recurring').length, pages: memory.pages }; };

  globalThis.TrustLayerOracleDiscovery = Object.freeze({ LEVEL, ATOMS, MEMORY_TTL_MS, MAX_PATTERNS, atomsOf, assess, fingerprintOf, emptyMemory, prune, remember, recall, nextLabel, countPage, rarity, summary });
})();
