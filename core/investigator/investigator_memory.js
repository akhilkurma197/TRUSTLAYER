/**
 * Trust Layer 2.0 — Persistent investigator intelligence (local-first, ₹0).
 *
 * Memory categories: website memory, behavioural memory, relationship memory,
 * campaign/kit memory (fingerprints), and historical evidence references. Every
 * record carries a timestamp, provenance, epistemic label and source case id.
 * Recalled records are always presented as HISTORICAL — never as current facts.
 *
 * Stored: structure-only metadata (titles, field types, destination origins,
 * fingerprints, visual hashes, hypothesis outcomes). Never stored: field values,
 * canary markers, cookies, request/response bodies, raw screenshots.
 *
 * Version 2 (Digital Immune Intelligence) adds, in the SAME store: a versioned corpus of
 * behavioural DNA and atoms, anomaly history, candidate patterns, experiment-outcome
 * statistics, hypothesis outcomes, perception/recovery failures and relationship
 * freshness. Only deterministically verified outcomes are recorded as outcomes; model
 * text is never stored as a validated conclusion. Version 1 files are migrated in place.
 */
import fs from 'node:fs';
import path from 'node:path';

export const INVESTIGATOR_MEMORY_VERSION = 2;
const LIMITS = { fingerprints: 500, brandReferences: 200, sites: 400, relationships: 3000, investigationsPerSite: 10, dna: 1000, anomalies: 1500, families: 200, hypothesisOutcomes: 3000 };
const emptyV2 = () => ({ dna: [], anomalies: [], families: [], experimentStats: {}, hypothesisOutcomes: [], failures: {}, conversations: [], investigations: [] });

export class InvestigatorMemory {
  constructor({ directory = process.env.TRUSTLAYER_INVESTIGATOR_MEMORY_DIR || path.resolve('data', 'investigator_memory'), persist = true, ownerScope = 'local:default' } = {}) {
    this.directory = directory;
    this.persist = persist;
    this.ownerScope = ownerScope;
    this.file = path.join(directory, `${ownerScope.replace(/[^A-Za-z0-9_-]/g, '_')}.json`);
    this.data = { version: INVESTIGATOR_MEMORY_VERSION, ownerScope, fingerprints: [], brandReferences: [], sites: {}, relationships: [], ...emptyV2() };
    this._load();
  }

  _load() {
    if (!this.persist) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if ([1, INVESTIGATOR_MEMORY_VERSION].includes(raw?.version) && raw.ownerScope === this.ownerScope) {
        this.data = { ...this.data, ...emptyV2(), ...raw, version: INVESTIGATOR_MEMORY_VERSION };
        if (raw.version === 1) this.migratedFrom = 1;
      }
    } catch (error) {
      if (error?.code !== 'ENOENT') { try { fs.renameSync(this.file, `${this.file}.unreadable-${Date.now()}`); } catch {} }
    }
  }

  save() {
    if (!this.persist) return;
    fs.mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    const temp = `${this.file}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(temp, JSON.stringify(this.data), { mode: 0o600, flag: 'wx' });
    fs.renameSync(temp, this.file);
  }

  fingerprintsExcept(caseId) { return this.data.fingerprints.filter(f => f.caseId !== caseId); }
  brandReferences() { return this.data.brandReferences; }
  siteHistory(site) { return this.data.sites[site] || null; }

  rememberFingerprint({ caseId, site, url, title, fingerprint }) {
    this.data.fingerprints = this.data.fingerprints.filter(f => !(f.caseId === caseId && f.url === url));
    this.data.fingerprints.push({ caseId, site, url, title: String(title || '').slice(0, 120), fingerprint, recordedAt: Date.now(), epistemic: 'DIRECTLY_OBSERVED', provenance: 'AI_INVESTIGATOR_OBSERVATION' });
    if (this.data.fingerprints.length > LIMITS.fingerprints) this.data.fingerprints.splice(0, this.data.fingerprints.length - LIMITS.fingerprints);
  }

  /** Brand references are only recorded from pages observed on that brand's OFFICIAL domains. */
  rememberBrandReference({ brandId, brandName, site, url, caseId, visualHash, title }) {
    if (!visualHash || visualHash.uniform) return false;
    this.data.brandReferences = this.data.brandReferences.filter(r => !(r.brandId === brandId && r.url === url));
    this.data.brandReferences.push({ brandId, brandName, site, url, caseId, title: String(title || '').slice(0, 120), visualHash, recordedAt: Date.now(),
      provenance: 'OBSERVED_ON_OFFICIAL_BRAND_DOMAIN', epistemic: 'DIRECTLY_OBSERVED' });
    if (this.data.brandReferences.length > LIMITS.brandReferences) this.data.brandReferences.shift();
    return true;
  }

  rememberInvestigation(site, summary) {
    const entry = this.data.sites[site] || { site, firstSeenAt: Date.now(), investigations: [] };
    entry.lastSeenAt = Date.now();
    entry.investigations.push({ ...summary, recordedAt: Date.now(), epistemic: 'HISTORICAL_OBSERVATION' });
    if (entry.investigations.length > LIMITS.investigationsPerSite) entry.investigations.shift();
    this.data.sites[site] = entry;
    const sites = Object.keys(this.data.sites);
    if (sites.length > LIMITS.sites) {
      const oldest = sites.sort((a, b) => (this.data.sites[a].lastSeenAt || 0) - (this.data.sites[b].lastSeenAt || 0))[0];
      delete this.data.sites[oldest];
    }
  }

  rememberRelationships(edges) {
    const key = e => `${e.from}|${e.to}|${e.type}`;
    const existing = new Map(this.data.relationships.map(e => [key(e), e]));
    for (const e of edges) {
      const prior = existing.get(key(e));
      if (prior) { prior.lastSeenAt = Date.now(); prior.caseIds = [...new Set([...(prior.caseIds || []), ...(e.caseIds || [])])].slice(-20); }
      else existing.set(key(e), { ...e, firstSeenAt: Date.now(), lastSeenAt: Date.now() });
    }
    this.data.relationships = [...existing.values()].slice(-LIMITS.relationships);
  }

  relationshipsTouching(nodes) {
    const set = new Set(nodes);
    return this.data.relationships.filter(e => set.has(e.from) || set.has(e.to)).slice(0, 300);
  }

  status() {
    return { ownerScope: this.ownerScope, persistent: this.persist, version: INVESTIGATOR_MEMORY_VERSION, fingerprints: this.data.fingerprints.length, brandReferences: this.data.brandReferences.length,
      sites: Object.keys(this.data.sites).length, relationships: this.data.relationships.length, dnaRecords: this.data.dna.length, anomalies: this.data.anomalies.length,
      patterns: this.data.families.length, candidateThreatFamilies: this.data.families.filter(f => f.status === 'CANDIDATE_THREAT_FAMILY').length,
      experimentContexts: Object.keys(this.data.experimentStats).length, hypothesisOutcomes: this.data.hypothesisOutcomes.length };
  }

  // ── Conversations and investigation index (same store) ───────────────────
  saveConversation(conv) {
    const trimmed = { ...conv, messages: conv.messages.slice(-200).map(x => ({ ...x, content: String(x.content || '').slice(0, 12000) })) };
    this.data.conversations = [trimmed, ...this.data.conversations.filter(c => c.id !== conv.id)].slice(0, 100);
    this.save();
  }
  getConversation(id) { return this.data.conversations.find(c => c.id === id) || null; }
  listConversations({ caseId } = {}) {
    return this.data.conversations.filter(c => !caseId || c.caseId === caseId).map(c => ({ id: c.id, caseId: c.caseId, investigationId: c.investigationId, site: c.site, title: c.title, createdAt: c.createdAt, messages: c.messages.length }));
  }
  recordInvestigationSummary(summary) {
    this.data.investigations = [summary, ...this.data.investigations.filter(x => x.investigationId !== summary.investigationId)].slice(0, 300);
  }
  listInvestigations() { return this.data.investigations; }

  // ── Digital Immune Intelligence (v2) ─────────────────────────────────────
  corpus() { return this.data.dna; }
  anomalies() { return this.data.anomalies; }
  families() { return this.data.families; }

  /** Versioned per site: each investigation of a site adds a new version; earlier versions stay historical. */
  recordDNA({ investigationId, caseId, site, atoms, dna, hypothesisOutcomes, snapshot = null }) {
    const version = this.data.dna.filter(d => d.site === site).reduce((m, d) => Math.max(m, d.version || 0), 0) + 1;
    this.data.dna = this.data.dna.filter(d => d.investigationId !== investigationId); // a continued run updates its own version
    // `snapshot` is the structural summary used for versioned comparison; earlier versions are never rewritten.
    this.data.dna.push({ investigationId, caseId, site, version, atoms: [...new Set(atoms)].sort(), dna, hypothesisOutcomes, snapshot, recordedAt: Date.now(), epistemic: 'HISTORICAL_OBSERVATION' });
    if (this.data.dna.length > LIMITS.dna) this.data.dna.splice(0, this.data.dna.length - LIMITS.dna);
    return version;
  }
  latestDNA(site, excludeInvestigationId = null) { return this.data.dna.filter(d => d.site === site && d.investigationId !== excludeInvestigationId).at(-1) || null; }

  recordAnomalies(list) {
    const ids = new Set(list.map(a => a.investigationId));
    this.data.anomalies = this.data.anomalies.filter(a => !ids.has(a.investigationId));
    this.data.anomalies.push(...list.map(a => ({ ...a, at: a.at || Date.now() })));
    if (this.data.anomalies.length > LIMITS.anomalies) this.data.anomalies.splice(0, this.data.anomalies.length - LIMITS.anomalies);
  }
  setFamilies(families) { this.data.families = families.slice(-LIMITS.families); }

  /** Outcome statistics for learned planning priors. informative = changed a hypothesis or revealed a new state. */
  recordExperimentOutcome(type, context, { verified, informative, failureCode = null }) {
    const key = `${type}|${context}`;
    const s = this.data.experimentStats[key] || { type, context, tries: 0, verified: 0, informative: 0, failures: {} };
    s.tries++; if (verified) s.verified++; if (informative) s.informative++;
    if (failureCode) s.failures[failureCode] = (s.failures[failureCode] || 0) + 1;
    s.lastAt = Date.now();
    this.data.experimentStats[key] = s;
    if (failureCode) this.data.failures[failureCode] = (this.data.failures[failureCode] || 0) + 1;
  }

  /**
   * Beta(1,1) posterior mean of "this experiment type was informative in this context",
   * relative to the uninformed 0.5, clamped to [0.6, 1.4]. With no history the prior is neutral.
   */
  prior(type, context) {
    const s = this.data.experimentStats[`${type}|${context}`];
    if (!s || s.tries < 2) return { multiplier: 1, basis: 'No history for this experiment in this context.' };
    // Relative to the other experiment types in the same context, so the prior ranks rather than inflates.
    const peers = Object.values(this.data.experimentStats).filter(x => x.context === context && x.tries >= 2);
    const mean = (s.informative + 1) / (s.tries + 2);
    const baseline = peers.reduce((sum, x) => sum + (x.informative + 1) / (x.tries + 2), 0) / Math.max(1, peers.length);
    const failRate = (s.tries - s.verified) / s.tries;
    const multiplier = Math.max(0.6, Math.min(1.4, (mean / baseline) * (failRate > 0.5 ? 0.75 : 1)));
    return { multiplier: Number(multiplier.toFixed(2)), basis: `Informative in ${s.informative}/${s.tries} earlier runs in this context; verified ${s.verified}/${s.tries}.` };
  }

  /** Only deterministically evaluated hypotheses are recorded; model-proposed ones count only if a verified experiment resolved them. */
  recordHypothesisOutcomes(list) {
    const keys = new Set(list.map(h => `${h.investigationId}|${h.key}`));
    this.data.hypothesisOutcomes = this.data.hypothesisOutcomes.filter(h => !keys.has(`${h.investigationId}|${h.key}`));
    this.data.hypothesisOutcomes.push(...list.map(h => ({ ...h, at: Date.now() })));
    if (this.data.hypothesisOutcomes.length > LIMITS.hypothesisOutcomes) this.data.hypothesisOutcomes.splice(0, this.data.hypothesisOutcomes.length - LIMITS.hypothesisOutcomes);
  }

  /** Relationships of this site that earlier investigations saw but this one did not re-observe. */
  refreshRelationships(site, observedKeys, investigationId) {
    const stale = [];
    for (const e of this.data.relationships) {
      if (e.from !== `site:${site}`) continue;
      const key = `${e.from}|${e.to}|${e.type}`;
      if (observedKeys.has(key)) { e.status = 'CURRENT'; e.lastConfirmedBy = investigationId; e.lastConfirmedAt = Date.now(); }
      else if (e.status !== 'NOT_REOBSERVED') { e.status = 'NOT_REOBSERVED'; e.notReobservedBy = investigationId; stale.push({ ...e }); }
    }
    return stale;
  }

  /** Historical intelligence relevant to a new investigation, retrieved before planning. */
  retrieve({ site, caseId }) {
    const history = this.siteHistory(site);
    const previous = this.data.dna.filter(d => d.site === site && d.caseId !== caseId);
    const disproved = this.data.hypothesisOutcomes.filter(h => h.site === site && h.status === 'CONTRADICTED').slice(-20);
    return { site, previousVersions: previous.length, latest: previous.at(-1) || null, siteHistory: history,
      disprovedHypotheses: disproved, families: this.data.families, corpusSize: this.data.dna.length,
      relationships: this.data.relationships.filter(e => e.from === `site:${site}` || e.to === `site:${site}`).slice(0, 100),
      note: 'Retrieved intelligence is historical. It guides planning; it is never reported as a current observation.' };
  }

  clear() { this.data = { version: INVESTIGATOR_MEMORY_VERSION, ownerScope: this.ownerScope, fingerprints: [], brandReferences: [], sites: {}, relationships: [], ...emptyV2() }; this.save(); }
}
