/**
 * Trust Layer — Scoped Website Trust Memory Store
 * Manages versioned, immutable historical observations with strict profile ownership,
 * privacy retention policies, and cross-scope isolation.
 */

import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { createMemoryRecord } from './memory_contracts.js';

export const MEMORY_FILE_SCHEMA_VERSION = 1;

export const DEFAULT_MAX_VERSIONS_PER_DOMAIN = 10;
export const DEFAULT_RETENTION_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days

export class TrustMemoryStore {
  /**
   * @param {object} options
   * @param {string} [options.storageDir] Optional directory path for disk persistence.
   * @param {number} [options.maxVersionsPerDomain] Max versions kept per domain.
   * @param {number} [options.retentionTtlMs] Expiration TTL in milliseconds.
   */
  constructor({
    storageDir = null,
    maxVersionsPerDomain = DEFAULT_MAX_VERSIONS_PER_DOMAIN,
    retentionTtlMs = DEFAULT_RETENTION_TTL_MS
  } = {}) {
    this.storageDir = storageDir;
    this.maxVersionsPerDomain = maxVersionsPerDomain;
    this.retentionTtlMs = retentionTtlMs;

    // In-memory registry: ownerScope -> Map(registrableDomain -> Array<MemoryRecord>)
    this._scopes = new Map();

    // Scope settings: ownerScope -> { enabled: boolean }
    this._scopeSettings = new Map();

    this._loadedScopes = new Set();
    this.persistenceStatus = { enabled: false, directory: null, lastError: null, quarantinedFiles: 0 };
    if (storageDir) this.enablePersistence(storageDir);
  }

  /**
   * Enable durable local persistence. One JSON file per owner scope, written
   * atomically (temp file + rename) with owner-only permissions. Scope names
   * are hashed into file names so they never become path components.
   */
  enablePersistence(storageDir) {
    try {
      const dir = path.resolve(storageDir);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      this.storageDir = dir;
      this.persistenceStatus = { enabled: true, directory: dir, lastError: null, quarantinedFiles: 0 };
      // Scopes already touched in memory are re-read on next access.
      this._loadedScopes.clear();
      this._scopes.clear();
      this._scopeSettings.clear();
      return true;
    } catch (error) {
      this.storageDir = null;
      this.persistenceStatus = { enabled: false, directory: null, lastError: String(error?.code || error?.message || error), quarantinedFiles: 0 };
      return false;
    }
  }

  _scopeFile(scope) {
    return path.join(this.storageDir, `scope-${createHash('sha256').update(scope).digest('hex').slice(0, 32)}.json`);
  }

  _loadScope(scope) {
    if (!this.storageDir || this._loadedScopes.has(scope)) return;
    this._loadedScopes.add(scope);
    const file = this._scopeFile(scope);
    if (!fs.existsSync(file)) return;
    try {
      const data = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (data?.schemaVersion !== MEMORY_FILE_SCHEMA_VERSION || data.ownerScope !== scope || typeof data.domains !== 'object') {
        throw new Error('Unsupported or mismatched memory file.');
      }
      const now = Date.now();
      const map = new Map();
      for (const [domain, versions] of Object.entries(data.domains)) {
        if (!Array.isArray(versions)) continue;
        // Retention is enforced on load: expired, unpinned records are dropped.
        const kept = versions.filter(v => v && v.ownerScope === scope && v.registrableDomain === domain &&
          (v.retention?.isPinned || !(v.retention?.expiresAt && v.retention.expiresAt <= now)));
        if (kept.length) map.set(domain, kept);
      }
      this._scopes.set(scope, map);
      if (data.settings && typeof data.settings === 'object') this._scopeSettings.set(scope, { enabled: data.settings.enabled !== false });
    } catch (error) {
      // Never silently discard history: move the unreadable file aside for inspection.
      try { fs.renameSync(file, `${file}.unreadable-${Date.now()}`); } catch {}
      this.persistenceStatus.lastError = String(error?.message || error).slice(0, 200);
      this.persistenceStatus.quarantinedFiles++;
    }
  }

  _persistScope(scope) {
    if (!this.storageDir) return;
    const file = this._scopeFile(scope);
    const map = this._scopes.get(scope) || new Map();
    const settings = this._scopeSettings.get(scope) || {};
    const payload = JSON.stringify({ schemaVersion: MEMORY_FILE_SCHEMA_VERSION, ownerScope: scope, savedAt: Date.now(),
      settings: { enabled: settings.enabled !== false }, domains: Object.fromEntries(map) });
    const temp = `${file}.${randomBytes(6).toString('hex')}.tmp`;
    try {
      fs.writeFileSync(temp, payload, { mode: 0o600, flag: 'wx' });
      fs.renameSync(temp, file);
      this.persistenceStatus.lastError = null;
    } catch (error) {
      try { fs.rmSync(temp, { force: true }); } catch {}
      this.persistenceStatus.lastError = String(error?.code || error?.message || error).slice(0, 200);
    }
  }

  /**
   * Normalizes scope identifier to guarantee consistent lookup and isolation.
   */
  _normalizeScope(ownerScope) {
    if (!ownerScope || typeof ownerScope !== 'string') return 'local:default';
    return ownerScope.toLowerCase().trim();
  }

  /**
   * Retrieves scope store map.
   */
  _getScopeMap(ownerScope) {
    const scope = this._normalizeScope(ownerScope);
    this._loadScope(scope);
    if (!this._scopes.has(scope)) {
      this._scopes.set(scope, new Map());
    }
    return this._scopes.get(scope);
  }

  /**
   * Checks if memory retention is enabled for a given scope.
   */
  isMemoryEnabled(ownerScope) {
    const scope = this._normalizeScope(ownerScope);
    this._loadScope(scope);
    const settings = this._scopeSettings.get(scope);
    return settings ? settings.enabled !== false : true;
  }

  /**
   * Enables or disables memory recording for a given scope.
   */
  setEnabled(ownerScope, enabled) {
    const scope = this._normalizeScope(ownerScope);
    const settings = this._scopeSettings.get(scope) || {};
    this._loadScope(scope);
    settings.enabled = Boolean(enabled);
    this._scopeSettings.set(scope, settings);
    this._persistScope(scope);
  }

  /**
   * Retrieves the baseline historical record for a website.
   * By default, returns the most recent active non-expired version.
   */
  getBaseline(ownerScope, registrableDomain, { version = null, includeExpired = false } = {}) {
    if (!registrableDomain) return null;
    const cleanDomain = String(registrableDomain).toLowerCase().trim();
    const scopeMap = this._getScopeMap(ownerScope);
    const versions = scopeMap.get(cleanDomain);

    if (!Array.isArray(versions) || versions.length === 0) {
      return null;
    }

    const now = Date.now();

    // If specific version is requested
    if (version !== null) {
      const targetVer = parseInt(version, 10);
      const match = versions.find(v => v.version === targetVer);
      if (!match) return null;
      if (!includeExpired && match.retention?.expiresAt && match.retention.expiresAt <= now && !match.retention.isPinned) {
        return null;
      }
      return match;
    }

    // Default: find latest valid version
    for (let i = versions.length - 1; i >= 0; i--) {
      const candidate = versions[i];
      const isExpired = candidate.retention?.expiresAt && candidate.retention.expiresAt <= now && !candidate.retention.isPinned;
      if (!isExpired || includeExpired) {
        return candidate;
      }
    }

    return null;
  }

  /**
   * Retrieves all historical versions for a given domain within an authorized scope.
   */
  getAllVersions(ownerScope, registrableDomain, { includeExpired = false } = {}) {
    if (!registrableDomain) return [];
    const cleanDomain = String(registrableDomain).toLowerCase().trim();
    const scopeMap = this._getScopeMap(ownerScope);
    const versions = scopeMap.get(cleanDomain) || [];

    const now = Date.now();
    return versions.filter(v => {
      if (includeExpired) return true;
      if (v.retention?.isPinned) return true;
      return !(v.retention?.expiresAt && v.retention.expiresAt <= now);
    });
  }

  /**
   * Saves a new observation version for a domain.
   * Increments version number, preserves previous records, enforces capacity and retention.
   */
  saveObservation(ownerScope, recordData) {
    if (!this.isMemoryEnabled(ownerScope)) {
      return null;
    }

    const scope = this._normalizeScope(ownerScope);
    const regDomain = String(recordData.registrableDomain || '').toLowerCase().trim();
    if (!regDomain) {
      throw new TypeError('Cannot save memory record without registrableDomain.');
    }

    const scopeMap = this._getScopeMap(scope);
    let versions = scopeMap.get(regDomain);
    if (!Array.isArray(versions)) {
      versions = [];
      scopeMap.set(regDomain, versions);
    }

    // Determine new version number
    const lastVersion = versions.length > 0 ? versions[versions.length - 1].version : 0;
    const newVersion = lastVersion + 1;

    // Build canonical record
    const record = createMemoryRecord({
      ...recordData,
      ownerScope: scope,
      registrableDomain: regDomain,
      version: newVersion,
      observedAt: recordData.observedAt || Date.now(),
      retention: {
        expiresAt: recordData.retention?.expiresAt || (Date.now() + (recordData.retention?.ttlMs || this.retentionTtlMs)),
        ttlMs: recordData.retention?.ttlMs || this.retentionTtlMs,
        isPinned: Boolean(recordData.retention?.isPinned)
      }
    });

    // Append to auditable sequence
    versions.push(record);

    // Prune oldest unpinned versions if capacity exceeded
    if (versions.length > this.maxVersionsPerDomain) {
      const unpinnedIdx = versions.findIndex(v => !v.retention?.isPinned);
      if (unpinnedIdx >= 0) {
        versions.splice(unpinnedIdx, 1);
      }
    }

    this._persistScope(scope);
    return record;
  }

  /**
   * Deletes all historical observations for a specific domain within an authorized scope.
   */
  deleteDomainMemory(ownerScope, registrableDomain) {
    if (!registrableDomain) return false;
    const scope = this._normalizeScope(ownerScope);
    const cleanDomain = String(registrableDomain).toLowerCase().trim();
    const scopeMap = this._getScopeMap(scope);

    const existed = scopeMap.has(cleanDomain);
    scopeMap.delete(cleanDomain);
    if (existed) this._persistScope(scope);
    return existed;
  }

  /**
   * Clears all historical observations for an entire scope (e.g. user clear history).
   */
  clearScopeMemory(ownerScope) {
    const scope = this._normalizeScope(ownerScope);
    this._loadScope(scope);
    const existed = this._scopes.has(scope);
    if (existed) this._scopes.get(scope).clear();
    // Clearing removes the durable file rather than leaving an empty copy behind.
    if (this.storageDir) {
      try { fs.rmSync(this._scopeFile(scope), { force: true }); } catch (error) { this.persistenceStatus.lastError = String(error?.code || error); }
      this._scopeSettings.has(scope) && this._persistScope(scope);
    }
    return existed;
  }

  /**
   * Retrieves memory statistics for a given scope.
   */
  getMemoryStatus(ownerScope) {
    const scope = this._normalizeScope(ownerScope);
    const scopeMap = this._getScopeMap(scope);
    const enabled = this.isMemoryEnabled(scope);

    let totalRecords = 0;
    for (const versions of scopeMap.values()) {
      totalRecords += versions.length;
    }

    return {
      ownerScope: scope,
      enabled,
      trackedDomainsCount: scopeMap.size,
      totalRecordVersions: totalRecords,
      retentionPolicyDays: Math.round(this.retentionTtlMs / (24 * 60 * 60 * 1000)),
      persistence: { durable: Boolean(this.storageDir), lastError: this.persistenceStatus.lastError, quarantinedFiles: this.persistenceStatus.quarantinedFiles }
    };
  }
}

// Global singleton instance for runtime shared orchestrator access
export const globalTrustMemoryStore = new TrustMemoryStore();
