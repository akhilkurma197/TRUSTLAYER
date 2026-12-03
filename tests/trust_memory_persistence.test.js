import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { TrustMemoryStore, globalTrustMemoryStore } from '../core/memory/trust_memory_store.js';
import { createApp } from '../backend/server.js';

const tempDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'tl-memory-'));
const observation = (domain, extra = {}) => ({ registrableDomain: domain, hostname: `www.${domain}`, caseId: 'TL-TEST', normalizedSnapshot: { pagePurpose: 'LOGIN', formDestinations: [`${domain}`] }, ...extra });

test('observations survive a process restart (new store instance on the same directory)', () => {
  const dir = tempDir();
  try {
    const first = new TrustMemoryStore({ storageDir: dir });
    first.saveObservation('local:default', observation('example.com'));
    first.saveObservation('local:default', observation('example.com', { normalizedSnapshot: { pagePurpose: 'PAYMENT' } }));
    const restarted = new TrustMemoryStore({ storageDir: dir });
    const versions = restarted.getAllVersions('local:default', 'example.com');
    assert.equal(versions.length, 2);
    assert.equal(versions[1].version, 2);
    assert.equal(restarted.getBaseline('local:default', 'example.com').version, 2);
    assert.equal(restarted.getMemoryStatus('local:default').persistence.durable, true);
    // Files are named by a hash of the scope, never by the scope or domain string.
    for (const name of fs.readdirSync(dir)) assert.match(name, /^scope-[a-f0-9]{32}\.json$/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('owner scopes are isolated on disk and in memory', () => {
  const dir = tempDir();
  try {
    const store = new TrustMemoryStore({ storageDir: dir });
    store.saveObservation('owner:a', observation('shared.example'));
    const reloaded = new TrustMemoryStore({ storageDir: dir });
    assert.equal(reloaded.getAllVersions('owner:b', 'shared.example').length, 0);
    assert.equal(reloaded.getAllVersions('owner:a', 'shared.example').length, 1);
    assert.equal(fs.readdirSync(dir).length, 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('deletion and clearing are durable', () => {
  const dir = tempDir();
  try {
    const store = new TrustMemoryStore({ storageDir: dir });
    store.saveObservation('local:default', observation('one.example'));
    store.saveObservation('local:default', observation('two.example'));
    assert.equal(store.deleteDomainMemory('local:default', 'one.example'), true);
    assert.equal(new TrustMemoryStore({ storageDir: dir }).getAllVersions('local:default', 'one.example').length, 0);
    assert.equal(new TrustMemoryStore({ storageDir: dir }).getAllVersions('local:default', 'two.example').length, 1);
    store.clearScopeMemory('local:default');
    assert.equal(fs.readdirSync(dir).filter(f => f.endsWith('.json')).length, 0, 'clearing removes the durable file');
    assert.equal(new TrustMemoryStore({ storageDir: dir }).getMemoryStatus('local:default').totalRecordVersions, 0);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('expired records are dropped on load; pinned records are kept', () => {
  const dir = tempDir();
  try {
    const store = new TrustMemoryStore({ storageDir: dir });
    store.saveObservation('local:default', observation('old.example', { retention: { ttlMs: 1 } }));
    store.saveObservation('local:default', observation('pinned.example', { retention: { ttlMs: 1, isPinned: true } }));
    const later = Date.now() + 10;
    while (Date.now() < later) { /* wait past the 1 ms TTL */ }
    const reloaded = new TrustMemoryStore({ storageDir: dir });
    assert.equal(reloaded.getAllVersions('local:default', 'old.example', { includeExpired: true }).length, 0);
    assert.equal(reloaded.getAllVersions('local:default', 'pinned.example').length, 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('an unreadable memory file is quarantined, not silently discarded', () => {
  const dir = tempDir();
  try {
    const store = new TrustMemoryStore({ storageDir: dir });
    store.saveObservation('local:default', observation('x.example'));
    const file = path.join(dir, fs.readdirSync(dir)[0]);
    fs.writeFileSync(file, '{not json');
    const reloaded = new TrustMemoryStore({ storageDir: dir });
    assert.equal(reloaded.getAllVersions('local:default', 'x.example').length, 0);
    assert.ok(fs.readdirSync(dir).some(name => name.includes('.unreadable-')), 'the damaged file is preserved for inspection');
    assert.equal(reloaded.getMemoryStatus('local:default').persistence.quarantinedFiles, 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('memory API binds the owner scope to the authenticated operator and validates domains', async () => {
  const apiToken = randomBytes(32).toString('base64url');
  const server = createApp({ apiToken, cases: new Map(), investigateCase: async () => {} }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const auth = { Authorization: `Bearer ${apiToken}` };
  try {
    globalTrustMemoryStore.saveObservation('victim:scope', observation('private.example'));
    globalTrustMemoryStore.saveObservation('local:default', observation('mine.example'));
    assert.equal((await fetch(`${base}/api/memory/sites/private.example`, { headers: { ...auth, 'x-owner-scope': 'victim:scope' } })).status, 403);
    assert.equal((await fetch(`${base}/api/memory/sites/private.example?ownerScope=victim:scope`, { headers: auth })).status, 403);
    assert.equal((await fetch(`${base}/api/memory/clear`, { method: 'DELETE', headers: { ...auth, 'x-owner-scope': 'victim:scope' } })).status, 403);
    const own = await (await fetch(`${base}/api/memory/sites/mine.example`, { headers: auth })).json();
    assert.equal(own.versionsCount, 1);
    const other = await (await fetch(`${base}/api/memory/sites/private.example`, { headers: auth })).json();
    assert.equal(other.versionsCount, 0, 'another scope’s history is never visible');
    assert.equal((await fetch(`${base}/api/memory/sites/..%2F..%2Fetc`, { headers: auth })).status, 400);
    assert.equal((await fetch(`${base}/api/memory/sites/mine.example`, { method: 'DELETE', headers: auth })).status, 200);
    assert.equal(globalTrustMemoryStore.getAllVersions('local:default', 'mine.example').length, 0);
    assert.equal(globalTrustMemoryStore.getAllVersions('victim:scope', 'private.example').length, 1);
    assert.equal((await fetch(`${base}/api/memory/status`)).status, 401);
  } finally {
    globalTrustMemoryStore.clearScopeMemory('victim:scope');
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
});
