import assert from 'node:assert/strict';
import { test } from 'node:test';
import { attachStartupCleanupContext, createStartupCleanupRetry, dockerResourceRemovalDecision,
  fixtureImageDisposition, fixtureWorkerBuildFingerprint, fixtureWorkerImageTag, isDockerNotFoundError,
  isDockerResourceId, normalizeCapturedDockerResourceId, removeDockerResourceIfOwned } from '../core/investigators/docker_resource_ownership.js';
import { normalizeTestLocalFixturePolicy } from '../core/investigators/test_local_fixture.js';

const owner = '0123456789abcdef0123456789abcdef';
const idA = 'a'.repeat(64);
const idB = 'b'.repeat(64);

test('owned Docker resource cleanup removes only the inspected ID bearing this run marker', async () => {
  const removals = [];
  const result = await removeDockerResourceIfOwned({ lookup: 'generated-name', createdId: idA, expectedMarker: owner,
    inspect: async lookup => {
      assert.equal(lookup, idA, 'a captured ID is preferred over a reusable name');
      return { id: idA, marker: owner };
    },
    remove: async id => removals.push(id),
    verifyAbsent: async id => id === idA
  });
  assert.deepEqual(result, { status: 'REMOVED', id: idA });
  assert.deepEqual(removals, [idA]);
});

test('owned cleanup does not report success when the resource remains after removal', async () => {
  await assert.rejects(removeDockerResourceIfOwned({ lookup: 'name', createdId: idA, expectedMarker: owner,
    inspect: async () => ({ id: idA, marker: owner }), remove: async () => {}, verifyAbsent: async () => false }),
  /remains after removal/);
});

test('missing or incomplete captured IDs never trigger name lookup or removal', async t => {
  for (const [label, captured] of [
    ['missing CID file', null], ['empty CID file', ''], ['malformed CID file', 'not-an-id'],
    ['truncated CID file', idA.slice(0, 40)]
  ]) {
    await t.test(label, async () => {
      const calls = [];
      const normalized = normalizeCapturedDockerResourceId(captured);
      assert.equal(normalized, null);
      const result = await removeDockerResourceIfOwned({ lookup: 'generated-name', createdId: normalized,
        expectedMarker: owner, inspect: async target => { calls.push(['inspect', target]); return { id: idA, marker: owner }; },
        remove: async id => calls.push(['remove', id]) });
      assert.deepEqual(result, { status: 'LEFT_UNTOUCHED', reason: 'OWNERSHIP_UNCONFIRMED' });
      assert.deepEqual(calls, [], 'unverified resources must not be inspected or removed by name');
    });
  }
});

test('partial proxy startup with no captured proxy ID leaves a possible orphan untouched', async () => {
  const removals = [];
  let inspections = 0;
  const result = await removeDockerResourceIfOwned({ lookup: 'proxy-name', createdId: null, expectedMarker: owner,
    inspect: async () => { inspections++; return { id: idA, marker: owner }; }, remove: async id => removals.push(id) });
  assert.deepEqual(result, { status: 'LEFT_UNTOUCHED', reason: 'OWNERSHIP_UNCONFIRMED' });
  assert.equal(inspections, 0);
  assert.deepEqual(removals, []);
});

test('startup cleanup retry retains the captured ownership context and never removes a same-name collision', async () => {
  const removals = [];
  const job = { jobId: 'startup-retry', error: 'proxy readiness failed' };
  const tempDir = 'unused-nonexistent-test-path';
  const names = ['trustlayer-egress-startup-retry'];
  const context = { ownerMarker: owner, requireOwnership: true, containerIds: { [names[0]]: idA } };
  const markerById = new Map([[idA, 'other-run-marker']]);
  const retry = createStartupCleanupRetry(async (_job, retryNames, retryTempDir, retryOwnership) => {
    assert.equal(retryJob, job);
    assert.deepEqual(retryNames, names);
    assert.equal(retryTempDir, tempDir);
    const result = await removeDockerResourceIfOwned({ lookup: retryNames[0],
      createdId: retryOwnership.containerIds[retryNames[0]], expectedMarker: retryOwnership.ownerMarker,
      inspect: async id => ({ id, marker: markerById.get(id) }),
      remove: async id => removals.push(id), verifyAbsent: async id => id === idA
    });
    return { result, retryOwnership };
  }, { job, containerNames: names, tempDir, ownership: context });
  const retryJob = job;

  const first = await retry();
  assert.deepEqual(first.result, { status: 'LEFT_UNTOUCHED', reason: 'OWNERSHIP_UNCONFIRMED' });
  assert.equal(first.retryOwnership.requireOwnership, true);
  assert.equal(first.retryOwnership.ownerMarker, owner);
  assert.deepEqual(removals, [], 'a pre-existing same-name resource with another marker is never removed');

  markerById.set(idA, owner);
  context.ownerMarker = 'f'.repeat(32);
  context.containerIds[names[0]] = idB;
  const second = await retry();
  assert.deepEqual(second.result, { status: 'REMOVED', id: idA });
  assert.deepEqual(removals, [idA], 'the retry uses the immutable captured resource identity and marker');
});

test('missing ownership context in test cleanup fails closed without invoking removal', async () => {
  const removals = [];
  let inspections = 0;
  const result = await removeDockerResourceIfOwned({ lookup: 'colliding-name', expectedMarker: undefined,
    createdId: idA, inspect: async () => { inspections++; return { id: idA, marker: owner }; },
    remove: async id => removals.push(id) });
  assert.deepEqual(result, { status: 'LEFT_UNTOUCHED', reason: 'OWNERSHIP_UNCONFIRMED' });
  assert.equal(inspections, 0);
  assert.deepEqual(removals, []);
});

test('partial browser and proxy creation removes only resources with this run marker', async () => {
  const removals = [];
  const observed = new Map([
    [idA, { id: idA, marker: owner }],
    ['browser-name', { id: idB, marker: 'e'.repeat(32) }]
  ]);
  const proxy = await removeDockerResourceIfOwned({ lookup: 'proxy-name', createdId: idA, expectedMarker: owner,
    inspect: async key => observed.get(key), remove: async id => removals.push(id) });
  const browser = await removeDockerResourceIfOwned({ lookup: 'browser-name', createdId: null, expectedMarker: owner,
    inspect: async key => observed.get(key), remove: async id => removals.push(id) });
  assert.deepEqual(proxy, { status: 'REMOVED', id: idA });
  assert.deepEqual(browser, { status: 'LEFT_UNTOUCHED', reason: 'OWNERSHIP_UNCONFIRMED' });
  assert.deepEqual(removals, [idA]);
});

test('observed ID must exactly match the full captured ID before removal', async () => {
  const calls = [];
  const result = await removeDockerResourceIfOwned({ lookup: 'name', createdId: idA, expectedMarker: owner,
    inspect: async id => { calls.push(['inspect', id]); return { id: idB, marker: owner }; },
    remove: async id => calls.push(['remove', id]) });
  assert.deepEqual(result, { status: 'LEFT_UNTOUCHED', reason: 'RESOURCE_ID_MISMATCH' });
  assert.deepEqual(calls, [['inspect', idA]], 'cleanup inspects the captured ID and never removes a replacement');
});

test('startup cleanup retry with incomplete ownership keeps the requirement and leaves resource untouched', async () => {
  const calls = [];
  const job = { jobId: 'missing-id-retry' };
  const names = ['trustlayer-browser-missing-id-retry'];
  const retry = createStartupCleanupRetry(async (_job, retryNames, _temp, ownership) => {
    assert.equal(ownership.requireOwnership, true);
    const result = await removeDockerResourceIfOwned({ lookup: retryNames[0],
      createdId: ownership.containerIds[retryNames[0]], expectedMarker: ownership.ownerMarker,
      inspect: async id => { calls.push(['inspect', id]); return { id: idA, marker: owner }; },
      remove: async id => calls.push(['remove', id]) });
    return result;
  }, { job, containerNames: names, tempDir: null,
    ownership: { requireOwnership: true, ownerMarker: owner, containerIds: {} } });
  assert.deepEqual(await retry(), { status: 'LEFT_UNTOUCHED', reason: 'OWNERSHIP_UNCONFIRMED' });
  assert.deepEqual(calls, []);
});

test('startup cleanup failure retains the original startup error and cleanup context', () => {
  const startupError = Object.assign(new Error('proxy readiness failed'), { code: 'PROXY_NOT_READY' });
  const job = { error: 'Failed to start isolated egress proxy: proxy readiness failed' };
  const diagnostics = attachStartupCleanupContext(job, {
    status: 'FAILED', operations: [{ operation: 'remove_startup_container_1', code: 'OWNERSHIP_UNCONFIRMED' }]
  }, startupError);
  assert.equal(job.error, 'Failed to start isolated egress proxy: proxy readiness failed');
  assert.deepEqual(diagnostics.primaryStartupError, { message: startupError.message, code: 'PROXY_NOT_READY' });
  assert.deepEqual(diagnostics.operations, [{ operation: 'remove_startup_container_1', code: 'OWNERSHIP_UNCONFIRMED' }]);
});

test('name collision or ownership mismatch never removes an unowned resource', async () => {
  const removals = [];
  const collision = await removeDockerResourceIfOwned({ lookup: 'generated-name', expectedMarker: owner,
    inspect: async () => ({ id: idA, marker: 'f'.repeat(32) }), remove: async id => removals.push(id) });
  const idMismatch = dockerResourceRemovalDecision({ createdId: idA, observedId: idB,
    expectedMarker: owner, observedMarker: owner });
  assert.deepEqual(collision, { status: 'LEFT_UNTOUCHED', reason: 'OWNERSHIP_UNCONFIRMED' });
  assert.deepEqual(idMismatch, { remove: false, reason: 'RESOURCE_ID_MISMATCH' });
  assert.deepEqual(removals, []);
  assert.equal(isDockerResourceId(idA), true);
  assert.equal(isDockerResourceId(idA.slice(0, 12)), false, 'short Docker prefixes are not ownership identities');
});

test('failed creation with no resource is a no-op; inspection errors other than not-found fail closed', async () => {
  const removals = [];
  const absent = await removeDockerResourceIfOwned({ lookup: 'generated-name', createdId: idA, expectedMarker: owner,
    inspect: async () => { throw Object.assign(new Error('No such object: generated-name'), { stderr: 'No such object' }); },
    remove: async id => removals.push(id) });
  assert.deepEqual(absent, { status: 'ALREADY_ABSENT' });
  await assert.rejects(removeDockerResourceIfOwned({ lookup: 'generated-name', createdId: idA, expectedMarker: owner,
    inspect: async () => { throw new Error('Docker endpoint unavailable'); }, remove: async id => removals.push(id) }),
  /Docker endpoint unavailable/);
  assert.equal(isDockerNotFoundError({ message: 'Error: No such network: x' }), true);
  assert.deepEqual(removals, []);
});

test('fixture image fingerprint covers the pinned base and all named build inputs', () => {
  const inputs = [{ path: 'worker/app.js', content: 'worker source' }, { path: 'core/policy.js', content: 'policy source' }];
  const first = fixtureWorkerBuildFingerprint({ baseImageId: 'sha256:base', builderIdentity: '28.5.1|linux/amd64', inputs });
  const reordered = fixtureWorkerBuildFingerprint({ baseImageId: 'sha256:base', builderIdentity: '28.5.1|linux/amd64',
    inputs: [...inputs].reverse() });
  assert.equal(first, reordered, 'input enumeration order does not change the build identity');
  assert.notEqual(first, fixtureWorkerBuildFingerprint({ baseImageId: 'sha256:other', builderIdentity: '28.5.1|linux/amd64', inputs }));
  assert.notEqual(first, fixtureWorkerBuildFingerprint({ baseImageId: 'sha256:base', builderIdentity: '28.5.1|linux/amd64',
    inputs: [...inputs, { path: 'worker/Dockerfile.local-fixture-test', content: 'changed Dockerfile' }] }));
  assert.notEqual(first, fixtureWorkerBuildFingerprint({ baseImageId: 'sha256:base', builderIdentity: '29.0.0|linux/amd64', inputs }));
  assert.equal(fixtureWorkerImageTag(first, owner), `trustlayer-worker:phase4-fixture-${first}-${owner}`);
  assert.equal(fixtureWorkerImageTag(first, owner), fixtureWorkerImageTag(reordered, owner),
    'identical inputs and owner marker produce the same run-scoped tag');
  assert.notEqual(fixtureWorkerImageTag(first, owner), fixtureWorkerImageTag(first, 'f'.repeat(32)),
    'separate test runs cannot race to retag a shared image tag');
});

test('fixture image is reused only for an exact fingerprint and conflicting tags are never rebuilt', () => {
  const fingerprint = 'c'.repeat(64);
  assert.equal(fixtureImageDisposition(null, fingerprint), 'BUILD_MISSING_TAG');
  assert.equal(fixtureImageDisposition(fingerprint, fingerprint), 'REUSE_MATCHING_TAG');
  assert.equal(fixtureImageDisposition('d'.repeat(64), fingerprint), 'TAG_FINGERPRINT_MISMATCH');
  assert.equal(fixtureImageDisposition('not-a-digest', fingerprint), 'TAG_FINGERPRINT_MISMATCH');
  assert.equal(fixtureImageDisposition(null, 'invalid'), 'INVALID_FINGERPRINT');
});

test('fixture policy accepts only unique run-specific fingerprinted worker tags', () => {
  const base = { hostname: 'trustlayer-fixture-12345678.test', address: '172.20.0.2', port: 8080,
    networkName: 'trustlayer-fixture-net-12345678', resourceOwnerId: owner,
    workerImageTag: `trustlayer-worker:phase4-fixture-${'c'.repeat(64)}-${owner}` };
  assert.equal(normalizeTestLocalFixturePolicy(base).workerImageTag, base.workerImageTag);
  assert.throws(() => normalizeTestLocalFixturePolicy({ ...base,
    workerImageTag: `trustlayer-worker:phase4-fixture-${'c'.repeat(64)}` }), /ownership policy/);
});
