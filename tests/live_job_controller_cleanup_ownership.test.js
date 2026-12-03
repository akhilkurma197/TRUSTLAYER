import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { LiveJobController } from '../core/investigators/live_job_controller.js';
import { attachStartupCleanupContext } from '../core/investigators/docker_resource_ownership.js';

const owner = '0123456789abcdef0123456789abcdef';
const otherOwner = 'fedcba9876543210fedcba9876543210';
const browserId = 'a'.repeat(64);
const proxyId = 'b'.repeat(64);

function makeController({ cidContents, cidReadError, inspectedMarker = owner, inspectError = null } = {}) {
  // Avoid the constructor's filesystem setup; exercise the real prototype
  // cleanup methods with injected Docker, CID-file, and temp-dir operations.
  const controller = Object.create(LiveJobController.prototype);
  const removed = [];
  const dockerCalls = [];
  const absentIds = new Set();
  Object.assign(controller, {
    activeJobs: new Map(),
    admittedJobs: new Set(['job-cleanup-test']),
    cleanupRecovery: new Map(),
    _testLocalFixturePolicy: null,
    _testRuntimeFailureDiagnostics: null,
    removeTempDir: () => {},
    terminateChild: async () => true,
    removeContainer: async id => { removed.push(id); absentIds.add(id); },
    readContainerIdFile: () => {
      if (cidReadError) throw cidReadError;
      return cidContents;
    },
    _runDocker: async args => {
      dockerCalls.push(args);
      const [, target, format] = args;
      if (inspectError) throw inspectError;
      if (absentIds.has(target)) {
        throw Object.assign(new Error('No such container'), { stderr: 'No such container' });
      }
      if (String(format).includes('Config.Labels')) return `${target}|${inspectedMarker}`;
      return target;
    }
  });
  return { controller, removed, dockerCalls };
}

function regularHandle(overrides = {}) {
  return {
    job: { jobId: 'job-cleanup-test', status: 'COMPLETED', outputOwnerToken: 'not-used' },
    browserContainerName: 'browser-container',
    egressContainerName: null,
    testResourceOwnerId: owner,
    testOwnershipRequired: true,
    containerIds: {},
    browserContainerIdFile: 'injected-cid-file',
    tempDir: null,
    ...overrides
  };
}

test('regular controller teardown leaves browser container untouched for unusable CID-file data', async t => {
  const invalidInputs = [
    ['missing CID file', undefined, Object.assign(new Error('missing file'), { code: 'ENOENT' })],
    ['empty CID file', ''], ['malformed CID file', 'not-a-docker-id'], ['truncated CID file', browserId.slice(0, 32)]
  ];
  for (const [label, contents, readError] of invalidInputs) {
    await t.test(label, async () => {
      const { controller, removed, dockerCalls } = makeController({ cidContents: contents, cidReadError: readError });
      const handle = regularHandle();
      controller.activeJobs.set(handle.job.jobId, handle);
      const result = await controller._cleanup(handle.job.jobId);
      assert.equal(result.status, 'FAILED');
      assert.deepEqual(removed, [], 'invalid CID data must not invoke container removal');
      assert.deepEqual(dockerCalls, [], 'invalid CID data must not fall back to name inspection');
      assert.equal(result.operations[0].possibleOrphan, true);
      assert.equal(result.operations[0].code, 'OWNERSHIP_UNCONFIRMED');
    });
  }
});

test('proxy startup failure with no valid captured ID leaves a possible orphan and retry remains guarded', async () => {
  const { controller, removed, dockerCalls } = makeController();
  const job = { jobId: 'proxy-startup-failure', status: 'FAILED', error: 'proxy readiness failed' };
  const tempDir = path.join(os.tmpdir(), `trustlayer-no-write-${randomUUID()}`);
  const first = await controller._cleanupFailedStart(job, ['proxy-container'], tempDir, {
    requireOwnership: true, ownerMarker: owner, containerIds: {}
  });
  assert.equal(first.status, 'FAILED');
  assert.equal(first.operations[0].possibleOrphan, true);
  assert.deepEqual(removed, []);
  assert.deepEqual(dockerCalls, []);

  const retry = await controller.retryCleanup(job.jobId);
  assert.equal(retry.status, 'FAILED');
  assert.equal(retry.operations[0].possibleOrphan, true);
  assert.deepEqual(removed, [], 'retry must retain test-ownership requirement and missing ID');
  assert.deepEqual(dockerCalls, []);
});

test('regular teardown with missing marker reports possible orphan and never removes by name', async () => {
  const { controller, removed, dockerCalls } = makeController({ cidContents: browserId });
  const handle = regularHandle({ testResourceOwnerId: null, containerIds: {} });
  controller.activeJobs.set(handle.job.jobId, handle);
  const result = await controller._cleanup(handle.job.jobId);
  assert.equal(result.status, 'FAILED');
  assert.equal(result.operations[0].possibleOrphan, true);
  assert.equal(result.operations[0].code, 'OWNERSHIP_UNCONFIRMED');
  assert.deepEqual(removed, []);
  assert.deepEqual(dockerCalls, []);
});

test('controller inspection marker mismatch and inspection failure never invoke removal', async t => {
  for (const scenario of [
    { name: 'marker mismatch', options: { inspectedMarker: otherOwner }, code: 'OWNERSHIP_UNCONFIRMED' },
    { name: 'inspection failure', options: { inspectError: new Error('inspection unavailable') }, code: 'OWNERSHIP_INSPECTION_FAILED' }
  ]) {
    await t.test(scenario.name, async () => {
      const { controller, removed } = makeController({ cidContents: browserId, ...scenario.options });
      const handle = regularHandle();
      controller.activeJobs.set(handle.job.jobId, handle);
      const result = await controller._cleanup(handle.job.jobId);
      assert.equal(result.status, 'FAILED');
      assert.equal(result.operations[0].code, scenario.code);
      assert.equal(result.operations[0].possibleOrphan, true);
      assert.deepEqual(removed, []);
    });
  }
});

test('controller teardown permits removal only for captured ID with matching inspected marker', async () => {
  const { controller, removed, dockerCalls } = makeController({ cidContents: browserId, inspectedMarker: owner });
  const handle = regularHandle({ egressContainerName: 'proxy-container',
    containerIds: { 'proxy-container': proxyId } });
  controller.activeJobs.set(handle.job.jobId, handle);
  const result = await controller._cleanup(handle.job.jobId);
  assert.equal(result.status, 'CLEANED');
  assert.deepEqual(removed, [browserId, proxyId]);
  assert.ok(dockerCalls.some(args => args[1] === browserId));
  assert.ok(dockerCalls.some(args => args[1] === proxyId));
});

test('controller startup cleanup retains original startup error when guarded cleanup fails', async () => {
  const { controller, removed } = makeController();
  const job = { jobId: 'preserve-start-error', status: 'FAILED', error: 'original proxy startup failure' };
  const startupError = Object.assign(new Error('proxy readiness failed'), { code: 'PROXY_NOT_READY' });
  const cleanup = await controller._cleanupFailedStart(job, ['proxy-container'],
    path.join(os.tmpdir(), `trustlayer-no-write-${randomUUID()}`), {
      requireOwnership: true, ownerMarker: owner, containerIds: {}
    });
  const diagnostics = attachStartupCleanupContext(job, cleanup, startupError);
  assert.equal(job.error, 'original proxy startup failure');
  assert.deepEqual(diagnostics.primaryStartupError, { message: 'proxy readiness failed', code: 'PROXY_NOT_READY' });
  assert.equal(diagnostics.operations[0].possibleOrphan, true);
  assert.deepEqual(removed, []);
});
