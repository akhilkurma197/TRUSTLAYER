import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LiveJobController } from '../core/investigators/live_job_controller.js';

// Deterministic regardless of the machine's real Docker state. Docker availability is
// checked per job (controller.dockerAvailable starts as null), so the former
// "skip if Docker is available" guard never skipped, and with Docker running this test
// reached the real daemon, rebuilt the worker image and started containers. The runtime
// is now injected as unavailable, and every other Docker entry point is a tripwire.
test('Mode C refuses to run a browser in an uncontained host process', async () => {
  const daemonChecks = [];
  const realDockerContacts = [];
  const unavailableLifecycle = {
    ensureDockerDaemonReady: async ({ abortSignal } = {}) => {
      daemonChecks.push({ aborted: Boolean(abortSignal?.aborted) });
      throw Object.assign(new Error('Docker daemon is not running (injected for this test).'), { code: 'DOCKER_UNAVAILABLE' });
    }
  };
  const tripwire = label => (...args) => { realDockerContacts.push({ label, args }); throw new Error(`${label} must not be called when the runtime is unavailable`); };
  const controller = new LiveJobController({
    dockerLifecycle: unavailableLifecycle,
    runDocker: tripwire('runDocker'),
    spawnWorker: tripwire('spawnWorker'),
    removeContainer: tripwire('removeContainer')
  });

  const result = await controller.submitJob('http://127.0.0.1/', 'case-host-refusal', {
    skipDns: true,
    _testBypassSsrf: true
  });

  assert.equal(result.status, 'FAILED');
  assert.match(result.error, /container runtime unavailable/i);
  assert.equal(result.result.isolationReport.runtimeMode, 'REFUSED_INSECURE_RUNTIME');
  assert.equal(result.result.isolationReport.containerAvailable, false);
  assert.equal(daemonChecks.length, 1, 'the injected runtime is the only Docker check performed');
  assert.deepEqual(realDockerContacts, [], 'no docker command, container removal or browser worker is attempted');
  assert.equal(controller.dockerAvailable, false, 'the refused runtime is recorded as unavailable');
  assert.equal(controller.activeJobs.size, 0, 'no job remains active');
  assert.equal(controller.admittedJobs.size, 0, 'admission is released after refusal');
});
