import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { describe, it } from 'node:test';
import { createDockerLifecycleManager, findDockerDesktopExecutable } from '../core/investigators/docker_lifecycle.js';
import { JOB_STATUS, LiveJobController } from '../core/investigators/live_job_controller.js';
import { InvestigationOrchestrator } from '../core/orchestrator/index.js';

describe('Phase 8B: On-Demand Docker Desktop Lifecycle', () => {
  it('1. returns immediately without launching Docker Desktop when daemon is already running', async () => {
    let launchCount = 0;
    const manager = createDockerLifecycleManager({
      checkDaemon: async () => true,
      launchDesktop: () => { launchCount++; throw new Error('Should not launch'); }
    });

    const result = await manager.ensureDockerDaemonReady({ platform: 'win32' });
    assert.deepEqual(result, { status: 'ALREADY_RUNNING', startedDesktop: false });
    assert.equal(launchCount, 0);
  });

  it('2. launches Docker Desktop once when stopped, polls until ready, and deduplicates concurrent jobs', async () => {
    let checks = 0;
    let launchCount = 0;
    let unrefCalled = false;
    const manager = createDockerLifecycleManager({
      checkDaemon: async () => {
        checks++;
        return checks >= 4;
      },
      findExecutable: () => 'C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe',
      launchDesktop: () => {
        launchCount++;
        const fakeChild = new EventEmitter();
        fakeChild.unref = () => { unrefCalled = true; };
        return fakeChild;
      },
      timeoutMs: 2000,
      pollIntervalMs: 10
    });

    const [first, second] = await Promise.all([
      manager.ensureDockerDaemonReady({ platform: 'win32', env: { SESSIONNAME: 'Console' } }),
      manager.ensureDockerDaemonReady({ platform: 'win32', env: { SESSIONNAME: 'Console' } })
    ]);

    assert.equal(launchCount, 1);
    assert.equal(unrefCalled, true);
    assert.deepEqual(first, { status: 'STARTED_ON_DEMAND', startedDesktop: true });
    assert.deepEqual(second, { status: 'STARTED_ON_DEMAND', startedDesktop: true });
  });

  it('3. fails closed when Docker Desktop executable is missing or launch fails', async () => {
    const missingManager = createDockerLifecycleManager({
      checkDaemon: async () => false,
      findExecutable: () => null
    });

    await assert.rejects(
      () => missingManager.ensureDockerDaemonReady({ platform: 'win32', env: { SESSIONNAME: 'Console' } }),
      err => err.code === 'DOCKER_DESKTOP_NOT_FOUND'
    );

    const resolvedMissing = findDockerDesktopExecutable({
      platform: 'win32',
      env: { ProgramFiles: 'C:\\Program Files' },
      existsSync: () => false
    });
    assert.equal(resolvedMissing, null);

    const launchErrorManager = createDockerLifecycleManager({
      checkDaemon: async () => false,
      findExecutable: () => 'C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe',
      launchDesktop: () => {
        const fakeChild = new EventEmitter();
        fakeChild.unref = () => {};
        queueMicrotask(() => fakeChild.emit('error', Object.assign(new Error('Access denied'), { code: 'EACCES' })));
        return fakeChild;
      },
      timeoutMs: 500,
      pollIntervalMs: 10
    });

    await assert.rejects(
      () => launchErrorManager.ensureDockerDaemonReady({ platform: 'win32', env: { SESSIONNAME: 'Console' } }),
      err => err.code === 'DOCKER_LAUNCH_FAILED'
    );
  });

  it('4. enforces bounded daemon readiness timeout with clear DOCKER_DAEMON_TIMEOUT error', async () => {
    const manager = createDockerLifecycleManager({
      checkDaemon: async () => false,
      findExecutable: () => 'C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe',
      launchDesktop: () => Object.assign(new EventEmitter(), { unref() {} }),
      timeoutMs: 120,
      pollIntervalMs: 20
    });

    await assert.rejects(
      () => manager.ensureDockerDaemonReady({ platform: 'win32', env: { SESSIONNAME: 'Console' } }),
      err => err.code === 'DOCKER_DAEMON_TIMEOUT' && /Timed out waiting for Docker daemon/.test(err.message)
    );
  });

  it('5. cancels Docker startup cleanly via abortSignal and settles LiveJobController job as CANCELLED', async () => {
    let spawnedWorker = false;
    const manager = createDockerLifecycleManager({
      checkDaemon: async () => false,
      findExecutable: () => 'C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe',
      launchDesktop: () => Object.assign(new EventEmitter(), { unref() {} }),
      timeoutMs: 5000,
      pollIntervalMs: 25
    });

    const controller = new LiveJobController({
      dockerLifecycle: {
        ensureDockerDaemonReady: ({ abortSignal }) => manager.ensureDockerDaemonReady({
          platform: 'win32',
          env: { SESSIONNAME: 'Console' },
          abortSignal
        })
      },
      spawnWorker: () => {
        spawnedWorker = true;
        throw new Error('Must not spawn worker when cancelled');
      }
    });

    const abortController = new AbortController();
    setTimeout(() => abortController.abort(), 40);

    const job = await controller.submitJob(
      'https://example.com',
      'case-cancel-docker',
      { abortSignal: abortController.signal },
      { allowed: true, canonicalUrl: 'https://example.com/', resolvedIps: ['93.184.216.34'] }
    );

    assert.equal(spawnedWorker, false);
    assert.equal(job.status, JOB_STATUS.CANCELLED);
    assert.equal(job.result?.status, 'CANCELLED');
    assert.equal(job.result?.isolationReport?.containerAvailable, false);
    assert.equal(job.result?.isolationReport?.runtimeMode, 'REFUSED_INSECURE_RUNTIME');
    assert.equal(controller.admittedJobs.size, 0);
  });

  it('6. fails closed without host browser fallback when Docker startup fails or session is non-interactive', async () => {
    let spawnedWorker = false;
    const controller = new LiveJobController({
      dockerLifecycle: createDockerLifecycleManager({
        checkDaemon: async () => false,
        findExecutable: () => null,
        platform: 'win32',
        env: { SESSIONNAME: 'Console' }
      }),
      spawnWorker: () => {
        spawnedWorker = true;
        throw new Error('Host/worker browser must not run');
      }
    });

    const job = await controller.submitJob(
      'https://example.com',
      'case-fail-closed',
      {},
      { allowed: true, canonicalUrl: 'https://example.com/', resolvedIps: ['93.184.216.34'] }
    );

    assert.equal(spawnedWorker, false);
    assert.equal(controller.dockerAvailable, false);
    assert.equal(job.status, JOB_STATUS.FAILED);
    assert.equal(job.result?.isolationReport?.containerAvailable, false);
    assert.equal(job.result?.isolationReport?.runtimeMode, 'REFUSED_INSECURE_RUNTIME');
    assert.match(job.error, /Docker Desktop executable was not found/);

    const serviceSessionManager = createDockerLifecycleManager({
      checkDaemon: async () => false,
      findExecutable: () => 'C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe'
    });
    await assert.rejects(
      () => serviceSessionManager.ensureDockerDaemonReady({ platform: 'win32', env: { SESSIONNAME: 'Services' } }),
      err => err.code === 'DOCKER_SESSION_UNSUPPORTED'
    );
  });

  it('7. Quick Protection and LiveJobController construction never start Docker', async () => {
    let dockerCheckedOrLaunched = false;
    const _controller = new LiveJobController({
      isDockerAvailable: async () => {
        dockerCheckedOrLaunched = true;
        return false;
      },
      dockerLifecycle: {
        ensureDockerDaemonReady: async () => {
          dockerCheckedOrLaunched = true;
          throw new Error('Must not run during construction');
        }
      }
    });

    const orchestrator = new InvestigationOrchestrator();
    const res = await orchestrator.quickProtect({ targetUrl: 'https://example.com/login', targetType: 'URL' });

    assert.ok(res.assessment);
    assert.equal(dockerCheckedOrLaunched, false);
  });
});
