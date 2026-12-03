import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { MAX_SESSION_MS } from '../core/interactive_action.js';
import {
  armEgressLifetime, EGRESS_DEFAULT_LIFETIME_MS, EGRESS_LIFETIME_EXPIRED_EXIT_CODE, EGRESS_MAX_LIFETIME_MS,
  egressLifetimeForJob, parseEgressLifetimeMs
} from '../core/investigators/egress_lifetime.js';
import { LiveJobController } from '../core/investigators/live_job_controller.js';

test('egress lifetime always exceeds the job ceiling and is always bounded', () => {
  const interactive = egressLifetimeForJob({ interactive: true });
  assert.ok(interactive > MAX_SESSION_MS, 'never ends a legitimate interactive session');
  assert.ok(interactive <= EGRESS_MAX_LIFETIME_MS);
  const batch = egressLifetimeForJob({ interactive: false, timeoutMs: 180_000 });
  assert.ok(batch > 180_000 + 3_000, 'exceeds the batch watchdog (timeout + 3 s)');
  assert.ok(batch <= EGRESS_MAX_LIFETIME_MS);
  const retained = egressLifetimeForJob({ interactive: false, timeoutMs: 160_000, keepAliveMs: MAX_SESSION_MS });
  assert.ok(retained > MAX_SESSION_MS, 'a retained non-interactive browser session keeps its proxy for the whole retention');
  assert.ok(retained <= EGRESS_MAX_LIFETIME_MS);
  assert.ok(Number.isFinite(EGRESS_DEFAULT_LIFETIME_MS) && EGRESS_DEFAULT_LIFETIME_MS <= EGRESS_MAX_LIFETIME_MS, 'absent argument is still bounded');
  assert.equal(EGRESS_LIFETIME_EXPIRED_EXIT_CODE, 3);
});

test('lifetime argument parsing refuses invalid or out-of-range values', () => {
  assert.equal(parseEgressLifetimeMs(undefined), EGRESS_DEFAULT_LIFETIME_MS);
  assert.equal(parseEgressLifetimeMs('600000'), 600_000);
  for (const bad of ['', 'abc', '-1', '1.5', '0', '1000', String(EGRESS_MAX_LIFETIME_MS + 1), '99999999999']) {
    assert.throws(() => parseEgressLifetimeMs(bad), RangeError, bad);
  }
});

test('expiry timer invokes the stop callback with the configured lifetime', () => {
  let scheduled = null;
  armEgressLifetime(() => 'stopped', 600_000, { setTimer: (fn, ms) => { scheduled = { fn, ms }; return 1; } });
  assert.equal(scheduled.ms, 600_000);
  assert.equal(scheduled.fn(), 'stopped');
});

test('egress worker refuses to start with an invalid lifetime (exit 2, no secrets echoed)', () => {
  const child = spawnSync(process.execPath, [path.resolve('worker/egress_proxy_worker.js'), '--username=lifetime-user-secret',
    '--password=lifetime-password-secret', '--output=/tmp/egress-lifetime-test.json', '--max-lifetime-ms=not-a-number'],
  { encoding: 'utf8', timeout: 5000, windowsHide: true });
  assert.equal(child.status, 2);
  assert.match(child.stderr, /invalid max-lifetime-ms/);
  assert.equal(`${child.stdout}${child.stderr}`.includes('lifetime-password-secret'), false);
});

test('the controller launches every egress proxy with a bounded lifetime', async () => {
  const commands = [];
  const controller = new LiveJobController({
    runDocker: async args => { commands.push(args); if (args[0] === 'exec') throw new Error('readiness probe failed'); return ''; },
    spawnWorker: () => { throw new Error('browser must not start'); },
    removeContainer: () => {},
    removeTempDir: (directory) => fs.rmSync(directory, { recursive: true, force: true })
  });
  controller._ensureDockerRuntime = async () => {};
  await controller._executeJob({ jobId: 'lifetime-arg', caseId: 'case-lifetime-arg', targetUrl: 'https://example.invalid/', timeoutMs: 10_000,
    options: { interactive: true, captureDelayMs: 0 } });
  const run = commands.find(args => args[0] === 'run' && args.includes('worker/egress_proxy_worker.js'));
  const arg = run.find(value => value.startsWith('--max-lifetime-ms='));
  assert.ok(arg, 'egress run must carry --max-lifetime-ms');
  assert.equal(Number(arg.split('=')[1]), egressLifetimeForJob({ interactive: true, timeoutMs: 10_000, keepAliveMs: undefined }));
});

test('shutdownActiveJobs removes browser and egress containers together through the normal cleanup path', async () => {
  const removed = [];
  let cancelled = 0;
  const controller = new LiveJobController({ removeContainer: async name => { removed.push(name); }, terminateChild: async () => true, removeTempDir: () => {} });
  controller.activeJobs.set('job-a', { job: { jobId: 'job-a', status: 'RUNNING' }, containerIds: {},
    browserContainerName: 'trustlayer-browser-job-a', egressContainerName: 'trustlayer-egress-job-a', cancel: () => { cancelled++; } });
  const result = await controller.shutdownActiveJobs({ timeoutMs: 2000 });
  assert.equal(result.outcome, 'DONE');
  assert.equal(cancelled, 1);
  assert.deepEqual(removed.sort(), ['trustlayer-browser-job-a', 'trustlayer-egress-job-a']);
  assert.deepEqual(result.remaining, []);
});

test('shutdownActiveJobs is bounded even when container removal hangs', async () => {
  const controller = new LiveJobController({ removeContainer: () => new Promise(() => {}), terminateChild: async () => true, removeTempDir: () => {} });
  controller.activeJobs.set('job-hang', { job: { jobId: 'job-hang' }, containerIds: {}, browserContainerName: 'trustlayer-browser-job-hang', egressContainerName: 'trustlayer-egress-job-hang' });
  const started = Date.now();
  const result = await controller.shutdownActiveJobs({ timeoutMs: 200 });
  assert.equal(result.outcome, 'TIMED_OUT');
  assert.ok(Date.now() - started < 2000);
  assert.deepEqual(result.remaining, ['job-hang'], 'unfinished cleanup is reported, not hidden');
});

test('the backend entrypoint runs bounded job cleanup on SIGINT, SIGTERM and SIGHUP', () => {
  const source = fs.readFileSync(new URL('../backend/server.js', import.meta.url), 'utf8');
  assert.match(source, /for \(const signal of \['SIGINT', 'SIGTERM', 'SIGHUP'\]\) process\.once\(signal/);
  assert.match(source, /globalJobController\.shutdownActiveJobs\(\{ timeoutMs: 8000 \}\)/);
});
