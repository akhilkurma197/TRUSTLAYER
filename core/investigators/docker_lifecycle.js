/**
 * Trust Layer — On-Demand Docker Desktop Lifecycle Manager (Phase 8B)
 *
 * Safely starts Docker Desktop on Windows only when an explicitly admitted
 * Mode C investigation requires the isolated container runtime.
 * Never falls back to a host browser and never exposes Docker control via API.
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_DOCKER_STARTUP_TIMEOUT_MS = 60_000;
export const DEFAULT_DOCKER_POLL_INTERVAL_MS = 1_000;

function createLifecycleError(code, message, cause = null) {
  const err = new Error(message);
  err.code = code;
  if (cause) err.cause = cause;
  return err;
}

function defaultSleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(createLifecycleError('DOCKER_STARTUP_CANCELLED', 'Docker startup was cancelled before daemon became ready.'));
      return;
    }
    const timer = setTimeout(() => {
      cleanup();
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      cleanup();
      reject(createLifecycleError('DOCKER_STARTUP_CANCELLED', 'Docker startup was cancelled before daemon became ready.'));
    };
    const cleanup = () => {
      if (signal) signal.removeEventListener('abort', onAbort);
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });
}

function raceWithAbort(promise, abortSignal) {
  if (!abortSignal) return promise;
  if (abortSignal.aborted) {
    return Promise.reject(createLifecycleError('DOCKER_STARTUP_CANCELLED', 'Docker startup was cancelled before daemon became ready.'));
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      reject(createLifecycleError('DOCKER_STARTUP_CANCELLED', 'Docker startup was cancelled before daemon became ready.'));
    };
    abortSignal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      val => { abortSignal.removeEventListener('abort', onAbort); resolve(val); },
      err => { abortSignal.removeEventListener('abort', onAbort); reject(err); }
    );
  });
}

/**
 * Resolve the installed Docker Desktop executable path on Windows.
 */
export function findDockerDesktopExecutable({
  platform = process.platform,
  env = process.env,
  existsSync = fs.existsSync
} = {}) {
  if (platform !== 'win32') return null;

  const candidates = [
    env.ProgramFiles ? path.join(env.ProgramFiles, 'Docker', 'Docker', 'Docker Desktop.exe') : null,
    env['ProgramFiles(x86)'] ? path.join(env['ProgramFiles(x86)'], 'Docker', 'Docker', 'Docker Desktop.exe') : null,
    env.LOCALAPPDATA ? path.join(env.LOCALAPPDATA, 'Programs', 'Docker', 'Docker', 'Docker Desktop.exe') : null,
    'C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe'
  ].filter(Boolean);

  const seen = new Set();
  for (const candidate of candidates) {
    if (seen.has(candidate)) continue;
    seen.add(candidate);
    try {
      if (existsSync(candidate)) return candidate;
    } catch {
      // Ignore unreadable candidate path and continue probing
    }
  }
  return null;
}

function defaultLaunchDockerDesktop(executablePath) {
  return spawn(executablePath, [], {
    detached: true,
    stdio: 'ignore',
    windowsHide: true
  });
}

/**
 * Create a single-flight Docker daemon readiness manager.
 * Multiple concurrent Mode C jobs share one Docker Desktop launch attempt,
 * while each caller can still cancel its own wait via `abortSignal`.
 */
export function createDockerLifecycleManager(defaults = {}) {
  let inFlightStartup = null;
  const activeWaiters = new Set();
  let sharedAbortController = null;

  async function ensureDockerDaemonReady(options = {}) {
    const {
      checkDaemon = defaults.checkDaemon,
      launchDesktop = defaults.launchDesktop || defaultLaunchDockerDesktop,
      findExecutable = defaults.findExecutable || findDockerDesktopExecutable,
      platform = defaults.platform ?? process.platform,
      env = defaults.env ?? process.env,
      existsSync = defaults.existsSync || fs.existsSync,
      abortSignal = null,
      timeoutMs = defaults.timeoutMs ?? DEFAULT_DOCKER_STARTUP_TIMEOUT_MS,
      pollIntervalMs = defaults.pollIntervalMs ?? DEFAULT_DOCKER_POLL_INTERVAL_MS,
      sleep = defaults.sleep || defaultSleep
    } = options;

    if (typeof checkDaemon !== 'function') {
      throw new TypeError('checkDaemon function is required.');
    }

    if (abortSignal?.aborted) {
      throw createLifecycleError('DOCKER_STARTUP_CANCELLED', 'Docker startup was cancelled before daemon became ready.');
    }

    // 1. Fast path: daemon is already running and accessible.
    if (await raceWithAbort(Promise.resolve(checkDaemon()), abortSignal)) {
      return { status: 'ALREADY_RUNNING', startedDesktop: false };
    }

    if (abortSignal?.aborted) {
      throw createLifecycleError('DOCKER_STARTUP_CANCELLED', 'Docker startup was cancelled before daemon became ready.');
    }

    // 2. Non-Windows hosts do not auto-launch Docker Desktop.
    if (platform !== 'win32') {
      throw createLifecycleError('DOCKER_UNAVAILABLE', 'Docker daemon is not running or this process cannot access it.');
    }

    // 3. Reject non-interactive Windows service sessions (Session 0 cannot launch Docker Desktop GUI).
    if (/^services$/i.test(String(env?.SESSIONNAME || '').trim())) {
      throw createLifecycleError(
        'DOCKER_SESSION_UNSUPPORTED',
        'Docker daemon is not running and cannot launch Docker Desktop from a non-interactive Windows service session.'
      );
    }

    // 4. Join or initiate the single-flight Docker Desktop startup + bounded polling.
    if (!inFlightStartup) {
      sharedAbortController = new AbortController();
      const internalSignal = sharedAbortController.signal;

      inFlightStartup = (async () => {
        const executablePath = findExecutable({ platform, env, existsSync });
        if (!executablePath) {
          throw createLifecycleError(
            'DOCKER_DESKTOP_NOT_FOUND',
            'Docker daemon is not running and Docker Desktop executable was not found.'
          );
        }

        let launchFailure = null;
        let child;
        try {
          child = launchDesktop(executablePath);
        } catch (err) {
          throw createLifecycleError('DOCKER_LAUNCH_FAILED', `Failed to launch Docker Desktop: ${err.message}`, err);
        }

        if (child && typeof child.on === 'function') {
          child.on('error', err => {
            launchFailure = createLifecycleError('DOCKER_LAUNCH_FAILED', `Failed to launch Docker Desktop: ${err.message}`, err);
          });
          child.on('exit', (code) => {
            if (typeof code === 'number' && code !== 0) {
              launchFailure = createLifecycleError('DOCKER_LAUNCH_FAILED', `Docker Desktop exited prematurely with status ${code}.`);
            }
          });
        }
        try { child?.unref?.(); } catch {}

        const boundedTimeoutMs = Math.max(100, Number(timeoutMs) || DEFAULT_DOCKER_STARTUP_TIMEOUT_MS);
        const boundedPollMs = Math.max(10, Math.min(boundedTimeoutMs, Number(pollIntervalMs) || DEFAULT_DOCKER_POLL_INTERVAL_MS));
        const deadline = Date.now() + boundedTimeoutMs;

        while (true) {
          if (internalSignal.aborted) {
            throw createLifecycleError('DOCKER_STARTUP_CANCELLED', 'Docker startup was cancelled before daemon became ready.');
          }
          if (launchFailure) {
            throw launchFailure;
          }
          if (await checkDaemon()) {
            return { status: 'STARTED_ON_DEMAND', startedDesktop: true };
          }
          if (launchFailure) {
            throw launchFailure;
          }
          const remaining = deadline - Date.now();
          if (remaining <= 0) {
            throw createLifecycleError(
              'DOCKER_DAEMON_TIMEOUT',
              `Timed out waiting for Docker daemon to become ready after ${boundedTimeoutMs}ms.`
            );
          }
          await sleep(Math.min(boundedPollMs, remaining), internalSignal);
        }
      })().finally(() => {
        inFlightStartup = null;
        sharedAbortController = null;
      });
    }

    const waiterToken = Symbol('dockerWaiter');
    activeWaiters.add(waiterToken);
    const onCallerAbort = () => {
      activeWaiters.delete(waiterToken);
      if (activeWaiters.size === 0) {
        sharedAbortController?.abort();
      }
    };
    if (abortSignal) abortSignal.addEventListener('abort', onCallerAbort, { once: true });

    try {
      return await raceWithAbort(inFlightStartup, abortSignal);
    } finally {
      if (abortSignal) abortSignal.removeEventListener('abort', onCallerAbort);
      activeWaiters.delete(waiterToken);
    }
  }

  return { ensureDockerDaemonReady };
}
