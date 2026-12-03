import { createHash } from 'node:crypto';

// Docker's full immutable container ID is 64 hexadecimal characters. Short
// prefixes are useful for interactive commands, but are not sufficient proof
// of resource ownership during destructive cleanup.
const DOCKER_ID = /^[a-f0-9]{64}$/i;
const TEST_RUN_MARKER = /^[a-f0-9]{32}$/i;

export function isDockerResourceId(value) {
  return typeof value === 'string' && DOCKER_ID.test(value.trim());
}

/** Normalize a captured full Docker ID; incomplete CID-file/stdout data is untrusted. */
export function normalizeCapturedDockerResourceId(value) {
  if (typeof value !== 'string') return null;
  const id = value.trim();
  return isDockerResourceId(id) ? id.toLowerCase() : null;
}

export function isTestRunOwnershipMarker(value) {
  return typeof value === 'string' && TEST_RUN_MARKER.test(value);
}

/** Preserve immutable test ownership across deferred startup-cleanup retries. */
export function createStartupCleanupRetry(cleanup, { job, containerNames, tempDir, ownership = {} }) {
  if (typeof cleanup !== 'function' || !Array.isArray(containerNames)) {
    throw new TypeError('Startup cleanup retry context is invalid.');
  }
  const names = Object.freeze([...containerNames]);
  const ownershipSnapshot = Object.freeze({
    ...ownership,
    containerIds: Object.freeze({ ...(ownership.containerIds || {}) })
  });
  return () => cleanup(job, names, tempDir, ownershipSnapshot);
}

/** Keep the startup failure primary while attaching cleanup diagnostics. */
export function attachStartupCleanupContext(job, cleanupDiagnostics, startupError) {
  const diagnostics = { ...cleanupDiagnostics };
  if (diagnostics.status === 'FAILED') {
    diagnostics.primaryStartupError = {
      message: String(startupError?.message || job?.error || 'Startup failed.'),
      code: typeof startupError?.code === 'string' ? startupError.code : null
    };
  }
  if (job) job.cleanupDiagnostics = diagnostics;
  return diagnostics;
}

/** Only permit removal after an ID and run-specific marker identify the same object. */
export function dockerResourceRemovalDecision({ createdId, observedId, expectedMarker, observedMarker }) {
  const id = normalizeCapturedDockerResourceId(observedId);
  const priorId = normalizeCapturedDockerResourceId(createdId);
  if (!id || !priorId || !isTestRunOwnershipMarker(expectedMarker) || observedMarker !== expectedMarker) {
    return { remove: false, reason: 'OWNERSHIP_UNCONFIRMED' };
  }
  if (priorId !== id) {
    return { remove: false, reason: 'RESOURCE_ID_MISMATCH' };
  }
  return { remove: true, id };
}

export function isDockerNotFoundError(error) {
  const details = `${error?.stderr || ''}\n${error?.message || ''}`;
  return /no such (?:object|container|network|image)\b/i.test(details) ||
    /\b(?:object|container|network|image)\b[^\r\n]*\bnot found\b/i.test(details);
}

export function fixtureImageDisposition(existingFingerprint, expectedFingerprint) {
  if (!/^[a-f0-9]{64}$/.test(expectedFingerprint || '')) return 'INVALID_FINGERPRINT';
  if (existingFingerprint == null || existingFingerprint === '') return 'BUILD_MISSING_TAG';
  return existingFingerprint === expectedFingerprint ? 'REUSE_MATCHING_TAG' : 'TAG_FINGERPRINT_MISMATCH';
}

/** Inspect first and remove by the inspected immutable ID only when run ownership matches. */
export async function removeDockerResourceIfOwned({ inspect, remove, lookup, createdId = null, expectedMarker, verifyAbsent }) {
  const capturedId = normalizeCapturedDockerResourceId(createdId);
  if (!capturedId || !isTestRunOwnershipMarker(expectedMarker)) {
    return { status: 'LEFT_UNTOUCHED', reason: 'OWNERSHIP_UNCONFIRMED' };
  }
  let observed;
  // Never resolve a test-owned resource by name: names can be reused after a
  // partial create or by another process between inspection and cleanup.
  try { observed = await inspect(capturedId); }
  catch (error) {
    if (isDockerNotFoundError(error)) return { status: 'ALREADY_ABSENT' };
    throw error;
  }
  const decision = dockerResourceRemovalDecision({ createdId: capturedId, observedId: observed?.id,
    expectedMarker, observedMarker: observed?.marker });
  if (!decision.remove) return { status: 'LEFT_UNTOUCHED', reason: decision.reason };
  await remove(decision.id);
  if (verifyAbsent && await verifyAbsent(decision.id) !== true) {
    throw new Error('Owned Docker resource remains after removal request.');
  }
  return { status: 'REMOVED', id: decision.id };
}

/**
 * Hash the pinned base image ID, Docker server version/OS/architecture, build
 * network setting, and named local build-input contents. This is an input
 * identity, not a reproducible-build claim: it excludes BuildKit version and
 * Docker daemon configuration, including builder and daemon defaults.
 */
export function fixtureWorkerBuildFingerprint({ baseImageId, builderIdentity, inputs }) {
  if (typeof baseImageId !== 'string' || !baseImageId.trim() || typeof builderIdentity !== 'string' ||
      !builderIdentity.trim() || !Array.isArray(inputs) || !inputs.length) {
    throw new TypeError('Fixture image fingerprint inputs are incomplete.');
  }
  const hash = createHash('sha256');
  hash.update('trustlayer-fixture-worker-v1\0');
  hash.update(baseImageId.trim());
  hash.update('\0');
  hash.update(builderIdentity.trim());
  hash.update('\0build-network=none\0');
  const ordered = [...inputs].sort((a, b) => a.path.localeCompare(b.path));
  for (const input of ordered) {
    if (!input || typeof input.path !== 'string' || !input.path ||
        !(typeof input.content === 'string' || Buffer.isBuffer(input.content))) {
      throw new TypeError('Fixture image fingerprint contains an invalid input.');
    }
    const content = Buffer.isBuffer(input.content) ? input.content : Buffer.from(input.content, 'utf8');
    hash.update(input.path.replaceAll('\\', '/'));
    hash.update('\0');
    hash.update(String(content.length));
    hash.update('\0');
    hash.update(content);
    hash.update('\0');
  }
  return hash.digest('hex');
}

export function fixtureWorkerImageTag(fingerprint, runOwnerId) {
  if (typeof fingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(fingerprint)) {
    throw new TypeError('Fixture image fingerprint must be a SHA-256 hex digest.');
  }
  if (!isTestRunOwnershipMarker(runOwnerId)) {
    throw new TypeError('Fixture image tag requires a unique test-run identifier.');
  }
  return `trustlayer-worker:phase4-fixture-${fingerprint}-${runOwnerId}`;
}

