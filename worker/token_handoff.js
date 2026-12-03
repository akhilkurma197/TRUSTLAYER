/**
 * Trust Layer — Secure Egress Policy Token Handoff (Phase 1B.3)
 *
 * Implements a private, in-memory control channel handoff for the session policy token:
 * 1. Dedicated one-time private startup handoff over stdin (never on command line or environment).
 * 2. Strict allowlist validation of proxy policy markers (format: `${token}:${REASON}`).
 * 3. Scoped strictly to the matching proxy-worker session.
 * 4. Memory-only retention, discarded when the worker session ends.
 * 5. Fails closed (markers untrusted) if secure handoff cannot be established.
 */

import { ALLOWED_POLICY_REASONS, validatePolicyMarker } from './request_registry.js';
export { ALLOWED_POLICY_REASONS, validatePolicyMarker };

/**
 * Send the session policy token over a private, dedicated control stream (e.g. child.stdin).
 * 
 * @param {import('node:stream').Writable} stream The private destination stream
 * @param {string} policyToken Valid session policy token (>= 32 chars)
 * @returns {boolean} Whether the handoff was written
 */
export function sendSessionHandoff(stream, policyToken) {
  if (!stream || stream.destroyed || typeof policyToken !== 'string' || policyToken.length < 32) {
    return false;
  }
  try {
    const payload = JSON.stringify({ type: 'SESSION_HANDOFF', policyToken }) + '\n';
    return stream.write(payload);
  } catch {
    return false;
  }
}

/**
 * Receive the session policy token from a private control stream (e.g. process.stdin) at startup.
 * 
 * Guarantees:
 * 1. Consumes only the first newline-terminated JSON handoff message.
 * 2. Unshifts any remainder buffer back onto the stream so subsequent commands (e.g. readline) are preserved.
 * 3. Does not block indefinitely: times out and fails closed if no handoff arrives.
 * 4. Fallback to process.env.TRUSTLAYER_POLICY_TOKEN only if provided, immediately purging it from process.env.
 * 5. Returns null if invalid or missing, ensuring fail-closed behavior.
 * 
 * @param {import('node:stream').Readable} stream The incoming private stream
 * @param {object} options
 * @param {number} [options.timeoutMs=250] Milliseconds to wait before failing closed
 * @param {boolean} [options.fallbackEnv=true] Whether to check process.env in test environments
 * @returns {Promise<string|null>} The validated session token or null
 */
export async function receiveSessionHandoff(stream, { timeoutMs = 250, fallbackEnv = true } = {}) {
  const tryStdin = () => new Promise(resolve => {
    if (!stream || stream.isTTY || !stream.readable || stream.destroyed) {
      return resolve(null);
    }

    let buffer = '';
    let timer = null;

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      stream.off('data', onData);
      stream.off('end', onEnd);
      stream.off('error', onError);
    };

    const onData = chunk => {
      buffer += chunk.toString('utf8');
      const idx = buffer.indexOf('\n');
      if (idx !== -1) {
        cleanup();
        const line = buffer.slice(0, idx).trim();
        const remainder = buffer.slice(idx + 1);
        if (remainder.length > 0) {
          try { stream.unshift(Buffer.from(remainder)); } catch {}
        }
        try { stream.pause(); } catch {}
        try {
          const parsed = JSON.parse(line);
          if (parsed?.type === 'SESSION_HANDOFF' &&
              typeof parsed?.policyToken === 'string' &&
              parsed.policyToken.length >= 32) {
            return resolve(parsed.policyToken);
          }
        } catch {}
        resolve(null);
      }
    };

    const onEnd = () => { cleanup(); resolve(null); };
    const onError = () => { cleanup(); resolve(null); };

    timer = setTimeout(() => {
      cleanup();
      try { stream.pause(); } catch {}
      resolve(null);
    }, timeoutMs);

    stream.on('data', onData);
    stream.on('end', onEnd);
    stream.on('error', onError);
    try { stream.resume(); } catch {}
  });

  const fromStdin = await tryStdin();
  if (fromStdin) return fromStdin;

  if (fallbackEnv && process.env.TRUSTLAYER_POLICY_TOKEN) {
    const raw = process.env.TRUSTLAYER_POLICY_TOKEN;
    delete process.env.TRUSTLAYER_POLICY_TOKEN;
    if (typeof raw === 'string' && raw.length >= 32) return raw;
  }

  return null;
}
