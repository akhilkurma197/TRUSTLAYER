/**
 * Trust Layer — Egress proxy lifetime bound.
 *
 * The egress proxy runs detached (`docker run -d`), so nothing stops it if the
 * backend that owns the job exits before its cleanup runs (Ctrl+C, crash, killed
 * terminal). Without a bound such a proxy kept running until Docker itself stopped,
 * which Docker then recorded as exit code 255. The proxy therefore enforces its own
 * wall-clock ceiling, independent of the backend. The ceiling is derived from the
 * job's own limits plus a margin, so it never ends a legitimate session; normal
 * cleanup still removes the proxy much earlier.
 */
import { MAX_SESSION_MS } from '../interactive_action.js';

export const EGRESS_LIFETIME_MARGIN_MS = 10 * 60_000;
export const EGRESS_MIN_LIFETIME_MS = 60_000;
export const EGRESS_MAX_LIFETIME_MS = MAX_SESSION_MS + 15 * 60_000;
/** Used when the argument is absent (older launch code): still bounded. */
export const EGRESS_DEFAULT_LIFETIME_MS = EGRESS_MAX_LIFETIME_MS;
/** Distinct from 0 (normal stop), 1 (start failure), 2 (invalid configuration) and Docker's 255. */
export const EGRESS_LIFETIME_EXPIRED_EXIT_CODE = 3;

/** Lifetime for one job: its own maximum duration plus a startup/cleanup margin. */
export function egressLifetimeForJob({ interactive = false, timeoutMs = 0, keepAliveMs = 0, sessionLimitMs = MAX_SESSION_MS } = {}) {
  // A non-interactive job can retain its browser after results are published
  // (keepAliveMs, capped like a session). The proxy must outlive that retention too.
  const retainedMs = Math.min(MAX_SESSION_MS, Math.max(0, Number(keepAliveMs) || 0));
  const jobCeiling = interactive
    ? Math.min(MAX_SESSION_MS, Math.max(0, Number(sessionLimitMs) || MAX_SESSION_MS))
    : Math.max(Math.max(0, Number(timeoutMs) || 0), retainedMs);
  return Math.min(EGRESS_MAX_LIFETIME_MS, Math.max(EGRESS_MIN_LIFETIME_MS, jobCeiling + EGRESS_LIFETIME_MARGIN_MS));
}

/**
 * Parse `--max-lifetime-ms`. Absent → bounded default. Present but invalid → error
 * (the worker refuses to start rather than run unbounded).
 */
export function parseEgressLifetimeMs(raw) {
  if (raw === undefined) return EGRESS_DEFAULT_LIFETIME_MS;
  if (typeof raw !== 'string' || !/^\d{1,9}$/.test(raw)) throw new RangeError('max-lifetime-ms must be a whole number of milliseconds.');
  const value = Number(raw);
  if (value < EGRESS_MIN_LIFETIME_MS || value > EGRESS_MAX_LIFETIME_MS) {
    throw new RangeError(`max-lifetime-ms must be between ${EGRESS_MIN_LIFETIME_MS} and ${EGRESS_MAX_LIFETIME_MS}.`);
  }
  return value;
}

/** Arm the expiry timer. The timer is deliberately not unref'd: it must fire while the proxy serves. */
export function armEgressLifetime(onExpire, lifetimeMs, { setTimer = setTimeout } = {}) {
  return setTimer(onExpire, lifetimeMs);
}
