/**
 * Trust Layer — Enforceable Resource Budget Manager
 * Tracks and enforces multi-dimensional investigation budgets.
 * Ensures budget exhaustion yields honest partial results, not fabricated completion.
 */

import { TERMINATION_REASON } from './contracts.js';

export class ResourceBudgetTracker {
  constructor(budget, { onBudgetExhausted = null, now = () => Date.now() } = {}) {
    this.budget = Object.freeze({ ...budget });
    this.now = now;
    this.startedAt = this.now();
    this.deadline = this.startedAt + this.budget.maxDurationMs;
    this.onBudgetExhausted = onBudgetExhausted;

    this.consumed = {
      durationMs: 0,
      pages: 0,
      interactions: 0,
      networkRequests: 0,
      redirectDepth: 0,
      screenshots: 0,
      activeTasks: 0
    };

    this.isExhausted = false;
    this.exhaustionReason = null;
    this.exhaustedDimension = null;
  }

  /**
   * Elapsed time in ms since tracker started.
   */
  get elapsedMs() {
    return Math.max(0, this.now() - this.startedAt);
  }

  /**
   * Remaining time before deadline in ms.
   */
  get remainingMs() {
    return Math.max(0, this.deadline - this.now());
  }

  /**
   * Update internal duration measurement.
   */
  tick() {
    this.consumed.durationMs = this.elapsedMs;
    if (!this.isExhausted && this.consumed.durationMs >= this.budget.maxDurationMs) {
      this._markExhausted('durationMs', `Investigation time budget of ${this.budget.maxDurationMs}ms exhausted.`);
    }
    return this.isExhausted;
  }

  /**
   * Check if a specific dimension can accommodate additional units.
   */
  canConsume(dimension, amount = 1) {
    if (this.isExhausted) return false;
    if (this.tick()) return false;

    switch (dimension) {
      case 'pages':
        return this.consumed.pages + amount <= this.budget.maxPages;
      case 'interactions':
        return this.consumed.interactions + amount <= this.budget.maxInteractions;
      case 'networkRequests':
        return this.consumed.networkRequests + amount <= this.budget.maxNetworkRequests;
      case 'redirectDepth':
        return this.consumed.redirectDepth + amount <= this.budget.maxRedirectDepth;
      case 'screenshots':
        return this.consumed.screenshots + amount <= this.budget.maxScreenshots;
      case 'activeTasks':
        return this.consumed.activeTasks + amount <= this.budget.maxConcurrentTasks;
      default:
        return true;
    }
  }

  /**
   * Attempt to consume units in a given dimension.
   * Returns true if permitted, false and marks exhausted if limit reached.
   */
  consume(dimension, amount = 1) {
    if (this.isExhausted) return false;
    this.tick();
    if (this.isExhausted) return false;

    if (!this.canConsume(dimension, amount)) {
      const limit = this._getLimit(dimension);
      this._markExhausted(dimension, `Budget limit reached for '${dimension}' (limit: ${limit}, requested: ${this.consumed[dimension] + amount}).`);
      return false;
    }

    this.consumed[dimension] += amount;
    return true;
  }

  /**
   * Release units (e.g. active tasks when finished).
   */
  release(dimension, amount = 1) {
    if (this.consumed[dimension] !== undefined) {
      this.consumed[dimension] = Math.max(0, this.consumed[dimension] - amount);
    }
  }

  _getLimit(dimension) {
    switch (dimension) {
      case 'durationMs': return this.budget.maxDurationMs;
      case 'pages': return this.budget.maxPages;
      case 'interactions': return this.budget.maxInteractions;
      case 'networkRequests': return this.budget.maxNetworkRequests;
      case 'redirectDepth': return this.budget.maxRedirectDepth;
      case 'screenshots': return this.budget.maxScreenshots;
      case 'activeTasks': return this.budget.maxConcurrentTasks;
      default: return null;
    }
  }

  _markExhausted(dimension, reason) {
    if (this.isExhausted) return;
    this.isExhausted = true;
    this.exhaustedDimension = dimension;
    this.exhaustionReason = reason;

    if (typeof this.onBudgetExhausted === 'function') {
      try {
        this.onBudgetExhausted({
          dimension,
          reason,
          terminationReason: TERMINATION_REASON.BUDGET_EXHAUSTED,
          consumed: { ...this.consumed },
          budget: { ...this.budget }
        });
      } catch {
        // Safe watchdog
      }
    }
  }

  /**
   * Export snapshot of consumption vs budget.
   */
  snapshot() {
    this.tick();
    return {
      budget: { ...this.budget },
      consumed: { ...this.consumed },
      isExhausted: this.isExhausted,
      exhaustedDimension: this.exhaustedDimension,
      exhaustionReason: this.exhaustionReason,
      remainingMs: this.remainingMs,
      percentTimeUsed: Math.min(100, Math.round((this.consumed.durationMs / this.budget.maxDurationMs) * 100))
    };
  }
}
