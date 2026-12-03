/**
 * Trust Layer — Intelligence Task Scheduler
 * Priority-managed, dependency-resolving, concurrent task executor.
 * Handles graceful task failure, budget limits, and cooperative cancellation.
 */

import { TASK_STATUS, TASK_PRIORITY } from './contracts.js';

export class TaskScheduler {
  constructor({ budgetTracker, concurrency = 4, abortSignal = null, onEvent = null } = {}) {
    this.budgetTracker = budgetTracker;
    this.concurrency = concurrency;
    this.abortSignal = abortSignal;
    this.onEvent = onEvent;

    this.tasks = new Map(); // id -> IntelligenceTask
    this.taskRunners = new Map(); // id -> fn(inputs, signal)
    this.results = new Map(); // id -> TaskResult
    this.runningCount = 0;
    this.isCancelled = false;
    this.activeTaskControllers = new Set();
    this.cancelReason = null;
    this.parentAbortHandler = null;

    if (this.abortSignal) {
      this.parentAbortHandler = () => this.cancel('Orchestrator aborted');
      if (this.abortSignal.aborted) this.parentAbortHandler();
      else this.abortSignal.addEventListener('abort', this.parentAbortHandler, { once: true });
    }
  }

  _emit(event, data) {
    if (typeof this.onEvent === 'function') {
      try { this.onEvent(event, data); } catch {}
    }
  }

  /**
   * Register a task and its execution function.
   */
  schedule(task, runnerFn) {
    if (this.isCancelled) {
      task.status = TASK_STATUS.CANCELLED;
      return;
    }
    if (typeof runnerFn !== 'function') {
      throw new TypeError(`Runner for task '${task.id}' must be a function.`);
    }

    this.tasks.set(task.id, task);
    this.taskRunners.set(task.id, runnerFn);
    this._emit('task_scheduled', { task });
  }

  /**
   * Cancel all pending or scheduled tasks.
   */
  cancel(reason = 'Cancelled by orchestrator') {
    this.isCancelled = true;
    this.cancelReason = reason;
    for (const controller of this.activeTaskControllers) {
      if (!controller.signal.aborted) controller.abort(reason);
    }
    for (const [id, task] of this.tasks.entries()) {
      if (task.status === TASK_STATUS.SCHEDULED) {
        task.status = TASK_STATUS.CANCELLED;
        task.error = reason;
        this._emit('task_cancelled', { taskId: id, reason });
      }
    }
  }

  /**
   * Execute all scheduled tasks resolving dependencies and priorities.
   * Returns a map of taskId -> TaskResult.
   */
  async executeAll() {
    const pendingTaskIds = new Set(this.tasks.keys());
    let budgetTimer = null;
    if (this.budgetTracker && !this.budgetTracker.isExhausted) {
      budgetTimer = setTimeout(() => {
        this.budgetTracker.tick();
        this.cancel(this.budgetTracker.exhaustionReason || 'Investigation time budget exhausted.');
      }, this.budgetTracker.remainingMs);
    }

    try {
    while (pendingTaskIds.size > 0 && !this.isCancelled) {
      // Check if resource budget was exhausted
      if (this.budgetTracker && this.budgetTracker.isExhausted) {
        for (const id of pendingTaskIds) {
          const task = this.tasks.get(id);
          if (task.status === TASK_STATUS.SCHEDULED) {
            task.status = TASK_STATUS.SKIPPED;
            task.error = `Skipped: budget exhausted (${this.budgetTracker.exhaustionReason})`;
            this.results.set(id, {
              taskId: id,
              serviceId: task.serviceId,
              status: TASK_STATUS.SKIPPED,
              error: task.error,
              output: null
            });
            this._emit('task_skipped', { taskId: id, reason: task.error });
          }
          pendingTaskIds.delete(id);
        }
        break;
      }

      // Find ready tasks: all dependencies completed successfully
      const readyTasks = [];
      for (const id of pendingTaskIds) {
        const task = this.tasks.get(id);
        if (task.status !== TASK_STATUS.SCHEDULED) {
          pendingTaskIds.delete(id);
          continue;
        }

        const depsSatisfied = task.dependencies.every(depId => {
          const res = this.results.get(depId);
          return res && res.status === TASK_STATUS.COMPLETED;
        });

        const anyDepFailed = task.dependencies.some(depId => {
          const res = this.results.get(depId);
          return res && (res.status === TASK_STATUS.FAILED || res.status === TASK_STATUS.SKIPPED || res.status === TASK_STATUS.CANCELLED);
        });

        if (anyDepFailed) {
          task.status = TASK_STATUS.SKIPPED;
          task.error = 'Dependency failed or was skipped.';
          this.results.set(id, {
            taskId: id,
            serviceId: task.serviceId,
            status: TASK_STATUS.SKIPPED,
            error: task.error,
            output: null
          });
          pendingTaskIds.delete(id);
          this._emit('task_skipped', { taskId: id, reason: task.error });
          continue;
        }

        if (depsSatisfied) {
          readyTasks.push(task);
        }
      }

      if (readyTasks.length === 0) {
        // Either all finished or circular dependency / deadlock
        if (pendingTaskIds.size > 0) {
          for (const id of pendingTaskIds) {
            const task = this.tasks.get(id);
            task.status = TASK_STATUS.FAILED;
            task.error = 'Unresolvable dependency or deadlock.';
            this.results.set(id, { taskId: id, serviceId: task.serviceId, status: TASK_STATUS.FAILED, error: task.error });
          }
          pendingTaskIds.clear();
        }
        break;
      }

      // Sort by priority (lowest number = highest priority: IMMEDIATE 0 < HIGH 1 < NORMAL 2 < BACKGROUND 3)
      readyTasks.sort((a, b) => a.priority - b.priority);

      // Determine batch size according to concurrency limit and active tasks budget
      const availableSlots = Math.max(1, this.concurrency - this.runningCount);
      const batch = readyTasks.slice(0, availableSlots);

      // Execute batch concurrently
      const executions = batch.map(task => {
        pendingTaskIds.delete(task.id);
        return this._executeTask(task);
      });

      await Promise.all(executions);
    }

    return this.results;
    } finally {
      if (budgetTimer) clearTimeout(budgetTimer);
      if (this.abortSignal && this.parentAbortHandler) {
        this.abortSignal.removeEventListener('abort', this.parentAbortHandler);
      }
    }
  }

  async _executeTask(task) {
    if (this.isCancelled || (this.budgetTracker && this.budgetTracker.isExhausted)) {
      task.status = TASK_STATUS.SKIPPED;
      const res = {
        taskId: task.id,
        serviceId: task.serviceId,
        status: TASK_STATUS.SKIPPED,
        error: 'Execution skipped due to cancellation or budget exhaustion.',
        output: null
      };
      this.results.set(task.id, res);
      return res;
    }

    const runner = this.taskRunners.get(task.id);
    if (!runner) {
      task.status = TASK_STATUS.FAILED;
      const res = { taskId: task.id, serviceId: task.serviceId, status: TASK_STATUS.FAILED, error: 'No runner registered.' };
      this.results.set(task.id, res);
      return res;
    }

    this.runningCount++;
    if (this.budgetTracker) this.budgetTracker.consume('activeTasks', 1);

    task.status = TASK_STATUS.RUNNING;
    task.startedAt = Date.now();
    this._emit('task_started', { taskId: task.id, serviceId: task.serviceId });

    // Assemble input context: merge explicit task inputs with outputs of completed dependency tasks
    const resolvedInputs = { ...task.inputs };
    for (const depId of task.dependencies) {
      const depRes = this.results.get(depId);
      if (depRes && depRes.output) {
        resolvedInputs[depId] = depRes.output;
      }
    }

    // Set up task timeout and link to parent abortSignal
    const controller = new AbortController();
    this.activeTaskControllers.add(controller);
    let onParentAbort = null;
    if (this.abortSignal) {
      if (this.abortSignal.aborted) {
        controller.abort(this.abortSignal.reason);
      } else {
        onParentAbort = () => controller.abort(this.abortSignal.reason);
        this.abortSignal.addEventListener('abort', onParentAbort);
      }
    }
    let abortKind = null;
    const remainingMs = this.budgetTracker ? this.budgetTracker.remainingMs : Infinity;
    const taskDeadlineMs = Math.min(task.timeoutMs, remainingMs);
    const timeoutTimer = setTimeout(() => {
      abortKind = taskDeadlineMs < remainingMs ? 'TASK_TIMEOUT' : 'BUDGET_TIMEOUT';
      if (abortKind === 'BUDGET_TIMEOUT') {
        this.budgetTracker?.tick();
        this.cancel(this.budgetTracker?.exhaustionReason || 'Investigation time budget exhausted.');
      } else if (!controller.signal.aborted) controller.abort('Task timeout');
    }, taskDeadlineMs);

    let abortListener;
    const aborted = new Promise(resolve => {
      abortListener = () => resolve({ kind: 'aborted' });
      if (controller.signal.aborted) abortListener();
      else controller.signal.addEventListener('abort', abortListener, { once: true });
    });
    // Race the runner against cancellation. A non-cooperative runner may finish
    // later, but it cannot hold the scheduler open or produce an unhandled reject.
    const running = Promise.resolve()
      .then(() => runner(resolvedInputs, controller.signal))
      .then(output => ({ kind: 'completed', output }), error => ({ kind: 'failed', error }));

    let result;
    try {
      const outcome = await Promise.race([running, aborted]);
      task.completedAt = Date.now();
      if (outcome.kind === 'completed') {
        task.status = TASK_STATUS.COMPLETED;
        result = { taskId: task.id, serviceId: task.serviceId, status: TASK_STATUS.COMPLETED,
          output: outcome.output, durationMs: task.completedAt - task.startedAt, error: null };
        this._emit('task_completed', { taskId: task.id, durationMs: result.durationMs });
      } else {
        const wasParentAbort = this.abortSignal?.aborted;
        const wasBudgetAbort = this.budgetTracker?.isExhausted || abortKind === 'BUDGET_TIMEOUT';
        const wasTimeout = abortKind === 'TASK_TIMEOUT' || wasBudgetAbort;
        task.status = wasParentAbort ? TASK_STATUS.CANCELLED
          : (wasTimeout ? TASK_STATUS.TIMED_OUT : TASK_STATUS.FAILED);
        const error = outcome.kind === 'failed'
          ? (outcome.error instanceof Error ? outcome.error.message : String(outcome.error))
          : (wasParentAbort ? 'Task cancelled by orchestrator abort'
            : (wasBudgetAbort ? 'Investigation time budget exhausted.' : `Task timed out after ${task.timeoutMs}ms`));
        result = { taskId: task.id, serviceId: task.serviceId, status: task.status,
          output: null, durationMs: task.completedAt - task.startedAt, error };
        this._emit('task_failed', { taskId: task.id, error, wasTimeout, wasCancelled: wasParentAbort });
      }
    } finally {
      controller.signal.removeEventListener('abort', abortListener);
      if (this.abortSignal && onParentAbort) {
        this.abortSignal.removeEventListener('abort', onParentAbort);
      }
      clearTimeout(timeoutTimer);
      this.activeTaskControllers.delete(controller);
      this.runningCount--;
      if (this.budgetTracker) this.budgetTracker.release('activeTasks', 1);
    }

    this.results.set(task.id, result);
    return result;
  }
}
