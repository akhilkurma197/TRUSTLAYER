import test from 'node:test';
import assert from 'node:assert/strict';
import { TaskScheduler } from '../core/orchestrator/task_scheduler.js';
import { ResourceBudgetTracker } from '../core/orchestrator/resource_budget.js';
import { createIntelligenceTask, createResourceBudget, EXECUTION_PROFILE } from '../core/orchestrator/contracts.js';

function task(id, timeoutMs = 5_000) {
  return createIntelligenceTask({ id, serviceId: id, timeoutMs });
}

test('task timeout aborts and settles a non-cooperative runner without awaiting it', async () => {
  const scheduler = new TaskScheduler();
  let observedSignal;
  scheduler.schedule(task('slow', 25), (_inputs, signal) => {
    observedSignal = signal;
    return new Promise(() => {});
  });

  const started = Date.now();
  const results = await scheduler.executeAll();
  assert.ok(Date.now() - started < 250, 'task timeout should settle promptly');
  assert.equal(observedSignal.aborted, true);
  assert.equal(results.get('slow').status, 'TIMED_OUT');
});

test('investigation deadline aborts active tasks and prevents pending work from starting', async () => {
  const budgetTracker = new ResourceBudgetTracker(createResourceBudget(EXECUTION_PROFILE.DEEP_INVESTIGATION, {
    maxDurationMs: 500
  }));
  const scheduler = new TaskScheduler({ budgetTracker, concurrency: 1 });
  let activeSignal;
  let pendingStarted = false;
  scheduler.schedule(task('active'), (_inputs, signal) => {
    activeSignal = signal;
    return new Promise(() => {});
  });
  scheduler.schedule({ ...task('pending'), dependencies: ['active'] }, () => { pendingStarted = true; });

  const started = Date.now();
  const results = await scheduler.executeAll();
  assert.ok(Date.now() - started < 1_200, 'investigation deadline should bound scheduler wait');
  assert.equal(activeSignal.aborted, true);
  assert.equal(budgetTracker.snapshot().isExhausted, true);
  assert.equal(results.get('active').status, 'TIMED_OUT');
  assert.equal(pendingStarted, false);
});

test('default deep-investigation budget aborts and settles active work at 60 seconds', async () => {
  const budgetTracker = new ResourceBudgetTracker(createResourceBudget(EXECUTION_PROFILE.DEEP_INVESTIGATION));
  const scheduler = new TaskScheduler({ budgetTracker });
  let activeSignal;
  scheduler.schedule(task('sixty-second-active', 120_000), (_inputs, signal) => {
    activeSignal = signal;
    return new Promise(() => {});
  });

  const started = Date.now();
  const results = await scheduler.executeAll();
  const elapsed = Date.now() - started;
  assert.ok(elapsed >= 59_000 && elapsed < 65_000, `expected the configured 60-second deadline, got ${elapsed}ms`);
  assert.equal(activeSignal.aborted, true);
  assert.equal(budgetTracker.snapshot().isExhausted, true);
  assert.equal(results.get('sixty-second-active').status, 'TIMED_OUT');
});

test('parent cancellation aborts active work and settles without waiting for its promise', async () => {
  const parent = new AbortController();
  const scheduler = new TaskScheduler({ abortSignal: parent.signal });
  let activeSignal;
  scheduler.schedule(task('active'), (_inputs, signal) => {
    activeSignal = signal;
    return new Promise(() => {});
  });

  const run = scheduler.executeAll();
  await new Promise(resolve => setTimeout(resolve, 5));
  parent.abort('test cancellation');
  const results = await run;
  assert.equal(activeSignal.aborted, true);
  assert.equal(results.get('active').status, 'CANCELLED');
});
