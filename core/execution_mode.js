/**
 * Trust Layer — The one authoritative execution mode of a case with a live browser.
 *
 * A case is created either MANUAL (a person drives the browser; no investigator ever runs for it) or AUTONOMOUS (the
 * investigator drives; a person drives only after an explicit handover or at an access barrier). Exactly one
 * controller may issue browser actions at a time: USER, INVESTIGATOR or NOBODY. Every change is recorded.
 */
export const EXECUTION_MODE = Object.freeze({ MANUAL: 'MANUAL', AUTONOMOUS: 'AUTONOMOUS' });
export const CONTROLLER = Object.freeze({ USER: 'USER', INVESTIGATOR: 'INVESTIGATOR', NOBODY: 'NOBODY' });
export const EXECUTION_STATE = Object.freeze({
  CREATED: 'CREATED', MANUAL_BROWSER_STARTING: 'MANUAL_BROWSER_STARTING', MANUAL_BROWSER_ACTIVE: 'MANUAL_BROWSER_ACTIVE',
  AUTONOMOUS_STARTING: 'AUTONOMOUS_STARTING', AUTONOMOUS_RUNNING: 'AUTONOMOUS_RUNNING', AUTONOMOUS_PAUSED: 'AUTONOMOUS_PAUSED',
  HUMAN_INTERVENTION_REQUIRED: 'HUMAN_INTERVENTION_REQUIRED', MANUAL_HANDOVER: 'MANUAL_HANDOVER', COMPLETED: 'COMPLETED', STOPPED: 'STOPPED', FAILED: 'FAILED'
});
const S = EXECUTION_STATE;

const TRANSITIONS = {
  CREATED: [S.MANUAL_BROWSER_STARTING, S.AUTONOMOUS_STARTING],
  MANUAL_BROWSER_STARTING: [S.MANUAL_BROWSER_ACTIVE, S.STOPPED, S.FAILED],
  MANUAL_BROWSER_ACTIVE: [S.COMPLETED, S.STOPPED, S.FAILED],
  AUTONOMOUS_STARTING: [S.AUTONOMOUS_RUNNING, S.STOPPED, S.FAILED],
  // An autonomous investigation is read-only for the user: there is no take-over. A person who wants the browser stops the
  // investigation and starts a Manual Live Browser case, which is a different case with its own session.
  AUTONOMOUS_RUNNING: [S.AUTONOMOUS_PAUSED, S.HUMAN_INTERVENTION_REQUIRED, S.COMPLETED, S.STOPPED, S.FAILED],
  AUTONOMOUS_PAUSED: [S.AUTONOMOUS_RUNNING, S.COMPLETED, S.STOPPED, S.FAILED],
  HUMAN_INTERVENTION_REQUIRED: [S.AUTONOMOUS_RUNNING, S.COMPLETED, S.STOPPED, S.FAILED],
  MANUAL_HANDOVER: [S.STOPPED, S.FAILED],
  // A finished investigation may be continued in the same session; the browser may also be handed to the person.
  COMPLETED: [S.AUTONOMOUS_RUNNING, S.STOPPED, S.FAILED],
  STOPPED: [S.AUTONOMOUS_RUNNING],
  FAILED: [S.AUTONOMOUS_RUNNING, S.STOPPED]
};

const CONTROLLER_OF = {
  MANUAL_BROWSER_ACTIVE: CONTROLLER.USER, AUTONOMOUS_RUNNING: CONTROLLER.INVESTIGATOR
};

export function createExecution(mode, now = Date.now()) {
  if (!Object.values(EXECUTION_MODE).includes(mode)) throw new Error('Unknown execution mode.');
  return { mode, state: S.CREATED, controller: CONTROLLER.NOBODY, reason: null, history: [{ from: null, to: S.CREATED, actor: 'USER', reason: `Created as ${mode.toLowerCase()} case`, at: now }] };
}

/** @returns {boolean} false when the move is not allowed; nothing changes then. */
export function transition(execution, to, { actor = 'SYSTEM', reason = '', now = Date.now() } = {}) {
  if (!execution) return false;
  if (execution.state === to) return true;
  const manualOnly = to.startsWith('MANUAL_BROWSER'), autonomousOnly = to.startsWith('AUTONOMOUS') || to === S.MANUAL_HANDOVER || to === S.HUMAN_INTERVENTION_REQUIRED;
  if ((manualOnly && execution.mode !== EXECUTION_MODE.MANUAL) || (autonomousOnly && execution.mode !== EXECUTION_MODE.AUTONOMOUS)) return false;
  if (!(TRANSITIONS[execution.state] || []).includes(to)) return false;
  execution.history.push({ from: execution.state, to, actor, reason: String(reason).slice(0, 200), at: now });
  if (execution.history.length > 100) execution.history.splice(1, execution.history.length - 100);
  execution.state = to;
  execution.controller = CONTROLLER_OF[to] || CONTROLLER.NOBODY;
  execution.reason = String(reason).slice(0, 200) || null;
  return true;
}

const ENDED = ['ENDED', 'CANCELLED', 'FAILED', 'COMPLETED'];

/**
 * Brings the state up to date with what the browser session and the investigator report. Handover and resume are
 * explicit requests and are never inferred here.
 */
export function reconcile(execution, { sessionStatus = null, investigator = null } = {}, now = Date.now()) {
  if (!execution) return execution;
  const move = (to, reason) => transition(execution, to, { reason, now });
  if (execution.state === S.CREATED) move(execution.mode === EXECUTION_MODE.MANUAL ? S.MANUAL_BROWSER_STARTING : S.AUTONOMOUS_STARTING, 'Browser session requested');
  if (execution.mode === EXECUTION_MODE.MANUAL) {
    if (sessionStatus === 'RUNNING') move(S.MANUAL_BROWSER_ACTIVE, 'Isolated browser ready');
    else if (sessionStatus === 'FAILED') move(S.FAILED, 'The isolated browser failed');
    else if (ENDED.includes(sessionStatus)) move(S.STOPPED, 'The browser session ended');
    return execution;
  }
  if (!investigator) {
    if (sessionStatus === 'FAILED') move(S.FAILED, 'The isolated browser failed before the investigation started');
    else if (ENDED.includes(sessionStatus)) move(S.STOPPED, 'The browser session ended before the investigation started');
    return execution;
  }
  const { status, paused, barrier } = investigator;
  // A browser that has ended cannot be handed over, paused or running, whatever the investigator last said.
  if (ENDED.includes(sessionStatus) && ![S.COMPLETED, S.STOPPED, S.FAILED].includes(execution.state)) {
    move(sessionStatus === 'FAILED' || status === 'FAILED' ? S.FAILED : status === 'COMPLETED' && execution.state !== S.MANUAL_HANDOVER ? S.COMPLETED : S.STOPPED, 'The browser session ended');
    return execution;
  }
  if (status === 'STOPPED' && execution.state !== S.STOPPED) { if (execution.state === S.AUTONOMOUS_STARTING) move(S.AUTONOMOUS_RUNNING, 'Investigator ran'); move(S.STOPPED, investigator.stopReason || 'The investigation stopped'); return execution; }
  if (status === 'RUNNING') {
    if (execution.state === S.MANUAL_HANDOVER) return execution;
    // A run exists, so it has started, even if it is already waiting.
    if ([S.AUTONOMOUS_STARTING, S.COMPLETED, S.STOPPED, S.FAILED].includes(execution.state)) move(S.AUTONOMOUS_RUNNING, 'Investigator running');
    if (barrier) move(S.HUMAN_INTERVENTION_REQUIRED, `Access barrier: ${barrier.type}`);
    else if (paused) { if (execution.state === S.AUTONOMOUS_RUNNING) move(S.AUTONOMOUS_PAUSED, 'Paused by the user'); }
    else move(S.AUTONOMOUS_RUNNING, 'Investigator running');
    return execution;
  }
  if (execution.state === S.AUTONOMOUS_STARTING) move(S.AUTONOMOUS_RUNNING, 'Investigator ran');
  if (status === 'FAILED') move(S.FAILED, investigator.stopReason || 'The investigation failed');
  else if (status === 'CANCELLED') move(S.STOPPED, 'Investigation stopped by the user');
  else if (execution.state !== S.MANUAL_HANDOVER && execution.state !== S.STOPPED) move(S.COMPLETED, 'Investigation finished');
  return execution;
}

/** Whether a person's browser action may be sent now. Cases without an execution record predate it. */
export function userMayAct(execution) {
  return !execution || execution.controller === CONTROLLER.USER;
}
export function investigatorMayAct(execution) {
  return !execution || execution.controller === CONTROLLER.INVESTIGATOR;
}
