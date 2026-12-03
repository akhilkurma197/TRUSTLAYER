/**
 * Trust Layer 2.0 — Isolated-session driver for the AI investigator.
 *
 * The only path from the investigator to a browser: the existing LiveJobController
 * stdin protocol, tagged with the AI_INVESTIGATOR actor. Supervisor budgets,
 * SSRF validation, the worker route policy and the egress proxy all still apply.
 */
import { randomBytes } from 'node:crypto';
import { INVESTIGATOR_ACTOR } from './investigator_actions.js';

export class LiveSessionDriver {
  constructor(controller, caseId, { onAction } = {}) {
    this.controller = controller;
    this.caseId = caseId;
    this.onAction = onAction;
    this.actions = 0;
  }

  async act(action) {
    const correlationId = `ai${randomBytes(8).toString('hex')}`;
    this.actions++;
    const result = await this.controller.interact(this.caseId, action, correlationId, { actor: INVESTIGATOR_ACTOR });
    try { this.onAction?.({ action: action.type, ok: result?.ok === true, errorCode: result?.errorCode || null, correlationId }); } catch {}
    return result;
  }
}
