/**
 * Trust Layer — Shared Intelligence Service Registry
 * Central catalog of all intelligence service providers.
 * Provides standard metadata, capability declarations, and invocation interfaces.
 */

import { EXECUTION_PROFILE, SERVICE_COST, EPISTEMIC_TIER } from './contracts.js';

export class IntelligenceServiceRegistry {
  constructor() {
    this.services = new Map(); // id -> service descriptor
  }

  /**
   * Register an intelligence service.
   */
  register(service) {
    if (!service || typeof service !== 'object') throw new TypeError('Service descriptor must be an object.');
    if (typeof service.id !== 'string' || !service.id) throw new TypeError('Service must have an id.');
    if (typeof service.name !== 'string' || !service.name) throw new TypeError('Service must have a name.');
    if (typeof service.execute !== 'function') throw new TypeError(`Service '${service.id}' must provide an execute() method.`);

    const normalized = {
      id: service.id,
      name: service.name,
      description: service.description || '',
      requiredInputs: Array.isArray(service.requiredInputs) ? service.requiredInputs : [],
      consumedEvidence: Array.isArray(service.consumedEvidence) ? service.consumedEvidence : [],
      producedEvidence: Array.isArray(service.producedEvidence) ? service.producedEvidence : [],
      executionCost: Object.values(SERVICE_COST).includes(service.executionCost) ? service.executionCost : SERVICE_COST.LOW,
      applicableProfiles: Array.isArray(service.applicableProfiles) ? service.applicableProfiles : [EXECUTION_PROFILE.QUICK_PROTECTION, EXECUTION_PROFILE.DEEP_INVESTIGATION],
      supportedConfidenceSemantics: Array.isArray(service.supportedConfidenceSemantics) ? service.supportedConfidenceSemantics : ['LOW', 'MEDIUM', 'HIGH'],
      epistemicTier: Object.values(EPISTEMIC_TIER).includes(service.epistemicTier) ? service.epistemicTier : EPISTEMIC_TIER.INFERRED,
      execute: service.execute.bind(service),
      getUnavailableState: typeof service.getUnavailableState === 'function'
        ? service.getUnavailableState.bind(service)
        : (reason) => ({ status: 'UNAVAILABLE', reason: reason || 'Service unavailable' })
    };

    this.services.set(service.id, normalized);
    return this;
  }

  get(id) {
    return this.services.get(id) || null;
  }

  has(id) {
    return this.services.has(id);
  }

  /**
   * Get all services applicable to a specific execution profile.
   */
  getServicesForProfile(profile) {
    const list = [];
    for (const service of this.services.values()) {
      if (service.applicableProfiles.includes(profile)) {
        list.push(service);
      }
    }
    return list;
  }

  getAll() {
    return Array.from(this.services.values());
  }
}
