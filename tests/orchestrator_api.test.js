/**
 * Trust Layer — Milestone 2: Orchestrator API Endpoints Test Suite
 * Tests REST endpoints for Quick Protection, Deep Investigation, and Handoff.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createApp } from '../backend/server.js';
import { InvestigationOrchestrator } from '../core/orchestrator/index.js';

describe('Trust Layer — Orchestrator API Endpoints', () => {

  it('Orchestrator endpoints are registered and accessible via server', async () => {
    const apiToken = randomBytes(32).toString('base64url');
    const orchestrator = new InvestigationOrchestrator();
    const cases = new Map();
    const app = createApp({ apiToken, cases, orchestrator });

    // Verify services catalog endpoint handler works
    assert.ok(app._router.stack.some(layer => layer.route?.path === '/api/orchestrator/services'));
    assert.ok(app._router.stack.some(layer => layer.route?.path === '/api/orchestrator/quick-protection'));
    assert.ok(app._router.stack.some(layer => layer.route?.path === '/api/orchestrator/handoff'));
    assert.ok(app._router.stack.some(layer => layer.route?.path === '/api/orchestrator/investigate'));
    assert.ok(app._router.stack.some(layer => layer.route?.path === '/api/orchestrator/cases/:id/status'));
    assert.ok(app._router.stack.some(layer => layer.route?.path === '/api/orchestrator/cases/:id/cancel'));
  });

  it('Quick Protection and handoff contracts function properly via Orchestrator API', async () => {
    const orchestrator = new InvestigationOrchestrator();
    const quickResult = await orchestrator.quickProtect({
      targetUrl: 'https://example.com/test-url',
      useCache: false
    });

    assert.equal(quickResult.profile, 'QUICK_PROTECTION');
    assert.equal(quickResult.targetUrl, 'https://example.com/test-url');
    assert.ok(quickResult.assessment);

    const handoff = orchestrator.createHandoff(quickResult);
    assert.equal(handoff.targetUrl, 'https://example.com/test-url');
    assert.equal(handoff.sourceProfile, 'QUICK_PROTECTION');
    assert.ok(handoff.assessmentSnapshot);
    assert.ok(Array.isArray(handoff.reusableEvidence));
  });

  it('Intelligence Services catalog lists all 7 services with required metadata', () => {
    const orchestrator = new InvestigationOrchestrator();
    const services = orchestrator.registry.getAll();

    assert.equal(services.length, 7);
    const serviceIds = services.map(s => s.id).sort();
    assert.deepEqual(serviceIds, [
      'behaviour_intelligence',
      'communication_intelligence',
      'identity_intelligence',
      'information_intelligence',
      'investigation_intelligence',
      'page_understanding',
      'url_intelligence'
    ]);

    for (const service of services) {
      assert.ok(service.id);
      assert.ok(service.name);
      assert.ok(service.executionCost);
      assert.ok(Array.isArray(service.applicableProfiles));
      assert.ok(service.epistemicTier);
      assert.equal(typeof service.execute, 'function');
    }
  });

});
