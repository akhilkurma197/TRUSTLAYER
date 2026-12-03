import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { createApp } from '../backend/server.js';

// Regression: the Mode C -> orchestrator integration once attached an event function
// to icase.schema. The interactive pipeline structuredClone()s the schema, so every
// Mode C case failed with DataCloneError right after the isolated browser was ready.
// Runs without Docker: the Mode C pipeline is replaced by an inspector of the case.
for (const variant of [{ interactive: true }, { autonomousObservation: true }, {}]) {
  test(`Mode C case schema stays structured-cloneable (${Object.keys(variant)[0] || 'non-interactive'})`, async () => {
    const apiToken = randomBytes(32).toString('base64url');
    const observed = [];
    const server = createApp({ apiToken, cases: new Map(), investigateCase: async icase => {
      let cloneError = null;
      try { structuredClone(icase.schema); } catch (error) { cloneError = error; }
      observed.push({ cloneError, hasEnrichment: typeof icase._postObservationEnrichment === 'function',
        functionKeys: Object.entries(icase.schema).filter(([, value]) => typeof value === 'function').map(([key]) => key) });
    } }).listen(0, '127.0.0.1');
    await new Promise(resolve => server.once('listening', resolve));
    try {
      const response = await fetch(`http://127.0.0.1:${server.address().port}/api/cases`, {
        method: 'POST', headers: { Authorization: `Bearer ${apiToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: 'https://example.com/', inspectionMode: 'ISOLATED_LIVE', consentConfirmed: true, ...variant })
      });
      assert.equal(response.status, 201);
      for (let i = 0; i < 50 && !observed.length; i++) await new Promise(resolve => setTimeout(resolve, 10));
      assert.equal(observed.length, 1, 'the Mode C pipeline was invoked');
      assert.equal(observed[0].hasEnrichment, true, 'specialist enrichment is still attached (off-schema)');
      assert.deepEqual(observed[0].functionKeys, [], 'no function properties on the case schema');
      assert.equal(observed[0].cloneError, null, 'structuredClone(icase.schema) must succeed');
    } finally {
      server.closeAllConnections();
      await new Promise(resolve => server.close(resolve));
    }
  });
}
