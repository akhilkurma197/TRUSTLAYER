import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { chromium } from 'playwright';
import { createApp } from '../backend/server.js';
import { buildUrlAssessmentView } from '../core/url_assessment_view.js';

test('the API view carries the rule engine score, risk index and per-rule points, and never turns a missing score into zero', () => {
  const view = buildUrlAssessmentView({ assessment: { state: 'CAUTION' }, urlAssessment: { decision: 'CAUTION', riskCategory: 'CAUTION', riskIndex: 41,
    rules: { ruleScore: 38, classification: 'SUSPICIOUS', configVersion: '2.0.0', rulesTriggered: [{ ruleId: 'R1', name: 'SOME_RULE', severity: 'MEDIUM', contribution: 20, explanation: 'why' }] } } }, { analysisId: 'a', requestedUrl: 'https://x.test/' });
  assert.equal(view.indicators.ruleScore, 38);
  assert.equal(view.security.riskIndex, 41);
  assert.equal(view.security.riskCategory, 'CAUTION');
  assert.equal(view.indicators.rules[0].contribution, 20);
  const none = buildUrlAssessmentView({ assessment: { state: 'INSUFFICIENT_INFORMATION' } }, { analysisId: 'b', requestedUrl: 'https://x.test/' });
  assert.equal(none.security.riskIndex, null, 'no score is null, not 0');
  assert.equal(none.indicators.ruleScore, null);
});

// The Command Centre in a real Chrome: a case run through the orchestrator keeps its result in urlAssessment only.
test('the Command Centre reads the canonical URL assessment and lists the rules that fired with their points', async () => {
  const server = createApp({ apiToken: randomBytes(32).toString('base64url'), localDevelopmentAuth: true, cases: new Map(), investigateCase: async () => {} }).listen(0, '127.0.0.1');
  await new Promise(r => server.once('listening', r));
  let browser;
  try {
    browser = await chromium.launch({ channel: 'chrome', headless: true });
    const page = await (await browser.newContext({ viewport: { width: 1400, height: 900 } })).newPage();
    await page.goto(`http://127.0.0.1:${server.address().port}/investigation.html`);
    await page.waitForFunction(() => typeof window.renderCommandSummary === 'function' || typeof renderCommandSummary === 'function');
    const text = await page.evaluate(() => {
      const schema = { id: 'TL-X', coverage: {}, ruleEngineResult: null, urlDecision: null, urlRiskAssessment: null,
        urlAssessment: { riskCategory: 'HIGH_RISK', riskIndex: 87, explanation: 'Looks like impersonation.', ml: { probabilityPhishing: 0.93 },
          rules: { ruleScore: 62, classification: 'PHISHING', rulesTriggered: [{ ruleId: 'R1', name: 'BRAND_MISMATCH', category: 'IDENTITY', severity: 'CRITICAL', contribution: 40, explanation: 'Brand in a subdomain.' }, { ruleId: 'R2', name: 'ABUSE_TLD', category: 'HOST', severity: 'MEDIUM', contribution: 22, explanation: 'Abused TLD.' }] } },
        liveInspection: { finalUrl: 'https://a.test/x', httpStatus: 200, networkEvents: [{ url: 'https://c.test/1' }, { url: 'https://c.test/2' }], blockedRequests: [{ method: 'POST', url: 'https://c.test/p' }, { method: 'POST', url: 'https://c.test/p' }] },
        interactiveSession: { events: new Array(300).fill({ type: 'network_completed' }) } };
      renderCommandSummary(schema);
      return { text: document.getElementById('ov-command-summary').innerText, display: getComputedStyle(document.getElementById('ov-command-summary')).display, risk: describeUrlRisk(schema).indexText };
    });
    assert.notEqual(text.display, 'none');
    assert.equal(text.risk, '87 / 100', 'the risk index is read from the canonical assessment, not shown as not scored');
    assert.match(text.text, /62 \/ 100\s+Rule engine score/);
    assert.match(text.text, /BRAND_MISMATCH[\s\S]*\+40/);
    assert.match(text.text, /ABUSE_TLD[\s\S]*\+22/);
    assert.match(text.text, /93\.0%/);
    assert.match(text.text, /c\.test · 2 requests/, 'destinations are grouped with counts');
    assert.match(text.text, /POST c\.test · 2×/, 'repeated blocked requests are one line with a count');
    assert.match(text.text, /300 × network completed/, 'hundreds of identical events are counted, not listed');
    assert.equal((text.text.match(/network completed/g) || []).length, 1, 'the 300 events are one summary line, not 300 lines');
  } finally { await browser?.close(); server.close(); }
});
