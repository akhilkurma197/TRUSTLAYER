import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import { chromium } from 'playwright';
import { collectDomSemantics } from '../core/intelligence/dom_semantics_snapshot.js';
import { buildPageUnderstanding, classifyField } from '../core/intelligence/page_understanding.js';

const dir = new URL('./fixtures/page_intent/', import.meta.url);
const manifest = JSON.parse(fs.readFileSync(new URL('fixtures.json', dir), 'utf8'));

async function analyseFixtures() {
  const browser = await chromium.launch({ headless: true });
  const results = [];
  try {
    const context = await browser.newContext();
    const page = await context.newPage();
    // Serve fixtures at realistic origins; block every other request.
    const served = new Map(manifest.fixtures.map(f => [f.url, fs.readFileSync(new URL(f.file, dir), 'utf8')]));
    await page.route('**/*', route => {
      const body = served.get(route.request().url());
      return body ? route.fulfill({ status: 200, contentType: 'text/html', body }) : route.abort();
    });
    for (const fixture of manifest.fixtures) {
      await page.goto(fixture.url, { waitUntil: 'domcontentloaded' });
      // Type into a field first: the collector must never return entered values.
      const firstInput = page.locator('input:not([type=hidden]):not([type=checkbox])').first();
      if (await firstInput.count()) await firstInput.fill('SECRET-VALUE-9f3a');
      const semantics = await page.evaluate(collectDomSemantics, {});
      results.push({ fixture, semantics, understanding: buildPageUnderstanding({ semantics }) });
    }
  } finally { await browser.close(); }
  return results;
}

test('structured page understanding on labelled fixtures (real Chromium)', async () => {
  const results = await analyseFixtures();
  let purposeCorrect = 0, infoTP = 0, infoFP = 0, infoFN = 0, concernTP = 0, concernFP = 0, concernFN = 0;
  const failures = [];
  for (const { fixture, semantics, understanding } of results) {
    assert.equal(JSON.stringify(semantics).includes('SECRET-VALUE-9f3a'), false, `${fixture.file}: entered value leaked into DOM semantics`);
    assert.equal(JSON.stringify(understanding).includes('SECRET-VALUE-9f3a'), false);
    assert.equal(understanding.status, 'COMPLETED');
    const accepted = fixture.primaryAnyOf || [fixture.primary];
    if (accepted.includes(understanding.primaryPurpose)) purposeCorrect++; else failures.push(`${fixture.file}: purpose ${understanding.primaryPurpose}, expected ${accepted.join('|')}`);
    for (const s of fixture.secondary || []) if (!understanding.purposes.some(p => p.purpose === s)) failures.push(`${fixture.file}: missing secondary ${s}`);
    const got = new Set(understanding.informationRequested.map(i => i.type));
    for (const t of fixture.info) got.has(t) ? infoTP++ : (infoFN++, failures.push(`${fixture.file}: missed info ${t}`));
    for (const t of got) if (!fixture.info.includes(t)) { infoFP++; failures.push(`${fixture.file}: extra info ${t}`); }
    const codes = new Set(understanding.concerns.map(c => c.code));
    for (const c of fixture.concerns) codes.has(c) ? concernTP++ : (concernFN++, failures.push(`${fixture.file}: missed concern ${c}`));
    for (const c of codes) if (!fixture.concerns.includes(c)) { concernFP++; failures.push(`${fixture.file}: unexpected concern ${c}`); }
    // Every form destination is configured, never claimed as transmitted.
    for (const form of understanding.forms) assert.equal(form.destination.status, 'CONFIGURED');
    for (const j of understanding.journeys) assert.equal(j.status, 'INTERFACE_PRESENT');
  }
  const metrics = { fixtures: results.length, purposeAccuracy: purposeCorrect / results.length,
    infoPrecision: infoTP / (infoTP + infoFP || 1), infoRecall: infoTP / (infoTP + infoFN || 1), concernTP, concernFP, concernFN, failures };
  console.log(`PAGE_UNDERSTANDING_METRICS ${JSON.stringify(metrics)}`);
  assert.deepEqual(failures, []);
});

test('misleading fixture surfaces the cross-site credential destination without claiming transmission', async () => {
  const results = await analyseFixtures();
  const { understanding } = results.find(r => r.fixture.file === 'misleading.html');
  const concern = understanding.concerns.find(c => c.code === 'SENSITIVE_FORM_CROSS_SITE_DESTINATION');
  assert.match(concern.title, /submit to data-sink\.test/);
  assert.match(concern.doesNotProve, /transmitted/);
  assert.ok(understanding.destinations.some(d => d.site === 'data-sink.test' && d.relation === 'CROSS_SITE' && d.status === 'CONFIGURED'));
});

test('field classification prefers author-declared semantics and ignores non-information controls', () => {
  assert.deepEqual(classifyField({ type: 'text', autocomplete: 'one-time-code' }).type, 'OTP');
  assert.equal(classifyField({ type: 'text', autocomplete: 'cc-number' }).basis, 'DOM_OBSERVED');
  assert.equal(classifyField({ type: 'text', name: 'aadhaar_no' }).type, 'GOVERNMENT_ID');
  assert.equal(classifyField({ type: 'text', label: 'UPI ID' }).type, 'UPI_IDENTIFIER');
  assert.equal(classifyField({ type: 'checkbox', name: 'password_visible' }), null);
  assert.equal(classifyField({ type: 'password', hidden: true }), null);
});

test('no DOM snapshot yields NOT_AVAILABLE rather than an invented purpose', () => {
  const result = buildPageUnderstanding({ semantics: null });
  assert.equal(result.status, 'NOT_AVAILABLE');
  assert.ok(result.unknowns.length > 0);
});
