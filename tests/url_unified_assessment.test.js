// One URL assessment for the case, the extension and the backend: consistent category and number, never a fake zero.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { InvestigationEngine } from '../core/investigation_engine.js';
import { RISK_BANDS, riskIndex, URLDecisionEngine } from '../core/url/url_decision_engine.js';

const evaluate = targetUrl => URLDecisionEngine.evaluateUrl({ targetUrl });
const names = result => result.rules.rulesTriggered.map(r => r.name);

test('the risk index sits inside its category band and is absent when nothing can be claimed', () => {
  for (const [category, [low, high]] of Object.entries(RISK_BANDS)) {
    for (const [p, points] of [[0, 0], [0.5, 20], [1, 100], [null, 40]]) {
      const index = riskIndex(category, p, points);
      assert.ok(index >= low && index <= high, `${category} ${p} ${points} -> ${index}`);
    }
  }
  assert.equal(riskIndex('INSUFFICIENT_EVIDENCE', 0.9, 20), null);
  assert.equal(riskIndex('ANALYSIS_FAILED', null, 0), null);
  const broken = evaluate('ht!tp://bad url');
  assert.equal(broken.riskIndex, null);
  const reserved = evaluate('https://anything.invalid/');
  assert.equal(reserved.ml.probabilityPhishing, null, 'an unavailable model is not a zero');
});

test('no URL is ever suspicious with a score of zero, and the case shows the same result as the extension', async () => {
  const urls = ['http://123movies-free.stream/film', 'https://torrent-cracked-software.top/download/setup.exe', 'https://paypal.com.account-verify.info/signin',
    'http://185.23.14.9/login', 'https://www.wikipedia.org/', 'https://bit.ly/3abcde', 'https://anything.invalid/'];
  for (const url of urls) {
    const decision = evaluate(url);
    const icase = InvestigationEngine.createCase(url);
    await InvestigationEngine.investigate(icase);
    assert.equal(icase.schema.urlDecision.category, decision.riskCategory, url);
    assert.equal(icase.schema.urlDecision.index, decision.riskIndex, url);
    assert.equal(icase.schema.urlRiskAssessment.riskIndex, decision.riskIndex, url);
    if (['HIGH_RISK', 'SUSPICIOUS', 'CAUTION'].includes(decision.riskCategory)) assert.ok(decision.riskIndex >= 25, url);
  }
});

test('rules survive a low or missing model score, and the disagreement is stated', () => {
  const result = evaluate('https://www.paypall.com/signin');
  assert.equal(result.riskCategory, 'HIGH_RISK');
  assert.ok(result.finalAssessment.conflicts.some(c => /not overruled/.test(c)));
});

test('look-alike letters, many parameters and redirects to sign-in elsewhere are noticed', () => {
  assert.ok(names(evaluate('https://arnazon.com/')).includes('LOOKALIKE_LETTER_SEQUENCE'));
  assert.ok(!names(evaluate('https://www.amazon.com/')).includes('LOOKALIKE_LETTER_SEQUENCE'));
  assert.ok(names(evaluate(`https://shop-example.com/x?${'abcdefghijk'.split('').map(k => `${k}=1`).join('&')}`)).includes('MANY_QUERY_PARAMETERS'));
  assert.ok(names(evaluate('https://site.example.org/go?redirect=http://other.test/login')).includes('REDIRECT_TO_SIGN_IN_ELSEWHERE'));
});

test('a piracy-looking address gets a content note, not extra phishing risk', () => {
  const note = evaluate('https://torrent-example-films.com/');
  assert.equal(note.finalAssessment.notes.length, 1);
  assert.match(note.finalAssessment.notes[0], /not evidence of phishing/);
  assert.equal(evaluate('https://www.wikipedia.org/wiki/Torrent_file').finalAssessment.notes.length, 0, 'a listed or ordinary site is not annotated');
});
