import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeContent, explainContent, buildInvestigationAssessment, STATUS } from '../core/investigator/content_intelligence.js';

const SITE = 'http://site.test';
const relation = origin => (origin === SITE ? 'FIRST_PARTY' : 'THIRD_PARTY');
const link = (name, href, extra = {}) => ({ tag: 'a', name, href: SITE + href.replace(SITE, ''), visible: true, hrefRoute: { routeShape: href.replace(SITE, '') }, ...extra });
const ext = (name, href) => ({ tag: 'a', name, href, visible: true, hrefRoute: { routeShape: new URL(href).pathname } });
const page = (over = {}) => ({ evidenceRef: 'ev-1', perception: { route: { routeShape: '/' }, visibleTextExcerpt: '', elements: [], overlays: [], health: { popups: 0 }, ...over } });
const ids = result => result.signals.map(s => s.id);

test('a deceptive page with a fake warning, a mismatched download and popups is elevated with an inference, not a verdict', () => {
  const result = analyzeContent({ relation, pages: [page({
    visibleTextExcerpt: 'WARNING: Your computer is infected! 3 viruses detected. Download the cleaner now. 100% safe and virus free.',
    elements: [ext('Download cleaner', 'http://files.example/cleaner.exe')], health: { popups: 3 },
    overlays: [{ coverage: 0.9, position: 'fixed', zIndex: 9999, hasCloseControl: false, text: 'Click allow to continue' }] })] });
  assert.ok(['ELEVATED', 'HIGH'].includes(result.level));
  for (const id of ['FAKE_SYSTEM_WARNING', 'DOWNLOAD_DESTINATION_MISMATCH', 'REPEATED_POPUPS', 'NO_WAY_TO_CLOSE', 'SAFETY_CLAIM']) assert.ok(ids(result).includes(id), id);
  assert.equal(result.signals.find(s => s.id === 'SAFETY_CLAIM').status, STATUS.UNVERIFIED_CLAIM);
  assert.ok(result.signals.every(s => s.status !== STATUS.CONFIRMED), 'content alone is never a confirmed finding');
  assert.ok(result.inferences.some(i => i.status === STATUS.INFERENCE && /not a confirmed finding/.test(i.text)));
  assert.ok(result.signals.every(s => s.why && s.what && s.where && Array.isArray(s.unknowns)));
  assert.ok(result.deception.some(d => d.kind === 'DOWNLOAD_DESTINATION_MISMATCH' && /cleaner/i.test(d.promise) && /files\.example/.test(d.actual)));
});

test('a legitimate free download from the same site is not suspicious', () => {
  const result = analyzeContent({ relation, pages: [page({ visibleTextExcerpt: 'Download our free desktop app. Free for personal use. Version 4.2.', elements: [link('Download for Windows', '/downloads/app-setup.exe')] })] });
  assert.equal(result.level, 'NONE');
  assert.equal(result.signals.length, 0);
  assert.ok(result.benign.some(b => b.id === 'ORDINARY_DOWNLOAD'));
});

test('ordinary advertising and a dismissible cookie notice raise no concern', () => {
  const result = analyzeContent({ relation, pages: [page({ visibleTextExcerpt: 'Today\'s news. Advertisement. We use cookies. Free shipping on orders over 500.',
    overlays: [{ coverage: 0.12, isFrame: true, src: 'http://ads.test/slot1', position: 'static', zIndex: 0 }, { coverage: 0.2, position: 'fixed', zIndex: 10, hasCloseControl: true, text: 'We use cookies' }] })] });
  assert.ok(['NONE', 'NOTES_ONLY'].includes(result.level));
  assert.ok(result.benign.some(b => b.id === 'EMBEDDED_THIRD_PARTY_CONTENT'));
  assert.ok(!ids(result).includes('NO_WAY_TO_CLOSE'));
});

test('a countdown on its own is a weak indicator and does not raise the level', () => {
  const result = analyzeContent({ relation, pages: [page({ visibleTextExcerpt: 'Summer sale. Offer ends today! Time left: 03:15' })] });
  assert.deepEqual(ids(result), ['URGENCY']);
  assert.equal(result.signals[0].strengthName, 'weak');
  assert.equal(result.level, 'NOTES_ONLY');
});

test('a dismiss-style control that leaves the site, and a label that names another site, are mismatches with the promise and the actual shown', () => {
  const result = analyzeContent({ relation, pages: [page({ elements: [ext('Close', 'http://ads.test/click'), ext('Open paypal.com account', 'http://evil.test/login')] })] });
  assert.deepEqual(ids(result).sort(), ['DECEPTIVE_CONTROL', 'LABEL_NAMES_OTHER_SITE']);
  const d = result.deception.find(x => x.kind === 'CONTROL_LEADS_ELSEWHERE');
  assert.equal(d.promise, 'Close');
  assert.match(d.actual, /ads\.test/);
});

test('repeated cross-site redirects come from observed requests', () => {
  const http = { redirects: [{ crossOrigin: true, to: 'a.test/x', page: '/' }, { crossOrigin: true, to: 'b.test/y', page: '/' }], privacy: [] };
  const result = analyzeContent({ relation, pages: [page()], http });
  assert.ok(ids(result).includes('REPEATED_REDIRECTS'));
  assert.equal(analyzeContent({ relation, pages: [page()], http: { redirects: [{ crossOrigin: true, to: 'a.test/x', page: '/' }], privacy: [] } }).signals[0].id, 'CROSS_SITE_REDIRECT');
});

test('explanations separate what the URL showed from what the page showed, and say what is not established', () => {
  const content = analyzeContent({ relation, pages: [page({ visibleTextExcerpt: 'Congratulations! You have won a prize. Claim your prize now.', elements: [ext('Skip', 'http://offers.test/go')] })] });
  const lines = explainContent(content, { url: { riskCategory: 'NO_MAJOR_INDICATORS', classification: 'SAFE' }, dataFlow: { privacy: [] } });
  assert.match(lines[0], /did not produce a strong phishing signal/);
  assert.match(lines[1], /^However, the rendered page showed:/);
  assert.ok(lines.some(l => /does not establish credential theft/.test(l)));
  assert.ok(!lines.some(l => /^Suspicious indicators observed$/.test(l)));
});

test('the assessment keeps the URL result untouched and reports components separately', () => {
  const url = { riskCategory: 'NO_MAJOR_INDICATORS', classification: 'SAFE', probability: 0.12 };
  const content = analyzeContent({ relation, pages: [page({ visibleTextExcerpt: 'Your computer is infected. Call Microsoft support.', elements: [ext('Download fix', 'http://x.test/fix.exe')] })] });
  const http = { observed: true, pages: [{}], totals: { requests: 4, failed: 1 }, health: { level: 'DEGRADED', meaning: 'm' }, redirects: [], privacyLevels: { 1: 1, 2: 0, 3: 0, 4: 0, 5: 0 }, privacy: [] };
  const a = buildInvestigationAssessment({ url, http, content, modeB: { available: true } });
  assert.deepEqual(Object.keys(a.components), ['urlRisk', 'domain', 'http', 'content', 'interaction', 'dataFlow']);
  assert.equal(a.components.urlRisk.level, 'NO_MAJOR_INDICATORS');
  assert.match(a.components.urlRisk.summary, /unchanged by the page investigation/);
  assert.equal(a.components.dataFlow.level, 'EXTERNAL_DEPENDENCIES');
  assert.match(a.combined.note, /does not replace or override the URL model/);
  assert.ok(['ELEVATED_CONCERN_FROM_CONTENT', 'HIGH_CONCERN_FROM_CONTENT'].includes(a.combined.level));
  assert.notEqual(a.combined.headline, 'Suspicious indicators observed');
});

test('a clean page is reported as observed, never as guaranteed safe', () => {
  const content = analyzeContent({ relation, pages: [page({ visibleTextExcerpt: 'Welcome to our bakery. Opening hours 9 to 5.' })] });
  const lines = explainContent(content, {});
  assert.match(lines.join(' '), /not a guarantee of safety/);
  assert.equal(buildInvestigationAssessment({ content, http: { observed: true, pages: [], totals: { requests: 1, failed: 0 }, health: { level: 'HEALTHY' }, redirects: [], privacyLevels: { 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 }, privacy: [] } }).combined.level, 'NO_CONCERN_OBSERVED');
});

test('quoted page text is shortened and personal-looking values are masked', () => {
  const content = analyzeContent({ relation, pages: [page({ visibleTextExcerpt: 'Congratulations, you have won! Contact jane.doe@example.com or 9876543210 to claim your prize today.' })] });
  const q = content.signals.find(s => s.id === 'REWARD_CLAIM').quote;
  assert.ok(q.length <= 90);
  assert.doesNotMatch(q, /jane\.doe@|9876543210/);
});
