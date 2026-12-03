import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { test } from 'node:test';

// The guard core runs against the extension's own copy of URL Intelligence V2, exactly as the service worker loads it.
const context = { console, URL, TextEncoder, TextDecoder, Intl, crypto: globalThis.crypto };
context.globalThis = context; vm.createContext(context);
vm.runInContext(fs.readFileSync('extension/shared/url_intelligence_v2.js', 'utf8'), context);
vm.runInContext(fs.readFileSync('extension/shared/guard_core.js', 'utf8'), context);
const engine = context.TrustLayerUrlIntelligenceV2, G = context.TrustLayerGuard, S = G.SEVERITY;
const j = value => JSON.parse(JSON.stringify(value)); // objects built inside the vm context have another prototype
const assess = url => G.assessUrl(engine, url);
const link = (href, text, pageUrl = 'https://news.example/article') => G.assessLink(engine, { href, text, pageUrl, assessment: assess(new URL(href, pageUrl).href) });

test('anatomy separates the real registrable domain from a misleading prefix', () => {
  const a = G.anatomyOf(engine, 'https://secure-paypal-login.verify-account-update.top/signin');
  assert.equal(a.registrableDomain, 'verify-account-update.top');
  assert.equal(a.prefix, 'secure-paypal-login');
  assert.deepEqual(j(G.misleadingPrefix(engine, a)), { kind: 'BRAND_IN_PREFIX', brand: 'PayPal', text: 'secure-paypal-login' });
  const ok = G.anatomyOf(engine, 'https://www.paypal.com/signin');
  assert.equal(ok.registrableDomain, 'paypal.com');
  assert.equal(G.misleadingPrefix(engine, ok), null, 'a brand in the prefix of its own domain is not misleading');
  assert.equal(G.misleadingPrefix(engine, G.anatomyOf(engine, 'https://paypal.com.evil-site.top/')).kind, 'BRAND_IN_PREFIX');
});

test('Link Lens: legitimate links stay quiet, misleading ones are explained', () => {
  for (const [href, text] of [['/about', 'About us'], ['https://github.com/org/repo', 'View the repository'], ['https://www.wikipedia.org/wiki/Cat', 'Cat - Wikipedia'], ['https://accounts.google.com/', 'Sign in with Google'], ['https://www.paypal.com/checkout', 'Pay with PayPal']]) {
    const r = link(href, text); assert.equal(r.ok, true, href); assert.equal(r.severity, S.NONE, `${href} must not be flagged`); assert.equal(r.noteworthy, false, href);
  }
  const m = link('https://secure-paypal-login.verify-account-update.top/', 'PayPal Account Verification');
  assert.equal(m.mismatch.kind, 'TEXT_NAMES_BRAND');
  assert.ok(m.severity >= S.WARNING);
  assert.equal(m.prefix.kind, 'BRAND_IN_PREFIX');
  assert.equal(m.assessment.topRule.points > 0, true, 'the most relevant rule is carried with its points');
  const named = link('https://evil-collector.top/login', 'Log in at www.mybank.com now');
  assert.equal(named.mismatch.kind, 'TEXT_NAMES_OTHER_SITE');
  assert.equal(named.mismatch.claimed, 'mybank.com');
  const file = link('https://cdn.example.org/files/report.pdf', 'Download report.pdf');
  assert.equal(file.mismatch, null, 'a file name is not a domain');
  assert.equal(link('http://shop.example.org/', 'Shop', 'https://news.example/').insecure, true);
  assert.equal(G.assessLink(engine, { href: 'javascript:alert(1)', text: 'x', pageUrl: 'https://a.example/' }).ok, false);
});

test('field kind is decided from attributes, never values', () => {
  assert.equal(G.fieldKindOf({ type: 'password' }), 'PASSWORD');
  assert.equal(G.fieldKindOf({ type: 'text', autocomplete: 'one-time-code' }), 'OTP');
  assert.equal(G.fieldKindOf({ type: 'text', name: 'verification_code' }), 'OTP');
  assert.equal(G.fieldKindOf({ type: 'tel', autocomplete: 'cc-number' }), 'PAYMENT');
  assert.equal(G.fieldKindOf({ type: 'text', name: 'q', placeholder: 'Search' }), null);
  assert.equal(G.fieldKindOf({ type: 'text', name: 'username' }), null);
  assert.equal(G.fieldKindOf.length <= 1, true);
  assert.doesNotMatch(String(G.fieldKindOf), /\.value\b/, 'the field classifier never reads a value');
});

const cred = (pageUrl, over = {}) => G.assessCredentialContext(engine, { pageUrl, fieldKind: 'PASSWORD', form: { method: 'POST', actionConfigured: false, actionUrl: null }, claims: [], pageAssessment: assess(pageUrl), ...over });

test('Credential Guard: an impersonation page that posts elsewhere is critical, with the evidence shown', () => {
  const r = cred('https://secure-paypal-login.verify-account-update.top/signin', { form: { method: 'POST', actionConfigured: true, actionUrl: 'https://collector.evil.test/p.php' }, claims: ['PayPal - Log in to your account'] });
  assert.equal(r.severity, S.CRITICAL);
  assert.match(r.headline, /appears to represent PayPal/);
  assert.match(r.headline, /unrelated domain \(verify-account-update\.top\)/);
  assert.match(r.headline, /sends the form to another origin \(collector\.evil\.test\)/);
  assert.match(r.headline, /Verify the destination before entering credentials/);
  assert.ok(r.reasons.includes('BRAND_DOMAIN_MISMATCH') && r.reasons.includes('CROSS_SITE_FORM'));
  assert.ok(r.evidence.every(e => ['OBSERVED', 'INFERRED'].includes(e.status)));
  assert.match(r.limits[0], /No field value was read or stored/);
});

test('Credential Guard: ordinary and legitimate situations are not flagged', () => {
  assert.equal(cred('https://www.paypal.com/signin', { claims: ['PayPal - Log in'] }).severity, S.NONE, 'the real brand domain');
  assert.equal(cred('https://shop.example.org/login').severity, S.NONE, 'same-site form');
  assert.equal(cred('https://login.example.org/', { form: { method: 'POST', actionConfigured: true, actionUrl: 'https://auth.example.org/session' } }).severity, S.NONE, 'another subdomain of the same site');
  const sso = cred('https://app.example.org/login', { form: { method: 'GET', actionConfigured: true, actionUrl: 'https://accounts.google.com/o/oauth2/auth' } });
  assert.equal(sso.severity, S.NONE, 'a hand-off to a known identity provider');
  assert.equal(sso.trustedHandoff, true);
  const pay = cred('https://store.example.org/checkout', { fieldKind: 'PAYMENT', form: { method: 'POST', actionConfigured: true, actionUrl: 'https://js.stripe.com/v3/confirm' } });
  assert.equal(pay.severity, S.NONE, 'a legitimate payment integration');
  assert.equal(cred('http://localhost:3000/login').severity, S.NONE, 'local development over HTTP');
  assert.ok(cred('https://blog.example.net/how-to-reset-your-paypal-password', { claims: [] }).severity <= S.CAUTION, 'an article whose address mentions a brand is at most a subtle note, never a warning: the URL result alone does not escalate');
});

test('Credential Guard: severity grows with independent evidence, and explains each step', () => {
  assert.equal(cred('http://shop.example.org/login').severity, S.WARNING, 'a login over HTTP');
  const unexplained = cred('https://shop.example.org/login', { form: { method: 'POST', actionConfigured: true, actionUrl: 'https://forms.unknown-vendor.example/submit' } });
  assert.equal(unexplained.severity, S.CAUTION, 'a cross-site form alone is only a note');
  assert.match(unexplained.headline, /sends its contents to another site/);
  const brandOnly = cred('https://paypal-help-center.example/login', { claims: ['PayPal Login'] });
  assert.ok(brandOnly.severity >= S.WARNING, 'brand wording on an unrelated domain');
});

test('Quiet by default: surfaces follow severity and critical warnings cannot be muted', () => {
  assert.equal(G.surfaceFor(S.NONE).surface, 'NONE');
  assert.equal(G.surfaceFor(S.CAUTION).surface, 'BADGE');
  assert.equal(G.surfaceFor(S.CAUTION, { muted: true }).surface, 'NONE');
  assert.equal(G.surfaceFor(S.WARNING).surface, 'BANNER');
  assert.equal(G.surfaceFor(S.WARNING, { muted: true }).surface, 'BADGE');
  assert.deepEqual(j(G.surfaceFor(S.CRITICAL, { muted: true })), { surface: 'STRONG', suppressible: false });
});

test('counters keep only today\'s totals and no site names', () => {
  const day1 = Date.UTC(2026, 11, 2, 10), day2 = Date.UTC(2026, 11, 3, 1);
  let d = G.bumpCounters(null, 'urlsChecked', day1); d = G.bumpCounters(d, 'urlsChecked', day1); d = G.bumpCounters(d, 'linksFlagged', day1);
  assert.deepEqual(j(d), { date: '2026-12-02', urlsChecked: 2, linksFlagged: 1, credentialWarnings: 0, criticalWarnings: 0 });
  assert.deepEqual(j(G.bumpCounters(d, 'credentialWarnings', day2)), { date: '2026-12-03', urlsChecked: 0, linksFlagged: 0, credentialWarnings: 1, criticalWarnings: 0 }, 'a new day starts from zero');
  assert.deepEqual(Object.keys(d).sort(), ['credentialWarnings', 'criticalWarnings', 'date', 'linksFlagged', 'urlsChecked']);
});

test('My Sites: fingerprints describe structure only; drift needs an unapproved destination', async () => {
  const form = { method: 'post', actionOrigin: 'https://bank.example', fields: [{ kind: 'password', name: 'pw' }, { kind: 'text', name: 'user' }], hasCredentialField: true };
  form.fingerprint = await G.fingerprint(form);
  assert.equal(form.fingerprint, await G.fingerprint({ ...form, fields: [...form.fields].reverse() }), 'field order does not matter');
  assert.notEqual(form.fingerprint, await G.fingerprint({ ...form, actionOrigin: 'https://evil.example' }));
  assert.doesNotMatch(G.fingerprintInput({ ...form, fields: [{ kind: 'password', name: 'pw', value: 'SECRET' }] }), /SECRET/, 'a value passed by mistake never reaches the fingerprint');
  const baseline = { approvedActionOrigins: ['https://bank.example'], forms: [{ fingerprint: form.fingerprint }] };
  assert.deepEqual(j(G.compareToBaseline(baseline, [form])), []);
  const moved = { ...form, actionOrigin: 'https://evil.example', fingerprint: await G.fingerprint({ ...form, actionOrigin: 'https://evil.example' }) };
  assert.equal(G.compareToBaseline(baseline, [moved])[0].kind, 'ACTION_ORIGIN_CHANGED');
  const restructured = { ...form, fields: [...form.fields, { kind: 'text', name: 'extra' }] }; restructured.fingerprint = await G.fingerprint(restructured);
  assert.equal(G.compareToBaseline(baseline, [restructured])[0].kind, 'FORM_STRUCTURE_CHANGED');
  assert.deepEqual(j(G.compareToBaseline(baseline, [{ ...moved, hasCredentialField: false }])), [], 'forms without a credential field are not judged');
});

test('My Sites: look-alikes of pinned domains are found, the real domain and unrelated sites are not', () => {
  const pinned = ['mybank.com', 'paypal.com'];
  assert.equal(G.lookalikeOf(pinned, 'rnybank.com')?.kind, 'CONFUSABLE_CHARACTERS');
  assert.equal(G.lookalikeOf(pinned, 'paypa1.com')?.kind, 'CONFUSABLE_CHARACTERS');
  assert.equal(G.lookalikeOf(pinned, 'mybanc.com')?.kind, 'ONE_CHARACTER_AWAY');
  assert.equal(G.lookalikeOf(pinned, 'mybank.top')?.kind, 'SAME_NAME_OTHER_ENDING');
  assert.equal(G.lookalikeOf(pinned, 'mybank.com'), null);
  assert.equal(G.lookalikeOf(pinned, 'secure.mybank.com'), null);
  for (const unrelated of ['wikipedia.org', 'github.com', 'example.org', 'mybankers.co.uk']) assert.equal(G.lookalikeOf(pinned, unrelated), null, unrelated);
});

test('Credential Guard: a form that sends to a site showing signs of deception is a concern even on an ordinary-looking page', () => {
  const dest = 'https://collector.evil-site.top/p.php';
  const base = { form: { method: 'POST', actionConfigured: true, actionUrl: dest }, claims: [] };
  const withoutDestination = cred('https://blueharbor.org/login', base);
  assert.equal(withoutDestination.severity, S.CAUTION, 'the destination alone, unassessed, is only a note');
  const judged = cred('https://blueharbor.org/login', { ...base, destinationAssessment: assess(dest) });
  assert.equal(judged.severity, S.WARNING);
  assert.ok(judged.reasons.includes('DESTINATION_SHOWS_DECEPTION'));
  assert.match(judged.headline, /sends its contents to a site that shows signs of deception \(evil-site\.top\)/);
  assert.ok(judged.evidence.some(e => e.label === 'Destination assessment'));
  const critical = cred('https://paypal-help-center.example/login', { ...base, claims: ['PayPal Login'], destinationAssessment: assess(dest) });
  assert.equal(critical.severity, S.CRITICAL);
  // A hand-off to a recognised provider is never judged this way, and a quiet destination changes nothing.
  assert.equal(cred('https://store.example.org/checkout', { fieldKind: 'PAYMENT', form: { method: 'POST', actionConfigured: true, actionUrl: 'https://js.stripe.com/v3/confirm' }, destinationAssessment: assess('https://js.stripe.com/v3/confirm') }).severity, S.NONE);
  assert.equal(cred('https://blueharbor.org/login', { form: { method: 'POST', actionConfigured: true, actionUrl: 'https://forms.unknown-vendor.org/submit' }, destinationAssessment: assess('https://forms.unknown-vendor.org/submit') }).severity, S.CAUTION);
});

test('False-alarm report: only an allow-listed summary, a site, an optional path without query, and the user\'s note', () => {
  const finding = G.findingSummary('CREDENTIAL', { severity: S.CRITICAL, headline: 'This page appears to represent PayPal, but it is hosted elsewhere.', reasons: ['BRAND_DOMAIN_MISMATCH'], evidence: [{ label: 'Form', detail: 'POST to collector.evil-site.top', status: 'OBSERVED' }],
    fieldKind: 'PASSWORD', assessment: { riskCategory: 'HIGH_RISK', riskIndex: 100, ruleScore: 100, topRule: { name: 'BRAND_IMPERSONATION_OR_MISMATCH', points: 40 }, model: { probabilityPhishing: 0.99 } },
    // Things a careless caller might pass along must never survive.
    value: 'SECRET_VALUE_1', password: 'hunter2', pageText: 'private page text', otherTabs: ['https://other.example/private?x=1'], history: ['https://h.example/'] });
  const withoutPath = G.buildFalseAlarmReport({ finding, subject: { registrableDomain: 'verify-account-update.top', hostname: 'secure-paypal-login.verify-account-update.top', address: 'https://secure-paypal-login.verify-account-update.top/signin?token=abc#frag' }, note: 'x'.repeat(900), versions: { extension: '1.5.1', model: '4.0.0' }, now: Date.UTC(2026, 11, 2) });
  const text = JSON.stringify(withoutPath);
  for (const secret of ['SECRET_VALUE_1', 'hunter2', 'private page text', 'other.example', 'h.example', 'token=abc', '#frag']) assert.equal(text.includes(secret), false, `${secret} must not appear`);
  assert.equal(withoutPath.subject.addressWithoutQuery, undefined, 'no path unless asked');
  assert.equal(withoutPath.note.length, 500);
  assert.equal(withoutPath.createdAt, '2026-12-02T00:00:00.000Z');
  assert.deepEqual(Object.keys(j(withoutPath)).sort(), ['createdAt', 'excludes', 'extensionVersion', 'finding', 'includes', 'note', 'schema', 'subject', 'urlModelVersion']);
  assert.deepEqual(Object.keys(j(withoutPath.finding)).sort(), ['assessment', 'evidence', 'fieldKind', 'headline', 'inFrame', 'kind', 'reasons', 'severity']);
  const withPath = G.buildFalseAlarmReport({ finding, subject: { registrableDomain: 'a.top', hostname: 'a.top', address: 'https://u:p@a.top/signin?token=abc#frag' }, includeAddress: true });
  assert.equal(withPath.subject.addressWithoutQuery, 'https://a.top/signin', 'the path only: no query, fragment or credentials');
  assert.ok(withPath.excludes.includes('browsing history'));
});
