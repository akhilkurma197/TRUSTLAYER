import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LiveObservationAdapter } from '../core/intelligence/live_observation_adapter.js';
import { PageIntentInterpreter } from '../core/intelligence/page_intent_interpreter.js';
import { ClaimedVsObservedAnalyzer } from '../core/intelligence/claimed_vs_observed_analyzer.js';

// These are synthetic adapter-shaped fixtures, not browser captures or claims about real sites.
function fixture({ title = 'Example', headings = [], buttons = [], links = [], forms = [], networkEvents = [], blockedRequests = [], status = 'SUCCESS', renderStatus = 'RENDER_COMPLETE', target = 'https://example.test/page' } = {}) {
  const pageExtraction = { title, headings, buttons, links, forms: forms.map(form => ({ method: 'POST', ...form })), renderStatus };
  const observation = LiveObservationAdapter.normalize({ caseSchema: {
    id: 'CASE-SYNTHETIC-CLAIM-01', target, inspectionMode: 'ISOLATED_LIVE', evidence: [],
    pageAnalysis: { status: 'COMPLETED', ...pageExtraction },
    liveInspection: { status, renderStatus, finalUrl: target, pageExtraction, networkEvents, blockedRequests }
  } });
  const pageIntent = PageIntentInterpreter.interpret(observation);
  return { observation, pageIntent, result: ClaimedVsObservedAnalyzer.analyze({ observation, pageIntent }) };
}
const compare = (result, topic) => result.comparisons.find(item => result.claims.find(claim => claim.claimId === item.claimRef)?.normalizedClaim.topic === topic);

test('synthetic government application claim matches observed purpose and fields', () => {
  const { result } = fixture({ headings: ['Government identity verification application'], buttons: ['Submit application'], forms: [{ action: 'https://example.test/apply', inputs: [{ name: 'passport_number', type: 'text', isUserEditable: true }] }] });
  const comparison = compare(result, 'PURPOSE');
  assert.equal(comparison.status, 'CONSISTENT');
  assert.ok(comparison.provenance.length > 0);
  assert.equal(result.observedBehaviour.requestedInformation[0].classification, 'GOVERNMENT_ID');
});

test('login and password observations are retained separately from claims', () => {
  const { result } = fixture({ headings: ['Sign in to your account'], buttons: ['Sign in'], forms: [{ action: 'https://example.test/session', inputs: [{ name: 'password', type: 'password', isUserEditable: true }] }] });
  assert.ok(result.observedBehaviour.pagePurpose.primary === 'LOGIN');
  assert.ok(result.observedBehaviour.requestedInformation.some(item => item.classification === 'PASSWORD'));
  assert.ok(result.observedBehaviour.configuredFormDestinations[0].status === 'CONFIGURED_ONLY');
});

test('claim that passwords are never requested is contradicted by an observed password field', () => {
  const { result } = fixture({ headings: ['We never ask for passwords'], forms: [{ action: 'https://example.test/login', inputs: [{ name: 'password', type: 'password', isUserEditable: true }] }] });
  assert.equal(compare(result, 'PASSWORD_REQUEST').status, 'DISCREPANCY');
});

test('displayed official identity wording remains unverified as ownership', () => {
  const { result } = fixture({ headings: ['Official Government Portal'] });
  const comparison = compare(result, 'DISPLAYED_IDENTITY');
  assert.equal(comparison.status, 'UNVERIFIED');
  assert.match(comparison.explanation, /cannot verify/i);
});

test('secure submission promise with only configured form destination remains unverified', () => {
  const { result } = fixture({ headings: ['Your application is submitted securely'], forms: [{ action: 'https://submit.example/receive', inputs: [{ name: 'application_id', type: 'text', isUserEditable: true }] }] });
  assert.equal(compare(result, 'SECURITY_PROMISE').status, 'UNVERIFIED');
  assert.equal(result.observedBehaviour.outcomes.status, 'UNKNOWN');
  assert.equal(result.observedBehaviour.configuredFormDestinations[0].status, 'CONFIGURED_ONLY');
});

test('blocked request stays distinct from successful transmission', () => {
  const { result } = fixture({ headings: ['Your application was submitted securely'], blockedRequests: [{ method: 'POST', url: 'https://submit.example/receive', reason: 'policy' }] });
  assert.equal(result.observedBehaviour.blockedRequests.status, 'OBSERVED');
  assert.equal(result.observedBehaviour.blockedRequests.value.length, 1);
  assert.equal(result.observedBehaviour.outcomes.status, 'UNKNOWN');
  assert.equal(compare(result, 'SECURITY_PROMISE').status, 'UNVERIFIED');
});

test('observed third-party response is reported without inferring malicious service use', () => {
  const { result } = fixture({ networkEvents: [{ url: 'https://identity-provider.example/oauth', status: 200, resourceType: 'xhr' }] });
  assert.deepEqual(result.observedBehaviour.actualNetworkDestinations.value, ['https://identity-provider.example']);
  assert.equal(result.comparisons.some(item => item.status === 'DISCREPANCY'), false);
});

test('claim of no third-party services remains unverified when external hosts are observed', () => {
  const { result } = fixture({ headings: ['We do not use third-party services'], networkEvents: [{ url: 'https://cdn.example/app.js', status: 200 }] });
  const comparison = compare(result, 'THIRD_PARTY_RELATIONSHIP');
  assert.equal(comparison.status, 'UNVERIFIED');
  assert.match(comparison.explanation, /role not established|do not establish/i);
});

test('no-payment claim is contradicted by observed card details and payment purpose', () => {
  const { result } = fixture({ headings: ['No payment is required'], buttons: ['Pay now'], forms: [{ action: 'https://example.test/pay', inputs: [{ name: 'card_number', type: 'text', isUserEditable: true }] }] });
  assert.equal(compare(result, 'PAYMENT_REQUIRED').status, 'DISCREPANCY');
});

test('positive payment claim is consistent with observed payment fields without implying completion', () => {
  const { result } = fixture({ headings: ['Payment required to complete checkout'], buttons: ['Pay now'], forms: [{ action: 'https://example.test/pay', inputs: [{ name: 'card_number', type: 'text', isUserEditable: true }] }] });
  assert.equal(compare(result, 'PAYMENT_REQUIRED').status, 'CONSISTENT');
  assert.equal(result.observedBehaviour.outcomes.status, 'UNKNOWN');
});

test('claimed destination is not matched to a configured endpoint by host coincidence', () => {
  const { result } = fixture({ headings: ['We send your application to the government portal'], forms: [{ action: 'https://submit.example/receive', inputs: [{ name: 'application_id', type: 'text', isUserEditable: true }] }] });
  assert.equal(compare(result, 'DESTINATION_PROMISE').status, 'UNVERIFIED');
});

test('explicit named form destination claim matches the observed same domain', () => {
  const { result } = fixture({ headings: ['Your information is submitted only to example.test'], forms: [{ action: 'https://example.test/receive', inputs: [{ name: 'email', type: 'email' }] }] });
  const claim = result.claims.find(item => item.normalizedClaim.topic === 'FORM_DESTINATION_PROMISE');
  const comparison = compare(result, 'FORM_DESTINATION_PROMISE');
  assert.equal(claim.normalizedClaim.value.domain, 'example.test');
  assert.equal(comparison.status, 'CONSISTENT');
  assert.match(comparison.explanation, /configured form destination matches/i);
  assert.ok(comparison.relevantObservedEvidence.some(item => item.provenance.path.endsWith('forms[0]')));
});

test('explicit form destination claim is discrepant when the configured action uses another domain', () => {
  const { result } = fixture({ headings: ['Your information is submitted only to example.test'], forms: [{ action: 'https://collector.other.test/receive' }] });
  assert.equal(compare(result, 'FORM_DESTINATION_PROMISE').status, 'DISCREPANCY');
});

test('a configured subdomain matches its claimed parent domain on a label boundary', () => {
  const { result } = fixture({ headings: ['Your application is sent directly to example.test'], forms: [{ action: 'https://secure.example.test/submit' }] });
  assert.equal(compare(result, 'FORM_DESTINATION_PROMISE').status, 'CONSISTENT');
});

test('similar-looking unrelated destination domains do not match', () => {
  const { result } = fixture({ headings: ['Your application is submitted only to example.test'], forms: [{ action: 'https://example.test.attacker.test/submit' }] });
  assert.equal(compare(result, 'FORM_DESTINATION_PROMISE').status, 'DISCREPANCY');
});

test('explicit relative form action is compared using the observed page origin', () => {
  const { result } = fixture({ headings: ['Your information is sent only to example.test'], forms: [{ action: '/submit' }], target: 'https://example.test/start' });
  assert.equal(compare(result, 'FORM_DESTINATION_PROMISE').status, 'CONSISTENT');
});

test('missing or implicit form action remains unverified', () => {
  const { result } = fixture({ headings: ['Your information is submitted only to example.test'], forms: [{ inputs: [{ name: 'email', type: 'email' }] }] });
  const comparison = compare(result, 'FORM_DESTINATION_PROMISE');
  assert.equal(comparison.status, 'UNVERIFIED');
  assert.match(comparison.explanation, /no explicit configured destination/i);
});

test('multiple forms with conflicting configured destinations remain insufficient', () => {
  const { result } = fixture({ headings: ['Your information is submitted only to example.test'], forms: [
    { action: 'https://example.test/submit' }, { action: 'https://other.test/submit' }
  ] });
  assert.equal(compare(result, 'FORM_DESTINATION_PROMISE').status, 'INSUFFICIENT_EVIDENCE');
});

test('multiple distinct destinations all inside the explicitly claimed domain are consistent', () => {
  const { result } = fixture({ headings: ['Your information is submitted only to example.test'], forms: [
    { action: 'https://example.test/submit' }, { action: 'https://secure.example.test/submit' }
  ] });
  assert.equal(compare(result, 'FORM_DESTINATION_PROMISE').status, 'CONSISTENT');
});

test('ambiguous named destination claim remains insufficient', () => {
  const { result } = fixture({ headings: ['We send your application to alpha.example and beta.example'], forms: [{ action: 'https://alpha.example/submit' }] });
  const claim = result.claims.find(item => item.normalizedClaim.topic === 'FORM_DESTINATION_PROMISE');
  assert.equal(claim.normalizedClaim.value.destinationType, 'AMBIGUOUS');
  assert.equal(compare(result, 'FORM_DESTINATION_PROMISE').status, 'INSUFFICIENT_EVIDENCE');
});

test('malformed configured action is insufficient and never treated as a mismatch', () => {
  const { result } = fixture({ headings: ['Your information is submitted only to example.test'], forms: [{ action: 'http://[malformed' }] });
  assert.equal(compare(result, 'FORM_DESTINATION_PROMISE').status, 'INSUFFICIENT_EVIDENCE');
});

test('generic security or privacy wording does not create a form destination claim', () => {
  const { result } = fixture({ headings: ['Your information is secure and private'], forms: [{ action: 'https://collector.other.test/submit' }] });
  assert.equal(result.claims.some(item => item.normalizedClaim.topic === 'FORM_DESTINATION_PROMISE'), false);
});

test('own-domain wording remains unverified without asserting domain ownership', () => {
  const { result } = fixture({ headings: ['We send your application directly to our own domain'], forms: [{ action: 'https://collector.other.test/submit' }] });
  const comparison = compare(result, 'FORM_DESTINATION_PROMISE');
  assert.equal(comparison.status, 'UNVERIFIED');
  assert.match(comparison.explanation, /cannot verify domain ownership/i);
});

test('password discrepancy behavior and reports without destination claims remain unchanged', () => {
  const password = fixture({ headings: ['We never ask for passwords'], forms: [{ action: 'https://example.test/login', inputs: [{ name: 'password', type: 'password', isUserEditable: true }] }] }).result;
  assert.equal(compare(password, 'PASSWORD_REQUEST').status, 'DISCREPANCY');
  assert.equal(password.claims.some(item => item.normalizedClaim.topic === 'FORM_DESTINATION_PROMISE'), false);
  const ordinary = fixture({ headings: ['Sign in to your account'] }).result;
  assert.equal(ordinary.claims.some(item => item.normalizedClaim.topic === 'FORM_DESTINATION_PROMISE'), false);
});

test('security promise without relevant evidence is insufficient, not safe', () => {
  const { result } = fixture({ headings: ['Your data is encrypted'] });
  assert.equal(compare(result, 'SECURITY_PROMISE').status, 'INSUFFICIENT_EVIDENCE');
  assert.equal(result.verdict, undefined);
});

test('missing visible text creates no claims from target URL keywords', () => {
  const { result } = fixture({ title: '', headings: [], target: 'https://official-bank.example/login' });
  assert.deepEqual(result.claims, []);
  assert.deepEqual(result.comparisons, []);
});

test('contradictory purpose signals produce insufficient comparison rather than forced verdict', () => {
  const { result } = fixture({ headings: ['Online banking'], buttons: ['Pay now'] });
  const comparison = compare(result, 'PURPOSE');
  assert.equal(result.observedBehaviour.pagePurpose.ambiguity, true);
  assert.equal(comparison.status, 'INSUFFICIENT_EVIDENCE');
});

test('external authentication-provider destination is not automatically a discrepancy', () => {
  const { result } = fixture({ links: [{ text: 'Continue with Acme ID', href: 'https://identity.example/oauth', isExternal: true }] });
  assert.equal(result.comparisons.some(item => item.status === 'DISCREPANCY'), false);
  assert.equal(result.observedBehaviour.actualNetworkDestinations.status, 'UNAVAILABLE');
});

test('CDN and analytics destinations remain observations without risk verdicts', () => {
  const { result } = fixture({ networkEvents: [
    { url: 'https://cdn.example/app.js', status: 200, resourceType: 'script' },
    { url: 'https://analytics.example/collect', status: 204, resourceType: 'xhr' }
  ] });
  assert.equal(result.observedBehaviour.actualNetworkDestinations.value.length, 2);
  assert.equal(result.verdict, undefined);
  assert.equal(result.comparisons.some(item => item.status === 'DISCREPANCY'), false);
});

test('partial browser observation does not turn absent evidence into consistency', () => {
  const { result } = fixture({ headings: ['Your information is never shared'], status: 'PARTIAL', renderStatus: 'RENDER_PARTIAL' });
  assert.equal(compare(result, 'DATA_HANDLING_PROMISE').status, 'INSUFFICIENT_EVIDENCE');
});

test('claims from one observation retain exact source and do not gain strength from field count', () => {
  const { result } = fixture({ headings: ['Secure government application'] });
  const claims = result.claims.filter(item => item.sourceObservation.text === 'Secure government application');
  assert.ok(claims.length >= 2);
  for (const claim of claims) {
    assert.equal(claim.representation, 'DIRECTLY_DISPLAYED_TEXT');
    assert.ok(claim.provenance.some(ref => ref.path.includes('headings[0]')));
  }
  const purpose = compare(result, 'PURPOSE');
  assert.equal(purpose.status, 'INSUFFICIENT_EVIDENCE');
  assert.equal(purpose.evidenceStrength, 'INSUFFICIENT');
});

test('unmapped service claim is marked not applicable instead of inventing observations', () => {
  const { result } = fixture({ headings: ['We provide cloud backup service'] });
  assert.equal(compare(result, 'UNMAPPED_SERVICE').status, 'NOT_APPLICABLE');
  assert.equal(result.observedBehaviour.pagePurpose.primary, 'UNKNOWN');
});

test('sensitive entered values cannot appear in claims, behaviour or comparisons', () => {
  const { observation, pageIntent } = fixture({ headings: ['Sign in'], forms: [{ action: 'https://example.test/login', inputs: [{ name: 'password', type: 'password', isUserEditable: true }] }] });
  observation.forms.value[0].fields[0].value = 'never-output-this-user-secret';
  observation.requestedInformation.value[0].value = 'never-output-this-user-secret';
  const result = ClaimedVsObservedAnalyzer.analyze({ observation, pageIntent });
  assert.equal(JSON.stringify(result).includes('never-output-this-user-secret'), false);
});

test('every emitted claim and comparison has provenance and an explanation', () => {
  const { result } = fixture({ headings: ['Official secure payment service'], buttons: ['Pay now'] });
  assert.ok(result.claims.length > 0);
  assert.ok(result.comparisons.length > 0);
  for (const claim of result.claims) assert.ok(claim.provenance.length > 0);
  for (const comparison of result.comparisons) {
    assert.ok(comparison.explanation.length > 0);
    assert.ok(comparison.provenance.length > 0);
    assert.ok(['LOW', 'MODERATE', 'STRONG', 'INSUFFICIENT'].includes(comparison.evidenceStrength));
  }
});

test('malformed or missing records do not crash and are not mutated', () => {
  const { observation, pageIntent } = fixture({ title: '', headings: [] });
  observation.forms = { status: 'OBSERVED', value: 'malformed', provenance: 'bad' };
  observation.networkDestinations = { status: 'FAILED', value: { value: 'secret' }, provenance: [{ source: 'fake', private: 'secret' }] };
  const before = structuredClone(observation);
  const result = ClaimedVsObservedAnalyzer.analyze({ observation, pageIntent });
  assert.deepEqual(observation, before);
  assert.deepEqual(result.claims, []);
});
