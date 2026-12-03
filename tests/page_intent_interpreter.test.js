import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LiveObservationAdapter } from '../core/intelligence/live_observation_adapter.js';
import { PageIntentInterpreter } from '../core/intelligence/page_intent_interpreter.js';

// Synthetic observation fixtures exercise the adapter contract; they are not browser captures.
function observe({ title = 'Example', headings = [], buttons = [], links = [], forms = [], inputs = [], liveStatus = 'SUCCESS', renderStatus = 'RENDER_COMPLETE', networkEvents = [], blockedRequests = [], events = [], actionResponses = [] } = {}) {
  const sourceForms = forms.length ? forms : (inputs.length ? [{ inputs }] : []);
  const extraction = { title, headings, buttons, links, forms: sourceForms.map(form => ({
    action: form.action || '', method: form.method || 'POST', destinationHost: form.destinationHost || null,
    isExternal: Boolean(form.destinationHost), inputs: form.inputs || inputs
  })), renderStatus, screenshotMetadata: { capturedAt: 1793980800000 } };
  return LiveObservationAdapter.normalize({
    caseSchema: {
      id: 'CASE-SYNTHETIC-01', target: 'https://example.test/page', inspectionMode: 'ISOLATED_LIVE',
      pageAnalysis: { status: 'COMPLETED', ...extraction }, evidence: [],
      liveInspection: { status: liveStatus, renderStatus, finalUrl: 'https://example.test/page', pageExtraction: extraction, networkEvents, blockedRequests },
      ...(events.length ? { interactiveSession: { events } } : {})
    },
    actionResponses
  });
}
const interpret = fixture => PageIntentInterpreter.interpret(fixture);

test('synthetic login observation separates purpose, requested action and password information', () => {
  const result = interpret(observe({ headings: ['Sign in to your account'], buttons: ['Sign in'], inputs: [{ name: 'password', type: 'password' }] }));
  assert.equal(result.pagePurpose.primary, 'LOGIN');
  assert.equal(result.requestedActions[0].classification, 'SIGN_IN');
  assert.equal(result.requestedInformation[0].classification, 'PASSWORD');
});

test('synthetic payment observation requires corroborating page evidence', () => {
  const result = interpret(observe({ headings: ['Payment details'], buttons: ['Pay now'], inputs: [{ name: 'card_number', type: 'text' }] }));
  assert.equal(result.pagePurpose.primary, 'PAYMENT');
  assert.ok(result.requestedActions.some(item => item.classification === 'MAKE_PAYMENT'));
  assert.equal(result.requestedInformation[0].classification, 'CARD_DETAILS');
});

test('synthetic banking observation does not rely on title alone', () => {
  const result = interpret(observe({ title: 'Bank', headings: ['Online banking'], buttons: ['Continue'] }));
  assert.equal(result.pagePurpose.primary, 'BANKING');
});

test('synthetic government application observation is represented as application purpose', () => {
  const result = interpret(observe({ headings: ['Government grant application'], buttons: ['Submit application'], inputs: [{ name: 'full_name' }] }));
  assert.equal(result.pagePurpose.primary, 'APPLICATION');
  assert.ok(result.requestedActions.some(item => item.classification === 'SUBMIT_APPLICATION'));
});

test('synthetic OTP observation classifies OTP without treating it as a completed verification', () => {
  const result = interpret(observe({ headings: ['Enter verification code'], buttons: ['Verify'], inputs: [{ name: 'otp', type: 'text' }] }));
  assert.equal(result.pagePurpose.primary, 'OTP_VERIFICATION');
  assert.equal(result.requestedInformation[0].classification, 'OTP');
  assert.equal(result.actualObservedBehaviour.outcomes.status, 'UNKNOWN');
});

test('synthetic document upload observation identifies document information and action', () => {
  const result = interpret(observe({ headings: ['Upload your document'], buttons: ['Upload document'], inputs: [{ name: 'document_upload', type: 'file' }] }));
  assert.ok(result.requestedActions.some(item => item.classification === 'UPLOAD_DOCUMENT'));
  assert.equal(result.requestedInformation[0].classification, 'DOCUMENT_UPLOAD');
});

test('synthetic informational observation uses the informational purpose', () => {
  const result = interpret(observe({ headings: ['About this service'], buttons: ['Read more'] }));
  assert.equal(result.pagePurpose.primary, 'INFORMATIONAL');
});

test('synthetic search observation uses observed search controls', () => {
  const result = interpret(observe({ headings: ['Search the catalogue'], buttons: ['Search'], inputs: [{ name: 'query', type: 'search' }] }));
  assert.equal(result.pagePurpose.primary, 'SEARCH');
  assert.ok(result.requestedActions.some(item => item.classification === 'SEARCH'));
});

test('ambiguous observation abstains rather than guessing', () => {
  const result = interpret(observe({ title: 'Welcome', headings: ['Welcome'], buttons: ['Continue'] }));
  assert.equal(result.pagePurpose.primary, 'UNKNOWN');
  assert.equal(result.pagePurpose.status, 'INSUFFICIENT_EVIDENCE');
  assert.equal(result.requestedActions[0].classification, 'UNKNOWN');
  assert.equal(result.requestedActions[0].evidenceStrength, 'INSUFFICIENT');
});

test('empty observations remain insufficient evidence', () => {
  const result = interpret(observe({ title: '', headings: [], buttons: [] }));
  assert.equal(result.pagePurpose.primary, 'UNKNOWN');
  assert.equal(result.pagePurpose.evidence.length, 0);
});

test('misleading title does not override contradictory observed form evidence', () => {
  const result = interpret(observe({ title: 'Bank Secure Login', headings: ['Send a message'], buttons: ['Send message'], inputs: [{ name: 'message', type: 'textarea' }] }));
  assert.equal(result.pagePurpose.primary, 'CONTACT_FORM');
  assert.notEqual(result.pagePurpose.primary, 'BANKING');
});

test('external configured form destination is kept separate from observed transmission', () => {
  const result = interpret(observe({ headings: ['Contact us'], buttons: ['Send message'], forms: [{ action: 'https://collector.test/submit', destinationHost: 'collector.test' }], inputs: [{ name: 'email', type: 'email' }] }));
  assert.equal(result.actualObservedBehaviour.configuredDestinations[0].status, 'CONFIGURED_ONLY');
  assert.deepEqual(result.actualObservedBehaviour.observedNetworkActivity.destinations, []);
  assert.equal(result.actualObservedBehaviour.outcomes.status, 'UNKNOWN');
  assert.equal(result.requestedInformation[0].classification, 'EMAIL');
});

test('blocked network request is reported as blocked, not successful transmission', () => {
  const result = interpret(observe({ blockedRequests: [{ url: 'https://blocked.test/submit', method: 'POST', reason: 'policy' }] }));
  assert.equal(result.actualObservedBehaviour.observedNetworkActivity.blockedRequests.length, 1);
  assert.match(result.actualObservedBehaviour.observedNetworkActivity.limitations[1], /not successful receipt/);
});

test('acknowledged action retains unknown operation outcome', () => {
  const result = interpret(observe({ actionResponses: [{ ok: true, action: 'click' }] }));
  assert.equal(result.actualObservedBehaviour.attemptedActions[0].actionAcknowledged, true);
  assert.equal(result.actualObservedBehaviour.outcomes.status, 'UNKNOWN');
});

test('multiple purposes are retained when each has independent supporting observations', () => {
  const result = interpret(observe({ headings: ['Sign in to online banking'], buttons: ['Sign in'], inputs: [{ name: 'password', type: 'password' }] }));
  assert.equal(result.pagePurpose.primary, 'BANKING');
  assert.ok(result.pagePurpose.secondary.includes('LOGIN'));
});

test('sensitive entered values never propagate from malformed adapter-shaped field metadata', () => {
  const fixture = observe({ headings: ['Sign in'], buttons: ['Sign in'], inputs: [{ name: 'password', type: 'password' }] });
  fixture.requestedInformation.value[0].value = 'never-output-this-secret';
  fixture.forms.value[0].fields[0].value = 'never-output-this-secret';
  fixture.interactions = { status: 'INCOMPLETE', value: [{ action: 'click', value: 'never-output-this-secret' }], provenance: [{ source: 'synthetic', path: 'interactions' }], limitations: [] };
  const result = interpret(fixture);
  assert.equal(JSON.stringify(result).includes('never-output-this-secret'), false);
  assert.equal(result.pageEvidence.requestedInformation.value[0].value, 'NOT_COLLECTED');
});

test('all supported and unknown purpose/action/information categories expose provenance where evidence exists', () => {
  const result = interpret(observe({ headings: ['Verify your identity'], buttons: ['Verify identity'], inputs: [{ name: 'passport_number', type: 'text' }] }));
  for (const classification of [result.pagePurpose, ...result.requestedActions, ...result.requestedInformation]) {
    if (classification.classification === 'UNKNOWN' || classification.primary === 'UNKNOWN') continue;
    assert.ok(classification.provenance.length > 0, `${classification.classification || classification.primary} must include provenance`);
  }
});

test('link labels and destinations support actions without implying download completion', () => {
  const result = interpret(observe({ links: [{ text: 'Download report', href: 'https://example.test/report.pdf' }] }));
  assert.ok(result.requestedActions.some(item => item.classification === 'DOWNLOAD_FILE'));
  assert.equal(result.requestedActions[0].provenance[0].field, 'links');
  assert.equal(result.actualObservedBehaviour.outcomes.status, 'UNKNOWN');
});

test('a destination-only link supports navigation and not a more specific action', () => {
  const result = interpret(observe({ links: [{ text: '', href: 'https://example.test/portal' }] }));
  assert.equal(result.requestedActions[0].classification, 'NAVIGATE');
  assert.ok(result.requestedActions[0].provenance.length > 0);
});

test('configured form plus payment fields supports a payment request, not a submission claim', () => {
  const result = interpret(observe({ forms: [{ action: 'https://merchant.test/submit', inputs: [{ name: 'card_number', type: 'text', isUserEditable: true }] }] }));
  assert.ok(result.requestedActions.some(item => item.classification === 'MAKE_PAYMENT'));
  assert.equal(result.actualObservedBehaviour.configuredDestinations[0].status, 'CONFIGURED_ONLY');
  assert.equal(result.actualObservedBehaviour.outcomes.status, 'UNKNOWN');
});

test('multiple unrelated purpose signals are explicitly ambiguous and weaken evidence strength', () => {
  const result = interpret(observe({ headings: ['Online banking'], buttons: ['Pay now'] }));
  assert.equal(result.pagePurpose.ambiguity, true);
  assert.equal(result.pagePurpose.evidenceStrength, 'INSUFFICIENT');
  assert.ok(result.pagePurpose.secondary.length > 0);
});

test('form fields without an explicit configured action do not imply a submit action', () => {
  const result = interpret(observe({ forms: [{ action: '', inputs: [{ name: 'card_number', type: 'text', isUserEditable: true }] }] }));
  assert.equal(result.requestedActions[0].classification, 'UNKNOWN');
  assert.equal(result.actualObservedBehaviour.configuredDestinations[0].status, 'NOT_EXPLICITLY_CONFIGURED');
});

test('workflow purpose pairs retain primary and secondary without marking expected overlap ambiguous', () => {
  const banking = interpret(observe({ headings: ['Online banking sign in'], buttons: ['Sign in'], inputs: [{ name: 'password', type: 'password', isUserEditable: true }] }));
  assert.equal(banking.pagePurpose.primary, 'BANKING');
  assert.ok(banking.pagePurpose.secondary.includes('LOGIN'));
  assert.equal(banking.pagePurpose.ambiguity, false);

  const application = interpret(observe({ headings: ['Government identity verification application'], buttons: ['Submit application'] }));
  assert.equal(application.pagePurpose.primary, 'APPLICATION');
  assert.ok(application.pagePurpose.secondary.includes('IDENTITY_VERIFICATION'));

  const registration = interpret(observe({ headings: ['Create account with OTP verification'], buttons: ['Register'], inputs: [{ name: 'otp', type: 'text', isUserEditable: true }] }));
  assert.equal(registration.pagePurpose.primary, 'ACCOUNT_CREATION');
  assert.ok(registration.pagePurpose.secondary.includes('OTP_VERIFICATION'));
});

test('informational page with a sign-in link does not become a login-purpose page', () => {
  const result = interpret(observe({ headings: ['About this service'], links: [{ text: 'Log in', href: 'https://example.test/login' }] }));
  assert.equal(result.pagePurpose.primary, 'INFORMATIONAL');
  assert.equal(result.pagePurpose.secondary.includes('LOGIN'), false);
  assert.ok(result.requestedActions.some(item => item.classification === 'SIGN_IN'));
});

test('field input types classify phone and document upload while preserving metadata', () => {
  const result = interpret(observe({ inputs: [
    { name: 'contact', type: 'tel', placeholder: 'Telephone', isUserEditable: true },
    { name: 'attachment', type: 'file', placeholder: 'Choose document', isUserEditable: true }
  ] }));
  assert.deepEqual(result.requestedInformation.map(item => item.classification), ['PHONE', 'DOCUMENT_UPLOAD']);
  assert.equal(result.requestedInformation[1].observedField.type, 'file');
  assert.equal(result.requestedInformation[1].observedField.placeholder, 'Choose document');
});

test('generic upload and verify controls use observed file and OTP field metadata', () => {
  const upload = interpret(observe({ buttons: ['Upload'], inputs: [{ name: 'attachment', type: 'file', isUserEditable: true }] }));
  assert.ok(upload.requestedActions.some(item => item.classification === 'UPLOAD_DOCUMENT'));
  const otp = interpret(observe({ buttons: ['Verify'], inputs: [{ name: 'code', type: 'text', placeholder: 'OTP', isUserEditable: true }] }));
  assert.ok(otp.requestedActions.some(item => item.classification === 'ENTER_OTP'));
});

test('field labels classify bank-account and government-identity information', () => {
  const result = interpret(observe({ inputs: [
    { name: 'bank_account_number', type: 'text', isUserEditable: true },
    { name: 'passport_number', type: 'text', isUserEditable: true }
  ] }));
  assert.deepEqual(result.requestedInformation.map(item => item.classification), ['BANK_ACCOUNT', 'GOVERNMENT_ID']);
});

test('conflicting field label and type abstains instead of choosing a sensitive category', () => {
  const result = interpret(observe({ inputs: [{ name: 'email', type: 'password', placeholder: 'Email address', isUserEditable: true }] }));
  assert.equal(result.requestedInformation[0].classification, 'UNKNOWN');
  assert.equal(result.requestedInformation[0].evidenceStrength, 'INSUFFICIENT');
  assert.match(result.requestedInformation[0].limitations.join(' '), /conflicting/);
});

test('unlabelled fields remain unknown; hidden and system fields are excluded', () => {
  const result = interpret(observe({ inputs: [
    { name: '', type: 'text', isUserEditable: true },
    { name: 'csrf_token', type: 'hidden', isHidden: true, isSystemParam: true, isUserEditable: false }
  ] }));
  assert.equal(result.requestedInformation.length, 1);
  assert.equal(result.requestedInformation[0].classification, 'UNKNOWN');
  assert.equal(result.requestedInformation[0].observedField.name, '');
});

test('hidden system fields do not establish an OTP page purpose', () => {
  const result = interpret(observe({ inputs: [{ name: 'otp_tracking', type: 'hidden', isHidden: true, isSystemParam: true, isUserEditable: false }] }));
  assert.equal(result.pagePurpose.primary, 'UNKNOWN');
  assert.equal(result.requestedInformation.length, 0);
});

test('malformed adapter records and duplicate evidence do not crash or duplicate actions', () => {
  const fixture = observe({ links: [{ text: 'Download file', href: 'https://example.test/file' }, { text: 'Download file', href: 'https://example.test/file' }] });
  fixture.headings = { status: 'OBSERVED', value: 'not-an-array', provenance: 'malformed' };
  fixture.forms = { status: 'OBSERVED', value: [null, 'bad-form', { action: 3, fields: 'bad-fields' }], provenance: [] };
  fixture.requestedInformation = { status: 'OBSERVED', value: [null, 3, { name: 'email', type: 'email', value: 'secret-entry' }], provenance: [{ source: 'fixture', path: 'forms' }] };
  const result = interpret(fixture);
  assert.equal(result.requestedActions.filter(item => item.classification === 'DOWNLOAD_FILE').length, 1);
  assert.ok(result.requestedInformation.some(item => item.observedField.name === 'email' && item.classification === 'EMAIL'));
  assert.equal(JSON.stringify(result).includes('secret-entry'), false);
});

test('incomplete observations do not mutate inputs and retain an abstention with available provenance', () => {
  const fixture = observe({ title: 'Bank', headings: [], buttons: [] });
  fixture.links = { status: 'FAILED', value: null, provenance: [{ source: 'synthetic', path: 'links' }] };
  const before = structuredClone(fixture);
  const result = interpret(fixture);
  assert.deepEqual(fixture, before);
  assert.equal(result.pagePurpose.primary, 'UNKNOWN');
  assert.equal(result.pagePurpose.evidenceStrength, 'INSUFFICIENT');
  assert.ok(result.pagePurpose.provenance.length > 0);
});
