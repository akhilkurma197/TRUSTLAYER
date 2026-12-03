import assert from 'node:assert/strict';
import test from 'node:test';
import { PageIntentEngine } from '../core/ml/page_intent_engine.js';
import { InvestigationIntelligence } from '../core/intelligence/investigation_intelligence.js';
import { assessContentSignals } from '../core/rules/content_signal_assessor.js';

const CASE_ID = 'TL-2026-1106-7777-CHAR';
const CAPTURED_AT = 1_798_000_000_000;

const scenarios = [
  {
    name: 'login with email and password', url: 'https://account.example/login', title: 'Sign in', headings: ['Sign in to your account'], buttons: ['Sign in'],
    forms: [{ action: '/session', method: 'POST', inputs: [{ name: 'email', type: 'email', placeholder: 'Email address' }, { name: 'password', type: 'password', placeholder: 'Password' }] }],
    legacy: { primary: 'LOGIN', requestedData: ['EMAIL_ADDRESS', 'PASSWORD'], requestedAction: 'SUBMIT_CREDENTIALS' },
    current: { primary: 'LOGIN', information: ['EMAIL', 'PASSWORD'], action: 'SIGN_IN' }
  },
  {
    name: 'banking login', url: 'https://bank.example/login', title: 'Online banking', headings: ['Online banking sign in'], buttons: ['Sign in'],
    forms: [{ action: '/login', method: 'POST', inputs: [{ name: 'customer_id', type: 'text' }, { name: 'password', type: 'password' }] }],
    legacy: { requestedData: ['PASSWORD'], requestedAction: 'SUBMIT_CREDENTIALS' },
    current: { primary: 'BANKING', secondary: 'LOGIN', information: ['PASSWORD'], action: 'SIGN_IN' }
  },
  {
    name: 'checkout with card fields', url: 'https://shop.example/checkout', title: 'Checkout', headings: ['Complete your order'], buttons: ['Pay now'],
    forms: [{ action: '/pay', method: 'POST', inputs: [{ name: 'card_number', type: 'text', placeholder: 'Card number' }, { name: 'expiry', type: 'text', placeholder: 'Expiry date' }, { name: 'cvv', type: 'password', placeholder: 'CVV' }] }],
    legacy: { primary: 'PAYMENT', requestedData: ['CREDIT_CARD_NUMBER', 'CARD_EXPIRATION', 'CARD_CVV'], requestedAction: 'MAKE_PAYMENT' },
    current: { primary: 'PAYMENT', information: ['CARD_DETAILS'], action: 'MAKE_PAYMENT' }
  },
  {
    name: 'OTP verification', url: 'https://account.example/verify', title: 'Verify your account', headings: ['Enter verification code'], buttons: ['Verify'],
    forms: [{ action: '/verify', method: 'POST', inputs: [{ name: 'otp_code', type: 'text', placeholder: 'One time password' }] }],
    legacy: { primary: 'OTP_VERIFICATION', requestedData: ['OTP_CODE'], requestedAction: 'ENTER_OTP' },
    current: { primary: 'OTP_VERIFICATION', information: ['OTP'], action: 'ENTER_OTP' }
  },
  {
    name: 'account registration', url: 'https://account.example/register', title: 'Create account', headings: ['Create your account'], buttons: ['Register'],
    forms: [{ action: '/register', method: 'POST', inputs: [{ name: 'email', type: 'email' }, { name: 'password', type: 'password' }] }],
    legacy: { primary: 'LOGIN', requestedData: ['EMAIL_ADDRESS', 'PASSWORD'], requestedAction: 'CREATE_ACCOUNT' },
    current: { primary: 'ACCOUNT_CREATION', information: ['EMAIL', 'PASSWORD'], action: 'REGISTER' }
  },
  {
    name: 'search page', url: 'https://search.example/', title: 'Search', headings: ['Search the catalogue'], buttons: ['Search'],
    forms: [{ action: '/search', method: 'GET', inputs: [{ name: 'q', type: 'search', placeholder: 'Search' }] }],
    legacy: { primary: 'SEARCH', requestedData: ['SEARCH_QUERY'], requestedAction: 'SUBMIT_SEARCH' },
    current: { primary: 'SEARCH', information: ['UNKNOWN'], action: 'SEARCH' }
  },
  {
    name: 'contact form', url: 'https://service.example/contact', title: 'Contact us', headings: ['Send a message'], buttons: ['Send message'],
    forms: [{ action: '/contact', method: 'POST', inputs: [{ name: 'email', type: 'email' }, { name: 'message', type: 'textarea' }] }],
    legacy: { primary: 'CONTACT_FORM', requestedData: ['EMAIL_ADDRESS', 'MESSAGE_BODY'], requestedAction: 'SUBMIT_CONTACT_MESSAGE' },
    current: { primary: 'CONTACT_FORM', information: ['EMAIL'], action: 'CONTACT' }
  },
  {
    name: 'informational content', url: 'https://info.example/about', title: 'About this service', headings: ['About our service'], buttons: [],
    legacy: { primary: 'CONTENT_READING', requestedData: [], requestedAction: null },
    current: { primary: 'UNKNOWN', information: [], action: null }
  },
  {
    name: 'banking login overlapping purpose', url: 'https://bank.example/access', title: 'Banking sign in', headings: ['Online banking sign in'], buttons: ['Sign in'],
    forms: [{ action: '/access', method: 'POST', inputs: [{ name: 'password', type: 'password' }] }],
    legacy: { requestedAction: 'SUBMIT_CREDENTIALS' },
    current: { primary: 'BANKING', secondary: 'LOGIN', ambiguous: false, action: 'SIGN_IN' }
  },
  {
    name: 'conflicting banking and payment purpose signals', url: 'https://service.example/continue', title: 'Online banking payment', headings: ['Bank account services'], buttons: ['Pay now'],
    forms: [{ action: '/continue', method: 'POST', inputs: [{ name: 'bank_account_number', type: 'text' }] }],
    legacy: {}, current: { ambiguous: true }
  },
  {
    name: 'external configured form destination', url: 'https://service.example/contact', title: 'Contact us', headings: ['Send a message'], buttons: ['Send message'],
    forms: [{ action: 'https://collector.example/receive', method: 'POST', destinationHost: 'collector.example', isExternal: true, inputs: [{ name: 'email', type: 'email' }] }],
    legacy: { requestedAction: 'SUBMIT_CONTACT_MESSAGE', dataFlowExternal: true, mismatch: false },
    current: { configuredOnly: true, networkStatus: 'UNAVAILABLE', outcome: 'UNKNOWN', action: 'CONTACT' }
  },
  {
    name: 'blocked non-GET request', url: 'https://service.example/form', title: 'Contact us', headings: ['Send a message'], buttons: ['Send'],
    blockedRequests: [{ method: 'POST', url: 'https://service.example/submit', resourceType: 'fetch', reason: 'Blocked by observation policy.' }],
    legacy: { mismatch: false }, current: { blocked: true, outcome: 'UNKNOWN' }
  },
  {
    name: 'observed third-party network destination', url: 'https://service.example/', title: 'Service', headings: ['Welcome'], buttons: [],
    networkEvents: [{ url: 'https://metrics.example/collect', method: 'GET', resourceType: 'xhr', timestamp: CAPTURED_AT }],
    legacy: {}, current: { thirdParty: true }
  },
  {
    name: 'displayed brand claim without ownership evidence', url: 'https://unverified.example/', title: 'Official Acme service', headings: ['Welcome to Acme'], buttons: [],
    legacy: { mismatch: false }, current: { brandClaim: true, ownershipUnverified: true }
  }
];

function makeEquivalentInputs(scenario) {
  const page = {
    status: 'COMPLETED', title: scenario.title, headings: [...scenario.headings], metaDescription: '',
    buttons: [...scenario.buttons], links: (scenario.links || []).map(link => ({ ...link })),
    forms: (scenario.forms || []).map(form => ({
      action: form.action || '', method: form.method || 'GET', destinationHost: form.destinationHost || null,
      isExternal: form.isExternal === true,
      inputs: (form.inputs || []).map(input => ({ ...input, isUserEditable: true, isSystemParam: false, isHidden: false }))
    })), scripts: [], iframes: [], externalDomains: [], domNodes: 30, htmlBytes: 1200
  };
  const url = new URL(scenario.url);
  const legacyInput = { pageExt: structuredClone(page), urlParsed: { hostname: url.hostname, normalizedUrl: url.href } };
  const pageExtraction = {
    ...structuredClone(page), status: 'COMPLETED', renderStatus: 'RENDER_COMPLETE',
    screenshotMetadata: { capturedAt: CAPTURED_AT }
  };
  const caseSchema = {
    id: CASE_ID, target: url.href, inspectionMode: 'ISOLATED_LIVE', evidence: [],
    pageAnalysis: structuredClone(page),
    liveInspection: {
      status: 'SUCCESS', finalUrl: url.href, correlationId: `synthetic-${scenario.name.replaceAll(' ', '-')}`,
      renderStatus: 'RENDER_COMPLETE', limitations: [], errors: [], redirectChain: [],
      networkEvents: structuredClone(scenario.networkEvents || []),
      blockedRequests: structuredClone(scenario.blockedRequests || []), pageExtraction
    }
  };
  return { legacyInput, caseSchema };
}

function compare(scenario) {
  const { legacyInput, caseSchema } = makeEquivalentInputs(scenario);
  const legacy = PageIntentEngine.analyze(legacyInput.pageExt, legacyInput.urlParsed);
  const report = InvestigationIntelligence.analyze({ caseSchema });
  return { legacy, report };
}

for (const scenario of scenarios) {
  test(`characterizes legacy and new outputs: ${scenario.name}`, () => {
    const { legacy, report } = compare(scenario);
    assert.equal(typeof legacy.primary, 'string');
    assert.ok(Array.isArray(legacy.requestedActions));
    assert.ok(Array.isArray(legacy.requestedData));
    assert.ok(Array.isArray(legacy.dataFlow));
    assert.equal(typeof legacy.purposeMismatch, 'boolean');
    assert.ok(report.pagePurpose && typeof report.pagePurpose.primary === 'string');
    assert.ok(Array.isArray(report.requestedActions));
    assert.ok(Array.isArray(report.requestedInformation));
    assert.ok(report.observedBehaviour && typeof report.observedBehaviour === 'object');
    assert.ok(report.components.liveObservationAdapter === 'COMPLETED');

    const expected = scenario.legacy;
    if (expected.primary) assert.equal(legacy.primary, expected.primary);
    if (expected.requestedAction) assert.ok(legacy.requestedActions.includes(expected.requestedAction));
    if (expected.requestedData) for (const field of expected.requestedData) assert.ok(legacy.requestedData.includes(field));
    if (expected.mismatch !== undefined) assert.equal(legacy.purposeMismatch, expected.mismatch);
    if (expected.dataFlowExternal) assert.ok(legacy.dataFlow.some(item => item.isExternal));

    const current = scenario.current;
    if (current.primary) assert.equal(report.pagePurpose.primary, current.primary);
    if (current.secondary) assert.ok(report.pagePurpose.secondary.includes(current.secondary));
    if (current.ambiguous !== undefined) assert.equal(report.pagePurpose.ambiguity, current.ambiguous);
    if (current.action) assert.ok(report.requestedActions.some(item => item.classification === current.action));
    if (current.information) {
      const categories = report.requestedInformation.map(item => item.classification);
      for (const category of current.information) assert.ok(categories.includes(category));
    }
    if (current.configuredOnly) assert.ok(report.observedBehaviour.configuredFormDestinations.some(item => item.status === 'CONFIGURED_ONLY'));
    if (current.networkDestinations) assert.deepEqual(report.observedBehaviour.actualNetworkDestinations.value, current.networkDestinations);
    if (current.networkStatus) assert.equal(report.observedBehaviour.actualNetworkDestinations.status, current.networkStatus);
    if (current.outcome) assert.equal(report.observedBehaviour.outcomes.status, current.outcome);
    if (current.blocked) assert.equal(report.observedBehaviour.blockedRequests.status, 'OBSERVED');
    if (current.thirdParty) assert.ok(report.observedBehaviour.actualNetworkDestinations.value.includes('https://metrics.example'));
    if (current.brandClaim) assert.ok(report.websiteClaims.some(claim => claim.category === 'ORGANISATION_OR_BRAND'));
    if (current.ownershipUnverified) assert.ok(report.claimComparisons.some(item => item.status === 'UNVERIFIED' || item.status === 'INSUFFICIENT_EVIDENCE'));
  });
}

test('legacy probability confidence and new qualitative evidence strength are distinct measures', () => {
  const { legacy, report } = compare(scenarios[0]);
  assert.equal(typeof legacy.confidence, 'number');
  assert.ok(['LOW', 'MODERATE', 'STRONG', 'INSUFFICIENT'].includes(report.pagePurpose.evidenceStrength));
  assert.notEqual(typeof report.pagePurpose.evidenceStrength, 'number');
  assert.ok(['MODEL_AGREEMENT', 'RULE_PRIORITIZED', 'MODEL_PRIORITIZED', 'SEARCH_CONFIRMED', 'AGREED'].includes(legacy.intentConsistency));
});

test('legacy external sensitive-form mismatch is configuration-derived and is not proof of transmission', () => {
  const lure = {
    ...scenarios[9], name: 'shipment lure with external password form', title: 'Track your package',
    headings: ['Track your delivery'], buttons: ['Continue'],
    forms: [{ action: 'https://collector.example/receive', method: 'POST', destinationHost: 'collector.example', isExternal: true,
      inputs: [{ name: 'password', type: 'password' }] }],
    legacy: { mismatch: true, dataFlowExternal: true }
  };
  const { legacy, report } = compare(lure);
  assert.equal(legacy.claimedPurpose, 'SHIPPING_TRACKING');
  assert.equal(legacy.observedPurpose, 'EXTERNAL_CREDENTIAL_EXFILTRATION');
  assert.equal(legacy.purposeMismatch, true);
  assert.ok(legacy.dataFlow.some(item => item.transmissionObserved === false && item.isExternal && item.isSensitive));
  assert.equal(report.observedBehaviour.configuredFormDestinations[0].status, 'CONFIGURED_ONLY');
  assert.equal(report.observedBehaviour.outcomes.status, 'UNKNOWN');
  assert.equal(report.claimComparisons.some(item => item.status === 'DISCREPANCY'), false,
    'new report does not produce the same legacy purpose-mismatch flag for this incomplete observation');
});

test('legacy benign-looking purpose plus sensitive input mismatches, while general content only gets potential mismatch', () => {
  const { legacy: lure } = compare({
    name: 'document lure', url: 'https://service.example/document', title: 'Download your invoice', headings: ['Your billing statement'], buttons: ['Continue'],
    forms: [{ action: '/continue', method: 'POST', inputs: [{ name: 'password', type: 'password' }] }], legacy: {}
  });
  const { legacy: generic } = compare({
    name: 'generic page login', url: 'https://service.example/page', title: 'Welcome to service', headings: ['Welcome'], buttons: ['Continue'],
    forms: [{ action: '/continue', method: 'POST', inputs: [{ name: 'password', type: 'password' }] }], legacy: {}
  });
  assert.equal(lure.purposeMismatch, true);
  assert.equal(generic.purposeMismatch, false);
  assert.equal(generic.purposeConsistency, 'POTENTIAL_MISMATCH');
});

test('content assessor records a legacy purpose mismatch as an inferred signal with an explicit PAGE_INTENT reference', () => {
  const now = Date.now();
  const assessment = assessContentSignals({ complete: true, purposeMismatch: true, targetUrl: 'https://service.example/', finalUrl: 'https://service.example/',
    observedAt: now, pageExtraction: { status: 'COMPLETED', forms: [], scripts: [], domNodes: 1, observedAt: now } });
  const signal = assessment.signals.find(item => item.code === 'PAGE_PURPOSE_MISMATCH');
  assert.ok(signal);
  assert.equal(signal.provenance, 'INFERRED');
  assert.deepEqual(signal.sourceReferences, [{ ref: 'pageAnalysis.intent', source: 'PAGE_INTENT' }]);
});

test('new output retains provenance and limitations while legacy classification exposes neither contract', () => {
  const { legacy, report } = compare(scenarios[0]);
  assert.equal(Object.hasOwn(legacy, 'provenance'), false);
  assert.ok(report.pagePurpose.provenance.length > 0);
  assert.ok(report.requestedActions[0].provenance.length > 0);
  assert.ok(report.limitations.length > 0);
});
