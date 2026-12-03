const PURPOSES = Object.freeze([
  'LOGIN', 'PAYMENT', 'BANKING', 'CHECKOUT', 'ACCOUNT_CREATION', 'IDENTITY_VERIFICATION',
  'OTP_VERIFICATION', 'DOWNLOAD', 'SEARCH', 'CONTENT_READING', 'CONTACT_FORM', 'APPLICATION',
  'INFORMATIONAL', 'ERROR_PAGE', 'UNKNOWN'
]);
const ACTIONS = Object.freeze([
  'SIGN_IN', 'REGISTER', 'SUBMIT_APPLICATION', 'MAKE_PAYMENT', 'VERIFY_IDENTITY',
  'ENTER_OTP', 'UPLOAD_DOCUMENT', 'DOWNLOAD_FILE', 'SEARCH', 'CONTACT', 'NAVIGATE', 'UNKNOWN'
]);
const INFORMATION = Object.freeze([
  'NAME', 'EMAIL', 'PHONE', 'PASSWORD', 'OTP', 'GOVERNMENT_ID', 'BANK_ACCOUNT',
  'CARD_DETAILS', 'UPI_IDENTIFIER', 'ADDRESS', 'DOCUMENT_UPLOAD', 'UNKNOWN'
]);
const USABLE = new Set(['OBSERVED', 'DERIVED', 'INFERRED', 'PARTIAL', 'INCOMPLETE']);

const valueOf = record => record && typeof record === 'object' && Object.hasOwn(record, 'value') ? record.value : undefined;
const usable = record => Boolean(record && typeof record === 'object' && USABLE.has(record.status));
const list = record => usable(record) && Array.isArray(record.value) ? record.value : [];
const lower = value => typeof value === 'string' ? value.toLowerCase() : '';
const words = value => lower(value).replace(/[_-]+/g, ' ');
const cleanRefs = record => Array.isArray(record?.provenance) ? record.provenance.filter(ref => ref && typeof ref === 'object' && !Array.isArray(ref)) : [];
const OMIT_VALUE_KEYS = new Set(['value', 'enteredvalue', 'inputvalue', 'fieldvalue', 'fieldvalues', 'uservalue', 'passwordvalue', 'otpvalue']);

function safeOutputValue(value, depth = 0, seen = new WeakSet()) {
  if (depth > 16 || value === null || typeof value !== 'object') return value;
  if (seen.has(value)) return '[CIRCULAR]';
  seen.add(value);
  if (Array.isArray(value)) {
    const safe = value.map(item => safeOutputValue(item, depth + 1, seen));
    seen.delete(value);
    return safe;
  }
  const safe = {};
  for (const [key, item] of Object.entries(value)) {
    if (OMIT_VALUE_KEYS.has(key.toLowerCase())) continue;
    safe[key] = safeOutputValue(item, depth + 1, seen);
  }
  seen.delete(value);
  return safe;
}

function provenanceFor(fields, data) {
  const refs = [];
  for (const field of [...new Set(fields)]) {
    if (!usable(data[field])) continue;
    for (const ref of cleanRefs(data[field])) refs.push({
      ...(typeof ref.source === 'string' ? { source: ref.source } : {}),
      ...(typeof ref.path === 'string' ? { path: ref.path } : {}), field
    });
  }
  return [...new Map(refs.map(ref => [`${ref.field}|${ref.source || ''}|${ref.path || ''}`, ref])).values()];
}

function evidenceFor(fields, data, signal) {
  return provenanceFor(fields, data).map(provenance => ({ signal, provenance }));
}

function evidenceStrength(evidence, incomplete = false, contradictory = false) {
  if (!evidence.length || contradictory) return 'INSUFFICIENT';
  const sources = new Set(evidence.map(item => `${item.provenance.source || ''}|${item.provenance.path || ''}`)).size;
  if (sources >= 3 && !incomplete) return 'STRONG';
  if (sources >= 2) return 'MODERATE';
  return 'LOW';
}

function fieldMetadata(field) {
  if (typeof field === 'string') return { name: field, type: null, placeholder: '' };
  if (!field || typeof field !== 'object' || Array.isArray(field)) return { name: '', type: null, placeholder: '' };
  const metadata = {
    name: typeof field.name === 'string' ? field.name : '',
    type: typeof field.type === 'string' ? field.type : null,
    placeholder: typeof field.placeholder === 'string' ? field.placeholder : ''
  };
  for (const key of ['isPassword', 'isSensitive', 'isHidden', 'isDisabled', 'isReadOnly', 'isSubmit', 'isSystemParam', 'isUserEditable']) {
    if (typeof field[key] === 'boolean') metadata[key] = field[key];
  }
  return metadata;
}

function observations(input) {
  const keys = ['pageTitle', 'headings', 'buttons', 'links', 'forms', 'requestedInformation', 'networkDestinations', 'blockedRequests', 'interactions', 'navigation', 'resultingStateChange', 'completeness', 'currentUrl', 'finalUrl'];
  const data = Object.fromEntries(keys.map(key => [key, input[key]]));
  const forms = list(data.forms).filter(form => form && typeof form === 'object' && !Array.isArray(form));
  const formFields = forms.flatMap(form => Array.isArray(form.fields) ? form.fields.map(fieldMetadata) : []);
  const infoFields = list(data.requestedInformation).map(fieldMetadata);
  return { data, forms, fields: formFields, infoFields };
}

const PURPOSE_RULES = [
  ['ERROR_PAGE', /\b(error|not found|access denied|unavailable|forbidden|temporarily blocked)\b/],
  ['OTP_VERIFICATION', /\b(otp|one.time password|verification code|two.factor|2fa)\b/],
  ['BANKING', /\b(net banking|online banking|bank account|banking)\b/],
  ['CHECKOUT', /\b(checkout|place order|complete order|billing address)\b/],
  ['PAYMENT', /\b(payment|pay now|card number|credit card|debit card|upi)\b/],
  ['IDENTITY_VERIFICATION', /\b(identity verification|verify identity|know your customer|kyc|government id|passport|aadhaar|pan card)\b/],
  ['ACCOUNT_CREATION', /\b(create account|sign up|register|registration)\b/],
  ['LOGIN', /\b(sign in|log in|login|password)\b/],
  ['APPLICATION', /\b(application|apply now|submit application|job application)\b/],
  ['DOWNLOAD', /\b(download|get installer)\b/], ['SEARCH', /\b(search|find results|search query)\b/],
  ['CONTACT_FORM', /\b(contact us|send message|contact form|leave feedback)\b/],
  ['INFORMATIONAL', /\b(about us|about this|information|how it works|service details)\b/],
  ['CONTENT_READING', /\b(article|news|documentation|reference|read more)\b/]
];

function classifyPurpose(ctx) {
  const { data, fields } = ctx;
  const purposeFields = fields.filter(field => !field.isHidden && !field.isDisabled && !field.isReadOnly && !field.isSubmit && !field.isSystemParam && field.isUserEditable !== false);
  const candidates = [];
  for (const [classification, pattern] of PURPOSE_RULES) {
    const matches = [];
    for (const key of ['headings', 'buttons']) {
      if (list(data[key]).some(item => typeof item === 'string' && pattern.test(lower(item)))) matches.push(key);
    }
    const matchingFields = purposeFields.some(field => pattern.test(`${words(field.name)} ${words(field.placeholder)} ${words(field.type)}`));
    if (matchingFields) matches.push('forms');
    // Titles are retained as page evidence, but never establish a purpose alone.
    if (!matches.length) continue;
    const evidence = evidenceFor(matches, data, `${classification} supported by observed page metadata`);
    if (evidence.length) candidates.push({ classification, matches: [...new Set(matches)], evidence });
  }

  if (!candidates.length) {
      const sourceFields = ['pageTitle', 'headings', 'buttons', 'links', 'forms'].filter(key => {
        if (!usable(data[key])) return false;
        const value = valueOf(data[key]);
        return Array.isArray(value) ? value.length > 0 : typeof value === 'string' ? value.trim().length > 0 : value !== null && value !== undefined;
      });
    const evidence = evidenceFor(sourceFields, data, 'Available page evidence did not support a purpose category');
    return {
      primary: 'UNKNOWN', secondary: [], evidenceStrength: 'INSUFFICIENT', evidence,
      provenance: evidence.map(item => item.provenance), status: 'INSUFFICIENT_EVIDENCE',
      ambiguity: false, limitations: ['Available observations do not support a purpose classification.']
    };
  }

  // More specific workflows outrank their broad context; the remainder stay secondary.
  const priority = ['ERROR_PAGE', 'CHECKOUT', 'APPLICATION', 'IDENTITY_VERIFICATION', 'ACCOUNT_CREATION', 'OTP_VERIFICATION', 'PAYMENT', 'BANKING', 'LOGIN', 'DOWNLOAD', 'SEARCH', 'CONTACT_FORM', 'INFORMATIONAL', 'CONTENT_READING'];
  candidates.sort((a, b) => priority.indexOf(a.classification) - priority.indexOf(b.classification));
  const primary = candidates[0];
  const incomplete = !usable(data.headings) || !usable(data.buttons) || valueOf(data.completeness)?.status !== 'COMPLETE';
  const evidence = primary.evidence;
  const related = new Set(['BANKING|LOGIN', 'CHECKOUT|PAYMENT', 'APPLICATION|IDENTITY_VERIFICATION', 'ACCOUNT_CREATION|OTP_VERIFICATION']);
  const competing = candidates.slice(1).some(item => !related.has([primary.classification, item.classification].sort().join('|')));
  return {
    primary: primary.classification,
    secondary: candidates.slice(1).map(item => item.classification),
    evidenceStrength: evidenceStrength(evidence, incomplete, competing),
    evidence,
    provenance: evidence.map(item => item.provenance),
    status: 'DERIVED',
    ambiguity: competing,
    limitations: [
      ...(candidates.length > 1 ? ['Multiple purposes have independent supporting observations; primary is selected by workflow specificity.'] : []),
      ...(competing ? ['Purpose signals are not a recognized workflow pair; evidence strength is INSUFFICIENT pending review.'] : []),
      'Classification describes observed page metadata and does not establish site ownership or successful operation.'
    ]
  };
}

const ACTION_RULES = [
  ['SIGN_IN', /\b(sign in|log in|login)\b/], ['REGISTER', /\b(register|sign up|create account)\b/],
  ['SUBMIT_APPLICATION', /\b(submit application|apply now|send application)\b/],
  ['MAKE_PAYMENT', /\b(pay now|make payment|complete payment|checkout|place order)\b/],
  ['VERIFY_IDENTITY', /\b(verify identity|verify your identity|identity verification)\b/],
  ['ENTER_OTP', /\b(enter otp|verification code|one.time password)\b/],
  ['UPLOAD_DOCUMENT', /\b(upload|attach)\b.*\b(document|file|photo|id)\b/],
  ['DOWNLOAD_FILE', /\b(download|get file|save file)\b/], ['SEARCH', /\b(search|find)\b/],
  ['CONTACT', /\b(contact us|send message|leave feedback)\b/]
];

function requestedActions(ctx) {
  const { data, forms, fields } = ctx;
  const found = [];
  const activeFields = fields.filter(field => !field.isHidden && !field.isDisabled && !field.isReadOnly && !field.isSubmit && !field.isSystemParam && field.isUserEditable !== false);
  const fieldText = activeFields.map(field => `${words(field.name)} ${words(field.placeholder)} ${words(field.type || '')}`).join(' ');
  const add = (classification, sources, signal) => {
    const provenance = provenanceFor(Array.isArray(sources) ? sources : [sources], data);
    if (provenance.length) found.push({ classification, evidence: provenance.map(ref => ({ signal, provenance: ref })) });
  };
  for (const label of list(data.buttons).filter(item => typeof item === 'string')) {
    for (const [classification, pattern] of ACTION_RULES) if (pattern.test(lower(label))) add(classification, 'buttons', `Observed button label requests ${classification}`);
    if (/\b(upload|attach)\b/i.test(label) && /\bfile\b/.test(fieldText)) add('UPLOAD_DOCUMENT', ['buttons', 'forms'], 'Upload control label and observed file input support an upload request');
    if (/\bverify\b/i.test(label) && /\b(otp|verification.?code)\b/.test(fieldText)) add('ENTER_OTP', ['buttons', 'forms'], 'Verification control label and observed OTP field support a code-entry request');
    if (/\bverify\b/i.test(label) && /\b(passport|aadhaar|government.?id|national.?id|pan)\b/.test(fieldText)) add('VERIFY_IDENTITY', ['buttons', 'forms'], 'Verification control label and observed identity field support an identity request');
  }
  for (const link of list(data.links).filter(item => item && typeof item === 'object' && !Array.isArray(item))) {
    const label = typeof link.text === 'string' ? link.text : '';
    let matched = false;
    if (link.download === true) {
      add('DOWNLOAD_FILE', 'links', 'Observed link download attribute indicates that following the link may offer a file download');
      matched = true;
    }
    for (const [classification, pattern] of ACTION_RULES) {
      if (label && pattern.test(lower(label))) { add(classification, 'links', `Observed link label requests ${classification}`); matched = true; }
    }
    if (/\b(upload|attach)\b/i.test(label) && /\bfile\b/.test(fieldText)) { add('UPLOAD_DOCUMENT', ['links', 'forms'], 'Upload link label and observed file input support an upload request'); matched = true; }
    if (/\bverify\b/i.test(label) && /\b(otp|verification.?code)\b/.test(fieldText)) { add('ENTER_OTP', ['links', 'forms'], 'Verification link label and observed OTP field support a code-entry request'); matched = true; }
    if (!matched && typeof link.href === 'string' && link.href) add('NAVIGATE', 'links', 'Observed link destination requests navigation');
  }

  const contextText = [...list(data.headings), ...list(data.buttons)].filter(item => typeof item === 'string').join(' ').toLowerCase();
  const configuredForm = forms.some(form => form.actionConfigured === true || (typeof form.action === 'string' && form.action.length > 0));
  if (configuredForm) {
    if (/card|cvv|cvc|credit|debit|upi/.test(fieldText)) add('MAKE_PAYMENT', 'forms', 'Configured form action and observed payment fields support a payment request');
    if (/\b(otp|verification.?code)\b/.test(fieldText)) add('ENTER_OTP', 'forms', 'Configured form action and observed OTP field support a code-entry request');
    if (/\b(password|passwd)\b/.test(fieldText) && !/\b(register|sign up|create account)\b/.test(contextText)) add('SIGN_IN', 'forms', 'Configured form action and observed password field support a sign-in request');
    if (/\b(register|sign up|create account)\b/.test(contextText)) add('REGISTER', 'forms', 'Configured form action and observed registration context support a registration request');
    if (/\b(file|document|upload)\b/.test(fieldText)) add('UPLOAD_DOCUMENT', 'forms', 'Configured form action and observed file field support an upload request');
    if (/\b(search|query|q)\b/.test(fieldText)) add('SEARCH', 'forms', 'Configured form action and observed search field support a search request');
    if (/\b(application|apply now|submit application)\b/.test(contextText)) add('SUBMIT_APPLICATION', 'forms', 'Configured form action and observed application context support an application request');
    if (/\b(identity verification|verify identity|government.?id|passport|aadhaar|pan)\b/.test(`${fieldText} ${contextText}`)) add('VERIFY_IDENTITY', 'forms', 'Configured form action and observed identity context support a verification request');
    if (/\b(contact us|send message|contact form)\b/.test(contextText)) add('CONTACT', 'forms', 'Configured form action and observed contact context support a contact request');
  }
  const grouped = new Map();
  for (const item of found) {
    const current = grouped.get(item.classification) || { classification: item.classification, evidence: [] };
    current.evidence.push(...item.evidence);
    grouped.set(item.classification, current);
  }
  const uniqueResults = [...grouped.values()].map(item => ({
    ...item,
    evidence: [...new Map(item.evidence.map(entry => [`${entry.provenance.source || ''}|${entry.provenance.path || ''}|${entry.provenance.field || ''}`, entry])).values()]
  }));
  if (uniqueResults.length) return uniqueResults.map(item => ({
    classification: item.classification, evidence: item.evidence, provenance: item.evidence.map(ref => ref.provenance),
    evidenceStrength: evidenceStrength(item.evidence, true), status: 'DERIVED',
    limitations: ['This is an observed request or configured form intent; it does not establish action completion or submission.']
  }));
  const fieldsWithEvidence = ['buttons', 'links', 'forms'].filter(key => usable(data[key]));
  const evidence = evidenceFor(fieldsWithEvidence, data, 'No observed control metadata supported an action category');
  return [{ classification: 'UNKNOWN', evidence, provenance: evidence.map(item => item.provenance), evidenceStrength: 'INSUFFICIENT', status: 'INSUFFICIENT_EVIDENCE', limitations: ['No supported action label or configured form workflow was observed.'] }];
}

const INFO_RULES = [
  ['OTP', /\b(otp|one.time password|verification code)\b/], ['PASSWORD', /\b(password|passwd)\b/],
  ['DOCUMENT_UPLOAD', /\b(document.?upload|upload.?document|file.?upload)\b/],
  ['GOVERNMENT_ID', /\b(aadhaar|passport|government.?id|\bpan\b|national.?id)\b/],
  ['BANK_ACCOUNT', /\b(bank.?account|account.?number|iban|routing.?number)\b/],
  ['CARD_DETAILS', /\b(card.?number|credit.?card|debit.?card|cvv|cvc|expiry)\b/],
  ['UPI_IDENTIFIER', /\b(upi|vpa)\b/], ['EMAIL', /\b(email|e.mail)\b/],
  ['PHONE', /\b(phone|mobile|telephone)\b/], ['ADDRESS', /\b(address|postal.?code|zip.?code)\b/],
  ['NAME', /\b(full.?name|first.?name|last.?name|your.?name)\b/]
];
function labelCategory(label) { return INFO_RULES.find(([, pattern]) => pattern.test(words(label)))?.[0] || null; }
function typeCategory(type) {
  return ({ password: 'PASSWORD', email: 'EMAIL', tel: 'PHONE', file: 'DOCUMENT_UPLOAD' })[lower(type)] || null;
}

function requestedInformation(ctx) {
  const { data, infoFields, fields } = ctx;
  const candidates = infoFields.map((field, index) => {
    const matchingFormField = fields[index] || {};
    const nonEditable = field.isHidden || field.isDisabled || field.isReadOnly || field.isSubmit || field.isSystemParam || field.isUserEditable === false ||
      matchingFormField.isHidden || matchingFormField.isDisabled || matchingFormField.isReadOnly || matchingFormField.isSubmit || matchingFormField.isSystemParam || matchingFormField.isUserEditable === false;
    if (nonEditable) return null;
    const label = `${field.name} ${field.placeholder}`.trim();
    const byLabel = labelCategory(label);
    const byType = typeCategory(field.type);
    const contradiction = Boolean(byLabel && byType && byLabel !== byType);
    const classification = contradiction ? 'UNKNOWN' : (byLabel || byType || 'UNKNOWN');
    const provenance = provenanceFor(['requestedInformation', 'forms'], data);
    const evidence = provenance.map(ref => ({ signal: `Observed field metadata at index ${index}`, provenance: ref }));
    const strength = classification === 'UNKNOWN' ? 'INSUFFICIENT' : evidenceStrength(evidence, true, contradiction);
    return {
      classification,
      observedField: { name: field.name, type: field.type, placeholder: field.placeholder, ...Object.fromEntries(Object.entries(field).filter(([key]) => ['isPassword', 'isSensitive', 'isHidden', 'isDisabled', 'isReadOnly', 'isSubmit', 'isSystemParam', 'isUserEditable'].includes(key))) },
      sourceObservation: 'Normalized observed form-field metadata', evidence, provenance,
      evidenceStrength: strength, status: classification === 'UNKNOWN' ? 'INSUFFICIENT_EVIDENCE' : 'DERIVED',
      limitations: [
        ...(contradiction ? ['Field label and input type indicate conflicting information categories; classification abstained.'] : []),
        ...(classification === 'UNKNOWN' ? ['Field metadata is insufficient to assign a sensitive information category.'] : []),
        'Entered field values are not included.'
      ]
    };
  }).filter(Boolean);
  return candidates;
}

function safeFormEvidence(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) return null;
  const safe = { status: record.status || 'UNAVAILABLE', provenance: cleanRefs(record), limitations: Array.isArray(record.limitations) ? record.limitations.filter(item => typeof item === 'string') : [] };
  if (!Object.hasOwn(record, 'value')) return safe;
  safe.value = !usable(record) || !Array.isArray(record.value) ? null : record.value.filter(form => form && typeof form === 'object' && !Array.isArray(form)).map(form => ({
    action: typeof form.action === 'string' ? form.action : null,
    actionConfigured: form.actionConfigured === true,
    method: typeof form.method === 'string' ? form.method : null,
    destinationHost: typeof form.destinationHost === 'string' ? form.destinationHost : null,
    hasPassword: form.hasPassword === true, hasSensitive: form.hasSensitive === true,
    isExternal: form.isExternal === true, submissionStatus: form.submissionStatus || 'NOT_OBSERVED',
    fields: (Array.isArray(form.fields) ? form.fields : []).map(fieldMetadata)
  }));
  return safe;
}

function safeInformationEvidence(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) return null;
  const safe = {
    status: record.status || 'UNAVAILABLE',
    provenance: cleanRefs(record),
    limitations: Array.isArray(record.limitations) ? record.limitations.filter(item => typeof item === 'string') : []
  };
  if (Object.hasOwn(record, 'value')) safe.value = usable(record) && Array.isArray(record.value)
    ? record.value.map(field => ({ ...fieldMetadata(field), value: 'NOT_COLLECTED' })) : null;
  return safe;
}

function safeGenericEvidence(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) return null;
  const safe = {
    ...(typeof record.status === 'string' ? { status: record.status } : {}),
    provenance: cleanRefs(record),
    limitations: Array.isArray(record.limitations) ? record.limitations.filter(item => typeof item === 'string') : []
  };
  if (Object.hasOwn(record, 'value')) safe.value = safeOutputValue(record.value);
  return safe;
}

function behaviour(ctx, actions, information) {
  const { data, forms } = ctx;
  const interactions = usable(data.interactions) && Array.isArray(valueOf(data.interactions)) ? valueOf(data.interactions) : [];
  const network = usable(data.networkDestinations) && Array.isArray(valueOf(data.networkDestinations)) ? valueOf(data.networkDestinations) : [];
  const blocked = usable(data.blockedRequests) && Array.isArray(valueOf(data.blockedRequests)) ? valueOf(data.blockedRequests) : [];
  const navigation = usable(data.navigation) ? valueOf(data.navigation) : null;
  const shown = field => usable(data[field]) ? safeGenericEvidence(data[field]) : null;
  return {
    displayed: { title: shown('pageTitle'), headings: shown('headings'), buttons: shown('buttons'), status: data.pageTitle?.status || 'UNAVAILABLE' },
    requestedActions: actions,
    requestedInformation: information,
    configuredDestinations: forms.map(form => ({
      action: form.actionConfigured === true && typeof form.action === 'string' ? form.action : null,
      destinationHost: form.actionConfigured === true && typeof form.destinationHost === 'string' ? form.destinationHost : null,
      method: typeof form.method === 'string' ? form.method : null,
      status: form.actionConfigured === true ? 'CONFIGURED_ONLY' : 'NOT_EXPLICITLY_CONFIGURED'
    })),
    observedNetworkActivity: { destinations: safeOutputValue(network), status: data.networkDestinations?.status || 'UNAVAILABLE', blockedRequests: safeOutputValue(blocked), blockedStatus: data.blockedRequests?.status || 'UNAVAILABLE', limitations: ['Observed destinations do not establish which data, if any, was transmitted.', 'Blocked requests indicate an attempt blocked by policy, not successful receipt.'] },
    attemptedActions: safeOutputValue(interactions),
    navigation: navigation ? { summary: safeOutputValue(navigation), status: data.navigation?.status || 'INCOMPLETE', limitations: ['This is a partial navigation summary, not complete navigation history.'] } : { summary: null, status: 'UNAVAILABLE', limitations: [] },
    outcomes: { status: 'UNKNOWN', limitations: ['No available observation establishes transaction, login, form submission, or other operation success.'] }
  };
}

export class PageIntentInterpreter {
  static interpret(normalizedObservation) {
    if (!normalizedObservation || typeof normalizedObservation !== 'object' || Array.isArray(normalizedObservation)) throw new TypeError('A normalized LiveObservationAdapter result is required.');
    const ctx = observations(normalizedObservation);
    const actions = requestedActions(ctx);
    const information = requestedInformation(ctx);
    const pageEvidence = Object.fromEntries(Object.entries(ctx.data).map(([key, value]) => [key, safeGenericEvidence(value)]));
    pageEvidence.forms = safeFormEvidence(ctx.data.forms);
    pageEvidence.requestedInformation = safeInformationEvidence(ctx.data.requestedInformation);
    return {
      caseId: valueOf(normalizedObservation.caseId) ?? null,
      pageEvidence,
      pagePurpose: classifyPurpose(ctx),
      requestedActions: actions,
      requestedInformation: information,
      actualObservedBehaviour: behaviour(ctx, actions, information),
      limitations: [
        'The adapter does not provide complete rendered text, DOM snapshots, accessibility data, or complete post-interaction state.',
        'Configured destinations describe form configuration only; actual submission and operation outcomes remain unknown.',
        'Page content does not establish the website operator\'s identity or ownership.'
      ]
    };
  }
}

export { PURPOSES as PAGE_PURPOSES, ACTIONS as REQUESTED_ACTIONS, INFORMATION as REQUESTED_INFORMATION };
