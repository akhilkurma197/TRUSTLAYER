const CLAIM_TYPES = Object.freeze([
  'ORGANISATION_OR_BRAND', 'SERVICE', 'PAGE_PURPOSE', 'REQUEST_REASON',
  'TRANSACTION_OR_DESTINATION', 'SECURITY_OR_PRIVACY', 'THIRD_PARTY', 'DATA_HANDLING'
]);
const COMPARISON_STATUSES = Object.freeze(['CONSISTENT', 'DISCREPANCY', 'UNVERIFIED', 'INSUFFICIENT_EVIDENCE', 'NOT_APPLICABLE']);

const usable = record => Boolean(record && typeof record === 'object' && ['OBSERVED', 'DERIVED', 'INFERRED', 'PARTIAL', 'INCOMPLETE'].includes(record.status));
const valueOf = record => usable(record) && Object.hasOwn(record, 'value') ? record.value : undefined;
const list = record => Array.isArray(valueOf(record)) ? valueOf(record) : [];
const words = value => typeof value === 'string' ? value.toLowerCase().replace(/[_-]+/g, ' ') : '';

function provenance(record, field, suffix = '') {
  if (!Array.isArray(record?.provenance)) return [];
  return record.provenance.filter(ref => ref && typeof ref === 'object' && !Array.isArray(ref)).map(ref => ({
    ...(typeof ref.source === 'string' ? { source: ref.source } : {}),
    ...(typeof ref.path === 'string' ? { path: `${ref.path}${suffix}` } : {}),
    field
  }));
}

function textSources(observation) {
  const sources = [];
  const title = valueOf(observation.pageTitle);
  if (typeof title === 'string' && title.trim()) sources.push({ text: title, field: 'pageTitle', record: observation.pageTitle, suffix: '' });
  for (const field of ['headings', 'buttons']) {
    list(observation[field]).forEach((text, index) => {
      if (typeof text === 'string' && text.trim()) sources.push({ text, field, record: observation[field], suffix: `[${index}]` });
    });
  }
  list(observation.links).forEach((link, index) => {
    if (typeof link?.text === 'string' && link.text.trim()) sources.push({ text: link.text, field: 'links', record: observation.links, suffix: `[${index}].text` });
  });
  list(observation.forms).forEach((form, formIndex) => {
    (Array.isArray(form?.fields) ? form.fields : []).forEach((input, inputIndex) => {
      if (typeof input?.placeholder === 'string' && input.placeholder.trim()) sources.push({
        text: input.placeholder, field: 'forms', record: observation.forms,
        suffix: `[${formIndex}].fields[${inputIndex}].placeholder`
      });
    });
  });
  return sources;
}

const PURPOSE_PATTERNS = [
  ['LOGIN', /\b(sign in|log in|login|password)\b/], ['PAYMENT', /\b(payment|pay now|card number|credit card|debit card|upi)\b/],
  ['BANKING', /\b(net banking|online banking|bank account|banking)\b/], ['CHECKOUT', /\b(checkout|place order|complete order)\b/],
  ['ACCOUNT_CREATION', /\b(create account|sign up|register|registration)\b/],
  ['IDENTITY_VERIFICATION', /\b(identity verification|verify identity|government id|passport|aadhaar|pan card)\b/],
  ['OTP_VERIFICATION', /\b(otp|one.time password|verification code|2fa)\b/], ['DOWNLOAD', /\b(download|get installer)\b/],
  ['SEARCH', /\b(search|find results)\b/], ['CONTACT_FORM', /\b(contact us|send message|contact form)\b/],
  ['APPLICATION', /\b(application|apply now|submit application)\b/], ['CONTENT_READING', /\b(article|news|documentation|reference)\b/]
];

function claimAssertions(text) {
  const content = words(text);
  const purposeCategories = PURPOSE_PATTERNS.filter(([, pattern]) => pattern.test(content)).map(([category]) => category);
  const assertions = [];
  const add = (type, topic, polarity = 'POSITIVE', normalized = null) => assertions.push({ type, topic, polarity, normalized });
  const destinationClaim = explicitFormDestinationClaim(text);
  if (/\b(official|authorized|authorised|welcome to|powered by|government portal)\b/i.test(text)) add('ORGANISATION_OR_BRAND', 'DISPLAYED_IDENTITY');
  if (purposeCategories.length) add('PAGE_PURPOSE', 'PURPOSE', 'POSITIVE', purposeCategories);
  if (/\b(service|we provide|we offer|offering)\b/i.test(text)) add('SERVICE', purposeCategories.length ? 'OBSERVABLE_SERVICE' : 'UNMAPPED_SERVICE', 'POSITIVE', purposeCategories);
  const reason = /\bfor\s+(identity|account|security|verification|payment|delivery|application)\b/i.exec(text)?.[1]?.toLowerCase();
  if (reason) {
    const requestedTypes = ({ identity: ['GOVERNMENT_ID'], account: ['PASSWORD', 'EMAIL'], security: ['OTP'], verification: ['OTP', 'GOVERNMENT_ID'], payment: ['CARD_DETAILS', 'BANK_ACCOUNT', 'UPI_IDENTIFIER'], delivery: ['ADDRESS'], application: ['NAME', 'EMAIL', 'GOVERNMENT_ID'] })[reason];
    add('REQUEST_REASON', 'REQUEST_REASON', 'POSITIVE', requestedTypes);
  }
  if (/\b(no|never|do not|don't|without)\b.{0,40}\b(passwords?|passcodes?|credentials?)\b/i.test(text)) add('DATA_HANDLING', 'PASSWORD_REQUEST', 'NEGATIVE', ['PASSWORD']);
  if (/\b(no|never|do not|don't|without)\b.{0,40}\b(payment|pay|charge|fee)\b/i.test(text)) add('TRANSACTION_OR_DESTINATION', 'PAYMENT_REQUIRED', 'NEGATIVE', ['PAYMENT']);
  else if (/\b(payment required|pay now|make payment|checkout|place order)\b/i.test(text)) add('TRANSACTION_OR_DESTINATION', 'PAYMENT_REQUIRED', 'POSITIVE', ['PAYMENT']);
  if (!destinationClaim && /\b(submit|send|redirect|transfer)\b.{0,60}\b(to|through|via)\b/i.test(text)) add('TRANSACTION_OR_DESTINATION', 'DESTINATION_PROMISE');
  if (destinationClaim) add('TRANSACTION_OR_DESTINATION', 'FORM_DESTINATION_PROMISE', 'POSITIVE', destinationClaim);
  if (/\b(application|form|request|payment|transaction)\b.{0,40}\b(submitted|received|accepted|complete|completed|successful|successfully)\b|\b(successfully submitted|payment successful|transaction complete)\b/i.test(text)) add('TRANSACTION_OR_DESTINATION', 'SUBMISSION_OUTCOME');
  if (/\b(secure\w*|encrypt\w*|protect\w*|private|privacy|confidential|safe)\b/i.test(text)) add('SECURITY_OR_PRIVACY', 'SECURITY_PROMISE');
  if (/\b(third.party|partner|service provider|external service|analytics provider)\b/i.test(text)) add('THIRD_PARTY', 'THIRD_PARTY_RELATIONSHIP');
  if (/\b(collect\w*|stor\w*|retain\w*|shar\w*|sell|delete\w*|use your data|personal data)\b/i.test(text) && !assertions.some(assertion => assertion.topic === 'PASSWORD_REQUEST')) {
    add('DATA_HANDLING', 'DATA_HANDLING_PROMISE');
  }
  return assertions;
}

function explicitFormDestinationClaim(text) {
  if (typeof text !== 'string' || !/\b(?:submit(?:ted|s|ting)?|send(?:s|ing)?|sent|route(?:s|d|ing)?|transfer(?:s|red|ring)?)\b.{0,100}\bto\b/i.test(text)) return null;
  const hosts = [...new Set([...text.matchAll(/(?<![@A-Z0-9_-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![a-z0-9_-])/gi)]
    .map(match => {
      try { return new URL(`https://${match[0]}`).hostname.toLowerCase(); } catch { return null; }
    }).filter(Boolean))];
  if (hosts.length > 1) return { destinationType: 'AMBIGUOUS', domain: null };
  if (hosts.length === 1) return { destinationType: 'NAMED_DOMAIN', domain: hosts[0] };
  if (/\bto\s+(?:our\s+own|our)\s+domain\b/i.test(text)) return { destinationType: 'SAME_ORIGIN', domain: null };
  return null;
}

function parsedWebHostname(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const parsed = new URL(value);
    return ['http:', 'https:'].includes(parsed.protocol) && parsed.hostname ? parsed.hostname.toLowerCase() : null;
  } catch { return null; }
}

function hostnameMatchesClaim(hostname, domain) {
  return hostname === domain || hostname.endsWith(`.${domain}`);
}

function extractClaims(observation) {
  const claims = [];
  for (const source of textSources(observation)) {
    for (const assertion of claimAssertions(source.text)) {
      const refs = provenance(source.record, source.field, source.suffix);
      if (!refs.length) continue;
      claims.push({
        claimId: `claim-${claims.length + 1}`,
        text: source.text,
        category: assertion.type,
        normalizedClaim: { topic: assertion.topic, polarity: assertion.polarity, value: assertion.normalized },
        representation: 'DIRECTLY_DISPLAYED_TEXT',
        normalization: assertion.topic === 'DISPLAYED_IDENTITY' ? 'IDENTITY_WORDING_ONLY_NOT_OWNERSHIP' : 'RULE_DERIVED_FROM_DISPLAYED_TEXT',
        sourceObservation: { field: source.field, text: source.text },
        provenance: refs
      });
    }
  }
  return claims;
}

function observedFields(pageIntent) {
  return Array.isArray(pageIntent?.requestedInformation) ? pageIntent.requestedInformation : [];
}
function observedPurposes(pageIntent) {
  const purpose = pageIntent?.pagePurpose;
  return purpose && typeof purpose === 'object'
    ? [purpose.primary, ...(Array.isArray(purpose.secondary) ? purpose.secondary : [])].filter(item => typeof item === 'string' && item !== 'UNKNOWN')
    : [];
}
function refsIf(record, field, condition) {
  return usable(record) && condition(valueOf(record)) ? provenance(record, field) : [];
}
function externalDestinationRefs(observation) {
  let currentOrigin = null;
  try { currentOrigin = new URL(valueOf(observation.currentUrl) || '').origin; } catch {}
  const refs = [];
  refs.push(...refsIf(observation.networkDestinations, 'networkDestinations', values => Array.isArray(values) && values.some(value => {
    try { return !currentOrigin || new URL(value).origin !== currentOrigin; } catch { return false; }
  })));
  refs.push(...refsIf(observation.forms, 'forms', forms => Array.isArray(forms) && forms.some(form => form?.actionConfigured === true && form.isExternal === true)));
  refs.push(...refsIf(observation.links, 'links', links => Array.isArray(links) && links.some(link => link?.isExternal === true)));
  refs.push(...refsIf(observation.blockedRequests, 'blockedRequests', requests => Array.isArray(requests) && requests.some(request => {
    try { return !currentOrigin || new URL(request?.url).origin !== currentOrigin; } catch { return false; }
  })));
  return [...new Map(refs.map(ref => [`${ref.source || ''}|${ref.path || ''}|${ref.field || ''}`, ref])).values()];
}
function evidenceStrength(refs, status) {
  if (!refs.length || status === 'INSUFFICIENT_EVIDENCE' || status === 'UNVERIFIED' || status === 'NOT_APPLICABLE') return 'INSUFFICIENT';
  // Fields from one adapter collection path are one evidence group, not independent sources.
  const groups = new Set(refs.map(ref => ref.source || 'unknown-source'));
  if (groups.size >= 3) return 'STRONG';
  if (groups.size >= 2) return 'MODERATE';
  return 'LOW';
}
const asEvidence = (refs, signal) => refs.map(ref => ({ signal, provenance: ref }));
function excludeClaimSource(evidence, claim) {
  const claimPaths = new Set(claim.provenance.map(ref => `${ref.source || ''}|${(ref.path || '').replace(/\[\d+\].*$/, '')}`));
  return evidence.filter(item => {
    const ref = item?.provenance;
    return ref && !claimPaths.has(`${ref.source || ''}|${(ref.path || '').replace(/\[\d+\].*$/, '')}`);
  });
}

function compareClaim(claim, observation, pageIntent) {
  const topic = claim.normalizedClaim.topic;
  const pages = observedPurposes(pageIntent);
  const fields = observedFields(pageIntent);
  const completeness = valueOf(observation.completeness);
  const isIncomplete = completeness?.status !== 'COMPLETE';
  let status = 'UNVERIFIED';
  let explanation = 'The available observation does not establish or contradict this claim.';
  let evidence = [];
  let limitations = [];

  if (topic === 'PURPOSE') {
    const expected = claim.normalizedClaim.value || [];
    const purpose = pageIntent?.pagePurpose;
    evidence = excludeClaimSource(purpose?.evidence || [], claim);
    if (!evidence.length || purpose?.primary === 'UNKNOWN') {
      status = isIncomplete ? 'INSUFFICIENT_EVIDENCE' : 'UNVERIFIED';
      explanation = 'Observed page-purpose evidence is unavailable or insufficient.';
    } else if (purpose?.ambiguity) {
      status = 'INSUFFICIENT_EVIDENCE';
      explanation = 'Observed purposes conflict or remain ambiguous, so this claim cannot be compared conclusively.';
    } else if (expected.some(category => pages.includes(category))) {
      status = 'CONSISTENT';
      explanation = 'The displayed purpose wording is supported by the interpreted observed page purpose; this does not verify the site operator.';
    } else if (!isIncomplete && pages.length) {
      status = 'DISCREPANCY';
      explanation = 'The completed observed purpose classification does not match the displayed purpose claim.';
    } else {
      status = 'INSUFFICIENT_EVIDENCE';
      explanation = 'Available purpose observations are partial and do not establish a match or contradiction.';
    }
    limitations.push('A matching page purpose does not establish legitimate identity or ownership.');
  } else if (topic === 'PASSWORD_REQUEST') {
    const passwordFields = fields.filter(field => field?.classification === 'PASSWORD');
    evidence = passwordFields.flatMap(field => field.evidence || []);
    if (passwordFields.length) {
      status = 'DISCREPANCY';
      explanation = 'The page claims it does not request passwords, while an observed editable field is classified as PASSWORD.';
    } else {
      status = observation.forms?.status === 'UNAVAILABLE' ? 'INSUFFICIENT_EVIDENCE' : 'UNVERIFIED';
      explanation = 'No password field was observed, but the available partial page observation cannot establish that passwords are never requested.';
    }
  } else if (topic === 'PAYMENT_REQUIRED') {
    const paymentFields = fields.filter(field => ['CARD_DETAILS', 'UPI_IDENTIFIER', 'BANK_ACCOUNT'].includes(field?.classification));
    const paymentPurpose = pages.some(category => ['PAYMENT', 'CHECKOUT'].includes(category));
    evidence = excludeClaimSource([...paymentFields.flatMap(field => field.evidence || []), ...(paymentPurpose ? (pageIntent?.pagePurpose?.evidence || []) : [])], claim);
    if (claim.normalizedClaim.polarity === 'NEGATIVE' && (paymentFields.length || paymentPurpose)) {
      status = 'DISCREPANCY';
      explanation = 'The page claims payment is not required, while observed payment fields or a payment/checkout purpose request payment information.';
    } else if (paymentFields.length || paymentPurpose) {
      status = 'CONSISTENT';
      explanation = 'Observed payment fields or purpose support the displayed payment claim; no payment completion is implied.';
    } else {
      status = isIncomplete ? 'INSUFFICIENT_EVIDENCE' : 'UNVERIFIED';
      explanation = 'No relevant payment evidence establishes whether payment is required.';
    }
    limitations.push('A payment request does not establish a completed transaction.');
  } else if (topic === 'DESTINATION_PROMISE') {
    evidence = asEvidence([
      ...refsIf(observation.forms, 'forms', forms => Array.isArray(forms) && forms.some(form => form?.actionConfigured === true)),
      ...refsIf(observation.networkDestinations, 'networkDestinations', destinations => Array.isArray(destinations) && destinations.length > 0)
    ], 'Observed configuration or network destination cannot be mapped to the displayed destination claim');
    status = evidence.length ? 'UNVERIFIED' : 'INSUFFICIENT_EVIDENCE';
    explanation = 'The configured or observed destination cannot be reliably matched to the destination named in the page claim.';
    limitations.push('Configured form actions do not establish submission; observed hosts do not establish the purpose or recipient of data.');
  } else if (topic === 'FORM_DESTINATION_PROMISE') {
    const destinationClaim = claim.normalizedClaim.value;
    const observedForms = list(observation.forms);
    const formEvidence = observedForms.flatMap((form, index) =>
      form && typeof form === 'object' && !Array.isArray(form) && form.actionConfigured === true
        ? provenance(observation.forms, 'forms', `[${index}]`).map(ref => ({
          signal: 'Explicit configured form destination observed; this does not establish submission or transmission',
          provenance: ref
        }))
        : []);
    evidence = formEvidence;
    if (destinationClaim?.destinationType === 'AMBIGUOUS') {
      status = 'INSUFFICIENT_EVIDENCE';
      explanation = 'The displayed destination claim names multiple possible domains and cannot be compared unambiguously.';
    } else if (!usable(observation.forms) || !Array.isArray(valueOf(observation.forms))) {
      status = 'INSUFFICIENT_EVIDENCE';
      explanation = 'Observed form metadata is unavailable or malformed, so no configured destination can be compared.';
    } else if (!observedForms.length) {
      status = observation.forms.status === 'OBSERVED' ? 'UNVERIFIED' : 'INSUFFICIENT_EVIDENCE';
      explanation = 'No form destination was observed for comparison with the displayed destination claim.';
    } else if (destinationClaim?.destinationType === 'SAME_ORIGIN') {
      status = 'UNVERIFIED';
      explanation = 'The page says the destination is its own domain, but this observation cannot verify domain ownership or bind the page domain to the configured form source.';
      limitations.push('Displayed ownership wording is not proof that the page operator owns the page domain.');
    } else if (destinationClaim?.destinationType !== 'NAMED_DOMAIN' || typeof destinationClaim.domain !== 'string') {
      status = 'INSUFFICIENT_EVIDENCE';
      explanation = 'The displayed destination claim does not identify one unambiguous domain.';
    } else {
      const configured = [];
      let missingOrImplicitAction = false;
      let malformedAction = false;
      observedForms.forEach(form => {
        if (!form || typeof form !== 'object' || Array.isArray(form) || form.actionConfigured !== true) {
          missingOrImplicitAction = true;
          return;
        }
        const hostname = parsedWebHostname(form.action);
        if (!hostname) malformedAction = true;
        else configured.push(hostname);
      });
      if (malformedAction) {
        status = 'INSUFFICIENT_EVIDENCE';
        explanation = 'At least one configured form destination is malformed or cannot be safely normalized.';
      } else if (missingOrImplicitAction || configured.length !== observedForms.length) {
        status = 'UNVERIFIED';
        explanation = 'At least one observed form has no explicit configured destination, so the claim cannot be compared across the page forms.';
      } else if (new Set(configured).size > 1 && configured.every(hostname => hostnameMatchesClaim(hostname, destinationClaim.domain))) {
        status = 'CONSISTENT';
        explanation = 'Every observed configured form destination matches the named domain or one of its subdomains; this does not establish submission or transmission.';
      } else if (new Set(configured).size > 1) {
        status = 'INSUFFICIENT_EVIDENCE';
        explanation = 'Observed forms have different configured destinations and the displayed claim does not identify which form it covers.';
      } else if (hostnameMatchesClaim(configured[0], destinationClaim.domain)) {
        status = 'CONSISTENT';
        explanation = 'The explicit configured form destination matches the named domain or one of its subdomains; this does not establish submission or transmission.';
      } else {
        status = 'DISCREPANCY';
        explanation = 'The displayed destination claim names a different domain from the explicitly configured observed form destination.';
      }
    }
    limitations.push('A configured form destination does not establish user submission, request transmission, server receipt, maliciousness, or domain ownership.');
  } else if (topic === 'SUBMISSION_OUTCOME') {
    evidence = asEvidence([
      ...refsIf(observation.interactions, 'interactions', interactions => Array.isArray(interactions) && interactions.length > 0),
      ...refsIf(observation.navigation, 'navigation', navigation => Boolean(navigation))
    ], 'Observed interaction or navigation summary does not establish a successful operation');
    status = evidence.length ? 'UNVERIFIED' : 'INSUFFICIENT_EVIDENCE';
    explanation = 'The page claims an operation outcome, but the observations do not establish successful submission or completion.';
    limitations.push('Action acknowledgement and navigation do not prove application receipt, login, payment, or transaction success.');
  } else if (topic === 'REQUEST_REASON') {
    const matchingFields = fields.filter(field => (claim.normalizedClaim.value || []).includes(field?.classification));
    evidence = matchingFields.flatMap(field => field.evidence || []);
    if (matchingFields.length) {
      status = 'CONSISTENT';
      explanation = 'Observed requested-information fields are compatible with the stated reason; this does not establish legitimacy.';
    } else {
      status = isIncomplete ? 'INSUFFICIENT_EVIDENCE' : 'UNVERIFIED';
      explanation = 'The observations do not establish whether the requested information serves the displayed reason.';
    }
    limitations.push('Compatibility is not proof that the stated reason is true or appropriate.');
  } else if (topic === 'OBSERVABLE_SERVICE') {
    evidence = excludeClaimSource(pageIntent?.pagePurpose?.evidence || [], claim);
    if (pageIntent?.pagePurpose?.ambiguity) {
      status = 'INSUFFICIENT_EVIDENCE';
      explanation = 'Observed purpose evidence is ambiguous.';
    } else if (claim.normalizedClaim.value?.some(category => pages.includes(category))) {
      status = 'CONSISTENT';
      explanation = 'The observed page purpose supports the displayed service wording, without verifying who operates the service.';
    } else {
      status = isIncomplete ? 'INSUFFICIENT_EVIDENCE' : 'UNVERIFIED';
      explanation = 'The observations do not establish the displayed service claim.';
    }
    limitations.push('Page content does not verify service ownership or real-world delivery.');
  } else if (topic === 'UNMAPPED_SERVICE') {
    status = 'NOT_APPLICABLE';
    explanation = 'The displayed service claim has no corresponding purpose category in the current observation model.';
    limitations.push('The current adapter does not expose enough rendered content to evaluate this service claim.');
  } else if (topic === 'SECURITY_PROMISE') {
    const formRefs = refsIf(observation.forms, 'forms', forms => Array.isArray(forms) && forms.some(form => form?.actionConfigured === true));
    const networkRefs = refsIf(observation.networkDestinations, 'networkDestinations', destinations => Array.isArray(destinations) && destinations.length > 0);
    const blockedRefs = refsIf(observation.blockedRequests, 'blockedRequests', requests => Array.isArray(requests) && requests.length > 0);
    const interactionRefs = refsIf(observation.interactions, 'interactions', interactions => Array.isArray(interactions) && interactions.length > 0);
    evidence = asEvidence([...formRefs, ...networkRefs, ...blockedRefs, ...interactionRefs], 'Observed configuration or activity relevant to a security promise');
    const configured = list(observation.forms).some(form => form?.actionConfigured === true);
    const blocked = list(observation.blockedRequests).length > 0;
    status = evidence.length ? 'UNVERIFIED' : 'INSUFFICIENT_EVIDENCE';
    explanation = configured
      ? 'A configured destination is not a completed secure submission; the observations do not verify the security promise.'
      : blocked
        ? 'A blocked request does not establish a successful or secure operation.'
        : 'The available observations do not verify encryption, privacy, or secure handling.';
    limitations.push('No security or privacy promise is verified by the current observation fields.');
  } else if (topic === 'THIRD_PARTY_RELATIONSHIP') {
    evidence = asEvidence(externalDestinationRefs(observation), 'Observed external destination; role not established');
    status = evidence.length ? 'UNVERIFIED' : 'INSUFFICIENT_EVIDENCE';
    explanation = 'Observed external hosts or destinations do not establish the host role or whether it is a service provider, processor, CDN, identity provider, or analytics resource.';
    limitations.push('External authentication providers, payment processors, CDNs, analytics, hosting, scripts, and storage are not inherently suspicious.');
  } else if (topic === 'DATA_HANDLING_PROMISE') {
    const formRefs = refsIf(observation.forms, 'forms', forms => Array.isArray(forms) && forms.some(form => Array.isArray(form?.fields) && form.fields.length > 0));
    const networkRefs = refsIf(observation.networkDestinations, 'networkDestinations', destinations => Array.isArray(destinations) && destinations.length > 0);
    const interactionRefs = refsIf(observation.interactions, 'interactions', interactions => Array.isArray(interactions) && interactions.length > 0);
    evidence = asEvidence([...formRefs, ...networkRefs, ...interactionRefs], 'Observed activity does not expose data retention or sharing');
    status = evidence.length ? 'UNVERIFIED' : 'INSUFFICIENT_EVIDENCE';
    explanation = 'Observed fields and network summaries cannot establish what data is stored, retained, shared, or deleted.';
    limitations.push('No data-handling lifecycle is exposed by the current observation model.');
  } else if (topic === 'DISPLAYED_IDENTITY') {
    evidence = asEvidence(claim.provenance, 'Displayed identity wording observed');
    status = 'UNVERIFIED';
    explanation = 'The page displays this identity wording, but page content cannot verify the named organisation or its relationship to the site.';
    limitations.push('Displayed branding and official wording are not proof of ownership or authorization.');
  } else {
    status = 'NOT_APPLICABLE';
    explanation = 'No supported comparison rule applies to this claim.';
  }

  const refs = evidence.map(item => item?.provenance).filter(ref => ref && typeof ref === 'object');
  const allProvenance = [...new Map([...claim.provenance, ...refs].map(ref => [`${ref.source || ''}|${ref.path || ''}|${ref.field || ''}`, ref])).values()];
  return {
    claimRef: claim.claimId, status, explanation,
    evidenceStrength: evidenceStrength(refs, status),
    relevantObservedEvidence: evidence,
    limitations: [...new Set(limitations)],
    provenance: allProvenance
  };
}

function behaviourSummary(observation, pageIntent) {
  const purpose = pageIntent?.pagePurpose || null;
  const pick = (record, kind) => {
    const raw = usable(record) ? valueOf(record) : null;
    let safe = null;
    if (kind === 'destinations' && Array.isArray(raw)) safe = raw.filter(item => typeof item === 'string');
    if (kind === 'blocked' && Array.isArray(raw)) safe = raw.filter(item => item && typeof item === 'object').map(item => ({
      ...(typeof item.time === 'number' ? { time: item.time } : {}),
      ...(typeof item.method === 'string' ? { method: item.method } : {}),
      ...(typeof item.url === 'string' ? { url: item.url } : {}),
      ...(typeof item.resourceType === 'string' ? { resourceType: item.resourceType } : {}),
      ...(typeof item.reason === 'string' ? { reason: item.reason } : {})
    }));
    if (kind === 'navigation' && raw && typeof raw === 'object') safe = {
      ...(typeof raw.currentUrl === 'string' ? { currentUrl: raw.currentUrl } : {}),
      ...(typeof raw.finalUrl === 'string' ? { finalUrl: raw.finalUrl } : {}),
      events: Array.isArray(raw.events) ? raw.events.map(event => ({
        ...(typeof event.eventId === 'string' ? { eventId: event.eventId } : {}),
        ...(Number.isFinite(event.timestamp) ? { timestamp: event.timestamp } : {}),
        ...(typeof event.url === 'string' ? { url: event.url } : {})
      })) : []
    };
    return { status: record?.status || 'UNAVAILABLE', value: safe, provenance: provenance(record, kind) };
  };
  const actions = (Array.isArray(pageIntent?.requestedActions) ? pageIntent.requestedActions : []).map(item => ({
    classification: item?.classification || 'UNKNOWN', status: item?.status || 'INSUFFICIENT_EVIDENCE', evidenceStrength: item?.evidenceStrength || 'INSUFFICIENT', provenance: item?.provenance || []
  }));
  const information = observedFields(pageIntent).map(item => ({
    classification: item?.classification || 'UNKNOWN', observedField: item?.observedField || null,
    evidenceStrength: item?.evidenceStrength || 'INSUFFICIENT', provenance: item?.provenance || []
  }));
  return {
    pagePurpose: purpose,
    requestedActions: actions,
    requestedInformation: information,
    configuredFormDestinations: list(observation.forms).map(form => ({
      action: typeof form.action === 'string' ? form.action : null,
      destinationHost: typeof form.destinationHost === 'string' ? form.destinationHost : null,
      method: typeof form.method === 'string' ? form.method : null,
      status: form.actionConfigured === true ? 'CONFIGURED_ONLY' : 'NOT_EXPLICITLY_CONFIGURED'
    })),
    actualNetworkDestinations: pick(observation.networkDestinations, 'destinations'),
    blockedRequests: pick(observation.blockedRequests, 'blocked'),
    observedNavigation: pick(observation.navigation, 'navigation'),
    attemptedInteractions: (Array.isArray(pageIntent?.actualObservedBehaviour?.attemptedActions) ? pageIntent.actualObservedBehaviour.attemptedActions : []).map(item => ({
      ...(typeof item?.eventId === 'string' ? { eventId: item.eventId } : {}),
      ...(Number.isFinite(item?.timestamp) ? { timestamp: item.timestamp } : {}),
      ...(typeof item?.action === 'string' ? { action: item.action } : {}),
      ...(typeof item?.actionAcknowledged === 'boolean' ? { actionAcknowledged: item.actionAcknowledged } : {}),
      ...(typeof item?.url === 'string' ? { url: item.url } : {}),
      ...(typeof item?.navigationChanged === 'boolean' ? { navigationChanged: item.navigationChanged } : {}),
      ...(typeof item?.operationOutcome === 'string' ? { operationOutcome: item.operationOutcome } : {})
    })),
    outcomes: {
      status: typeof pageIntent?.actualObservedBehaviour?.outcomes?.status === 'string' ? pageIntent.actualObservedBehaviour.outcomes.status : 'UNKNOWN',
      limitations: Array.isArray(pageIntent?.actualObservedBehaviour?.outcomes?.limitations) ? pageIntent.actualObservedBehaviour.outcomes.limitations.filter(item => typeof item === 'string') : ['No operation outcome is established.']
    }
  };
}

export class ClaimedVsObservedAnalyzer {
  static analyze({ observation, pageIntent } = {}) {
    if (!observation || typeof observation !== 'object' || Array.isArray(observation)) throw new TypeError('A normalized LiveObservationAdapter result is required.');
    if (!pageIntent || typeof pageIntent !== 'object' || Array.isArray(pageIntent)) throw new TypeError('A PageIntentInterpreter result is required.');
    const claims = extractClaims(observation);
    const comparisons = claims.map(claim => compareClaim(claim, observation, pageIntent));
    return {
      caseId: typeof valueOf(observation.caseId) === 'string' ? valueOf(observation.caseId) : null,
      claims,
      observedBehaviour: behaviourSummary(observation, pageIntent),
      comparisons,
      limitations: [
        'Only text and metadata exposed by LiveObservationAdapter are considered; absent page text is not reconstructed.',
        'A discrepancy describes an evidence mismatch and is not a maliciousness or safety verdict.',
        'Configured destinations, attempted actions, blocked requests, observed responses, and successful data transmission remain distinct.'
      ]
    };
  }
}

export { CLAIM_TYPES as CLAIMED_INFORMATION_TYPES, COMPARISON_STATUSES };
