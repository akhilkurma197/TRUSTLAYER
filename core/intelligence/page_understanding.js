/**
 * Trust Layer — Structured page understanding.
 *
 * Turns a DOM semantics snapshot (core/intelligence/dom_semantics_snapshot.js)
 * into an explanation of what a page is designed to do:
 *   purposes → journeys → forms and the information they request → where they
 *   are configured to send it → concerns → unknowns.
 *
 * Every statement carries a basis:
 *   DOM_OBSERVED   attribute or structure read from the rendered DOM (DIRECTLY_OBSERVED)
 *   RULE_INFERRED  deterministic interpretation of observed structure (INFERRED)
 *   ML_CLASSIFIED  existing Page Intent ML output, when supplied (PREDICTED)
 * and a DOM path for traceability. Works with no ML input at all.
 *
 * It never sees or emits field values. A configured form destination is
 * reported as CONFIGURED, never as information actually transmitted.
 */

export const PAGE_UNDERSTANDING_VERSION = 'page-understanding-v1';

export const PAGE_PURPOSE = Object.freeze([
  'LOGIN', 'PAYMENT', 'BANKING', 'CHECKOUT', 'ACCOUNT_CREATION', 'IDENTITY_VERIFICATION', 'OTP_VERIFICATION',
  'DOWNLOAD', 'SEARCH', 'CONTENT_READING', 'CONTACT_FORM', 'CONSENT_MANAGEMENT', 'ERROR_PAGE', 'UNKNOWN'
]);

export const INFORMATION_TYPE = Object.freeze([
  'EMAIL', 'PHONE', 'NAME', 'ADDRESS', 'ACCOUNT_IDENTIFIER', 'PASSWORD', 'OTP', 'PAYMENT_CARD', 'BANK_ACCOUNT',
  'UPI_IDENTIFIER', 'GOVERNMENT_ID', 'DATE_OF_BIRTH', 'DOCUMENT_UPLOAD', 'SEARCH_QUERY', 'FREE_TEXT', 'OTHER_PERSONAL'
]);

const SENSITIVE = new Set(['PASSWORD', 'OTP', 'PAYMENT_CARD', 'BANK_ACCOUNT', 'UPI_IDENTIFIER', 'GOVERNMENT_ID']);
const TIER = Object.freeze({ DOM_OBSERVED: 'DIRECTLY_OBSERVED', RULE_INFERRED: 'INFERRED', ML_CLASSIFIED: 'PREDICTED' });

// Autocomplete tokens are author-declared semantics (WHATWG), the strongest signal.
const AUTOCOMPLETE = [
  [/^(?:.*\s)?(?:username|email)$/, (auto, type) => (/email/.test(auto) || type === 'email' ? 'EMAIL' : 'ACCOUNT_IDENTIFIER')],
  [/(?:^|\s)(?:current-password|new-password)$/, () => 'PASSWORD'],
  [/one-time-code$/, () => 'OTP'],
  [/(?:^|\s)cc-(?:number|csc|exp|exp-month|exp-year|name|type)$/, () => 'PAYMENT_CARD'],
  [/(?:^|\s)tel(?:-national|-local)?$/, () => 'PHONE'],
  [/(?:^|\s)(?:name|given-name|family-name|additional-name|nickname)$/, () => 'NAME'],
  [/(?:^|\s)(?:street-address|address-line\d|address-level\d|postal-code|country(?:-name)?)$/, () => 'ADDRESS'],
  [/(?:^|\s)bday(?:-day|-month|-year)?$/, () => 'DATE_OF_BIRTH']
];
// Lexical cues over name / id / label / placeholder (lower-cased, separators normalised).
const LEXICAL = [
  ['OTP', /\b(?:otp|one ?time|verification code|security code|auth(?:entication)? code|2fa|mfa|sms code|passcode)\b/],
  ['PASSWORD', /\b(?:password|passwd|pwd|pass ?phrase|mpin|login pin|transaction pin|upi pin)\b/],
  ['PAYMENT_CARD', /\b(?:card ?number|credit card|debit card|cc ?num|cvv|cvc|csc|expiry|exp ?date|name on card)\b/],
  ['BANK_ACCOUNT', /\b(?:account ?number|acct ?no|iban|ifsc|routing|sort ?code|bank account)\b/],
  ['UPI_IDENTIFIER', /\b(?:upi|vpa)\b/],
  ['GOVERNMENT_ID', /\b(?:aadhaar|aadhar|pan ?(?:card|number)?|ssn|social security|passport|national id|driving licen[cs]e|tax id)\b/],
  ['DATE_OF_BIRTH', /\b(?:dob|date of birth|birth ?date)\b/],
  ['EMAIL', /\b(?:e ?mail)\b/],
  ['PHONE', /\b(?:phone|mobile|tel|telephone|whatsapp)\b/],
  ['NAME', /\b(?:full ?name|first ?name|last ?name|surname|given name|your name)\b/],
  ['ADDRESS', /\b(?:address|street|city|postcode|zip|pin ?code|state|country)\b/],
  ['ACCOUNT_IDENTIFIER', /\b(?:user ?name|user ?id|login ?id|customer ?id|member ?id|account ?id|username)\b/],
  ['SEARCH_QUERY', /\b(?:search|query|keyword)\b/]
];

const text = value => (typeof value === 'string' ? value : '');
const norm = value => text(value).toLowerCase().replace(/[_\-.[\]]+/g, ' ').replace(/\s+/g, ' ').trim();
const hostOf = url => { try { return new URL(url).hostname.toLowerCase(); } catch { return null; } };
const originOf = url => { try { return new URL(url).origin; } catch { return null; } };

/** Approximate registrable domain without a PSL dependency (handles common 2-level suffixes). */
export function approximateSite(hostname) {
  if (!hostname) return null;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname) || hostname.includes(':')) return hostname;
  const parts = hostname.split('.');
  const twoLevel = /^(?:co|com|net|org|gov|ac|edu|ltd|plc|nic|res)$/.test(parts[parts.length - 2] || '') && parts[parts.length - 1].length === 2;
  return parts.slice(twoLevel ? -3 : -2).join('.');
}

/** Classify what information a single field requests. Returns { type, basis, cue } or null. */
export function classifyField(field) {
  if (!field || field.hidden) return null;
  const type = text(field.type).toLowerCase();
  const auto = text(field.autocomplete).toLowerCase();
  if (auto && auto !== 'on' && auto !== 'off') {
    for (const [pattern, map] of AUTOCOMPLETE) if (pattern.test(auto)) return { type: map(auto, type), basis: 'DOM_OBSERVED', cue: `autocomplete="${auto}"${type === 'email' ? ' type="email"' : ''}` };
  }
  if (type === 'password') return { type: 'PASSWORD', basis: 'DOM_OBSERVED', cue: 'type="password"' };
  if (type === 'email') return { type: 'EMAIL', basis: 'DOM_OBSERVED', cue: 'type="email"' };
  if (type === 'tel') return { type: 'PHONE', basis: 'DOM_OBSERVED', cue: 'type="tel"' };
  if (type === 'file') return { type: 'DOCUMENT_UPLOAD', basis: 'DOM_OBSERVED', cue: 'type="file"' };
  if (type === 'search') return { type: 'SEARCH_QUERY', basis: 'DOM_OBSERVED', cue: 'type="search"' };
  if (['checkbox', 'radio', 'range', 'color', 'hidden'].includes(type)) return null;
  const haystack = norm([field.label, field.ariaLabel, field.placeholder, field.name, field.id].filter(Boolean).join(' '));
  for (const [infoType, pattern] of LEXICAL) {
    const match = pattern.exec(haystack);
    if (match) return { type: infoType, basis: 'RULE_INFERRED', cue: `label/name contains "${match[0]}"` };
  }
  if (Number.isFinite(field.maxLength) && field.maxLength >= 4 && field.maxLength <= 8 && /numeric|number/.test(text(field.inputMode))) {
    return { type: 'OTP', basis: 'RULE_INFERRED', cue: `numeric input limited to ${field.maxLength} characters` };
  }
  if (field.tag === 'textarea') return { type: 'FREE_TEXT', basis: 'DOM_OBSERVED', cue: '<textarea>' };
  return null;
}

function formPurpose(info, form, page) {
  const has = t => info.some(i => i.type === t);
  const submit = norm(form.submitControls.map(c => c.label).join(' ') + ' ' + form.headingContext + ' ' + form.ariaLabel);
  const pageText = norm(`${page.title} ${page.headings.map(h => h.text).join(' ')}`);
  const reasons = [];
  let purpose = 'UNKNOWN';
  const passwordFields = info.filter(i => i.type === 'PASSWORD').length;
  if (has('OTP') && !has('PASSWORD')) { purpose = 'OTP_VERIFICATION'; reasons.push('requests a one-time code'); }
  else if (has('PAYMENT_CARD')) { purpose = /checkout|order|cart|shipping/.test(`${submit} ${pageText}`) || has('ADDRESS') ? 'CHECKOUT' : 'PAYMENT'; reasons.push('requests payment card details'); }
  else if (has('BANK_ACCOUNT') || has('UPI_IDENTIFIER')) { purpose = has('PASSWORD') ? 'BANKING' : 'PAYMENT'; reasons.push('requests bank or UPI identifiers'); }
  else if (has('GOVERNMENT_ID') || has('DOCUMENT_UPLOAD') && /verif|kyc|identity/.test(`${submit} ${pageText}`)) { purpose = 'IDENTITY_VERIFICATION'; reasons.push('requests government identity information or documents'); }
  else if (passwordFields >= 2 || (has('PASSWORD') && /sign ?up|register|create|join/.test(submit))) { purpose = 'ACCOUNT_CREATION'; reasons.push(passwordFields >= 2 ? 'has password and confirmation fields' : 'password with a sign-up action'); }
  else if (has('PASSWORD')) { purpose = /bank|netbanking|net banking/.test(pageText) ? 'BANKING' : 'LOGIN'; reasons.push('requests a password'); }
  else if (has('SEARCH_QUERY') || form.method === 'GET' && /search/.test(submit)) { purpose = 'SEARCH'; reasons.push('search input'); }
  else if (has('FREE_TEXT') && (has('EMAIL') || has('NAME') || has('PHONE'))) { purpose = 'CONTACT_FORM'; reasons.push('message field with contact details'); }
  else if (has('EMAIL') && /sign ?up|register|create|join/.test(submit)) { purpose = 'ACCOUNT_CREATION'; reasons.push('email with a sign-up action'); }
  else if ((has('EMAIL') || has('ACCOUNT_IDENTIFIER')) && /sign ?in|log ?in|continue|next/.test(submit)) { purpose = 'LOGIN'; reasons.push('identifier-first sign-in step'); }
  return { purpose, reasons };
}

function destination(action, page) {
  const host = hostOf(action);
  const pageHost = hostOf(page.pageUrl);
  const scheme = (() => { try { return new URL(action).protocol.replace(':', ''); } catch { return null; } })();
  const site = approximateSite(host);
  const pageSite = approximateSite(pageHost);
  return { url: action, host, site, scheme,
    relation: !host ? 'UNKNOWN' : host === pageHost ? 'SAME_HOST' : site === pageSite ? 'SAME_SITE' : 'CROSS_SITE',
    insecureTransport: scheme === 'http' };
}

function consentAnalysis(dialogs) {
  const findings = [];
  for (const dialog of dialogs || []) {
    const body = norm(`${dialog.label} ${dialog.text}`);
    if (!/cookie|consent|privacy|tracking|personali[sz]/.test(body)) continue;
    const accept = dialog.controls.find(c => /accept|agree|allow|ok|got it/.test(norm(c.label)));
    const reject = dialog.controls.find(c => /reject|decline|refuse|deny|necessary only|only necessary/.test(norm(c.label)));
    const asymmetry = [];
    if (accept && !reject) asymmetry.push('No reject option is offered in the same dialog as the accept option.');
    if (accept && reject) {
      if (reject.isLink && !accept.isLink) asymmetry.push('Reject is a text link while accept is a button.');
      if (accept.area > 0 && reject.area > 0 && accept.area >= reject.area * 2) asymmetry.push(`Accept control is ${Math.round(accept.area / reject.area)}× the size of reject.`);
    }
    findings.push({ path: dialog.path, acceptLabel: accept?.label || null, rejectLabel: reject?.label || null, asymmetry,
      basis: 'DOM_OBSERVED', classification: TIER.DOM_OBSERVED,
      note: 'Size and style come from computed layout at capture time; rendered perception can differ.' });
  }
  return findings;
}

/**
 * @param {{ semantics: object, mlIntent?: { primaryIntent?: string, confidence?: number, status?: string }, identity?: { claimedBrand?: string, officialDomains?: string[] } }} input
 */
export function buildPageUnderstanding({ semantics, mlIntent = null, identity = null } = {}) {
  if (!semantics || typeof semantics !== 'object' || !semantics.pageUrl) {
    return { version: PAGE_UNDERSTANDING_VERSION, status: 'NOT_AVAILABLE', summary: 'No rendered DOM structure was available, so the page’s purpose and requests are unknown.',
      unknowns: ['Rendered DOM structure was not captured (no isolated live inspection completed).'] };
  }
  const page = { pageUrl: semantics.pageUrl, title: text(semantics.title), headings: Array.isArray(semantics.headings) ? semantics.headings : [] };
  const pageSite = approximateSite(hostOf(page.pageUrl));
  const visibleForms = (semantics.forms || []).filter(form => form.visible !== false);

  const forms = visibleForms.map(form => {
    const fields = (form.fields || []).map(field => {
      const info = classifyField(field);
      return { type: field.type, label: field.label || field.ariaLabel || field.placeholder || field.name || null, name: field.name || null,
        autocomplete: field.autocomplete || null, required: field.required === true, hidden: field.hidden === true,
        requests: info?.type || null, basis: info?.basis || null, cue: info?.cue || null, path: field.path };
    });
    const info = fields.filter(f => f.requests).map(f => ({ type: f.requests, basis: f.basis, cue: f.cue, required: f.required, path: f.path }));
    const { purpose, reasons } = formPurpose(info, form, page);
    const dest = destination(form.action, page);
    return {
      index: form.index, path: form.path, method: form.method, purpose, purposeReasons: reasons, purposeBasis: 'RULE_INFERRED',
      destination: { ...dest, configuredBy: form.hasActionAttribute ? 'action attribute' : 'no action attribute (submits to the page URL)',
        status: 'CONFIGURED', note: 'Where the form is configured to submit. Submission was not performed and transmission was not observed.' },
      scriptHandled: form.hasOnSubmit === true, submitControls: form.submitControls.map(c => c.label).filter(Boolean),
      fields, informationRequested: [...new Set(info.map(i => i.type))], hiddenFieldCount: fields.filter(f => f.hidden).length,
      autocompleteDisabled: form.autocompleteOff === true
    };
  });

  // Information requested across the page, each tied to its fields.
  const infoMap = new Map();
  for (const form of forms) for (const field of form.fields) {
    if (!field.requests) continue;
    const entry = infoMap.get(field.requests) || { type: field.requests, sensitive: SENSITIVE.has(field.requests), required: false, basis: field.basis, fields: [] };
    entry.required ||= field.required;
    if (field.basis === 'DOM_OBSERVED') entry.basis = 'DOM_OBSERVED';
    entry.fields.push({ formIndex: form.index, label: field.label, cue: field.cue, path: field.path });
    infoMap.set(field.requests, entry);
  }
  const informationRequested = [...infoMap.values()].map(entry => ({ ...entry, classification: TIER[entry.basis] }));

  // Page-level purposes: from forms, links/downloads, consent and structure.
  const purposeVotes = new Map();
  const vote = (purpose, reason, basis = 'RULE_INFERRED', path = null) => {
    const v = purposeVotes.get(purpose) || { purpose, reasons: [], basis, paths: [] };
    v.reasons.push(reason); if (path) v.paths.push(path);
    purposeVotes.set(purpose, v);
  };
  for (const form of forms) if (form.purpose !== 'UNKNOWN') vote(form.purpose, `Form ${form.index + 1}: ${form.purposeReasons.join(', ')}`, 'RULE_INFERRED', form.path);
  const downloads = (semantics.links || []).filter(link => link.href && (link.download || /\.(?:exe|msi|dmg|pkg|apk|zip|rar|7z|iso|bat|scr|js|jar|pdf|docm|xlsm)(?:$|\?)/i.test(link.href)));
  if (downloads.length) vote('DOWNLOAD', `${downloads.length} download link(s)`, 'DOM_OBSERVED', downloads[0].path);
  const consent = consentAnalysis(semantics.dialogs);
  if (consent.length) vote('CONSENT_MANAGEMENT', 'cookie or consent dialog present', 'DOM_OBSERVED', consent[0].path);
  const headingText = norm(page.headings.map(h => h.text).join(' ') + ' ' + page.title);
  if (/\b(?:404|not found|page (?:does not|doesn't) exist|error|forbidden|access denied)\b/.test(headingText) && !forms.length) vote('ERROR_PAGE', 'title or heading describes an error');
  if (!forms.length && !downloads.length && page.headings.length >= 2) vote('CONTENT_READING', `${page.headings.length} headings and no forms`, 'DOM_OBSERVED');

  const priority = ['OTP_VERIFICATION', 'IDENTITY_VERIFICATION', 'PAYMENT', 'CHECKOUT', 'BANKING', 'LOGIN', 'ACCOUNT_CREATION', 'CONTACT_FORM', 'DOWNLOAD', 'SEARCH', 'ERROR_PAGE', 'CONTENT_READING', 'CONSENT_MANAGEMENT'];
  const purposes = [...purposeVotes.values()].sort((a, b) => priority.indexOf(a.purpose) - priority.indexOf(b.purpose))
    .map(v => ({ ...v, classification: TIER[v.basis] }));
  const primary = purposes[0]?.purpose || 'UNKNOWN';

  const journeys = purposes.map(p => ({
    journey: { LOGIN: 'Authentication', BANKING: 'Banking authentication', ACCOUNT_CREATION: 'Registration', PAYMENT: 'Payment', CHECKOUT: 'Checkout',
      OTP_VERIFICATION: 'One-time-code verification', IDENTITY_VERIFICATION: 'Identity verification', SEARCH: 'Search', CONTACT_FORM: 'Contact / support',
      DOWNLOAD: 'File download', CONSENT_MANAGEMENT: 'Consent choice', CONTENT_READING: 'Reading content', ERROR_PAGE: 'Error' }[p.purpose] || p.purpose,
    role: p.purpose === primary ? 'PRIMARY' : 'SECONDARY', purpose: p.purpose, controlledBy: p.paths, status: 'INTERFACE_PRESENT',
    note: 'The interface for this journey exists on the page; completion was not attempted or observed.'
  }));

  // Destinations: forms (configured) and link targets (configured navigation).
  const destinations = new Map();
  const addDest = (url, kind, label, path) => {
    const host = hostOf(url); if (!host) return;
    const site = approximateSite(host);
    const d = destinations.get(site) || { site, hosts: new Set(), relation: site === pageSite ? 'SAME_SITE' : 'CROSS_SITE', kinds: new Set(), examples: [] };
    d.hosts.add(host); d.kinds.add(kind); if (d.examples.length < 3) d.examples.push({ kind, label, path });
    destinations.set(site, d);
  };
  for (const form of forms) addDest(form.destination.url, 'FORM_SUBMISSION_CONFIGURED', form.submitControls[0] || `Form ${form.index + 1}`, form.path);
  for (const link of (semantics.links || []).filter(l => l.href && /^https?$/.test(l.scheme || '')).slice(0, 300)) addDest(link.href, link.download ? 'DOWNLOAD_LINK' : 'NAVIGATION_LINK', link.text, link.path);
  for (const frame of semantics.frames || []) if (frame.src) addDest(frame.src, 'EMBEDDED_FRAME', frame.title, null);
  const destinationList = [...destinations.values()].map(d => ({ site: d.site, relation: d.relation, hosts: [...d.hosts].slice(0, 5), kinds: [...d.kinds],
    examples: d.examples, classification: TIER.DOM_OBSERVED, status: 'CONFIGURED' }))
    .sort((a, b) => (a.relation === b.relation ? 0 : a.relation === 'CROSS_SITE' ? -1 : 1));

  // Concerns: only from observed structure; each says what it does NOT prove.
  const concerns = [];
  for (const form of forms) {
    const sensitive = form.informationRequested.filter(t => SENSITIVE.has(t));
    if (sensitive.length && form.destination.relation === 'CROSS_SITE') {
      concerns.push({ code: 'SENSITIVE_FORM_CROSS_SITE_DESTINATION', dimension: 'SECURITY', severity: 'HIGH',
        title: `${sensitive.join(', ')} requested; form is configured to submit to ${form.destination.site}`,
        whyItMatters: `The page is on ${pageSite}, but this form's configured destination is a different site.`,
        doesNotProve: 'That any information was transmitted; the form was not submitted.', evidencePath: form.path, classification: TIER.DOM_OBSERVED });
    }
    if (sensitive.length && form.destination.insecureTransport) {
      concerns.push({ code: 'SENSITIVE_FORM_INSECURE_TRANSPORT', dimension: 'SECURITY', severity: 'HIGH', title: `${sensitive.join(', ')} form submits over plain HTTP`,
        whyItMatters: 'Information sent over HTTP can be read or modified in transit.', doesNotProve: 'That interception occurred.', evidencePath: form.path, classification: TIER.DOM_OBSERVED });
    }
    if (form.informationRequested.includes('PASSWORD') && form.informationRequested.includes('OTP')) {
      concerns.push({ code: 'PASSWORD_AND_OTP_TOGETHER', dimension: 'SECURITY', severity: 'MEDIUM', title: 'Password and one-time code requested in the same form',
        whyItMatters: 'Real-time phishing kits commonly collect both together to replay them; legitimate sites usually ask for the code in a separate step.',
        doesNotProve: 'That this page is phishing.', evidencePath: form.path, classification: TIER.RULE_INFERRED });
    }
  }
  if (identity?.claimedBrand && Array.isArray(identity.officialDomains) && identity.officialDomains.length && pageSite &&
      !identity.officialDomains.some(d => pageSite === d || pageSite.endsWith(`.${d}`)) &&
      informationRequested.some(i => i.sensitive)) {
    concerns.push({ code: 'BRAND_CLAIM_SENSITIVE_REQUEST_OFF_DOMAIN', dimension: 'SECURITY', severity: 'HIGH',
      title: `Page associated with ${identity.claimedBrand} requests sensitive information outside its official domains`,
      whyItMatters: `Official domains: ${identity.officialDomains.join(', ')}; this page is on ${pageSite}.`,
      doesNotProve: 'Brand ownership; brand association is inferred from identity intelligence.', evidencePath: null, classification: TIER.RULE_INFERRED });
  }
  for (const c of consent) if (c.asymmetry.length) {
    concerns.push({ code: 'CONSENT_CHOICE_ASYMMETRY', dimension: 'INTEGRITY', severity: 'MEDIUM', title: 'Consent choices are not presented evenly',
      whyItMatters: c.asymmetry.join(' '), doesNotProve: 'Malicious intent or a legal violation; this is an interface-design observation.', evidencePath: c.path, classification: TIER.DOM_OBSERVED });
  }
  // Only compare labels both systems share; taxonomy differences (e.g. DOCUMENTATION
  // vs CONTENT_READING) are not disagreements.
  if (mlIntent?.primaryIntent && PAGE_PURPOSE.includes(mlIntent.primaryIntent) && mlIntent.primaryIntent !== 'UNKNOWN' &&
      primary !== 'UNKNOWN' && mlIntent.primaryIntent !== primary && mlIntent.status !== 'ABSTAINED') {
    concerns.push({ code: 'ML_STRUCTURE_DISAGREEMENT', dimension: 'INTEGRITY', severity: 'LOW',
      title: `ML classified the page as ${mlIntent.primaryIntent}, structure indicates ${primary}`,
      whyItMatters: 'Disagreement between text-based classification and form structure can indicate a misleading page, or simply a classifier error.',
      doesNotProve: 'Deception.', evidencePath: null, classification: TIER.ML_CLASSIFIED });
  }

  const unknowns = [
    'What happens after submission: forms were not submitted.',
    ...(forms.some(f => f.scriptHandled) ? ['At least one form has a script submit handler, which can send data somewhere other than the configured action.'] : []),
    ...(semantics.frames?.length ? [`${semantics.frames.length} embedded frame(s): their internal content was not analysed.`] : []),
    ...((semantics.forms || []).length > visibleForms.length ? [`${(semantics.forms || []).length - visibleForms.length} hidden form(s) were not interpreted.`] : []),
    ...(!mlIntent ? ['No ML page-intent classification was supplied; conclusions are structural only.'] : [])
  ];

  const infoNames = informationRequested.map(i => i.type.toLowerCase().replace(/_/g, ' '));
  const summary = primary === 'UNKNOWN'
    ? (forms.length ? `The page has ${forms.length} form(s) but their purpose could not be determined from structure.` : 'No forms or clear user journeys were found in the rendered structure.')
    : `This page appears designed for ${journeys[0].journey.toLowerCase()}${journeys.length > 1 ? ` (also: ${journeys.slice(1).map(j => j.journey.toLowerCase()).join(', ')})` : ''}.` +
      (infoNames.length ? ` It requests ${infoNames.join(', ')}.` : '') +
      (forms.some(f => f.destination.relation === 'CROSS_SITE') ? ' At least one form is configured to submit to a different site.' : '');

  return {
    version: PAGE_UNDERSTANDING_VERSION, status: 'COMPLETED', pageUrl: page.pageUrl, site: pageSite, title: page.title,
    summary, primaryPurpose: primary, purposes, journeys, forms, informationRequested, destinations: destinationList, consent, concerns,
    structure: { headingOutline: page.headings.slice(0, 20).map(h => ({ level: h.level, text: h.text })), landmarks: (semantics.landmarks || []).map(l => l.role),
      counts: semantics.counts || null, declaredSiteName: semantics.meta?.ogSiteName || semantics.meta?.applicationName || null, copyrightHolder: semantics.copyrightHolder || null },
    ml: mlIntent ? { primaryIntent: mlIntent.primaryIntent || null, status: mlIntent.status || null, classification: TIER.ML_CLASSIFIED } : null,
    unknowns
  };
}
