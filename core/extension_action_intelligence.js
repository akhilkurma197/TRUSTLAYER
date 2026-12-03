import { buildLiveHoverActionTrace } from './action_trace.js';
import { PageIntentInterpreter } from './intelligence/page_intent_interpreter.js';

const MAX_TEXT = 180;
const clean = value => typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, MAX_TEXT) : '';
const safeOrigin = value => {
  try { const url = new URL(value); return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password ? url.origin : null; }
  catch { return null; }
};

/** Bounded passive metadata input for PageIntentInterpreter and Action Trace. */
export function normalizeExtensionActionObservation(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || !['link', 'button', 'field'].includes(value.kind)) return null;
  const label = clean(value.label), accessibleName = clean(value.accessibleName) || label;
  const pageOrigin = safeOrigin(value.pageOrigin);
  if (!label && !accessibleName || !pageOrigin) return null;
  const destinationOrigin = safeOrigin(value.destinationOrigin);
  const form = value.form && typeof value.form === 'object' && !Array.isArray(value.form) ? value.form : null;
  if (form && (!Array.isArray(form.fields) || form.fields.length > 24)) return null;
  const fields = Array.isArray(form?.fields) ? form.fields.filter(field => !['hidden', 'submit', 'button', 'reset', 'image'].includes(clean(field?.type).toLowerCase())).slice(0, 24).map(field => ({
    type: clean(field?.type).toLowerCase().slice(0, 24) || 'text', label: clean(field?.label),
    required: field?.required === true, disabled: field?.disabled === true
  })) : [];
  const actionOrigin = form?.actionConfigured === true ? safeOrigin(form.actionOrigin) : null;
  const safeForm = form ? {
    method: ['GET', 'POST', 'DIALOG'].includes(String(form.method || '').toUpperCase()) ? String(form.method).toUpperCase() : 'UNKNOWN',
    actionConfigured: form.actionConfigured === true, actionOrigin, fields
  } : null;
  const elementType = clean(value.elementType || 'unknown').toLowerCase().slice(0, 32);
  return { kind: value.kind, label: label || accessibleName, accessibleName, elementType,
    enabled: value.enabled === true, pageOrigin, destinationOrigin, download: value.download === true,
    context: clean(value.context), form: safeForm };
}

const observed = (value, path) => ({ value, status: 'OBSERVED', provenance: [{ source: 'extensionPassiveDOM', path }],
  limitations: ['Metadata was observed passively from the hovered control; no page action was performed.'] });
const unavailable = path => ({ value: null, status: 'UNAVAILABLE', provenance: [{ source: 'extensionPassiveDOM', path }], limitations: [] });

/** Reuse the production Page Intent interpreter and transient Action Trace builder. */
export function analyzeExtensionAction(value) {
  const observation = normalizeExtensionActionObservation(value);
  if (!observation) return null;
  const form = observation.form ? [{ action: observation.form.actionOrigin, actionConfigured: observation.form.actionConfigured,
    method: observation.form.method, destinationHost: observation.form.actionOrigin ? new URL(observation.form.actionOrigin).hostname : null,
    isExternal: Boolean(observation.form.actionOrigin && observation.form.actionOrigin !== observation.pageOrigin),
    fields: observation.form.fields.map(field => ({ name: field.label, type: field.type, placeholder: '', required: field.required,
      isDisabled: field.disabled, isPassword: field.type === 'password', isUserEditable: !field.disabled })) }] : null;
  const fieldInformation = observation.form?.fields.map(field => ({ name: field.label, type: field.type, placeholder: '',
    isPassword: field.type === 'password', isDisabled: field.disabled, isUserEditable: !field.disabled })) || null;
  const pageIntent = PageIntentInterpreter.interpret({
    caseId: unavailable('caseId'), pageTitle: unavailable('pageTitle'),
    // Control intent must come from the control, its associated form, and its fields.
    // Unrelated page headings/descriptions are deliberately excluded.
    headings: unavailable('context'),
    buttons: observation.kind !== 'link' ? observed([observation.accessibleName], 'accessibleName') : unavailable('accessibleName'),
    links: observation.kind === 'link' ? observed([{ text: observation.accessibleName, href: observation.destinationOrigin, download: observation.download }], 'destinationOrigin') : unavailable('destinationOrigin'),
    forms: form ? observed(form, 'form') : unavailable('form'),
    requestedInformation: fieldInformation ? observed(fieldInformation, 'form.fields') : unavailable('form.fields'),
    completeness: { value: { status: 'PARTIAL' }, status: 'PARTIAL', provenance: [{ source: 'extensionPassiveDOM', path: 'current control only' }], limitations: [] }
  });
  const traceForm = observation.form ? { method: observation.form.method, actionConfigured: observation.form.actionConfigured,
    action: observation.form.actionOrigin, fields: observation.form.fields } : null;
  const actionTrace = buildLiveHoverActionTrace({ caseSchema: null, observation: {
    source: 'EXTENSION_PASSIVE_DOM', transient: true, elementId: 'extension-hover', kind: observation.kind,
    tag: observation.elementType.split(':')[0], type: observation.elementType, label: observation.label,
    accessibleName: observation.accessibleName, enabled: observation.enabled, visible: true,
    destinationUrl: observation.destinationOrigin, targetBlank: false, download: observation.download === true, context: observation.context || null,
    form: traceForm, pageOrigin: observation.pageOrigin,
    pageIntent: { purpose: pageIntent.pagePurpose.primary, requestedActions: pageIntent.requestedActions.map(item => item.classification) }
  } });
  return {
    version: 1,
    pagePurpose: { primary: pageIntent.pagePurpose.primary, evidenceStrength: pageIntent.pagePurpose.evidenceStrength, status: pageIntent.pagePurpose.status },
    requestedActions: pageIntent.requestedActions.map(item => ({ classification: item.classification, evidenceStrength: item.evidenceStrength,
      status: item.status, signals: item.evidence.slice(0, 4).map(entry => clean(entry.signal)).filter(Boolean), limitations: item.limitations.slice(0, 3) })),
    requestedInformation: pageIntent.requestedInformation.slice(0, 24).map(item => ({ classification: item.classification,
      name: clean(item.observedField.name), type: clean(item.observedField.type), evidenceStrength: item.evidenceStrength, status: item.status,
      limitations: item.limitations.slice(0, 3) })),
    form: observation.form ? { method: observation.form.method, actionConfigured: observation.form.actionConfigured,
      destinationOrigin: observation.form.actionOrigin,
      relation: observation.form.actionOrigin ? observation.form.actionOrigin === observation.pageOrigin ? 'same-origin' : 'cross-origin' : 'unknown',
      submission: 'NOT_OBSERVED' } : null,
    actionTrace: actionTrace ? { steps: actionTrace.steps.map(({ title, explanation, knowledge }) => ({ title, explanation, knowledge })),
      limitations: actionTrace.limitations } : null,
    limitations: ['Passive, bounded metadata from the current hovered control only.', 'No entered field values or page network requests were collected.',
      'Configured form destinations do not establish submission or data transmission.']
  };
}
