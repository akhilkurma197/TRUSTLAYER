const SAFE_ID = /^[A-Za-z0-9:_-]{1,160}$/;
const KNOWLEDGE = Object.freeze(['OBSERVED', 'INFERRED', 'PREDICTED', 'UNKNOWN']);

function safeOrigin(value) {
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) ? url.origin : null;
  } catch { return null; }
}

function validSource(caseSchema, evidenceId, extraction) {
  if (!caseSchema || typeof caseSchema.id !== 'string' || !SAFE_ID.test(caseSchema.id) ||
      caseSchema.autonomousInspection?.enabled !== true ||
      caseSchema.inspectionMode !== 'ISOLATED_LIVE' ||
      caseSchema.liveInspection?.pageExtraction !== extraction ||
      extraction?.autonomousObservation?.source !== 'RENDERED_BROWSER_DOM' ||
      !Array.isArray(caseSchema.evidence) || !SAFE_ID.test(evidenceId || '')) return null;
  const matches = caseSchema.evidence.filter(item => item?.id === evidenceId);
  if (matches.length !== 1) return null;
  const item = matches[0];
  if (item.type !== 'OBSERVED' || item.category !== 'page' || item.data !== extraction ||
      (item.caseId !== undefined && item.caseId !== caseSchema.id) ||
      (item.investigationId !== undefined && item.investigationId !== caseSchema.id)) return null;
  return item;
}

function step(number, title, explanation, knowledge, evidenceId, path, sourceDetail = null, relevance = null) {
  if (!KNOWLEDGE.includes(knowledge)) throw new TypeError('Invalid Action Trace knowledge class.');
  return {
    number, title, explanation, knowledge,
    provenance: { source: 'liveInspection.pageExtraction', path },
    evidenceReferences: [evidenceId],
    ...(sourceDetail ? { sourceDetail } : {}),
    ...(relevance ? { riskRelevance: relevance } : {})
  };
}

function safeField(field) {
  const type = typeof field?.type === 'string' && /^[a-z-]{1,24}$/i.test(field.type) ? field.type.toLowerCase() : 'unknown';
  const label = typeof field?.label === 'string' ? field.label.slice(0, 120) : '';
  return { type, label: label || null, required: field?.required === true, disabled: field?.disabled === true };
}

function safeElement(element) {
  if (!element || typeof element !== 'object' || Array.isArray(element) ||
      !['button', 'field', 'link'].includes(element.kind) || typeof element.elementId !== 'string' ||
      !SAFE_ID.test(element.elementId) || element.visible !== true || typeof element.label !== 'string' ||
      !element.label.trim()) return null;
  const tag = element.kind === 'link' ? 'a' : (typeof element.tag === 'string' ? element.tag.toLowerCase() : (element.kind === 'field' ? 'input' : 'button'));
  const form = element.form && typeof element.form === 'object' && !Array.isArray(element.form) ? element.form : null;
  const fields = Array.isArray(form?.fields) ? form.fields.slice(0, 24).map(safeField) : [];
  const destinationUrl = typeof element.destinationUrl === 'string' ? element.destinationUrl.slice(0, 2048) : null;
  const destinationOrigin = safeOrigin(destinationUrl || '');
  const formDestinationUrl = form?.actionConfigured === true && typeof form.action === 'string' ? form.action.slice(0, 2048) : null;
  const formDestinationOrigin = safeOrigin(formDestinationUrl || '');
  return {
    elementId: element.elementId,
    kind: element.kind,
    tag,
    label: element.label.trim().slice(0, 180),
    accessibleName: typeof element.accessibleName === 'string' ? element.accessibleName.trim().slice(0, 180) : element.label.trim().slice(0, 180),
    type: typeof element.type === 'string' ? element.type.slice(0, 32) : null,
    enabled: element.enabled === true,
    visible: true,
    destinationUrl,
    destinationOrigin,
    targetBlank: element.targetBlank === true,
    download: element.download === true,
    context: typeof element.context === 'string' ? element.context.slice(0, 180) : null,
    form: form ? {
      method: typeof form.method === 'string' ? form.method.toUpperCase().slice(0, 12) : null,
      actionConfigured: form.actionConfigured === true,
      action: formDestinationUrl,
      destinationOrigin: formDestinationOrigin,
      fields
    } : null,
    observedAt: Number.isFinite(element.observedAt) ? element.observedAt : null
  };
}

/** Build passive consequence traces only from an exact, same-case observed DOM evidence row. */
export function buildActionTraces({ caseSchema, sourceEvidenceId } = {}) {
  const extraction = caseSchema?.liveInspection?.pageExtraction;
  const evidence = validSource(caseSchema, sourceEvidenceId, extraction);
  if (!evidence || !Array.isArray(extraction.interactiveElements)) return [];
  const pageOrigin = safeOrigin(caseSchema.liveInspection?.finalUrl || caseSchema.target || '');
  const seen = new Set();
  const result = [];
  for (const raw of extraction.interactiveElements.slice(0, 120)) {
    const element = safeElement(raw);
    if (!element || seen.has(element.elementId)) continue;
    seen.add(element.elementId);
    const path = `pageExtraction.interactiveElements[${extraction.interactiveElements.indexOf(raw)}]`;
    const steps = [step(1, 'Element observed', `${element.kind === 'link' ? 'Link' : 'Button'} “${element.label}” was visible in the rendered page observation.`,
      'OBSERVED', evidence.id, path, { kind: element.kind, label: element.label, tag: element.tag, enabled: element.enabled, context: element.context })];

    if (element.kind === 'link') {
      steps.push(element.destinationUrl && element.destinationOrigin
        ? step(2, 'Link destination extracted', `The link points to ${element.destinationOrigin}; its path, query, and fragment are redacted.`, 'OBSERVED', evidence.id,
          `${path}.destinationUrl`, { destinationUrl: element.destinationUrl, destinationOrigin: element.destinationOrigin, opensNewContext: element.targetBlank })
        : step(2, 'Link destination unavailable', 'A usable HTTP(S) destination was not available in the passive observation.', 'UNKNOWN', evidence.id, `${path}.destinationUrl`));
      if (element.destinationOrigin && pageOrigin) {
        const external = element.destinationOrigin !== pageOrigin;
        steps.push(step(3, 'Origin relationship', external
          ? 'The observed destination origin differs from the inspected page origin. This is a routing fact, not a danger verdict.'
          : 'The observed destination uses the inspected page origin.', 'INFERRED', evidence.id, `${path}.destinationUrl`,
        { pageOrigin, destinationOrigin: element.destinationOrigin }, external ? 'External navigation may move the browser to a different site; no navigation was performed.' : null));
      } else steps.push(step(3, 'Origin relationship unknown', 'The page or destination origin could not be established from this observation.', 'UNKNOWN', evidence.id, `${path}.destinationUrl`));
      steps.push(step(4, 'Destination intelligence', 'This link destination was not separately visited or analyzed in this investigation snapshot.', 'UNKNOWN', evidence.id, `${path}.destinationUrl`));
      steps.push(step(5, 'Possible consequence', element.download
        ? `If followed by a user, the browser may offer a download from ${element.destinationOrigin || 'the linked destination'}. No download was initiated.`
        : element.destinationOrigin ? `If followed by a user, the browser may navigate to ${element.destinationOrigin}${element.targetBlank ? ' in a new browsing context' : ''}. This is a prediction, not an observed navigation.`
        : 'The result of following this link cannot be predicted from the available destination metadata.', element.download || element.destinationOrigin ? 'PREDICTED' : 'UNKNOWN', evidence.id, path));
    } else if (element.form) {
      const form = element.form;
      steps.push(step(2, 'Associated form observed', 'The button is associated with the displayed form metadata. Association alone does not establish that the button submits it.',
        'OBSERVED', evidence.id, `${path}.form`, { method: form.method, actionConfigured: form.actionConfigured, action: form.action, destinationOrigin: form.destinationOrigin }));
      steps.push(step(3, 'Requested fields', form.fields.length
        ? `The associated form contains ${form.fields.length} observed field descriptor(s): ${form.fields.map(field => `${field.label || 'Unlabelled'} (${field.type}${field.required ? ', required' : ', optional'})`).join(', ')}. No entered values were collected.`
        : 'No field descriptors were available for the associated form.', form.fields.length ? 'OBSERVED' : 'UNKNOWN', evidence.id, `${path}.form.fields`, form.fields));
      if (form.actionConfigured && form.destinationOrigin) {
        const external = pageOrigin && form.destinationOrigin !== pageOrigin;
        steps.push(step(4, 'Configured form destination', `The form is configured with method ${form.method || 'unknown'} and a destination at ${form.destinationOrigin}. No submission was observed.`,
          'OBSERVED', evidence.id, `${path}.form.action`, { method: form.method, destinationUrl: form.action, destinationOrigin: form.destinationOrigin },
          external ? 'A configured external destination is relevant to review; it does not show that information was sent.' : null));
      } else steps.push(step(4, 'Form destination', 'No explicit usable form destination was observed.', 'UNKNOWN', evidence.id, `${path}.form.action`));
      steps.push(step(5, 'Possible consequence', form.actionConfigured && form.destinationOrigin
        ? `If a user submits the form, the browser may send the configured fields using ${form.method || 'an unknown method'} to ${form.destinationOrigin}. No submission or transmission is established.`
        : 'The button may trigger page behavior that is not visible in the passive DOM; its operational effect is unknown.',
      form.actionConfigured && form.destinationOrigin ? 'PREDICTED' : 'UNKNOWN', evidence.id, `${path}.form`));
    } else {
      steps.push(step(2, 'Action context unavailable', 'No associated form or link destination was present in the passive observation.', 'UNKNOWN', evidence.id, path));
      steps.push(step(3, 'Possible consequence', 'The button may run page behavior that cannot be established without interaction; this investigation did not activate it.', 'UNKNOWN', evidence.id, path));
    }
    steps.push(step(steps.length + 1, 'Outcome not observed', 'Trust Layer did not activate this element. Login, submission, navigation, data transmission, and other outcomes remain unconfirmed.',
      'UNKNOWN', evidence.id, path));
    result.push({ caseId: caseSchema.id, element, pageOrigin, sourceEvidence: { caseId: caseSchema.id, evidenceId: evidence.id, type: evidence.type, category: evidence.category }, steps,
      limitations: ['Passive DOM observation only; no controls were activated.', 'Inferred origin relationships and predicted consequences are not observed outcomes.',
        'Destination paths, queries, fragments, and credentials are redacted.', 'The trace is bounded to the captured initial investigation snapshot.'] });
  }
  return result;
}

/** Build a non-persisted trace from one bounded observation of the live Mode C DOM. */
export function buildLiveHoverActionTrace({ caseSchema, observation } = {}) {
  const extensionPassive = observation?.source === 'EXTENSION_PASSIVE_DOM' && observation?.transient === true;
  if (!extensionPassive && (!caseSchema || caseSchema.inspectionMode !== 'ISOLATED_LIVE' ||
      caseSchema.interactiveSession?.status !== 'RUNNING' || observation?.transient !== true)) return null;
  const element = safeElement({ ...observation, visible: true });
  if (!element) return null;
  const pageOrigin = extensionPassive ? safeOrigin(observation.pageOrigin || '')
    : safeOrigin(caseSchema.interactiveSession.currentUrl || caseSchema.liveInspection?.finalUrl || caseSchema.target || '');
  const steps = [];
  const add = (title, explanation, knowledge) => steps.push({ number: steps.length + 1, title, explanation, knowledge,
    provenance: { source: extensionPassive ? 'extensionPassiveDOM' : 'liveInteractiveHover', path: 'current DOM under pointer' }, evidenceReferences: [] });
  const kindName = element.kind === 'link' ? 'Link' : element.kind === 'field' ? 'Form field' : 'Button';
  add('Element identified', `${kindName} "${element.label}" was identified under the pointer in the ${extensionPassive ? 'user browser' : 'current isolated live browser'} DOM.`, 'OBSERVED');
  if (element.kind === 'link') {
    add('Observed destination', element.destinationOrigin ? `The link resolves to ${element.destinationOrigin}. URL path and parameters are redacted.` : 'No safe HTTP(S) destination was available.', element.destinationOrigin ? 'OBSERVED' : 'UNKNOWN');
    add('Origin relationship', element.destinationOrigin && pageOrigin ? (element.destinationOrigin === pageOrigin ? 'The destination uses the current page origin.' : 'The destination origin differs from the current page origin; this is a routing fact, not a danger verdict.') : 'Origin relationship is unknown.', element.destinationOrigin && pageOrigin ? 'INFERRED' : 'UNKNOWN');
    add('Possible consequence', element.download
      ? `If followed by a user, the browser may offer a download from ${element.destinationOrigin || 'the linked destination'}. No download was initiated.`
      : element.destinationOrigin ? `Following the link may navigate the browser to ${element.destinationOrigin}. No navigation was performed.` : 'The result of following this link cannot be established.', element.download || element.destinationOrigin ? 'PREDICTED' : 'UNKNOWN');
  } else if (element.form) {
    add('Associated form', `A ${element.form.method || 'unknown method'} form association was observed${element.form.actionConfigured && element.form.destinationOrigin ? `, explicitly configured for ${element.form.destinationOrigin}` : ', with no explicit action attribute observed'}.`, 'OBSERVED');
    add('Requested information', element.form.fields.length ? `Observed field descriptors: ${element.form.fields.map(field => `${field.label || field.type} (${field.type})`).join(', ')}. No entered values were read.` : 'No field descriptors were available.', element.form.fields.length ? 'OBSERVED' : 'UNKNOWN');
    add('Possible consequence', element.form.actionConfigured && element.form.destinationOrigin ? `If submitted by the user, the form may send the configured fields to ${element.form.destinationOrigin}; no submission or transmission was observed.` : 'The form may use the browser default destination or other page behavior; its actual outcome is unknown.', element.form.actionConfigured && element.form.destinationOrigin ? 'PREDICTED' : 'UNKNOWN');
  } else add('Behavior unknown', 'No link destination or associated form was observed. The control behavior cannot be established passively.', 'UNKNOWN');
  const inferredAction = Array.isArray(observation.pageIntent?.requestedActions)
    ? observation.pageIntent.requestedActions.find(value => typeof value === 'string' && value !== 'UNKNOWN') : null;
  const inferredPurpose = typeof observation.pageIntent?.purpose === 'string' && observation.pageIntent.purpose !== 'UNKNOWN'
    ? observation.pageIntent.purpose : null;
  if (inferredAction || inferredPurpose) {
    const phrase = (inferredAction || inferredPurpose).toLowerCase().replaceAll('_', ' ');
    add('Apparent purpose', `Observed labels and form metadata support a ${phrase} workflow. This is an inference and does not establish what the control will do.`, 'INFERRED');
  }
  add('Not activated', 'This is a transient passive DOM observation. The control was not activated; outcomes remain unknown.', 'UNKNOWN');
  return { caseId: caseSchema?.id || null, transient: true, element, pageOrigin, sourceEvidence: null, steps,
    limitations: [extensionPassive ? 'Extension hover observation is transient metadata from the currently hovered element; it is not durable page evidence.' : 'Live transient observation; not persisted as durable evidence.',
      'Passive metadata only; no control was activated.'] };
}

// --- Action Trace 2.0 Canonical Data Contracts and Validators ---

export const ACTION_TRACE_JOURNEY_VERSION = 2;

export const CAUSAL_ATTRIBUTION_TIER = Object.freeze({
  DIRECTLY_OBSERVED: 'DIRECTLY_OBSERVED',
  STRONGLY_CORRELATED: 'STRONGLY_CORRELATED',
  WEAKLY_CORRELATED: 'WEAKLY_CORRELATED',
  PLAUSIBLE_INDIRECT: 'PLAUSIBLE_INDIRECT',
  CONFIRMED_INDEPENDENT_BACKGROUND: 'CONFIRMED_INDEPENDENT_BACKGROUND',
  UNATTRIBUTED: 'UNATTRIBUTED'
});

export const ACTION_EXECUTION_STATUS = Object.freeze({
  DISPATCHED_AND_RESOLVED: 'DISPATCHED_AND_RESOLVED',
  DISPATCH_FAILED: 'DISPATCH_FAILED',
  POLICY_REJECTED: 'POLICY_REJECTED',
  NOT_APPLICABLE: 'NOT_APPLICABLE'
});

export const OBSERVATION_CAPTURE_STATUS = Object.freeze({
  COMPLETE: 'COMPLETE',
  PARTIAL: 'PARTIAL',
  SETTLEMENT_TIMEOUT: 'SETTLEMENT_TIMEOUT',
  WORKER_TERMINATED: 'WORKER_TERMINATED',
  ZERO_OBSERVABLE_EFFECT: 'ZERO_OBSERVABLE_EFFECT',
  NOT_CAPTURED: 'NOT_CAPTURED'
});

export const EVIDENCE_INTEGRITY_STATUS = Object.freeze({
  INTACT: 'INTACT',
  SEQUENCE_GAP_DETECTED: 'SEQUENCE_GAP_DETECTED',
  UNATTRIBUTED: 'UNATTRIBUTED'
});

export const TRANSPORT_STATUS = Object.freeze({
  REQUEST_INTERCEPTED_BY_RENDERER: 'REQUEST_INTERCEPTED_BY_RENDERER',
  REQUEST_ABORTED_BY_CLIENT_POLICY: 'REQUEST_ABORTED_BY_CLIENT_POLICY',
  ENCRYPTED_TUNNEL_ESTABLISHED: 'ENCRYPTED_TUNNEL_ESTABLISHED',
  ENCRYPTED_TUNNEL_BYTES_WRITTEN: 'ENCRYPTED_TUNNEL_BYTES_WRITTEN',
  BROWSER_HTTP_RESPONSE_CAPTURED: 'BROWSER_HTTP_RESPONSE_CAPTURED',
  UPSTREAM_CONNECTION_FAILED: 'UPSTREAM_CONNECTION_FAILED'
});

export const REMOTE_APPLICATION_EPISTEMIC_STATUS = Object.freeze({
  UNKNOWN: 'UNKNOWN',
  UNCONFIRMED: 'UNCONFIRMED'
});

export const ACTOR_TYPE = Object.freeze({
  OPERATOR: 'OPERATOR',
  AUTONOMOUS_SCRIPT: 'AUTONOMOUS_SCRIPT',
  EXTENSION_PASSIVE: 'EXTENSION_PASSIVE'
});

// Structural schema allowlists — every object at every nesting level is strictly constrained
const ALLOWED_JOURNEY_KEYS = new Set([
  'version',
  'journeyId',
  'caseId',
  'actor',
  'mode',
  'targetOrigin',
  'startedAt',
  'completedAt',
  'observationStatus',
  'integrityStatus',
  'evidenceRefs',
  'limitations',
  'steps'
]);

const ALLOWED_STEP_KEYS = new Set([
  'stepNumber',
  'actionId',
  'actionType',
  'actor',
  'targetElement',
  'timestamp',
  'settledAt',
  'executionStatus',
  'observationStatus',
  'integrityStatus',
  'preState',
  // postState is null when unavailable; document the reason in postStateUnavailableReason at step level
  'postState',
  'postStateUnavailableReason',
  'structuralDiff',
  'correlatedRequests',
  'consequencePredictions',
  'behavioralAssessment',
  'evidenceRefs',
  'unavailableReason'
]);

const ALLOWED_TARGET_ELEMENT_KEYS = new Set([
  'elementId',
  'kind',
  'tag',
  'role',
  'label',
  'accessibleName',
  'type',
  'enabled',
  'visible',
  'domPath',
  'destinationOrigin',
  'destinationUrl',
  'targetBlank',
  'download',
  'context',
  'form',
  'observedAt'
]);

const ALLOWED_FORM_KEYS = new Set([
  'method',
  'actionConfigured',
  'action',
  'destinationOrigin',
  'fields'
]);

const ALLOWED_FORM_FIELD_KEYS = new Set([
  'type',
  'label',
  'required',
  'disabled'
]);

// StateSnapshot never carries unavailableReason. Snapshots either exist or are null.
// Use postStateUnavailableReason at the step level to explain a missing post-state.
const ALLOWED_STATE_SNAPSHOT_KEYS = new Set([
  'snapshotId',
  'timestamp',
  'url',
  'origin',
  'domNodeCount',
  'title',
  'activeElementId'
]);

const ALLOWED_STRUCTURAL_DIFF_KEYS = new Set([
  'addedNodesCount',
  'removedNodesCount',
  'modifiedAttributes',
  'textChanged'
]);

const ALLOWED_CORRELATED_REQUEST_KEYS = new Set([
  'requestId',
  'method',
  'destinationOrigin',
  'url',
  'transportStatus',
  'attributionTier',
  'supportingEvidenceId',
  'remoteEpistemicStatus'
]);

const ALLOWED_CONSEQUENCE_PREDICTION_KEYS = new Set([
  'title',
  'explanation',
  'knowledge'
]);

const ALLOWED_BEHAVIORAL_ASSESSMENT_KEYS = new Set([
  'summary',
  'riskIndicators'
]);
// String field length limits — descriptive text only; no entered input, credentials, or blobs.
const STRING_LIMITS = Object.freeze({
  label: 180,
  accessibleName: 180,
  context: 240,
  title: 240,
  domPath: 400,
  summary: 500,
  explanation: 1000,
  unavailableReason: 400,
  postStateUnavailableReason: 400,
  limitationEntry: 400,
  riskIndicatorEntry: 200
});

function assertStringLimit(val, limit, fieldName, errors) {
  if (typeof val !== 'string') return;
  if (val.length > limit) {
    errors.push(fieldName + ' exceeds maximum length of ' + limit + ' characters (got ' + val.length + ')');
  }
}

function isValidIsoDate(str) {
  if (typeof str !== 'string' || !str) return false;
  const d = new Date(str);
  return !Number.isNaN(d.getTime());
}

function assertAllowedKeys(obj, allowedSet, entityName, errors) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
  for (const key of Object.keys(obj)) {
    if (!allowedSet.has(key)) {
      errors.push(`Undeclared property '${key}' is forbidden on ${entityName}`);
    }
  }
}

function validateNormalizedUrl(urlStr, fieldName, errors) {
  if (typeof urlStr !== 'string' || !urlStr) return;
  try {
    const parsed = new URL(urlStr);
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      errors.push(`${fieldName} must use http: or https: protocol: got '${urlStr}'`);
      return;
    }
    if (parsed.username || parsed.password) {
      errors.push(`${fieldName} must not contain user credentials: got '${urlStr}'`);
    }
    if (parsed.search && parsed.search !== '') {
      errors.push(`${fieldName} must not contain query parameters: got '${urlStr}'`);
    }
    if (parsed.hash && parsed.hash !== '') {
      errors.push(`${fieldName} must not contain hash fragments: got '${urlStr}'`);
    }
  } catch {
    errors.push(`${fieldName} is not a valid URL: got '${urlStr}'`);
  }
}

// Accepts only structurally safe CSS selector forms:
//   tag names, .class, #id, :nth-of-type(), :nth-child(), > child combinator, [attr] presence
// Rejects any [attr=value] comparison, text() predicates, ::contains, :has(), XPath.
function validateSafeDomPath(domPath, errors) {
  if (typeof domPath !== 'string' || !domPath) return;
  assertStringLimit(domPath, STRING_LIMITS.domPath, 'targetElement.domPath', errors);
  // Reject any attribute selector that assigns or compares a value ([attr=val], [attr~=val], etc.)
  if (/\[\s*[^\]]*\s*[~*^$|]?=/i.test(domPath)) {
    errors.push(`DOM path must not contain attribute value selectors: '${domPath}'`);
    return;
  }
  // Reject XPath predicates, text pseudo-classes, and :has()
  if (/text\(\)|:(?:contains|has)\(/i.test(domPath)) {
    errors.push(`DOM path must not contain text predicates or XPath expressions: '${domPath}'`);
  }
}

export function validateActionStep(step, { throwOnError = false, caseSchema = null, journey = null } = {}) {
  const errors = [];
  if (!step || typeof step !== 'object' || Array.isArray(step)) {
    const err = ['ActionStep must be a non-null object'];
    if (throwOnError) throw new TypeError(err[0]);
    return { valid: false, errors: err };
  }

  // Structural Allowlist for step
  assertAllowedKeys(step, ALLOWED_STEP_KEYS, 'ActionStep', errors);
  // String field length constraints
  if (step.unavailableReason !== null && step.unavailableReason !== undefined)
    assertStringLimit(step.unavailableReason, STRING_LIMITS.unavailableReason, 'unavailableReason', errors);
  if (step.postStateUnavailableReason !== null && step.postStateUnavailableReason !== undefined)
    assertStringLimit(step.postStateUnavailableReason, STRING_LIMITS.postStateUnavailableReason, 'postStateUnavailableReason', errors);

  if (!Number.isInteger(step.stepNumber) || step.stepNumber < 1) {
    errors.push(`stepNumber must be a positive integer >= 1, got ${step.stepNumber}`);
  }
  if (typeof step.actionId !== 'string' || !SAFE_ID.test(step.actionId)) {
    errors.push('actionId must be a valid safe identifier');
  }
  if (typeof step.actionType !== 'string' || !step.actionType) {
    errors.push('actionType must be a non-empty string');
  }
  if (!Object.values(ACTOR_TYPE).includes(step.actor)) {
    errors.push(`actor must be one of ACTOR_TYPE, got '${step.actor}'`);
  }
  if (!isValidIsoDate(step.timestamp)) {
    errors.push(`timestamp must be a valid ISO date string, got '${step.timestamp}'`);
  }
  if (step.settledAt !== null && step.settledAt !== undefined) {
    if (!isValidIsoDate(step.settledAt)) {
      errors.push(`settledAt must be a valid ISO date string or null, got '${step.settledAt}'`);
    } else if (new Date(step.settledAt).getTime() < new Date(step.timestamp).getTime()) {
      errors.push(`Timestamp inversion: settledAt (${step.settledAt}) cannot be earlier than timestamp (${step.timestamp})`);
    }
  }

  if (!Object.values(ACTION_EXECUTION_STATUS).includes(step.executionStatus)) {
    errors.push(`executionStatus must be one of ACTION_EXECUTION_STATUS, got '${step.executionStatus}'`);
  }
  if (!Object.values(OBSERVATION_CAPTURE_STATUS).includes(step.observationStatus)) {
    errors.push(`observationStatus must be one of OBSERVATION_CAPTURE_STATUS, got '${step.observationStatus}'`);
  }
  if (!Object.values(EVIDENCE_INTEGRITY_STATUS).includes(step.integrityStatus)) {
    errors.push(`integrityStatus must be one of EVIDENCE_INTEGRITY_STATUS, got '${step.integrityStatus}'`);
  }

  // Target element validation
  if (step.targetElement !== null && step.targetElement !== undefined) {
    if (typeof step.targetElement !== 'object' || Array.isArray(step.targetElement)) {
      errors.push('targetElement must be an object or null');
    } else {
      assertAllowedKeys(step.targetElement, ALLOWED_TARGET_ELEMENT_KEYS, 'targetElement', errors);
      if (step.targetElement.label !== undefined)
        assertStringLimit(step.targetElement.label, STRING_LIMITS.label, 'targetElement.label', errors);
      if (step.targetElement.accessibleName !== undefined)
        assertStringLimit(step.targetElement.accessibleName, STRING_LIMITS.accessibleName, 'targetElement.accessibleName', errors);
      if (step.targetElement.context !== undefined)
        assertStringLimit(step.targetElement.context, STRING_LIMITS.context, 'targetElement.context', errors);
      validateSafeDomPath(step.targetElement.domPath, errors);
      if (step.targetElement.destinationUrl) {
        validateNormalizedUrl(step.targetElement.destinationUrl, 'targetElement.destinationUrl', errors);
      }
      if (step.targetElement.form !== null && step.targetElement.form !== undefined) {
        if (typeof step.targetElement.form !== 'object' || Array.isArray(step.targetElement.form)) {
          errors.push('targetElement.form must be an object or null');
        } else {
          assertAllowedKeys(step.targetElement.form, ALLOWED_FORM_KEYS, 'targetElement.form', errors);
          if (step.targetElement.form.action) {
            validateNormalizedUrl(step.targetElement.form.action, 'targetElement.form.action', errors);
          }
          if (Array.isArray(step.targetElement.form.fields)) {
            for (let i = 0; i < step.targetElement.form.fields.length; i++) {
              const field = step.targetElement.form.fields[i];
              assertAllowedKeys(field, ALLOWED_FORM_FIELD_KEYS, `targetElement.form.fields[${i}]`, errors);
              if (field && field.label !== undefined)
                assertStringLimit(field.label, STRING_LIMITS.label, `targetElement.form.fields[${i}].label`, errors);
            }
          }
        }
      }
    }
  }

  // PreState validation
  if (step.preState !== null && step.preState !== undefined) {
    if (typeof step.preState !== 'object' || Array.isArray(step.preState)) {
      errors.push('preState must be an object or null');
    } else {
      assertAllowedKeys(step.preState, ALLOWED_STATE_SNAPSHOT_KEYS, 'preState', errors);
      if (step.preState.url) validateNormalizedUrl(step.preState.url, 'preState.url', errors);
    }
  }

  // PostState validation
  if (step.postState !== null && step.postState !== undefined) {
    if (typeof step.postState !== 'object' || Array.isArray(step.postState)) {
      errors.push('postState must be an object or null');
    } else {
      assertAllowedKeys(step.postState, ALLOWED_STATE_SNAPSHOT_KEYS, 'postState', errors);
      if (step.postState.url) validateNormalizedUrl(step.postState.url, 'postState.url', errors);
    }
  }

  // postStateUnavailableReason: only valid when postState is null
  if (step.postStateUnavailableReason !== null && step.postStateUnavailableReason !== undefined) {
    if (typeof step.postStateUnavailableReason !== 'string' || !step.postStateUnavailableReason.trim()) {
      errors.push('postStateUnavailableReason must be a non-empty string when present');
    } else if (step.postState !== null && step.postState !== undefined) {
      errors.push('postStateUnavailableReason must only be set when postState is null (post-state was not captured)');
    }
  }

  // StructuralDiff validation
  if (step.structuralDiff !== null && step.structuralDiff !== undefined) {
    if (typeof step.structuralDiff !== 'object' || Array.isArray(step.structuralDiff)) {
      errors.push('structuralDiff must be an object or null');
    } else {
      assertAllowedKeys(step.structuralDiff, ALLOWED_STRUCTURAL_DIFF_KEYS, 'structuralDiff', errors);
    }
  }

  // BehavioralAssessment validation
  if (step.behavioralAssessment !== null && step.behavioralAssessment !== undefined) {
    if (typeof step.behavioralAssessment !== 'object' || Array.isArray(step.behavioralAssessment)) {
      errors.push('behavioralAssessment must be an object or null');
    } else {
      assertAllowedKeys(step.behavioralAssessment, ALLOWED_BEHAVIORAL_ASSESSMENT_KEYS, 'behavioralAssessment', errors);
      if (step.behavioralAssessment.summary !== undefined)
        assertStringLimit(step.behavioralAssessment.summary, STRING_LIMITS.summary, 'behavioralAssessment.summary', errors);
      if (Array.isArray(step.behavioralAssessment.riskIndicators)) {
        for (let ri = 0; ri < step.behavioralAssessment.riskIndicators.length; ri++) {
          assertStringLimit(step.behavioralAssessment.riskIndicators[ri], STRING_LIMITS.riskIndicatorEntry,
            `behavioralAssessment.riskIndicators[${ri}]`, errors);
        }
      }
    }
  }

  // Consequence predictions check
  if (Array.isArray(step.consequencePredictions)) {
    for (let i = 0; i < step.consequencePredictions.length; i++) {
      const pred = step.consequencePredictions[i];
      if (!pred || typeof pred !== 'object' || Array.isArray(pred)) {
        errors.push(`consequencePredictions[${i}] must be an object`);
      } else {
        assertAllowedKeys(pred, ALLOWED_CONSEQUENCE_PREDICTION_KEYS, `consequencePredictions[${i}]`, errors);
        if (pred.title !== undefined)
          assertStringLimit(pred.title, STRING_LIMITS.title, `consequencePredictions[${i}].title`, errors);
        if (pred.explanation !== undefined)
          assertStringLimit(pred.explanation, STRING_LIMITS.explanation, `consequencePredictions[${i}].explanation`, errors);
        if (pred.knowledge !== 'PREDICTED') {
          errors.push(`consequencePredictions[${i}]: consequence predictions must strictly have knowledge 'PREDICTED', got '${pred.knowledge}'`);
        }
      }
    }
  }

  // Correlated requests & attribution checks
  if (Array.isArray(step.correlatedRequests)) {
    for (let i = 0; i < step.correlatedRequests.length; i++) {
      const req = step.correlatedRequests[i];
      const reqPath = `correlatedRequests[${i}]`;
      if (!req || typeof req !== 'object' || Array.isArray(req)) {
        errors.push(`${reqPath} must be an object`);
        continue;
      }
      assertAllowedKeys(req, ALLOWED_CORRELATED_REQUEST_KEYS, reqPath, errors);

      if (!Object.values(TRANSPORT_STATUS).includes(req.transportStatus)) {
        errors.push(`${reqPath}.transportStatus must be a valid TRANSPORT_STATUS, got '${req.transportStatus}'`);
      }
      if (!Object.values(CAUSAL_ATTRIBUTION_TIER).includes(req.attributionTier)) {
        errors.push(`${reqPath}.attributionTier must be a valid CAUSAL_ATTRIBUTION_TIER, got '${req.attributionTier}'`);
      }
      if (req.remoteEpistemicStatus && !Object.values(REMOTE_APPLICATION_EPISTEMIC_STATUS).includes(req.remoteEpistemicStatus)) {
        errors.push(`${reqPath}.remoteEpistemicStatus must be one of REMOTE_APPLICATION_EPISTEMIC_STATUS, got '${req.remoteEpistemicStatus}'`);
      }
      if (req.url) {
        validateNormalizedUrl(req.url, `${reqPath}.url`, errors);
      }

      // DIRECTLY_OBSERVED: fail-closed validation
      // Runtime causality (e.g. CDP initiator stack traces) cannot be verified at the contract
      // layer. The contract can only confirm: (a) a supporting evidence ID is structurally
      // present, (b) it is in this step's evidence refs, and (c) the case registry shows the
      // evidence is an active-observation record (category 'telemetry' or 'interaction'), not a
      // static artefact. If the case registry is unavailable, the validator MUST reject — it
      // cannot safely grant DIRECTLY_OBSERVED when it cannot inspect the evidence.
      if (req.attributionTier === CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED) {
        if (!req.supportingEvidenceId || typeof req.supportingEvidenceId !== 'string' || !SAFE_ID.test(req.supportingEvidenceId)) {
          errors.push(`${reqPath}: DIRECTLY_OBSERVED requires a valid supportingEvidenceId safe-ID string`);
        } else if (!Array.isArray(step.evidenceRefs) || !step.evidenceRefs.includes(req.supportingEvidenceId)) {
          errors.push(`${reqPath}: DIRECTLY_OBSERVED supportingEvidenceId '${req.supportingEvidenceId}' must be present in step.evidenceRefs`);
        } else if (!caseSchema || !Array.isArray(caseSchema.evidence)) {
          // Fail-closed: without the case evidence registry we cannot validate the reference.
          // Use STRONGLY_CORRELATED or weaker when the registry is unavailable.
          errors.push(`${reqPath}: DIRECTLY_OBSERVED requires a case evidence registry (caseSchema.evidence) to validate the supporting evidence; use STRONGLY_CORRELATED or weaker when the registry is unavailable`);
        } else {
          const ev = caseSchema.evidence.find(e => e && e.id === req.supportingEvidenceId);
          if (!ev) {
            errors.push(`${reqPath}: supportingEvidenceId '${req.supportingEvidenceId}' was not found in case evidence`);
          } else {
            // Cross-case check
            if (ev.caseId && journey && journey.caseId && ev.caseId !== journey.caseId) {
              errors.push(`${reqPath}: Cross-case evidence '${req.supportingEvidenceId}' cannot establish direct attribution`);
            }
            // Category check: only 'telemetry' or 'interaction' categories may establish
            // direct causality. Static artefacts (screenshot, page, hover) cannot.
            const DIRECTLY_CAUSAL_CATEGORIES = new Set(['telemetry', 'interaction']);
            if (!DIRECTLY_CAUSAL_CATEGORIES.has(ev.category)) {
              errors.push(`${reqPath}: Evidence '${req.supportingEvidenceId}' of category '${ev.category}' cannot establish direct causality; only 'telemetry' or 'interaction' categories are permitted for DIRECTLY_OBSERVED`);
            }
            // Type check
            if (ev.type !== 'OBSERVED') {
              errors.push(`${reqPath}: Non-OBSERVED evidence '${req.supportingEvidenceId}' (type '${ev.type}') cannot establish direct causality`);
            }
          }
        }
      }

      // Epistemic & Transport Separation
      if (req.transportStatus === TRANSPORT_STATUS.BROWSER_HTTP_RESPONSE_CAPTURED) {
        if (req.remoteEpistemicStatus && req.remoteEpistemicStatus !== REMOTE_APPLICATION_EPISTEMIC_STATUS.UNKNOWN && req.remoteEpistemicStatus !== REMOTE_APPLICATION_EPISTEMIC_STATUS.UNCONFIRMED) {
          errors.push(`${reqPath}: Cannot assert remote processing or completion from browser HTTP response alone`);
        }
      }
      if (req.transportStatus === TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN) {
        if (req.remoteEpistemicStatus && req.remoteEpistemicStatus !== REMOTE_APPLICATION_EPISTEMIC_STATUS.UNKNOWN && req.remoteEpistemicStatus !== REMOTE_APPLICATION_EPISTEMIC_STATUS.UNCONFIRMED) {
          errors.push(`${reqPath}: Encrypted tunnel write only establishes byte dispatch; cannot confirm remote application receipt`);
        }
      }
      if (req.transportStatus === TRANSPORT_STATUS.REQUEST_ABORTED_BY_CLIENT_POLICY || step.executionStatus === ACTION_EXECUTION_STATUS.POLICY_REJECTED) {
        if (req.remoteEpistemicStatus && req.remoteEpistemicStatus !== REMOTE_APPLICATION_EPISTEMIC_STATUS.UNKNOWN) {
          errors.push(`${reqPath}: Cannot claim remote processing on client-aborted or policy-rejected request`);
        }
      }
    }
  }

  // Zero observable effect consistency
  if (step.observationStatus === OBSERVATION_CAPTURE_STATUS.ZERO_OBSERVABLE_EFFECT) {
    if (step.structuralDiff) {
      const diff = step.structuralDiff;
      if (diff.addedNodesCount > 0 || diff.removedNodesCount > 0 || (Array.isArray(diff.modifiedAttributes) && diff.modifiedAttributes.length > 0) || diff.textChanged === true) {
        errors.push('ZERO_OBSERVABLE_EFFECT requires structuralDiff to have zero mutations');
      }
    }
    if (Array.isArray(step.correlatedRequests) && step.correlatedRequests.length > 0) {
      errors.push('ZERO_OBSERVABLE_EFFECT requires correlatedRequests to be empty');
    }
  }

  const valid = errors.length === 0;
  if (!valid && throwOnError) {
    throw new Error(errors.join('; '));
  }
  return { valid, errors };
}

export function validateActionJourney(journey, { throwOnError = false, caseSchema = null } = {}) {
  const errors = [];
  if (!journey || typeof journey !== 'object' || Array.isArray(journey)) {
    const err = ['ActionJourney must be a non-null object'];
    if (throwOnError) throw new TypeError(err[0]);
    return { valid: false, errors: err };
  }

  // Structural Allowlist for Journey
  assertAllowedKeys(journey, ALLOWED_JOURNEY_KEYS, 'ActionJourney', errors);
  // limitations: array of bounded strings
  if (Array.isArray(journey.limitations)) {
    for (let li = 0; li < journey.limitations.length; li++) {
      assertStringLimit(journey.limitations[li], STRING_LIMITS.limitationEntry, `limitations[${li}]`, errors);
    }
  }

  if (journey.version !== ACTION_TRACE_JOURNEY_VERSION) {
    errors.push(`ActionJourney version must be ${ACTION_TRACE_JOURNEY_VERSION}, got ${journey.version}`);
  }
  if (typeof journey.journeyId !== 'string' || !SAFE_ID.test(journey.journeyId)) {
    errors.push('journeyId must be a valid safe identifier');
  }
  if (!Object.values(ACTOR_TYPE).includes(journey.actor)) {
    errors.push(`actor must be one of ACTOR_TYPE, got '${journey.actor}'`);
  }
  if (!isValidIsoDate(journey.startedAt)) {
    errors.push(`startedAt must be a valid ISO date string, got '${journey.startedAt}'`);
  }
  if (journey.completedAt !== null && journey.completedAt !== undefined) {
    if (!isValidIsoDate(journey.completedAt)) {
      errors.push(`completedAt must be a valid ISO date string or null, got '${journey.completedAt}'`);
    } else if (new Date(journey.completedAt).getTime() < new Date(journey.startedAt).getTime()) {
      errors.push(`Timestamp inversion: completedAt (${journey.completedAt}) cannot be earlier than startedAt (${journey.startedAt})`);
    }
  }

  const isPartialOrGapJourney = journey.observationStatus === OBSERVATION_CAPTURE_STATUS.PARTIAL ||
    journey.integrityStatus === EVIDENCE_INTEGRITY_STATUS.SEQUENCE_GAP_DETECTED;

  if (!Array.isArray(journey.steps)) {
    errors.push('steps must be an array');
  } else {
    let previousStepNumber = 0;
    for (let i = 0; i < journey.steps.length; i++) {
      const step = journey.steps[i];
      if (!step || typeof step !== 'object') {
        errors.push(`Step at index ${i} must be an object`);
        continue;
      }
      const curStepNumber = step.stepNumber;
      if (!Number.isInteger(curStepNumber) || curStepNumber < 1) {
        errors.push(`Step at index ${i} has invalid stepNumber ${curStepNumber}`);
        continue;
      }

      // Check duplicate or decreasing step numbers
      if (curStepNumber <= previousStepNumber) {
        errors.push(`Duplicate or decreasing stepNumber ${curStepNumber} at index ${i} (previous was ${previousStepNumber})`);
      } else if (curStepNumber > previousStepNumber + 1) {
        // Sequence gap!
        const stepDeclaresGap = step.integrityStatus === EVIDENCE_INTEGRITY_STATUS.SEQUENCE_GAP_DETECTED;
        if (!isPartialOrGapJourney && !stepDeclaresGap) {
          errors.push(`Sequence gap detected: step at index ${i} has stepNumber ${curStepNumber}, expected ${previousStepNumber + 1}. Set integrityStatus to SEQUENCE_GAP_DETECTED or observationStatus to PARTIAL to represent incomplete capture.`);
        }
      }
      previousStepNumber = curStepNumber;

      // Validate individual step
      const stepRes = validateActionStep(step, { throwOnError: false, caseSchema: caseSchema || null, journey });
      if (!stepRes.valid) {
        for (const e of stepRes.errors) {
          errors.push(`Step ${curStepNumber}: ${e}`);
        }
      }
    }
  }

  const valid = errors.length === 0;
  if (!valid && throwOnError) {
    throw new Error(errors.join('; '));
  }
  return { valid, errors };
}

export function projectLegacyActionTraces({ journey, caseSchema, sourceEvidenceId } = {}) {
  if (!journey || typeof journey !== 'object' || !Array.isArray(journey.steps) || journey.steps.length === 0) {
    return [];
  }

  // Strictly do NOT fabricate fallback IDs
  const evidenceId = sourceEvidenceId || caseSchema?.actionTraceEvidenceId || null;
  if (!evidenceId) {
    return [];
  }

  const caseId = caseSchema?.id || journey.caseId || null;
  const pageOrigin = journey.targetOrigin || safeOrigin(caseSchema?.liveInspection?.finalUrl || caseSchema?.target || '') || null;

  const traces = [];
  const limitations = [
    ...(Array.isArray(journey.limitations) ? journey.limitations : []),
    'Legacy projection enforces single-evidence binding to the initial static page extraction.',
    'Dynamic action steps whose evidence references do not honestly match the legacy page extraction evidence ID are omitted.'
  ];

  for (const step of journey.steps) {
    // Preserve genuine step-level evidence references only when actually present and justified.
    // Under the legacy single-evidence constraint, steps referencing different evidence or multiple evidence IDs cannot be honestly represented.
    const stepRefs = Array.isArray(step.evidenceRefs) ? step.evidenceRefs : [];
    const isHonestLegacyStep = stepRefs.length === 1 && stepRefs[0] === evidenceId;

    if (!isHonestLegacyStep) {
      // Omit dynamic step from legacy projection to preserve forensic integrity
      continue;
    }

    const el = step.targetElement || {};
    const elementId = el.elementId || `ACT-step-${step.stepNumber}`;
    const kind = ['link', 'field', 'button'].includes(el.kind) ? el.kind : (el.tag === 'a' ? 'link' : el.tag === 'input' ? 'field' : 'button');
    const legacyElement = {
      elementId,
      kind,
      tag: el.tag || (kind === 'link' ? 'a' : kind === 'field' ? 'input' : 'button'),
      label: el.label || `Action step ${step.stepNumber}`,
      accessibleName: el.accessibleName || el.label || `Action step ${step.stepNumber}`,
      type: el.type || (kind === 'button' ? 'button' : kind === 'field' ? 'text' : null),
      enabled: el.enabled !== false,
      visible: true,
      destinationUrl: el.destinationUrl || null,
      destinationOrigin: el.destinationOrigin || null,
      targetBlank: el.targetBlank === true,
      download: el.download === true,
      context: el.context || null,
      form: el.form ? {
        method: el.form.method || 'GET',
        actionConfigured: el.form.actionConfigured === true,
        action: el.form.action || null,
        destinationOrigin: el.form.destinationOrigin || null,
        fields: Array.isArray(el.form.fields) ? el.form.fields : []
      } : null,
      observedAt: step.timestamp ? new Date(step.timestamp).getTime() : null
    };

    // Honest observation step — NO synthetic "Execution resolution" steps
    const legacySteps = [
      {
        number: 1,
        title: `Element observed: ${legacyElement.label}`,
        explanation: `Element "${legacyElement.label}" was observed in the initial page extraction.`,
        knowledge: 'OBSERVED',
        provenance: { source: 'actionJourney', path: `steps[${step.stepNumber - 1}]` },
        evidenceReferences: [evidenceId],
        sourceDetail: { label: legacyElement.label, actionType: step.actionType, actor: step.actor }
      }
    ];

    if (Array.isArray(step.consequencePredictions)) {
      for (const pred of step.consequencePredictions) {
        legacySteps.push({
          number: legacySteps.length + 1,
          title: pred.title || 'Possible consequence',
          explanation: pred.explanation || 'Consequence predicted.',
          knowledge: 'PREDICTED',
          provenance: { source: 'actionJourney', path: `steps[${step.stepNumber - 1}].consequencePredictions` },
          evidenceReferences: [evidenceId]
        });
      }
    }

    traces.push({
      caseId,
      element: legacyElement,
      pageOrigin,
      sourceEvidence: {
        caseId,
        evidenceId,
        type: 'OBSERVED',
        category: 'page'
      },
      steps: legacySteps,
      limitations
    });
  }

  return traces;
}

export {
  buildActionJourneysFromCase,
  syncActionJourneys,
  projectActionTraceGraph,
  computeInvestigationCoverage
} from './action_trace_builder.js';

