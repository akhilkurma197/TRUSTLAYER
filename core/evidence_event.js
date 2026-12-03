/** Versioned, investigation-scoped event contract for collected evidence. */
export const EVIDENCE_EVENT_VERSION = 1;
export const EVIDENCE_EVENT_TYPES = Object.freeze([
  'user_action', 'redirect', 'navigation_observation', 'network_observation', 'blocked_request', 'dom_change', 'screenshot', 'risk_finding'
]);
export const EVIDENCE_COLLECTION_STATUS = Object.freeze(['complete', 'partial', 'failed', 'missing']);
export const EVIDENCE_FRESHNESS = Object.freeze(['live', 'replayed', 'stored']);

const SECRET_KEY = /(?:password|passwd|cookie|authorization|token|secret|form.?value|input.?value|credential)/i;
const LIMITS = Object.freeze({ text: 2048, references: 64, reference: 160 });
const TELEMETRY_KEYS = new Set(['category', 'phase', 'observedAt', 'actionCorrelationId', 'actionType', 'method',
  'resourceType', 'responseStatus', 'outcome', 'url', 'mutationCount', 'elementCategories',
  'blocked', 'blockingSource', 'blockingReason']);
const TELEMETRY_CATEGORIES = new Set(['action', 'navigation', 'network', 'blocked_request', 'dom_change']);
const RESOURCE_TYPES = new Set(['document', 'stylesheet', 'image', 'media', 'font', 'script', 'texttrack',
  'xhr', 'fetch', 'eventsource', 'websocket', 'manifest', 'other']);
const ELEMENT_CATEGORIES = new Set(['form', 'input', 'button', 'link', 'dialog', 'iframe', 'media', 'other']);

function validateTelemetry(telemetry, event, fail) {
  if (!telemetry || typeof telemetry !== 'object' || Array.isArray(telemetry)) return fail('telemetry must be an object');
  if (Object.keys(telemetry).some(key => !TELEMETRY_KEYS.has(key))) fail('telemetry contains an unsupported field');
  if (!TELEMETRY_CATEGORIES.has(telemetry.category)) fail('invalid telemetry category');
  if (!Number.isFinite(telemetry.observedAt) || telemetry.observedAt <= 0) fail('invalid telemetry observation timestamp');
  if (telemetry.actionCorrelationId !== undefined && (typeof telemetry.actionCorrelationId !== 'string' || !/^[A-Za-z0-9_-]{1,80}$/.test(telemetry.actionCorrelationId))) fail('invalid telemetry action correlation');
  if (telemetry.url !== undefined) {
    try {
      const url = new URL(telemetry.url);
      if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) fail('telemetry URL must be redacted credential-free HTTP(S)');
    } catch { fail('invalid telemetry URL'); }
  }
  const phases = {
    action: new Set(['accepted', 'rejected', 'started', 'completed', 'failed']),
    navigation: new Set(['started', 'url_changed', 'completed', 'failed', 'redirect']),
    network: new Set(['request', 'response', 'completed', 'failed']),
    blocked_request: new Set(['blocked']),
    dom_change: new Set(['mutation'])
  };
  if (!phases[telemetry.category]?.has(telemetry.phase)) fail('invalid telemetry phase');
  if (telemetry.actionType !== undefined && !['navigate', 'back', 'forward', 'reload', 'scroll', 'click', 'type',
      'screenshot', 'pointer_move', 'pointer_click', 'pointer_scroll', 'type_focused', 'key'].includes(telemetry.actionType)) fail('invalid telemetry action type');
  if (telemetry.method !== undefined && (typeof telemetry.method !== 'string' || !/^[A-Z]{1,16}$/.test(telemetry.method))) fail('invalid telemetry method');
  if (telemetry.resourceType !== undefined && !RESOURCE_TYPES.has(telemetry.resourceType)) fail('invalid telemetry resource type');
  if (telemetry.responseStatus !== undefined && (!Number.isInteger(telemetry.responseStatus) || telemetry.responseStatus < 100 || telemetry.responseStatus > 599)) fail('invalid telemetry response status');
  if (telemetry.outcome !== undefined && !['PENDING', 'COMPLETED', 'FAILED', 'UNKNOWN'].includes(telemetry.outcome)) fail('invalid telemetry outcome');
  if (telemetry.mutationCount !== undefined && (!Number.isInteger(telemetry.mutationCount) || telemetry.mutationCount < 1 || telemetry.mutationCount > 1000)) fail('invalid DOM mutation count');
  if (telemetry.elementCategories !== undefined && (!Array.isArray(telemetry.elementCategories) || telemetry.elementCategories.length > 8 ||
      telemetry.elementCategories.some(value => !ELEMENT_CATEGORIES.has(value)))) fail('invalid DOM element categories');
  if (telemetry.category === 'blocked_request') {
    if (telemetry.blocked !== true || telemetry.blockingSource !== 'WORKER_ROUTE_POLICY' || telemetry.blockingReason !== 'NON_READ_METHOD') {
      fail('blocked request must identify the explicit worker route policy');
    }
    if (!telemetry.method || !telemetry.resourceType || !telemetry.url) fail('blocked request requires destination, method, and resource type metadata');
  } else if (telemetry.blocked !== undefined || telemetry.blockingSource !== undefined || telemetry.blockingReason !== undefined) {
    fail('blocking metadata is only valid for explicit blocked requests');
  }
  if (event.type === 'navigation_observation' && telemetry.category !== 'navigation') fail('navigation event requires navigation telemetry');
  if (event.type === 'redirect' && (telemetry.category !== 'navigation' || telemetry.phase !== 'redirect')) fail('redirect event requires redirect telemetry');
  if (event.type === 'blocked_request' && telemetry.category !== 'blocked_request') fail('blocked request event requires blocked-request telemetry');
  if (event.type === 'dom_change' && telemetry.category !== 'dom_change') fail('DOM change event requires DOM telemetry');
  if (event.type === 'network_observation' && telemetry.category !== 'network') fail('network event requires network telemetry');
}

export function validateEvidenceEvent(event, { investigationId, knownEvidenceIds, expectedSequence, knownEventIds } = {}) {
  const errors = [];
  const fail = message => errors.push(message);
  if (!event || typeof event !== 'object' || Array.isArray(event)) return { valid: false, errors: ['event must be an object'] };
  if (event.version !== EVIDENCE_EVENT_VERSION) fail('unsupported event version');
  if (typeof investigationId !== 'string' || event.investigationId !== investigationId) fail('investigation scope mismatch');
  if (typeof event.eventId !== 'string' || !/^[A-Za-z0-9_-]{1,80}$/.test(event.eventId)) fail('invalid event id');
  if (!Number.isSafeInteger(event.sequence) || event.sequence < 1) fail('invalid sequence');
  if (!Number.isSafeInteger(expectedSequence) || expectedSequence < 1 || event.sequence !== expectedSequence) fail('sequence does not match the expected next event');
  if (!(knownEventIds instanceof Set)) fail('known event IDs are required to validate event uniqueness');
  else if (knownEventIds.has(event.eventId)) fail('duplicate event id');
  if (!Number.isFinite(event.timestamp) || event.timestamp <= 0) fail('invalid timestamp');
  if (!EVIDENCE_EVENT_TYPES.includes(event.type)) fail('invalid event type');
  if (!['browser', 'proxy', 'supervisor', 'operator', 'analysis'].includes(event.source)) fail('invalid event source');
  if (!EVIDENCE_COLLECTION_STATUS.includes(event.collectionStatus)) fail('invalid collection status');
  if (!Array.isArray(event.limitations) || event.limitations.length > 20 || event.limitations.some(value => typeof value !== 'string' || value.length > 512)) fail('invalid collection limitations');
  if (event.collectionStatus !== 'complete' && (!Array.isArray(event.limitations) || event.limitations.length === 0)) fail('partial or failed collection must state its limitations');
  if (!EVIDENCE_FRESHNESS.includes(event.freshness)) fail('invalid freshness');
  if (!['observed', 'inferred'].includes(event.kind)) fail('kind must distinguish observed from inferred');
  if (event.url !== undefined) {
    try {
      const url = new URL(event.url);
      if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) fail('url must be credential-free HTTP(S) without query or fragment data');
    } catch { fail('invalid URL'); }
  }
  if (!Array.isArray(event.evidenceRefs) || event.evidenceRefs.length > LIMITS.references) fail('invalid evidence references');
  if (!(knownEvidenceIds instanceof Set)) fail('known evidence IDs are required to validate reference scope');
  else for (const ref of event.evidenceRefs) {
    if (typeof ref !== 'string' || ref.length > LIMITS.reference || !/^[A-Za-z0-9:_-]+$/.test(ref)) fail('invalid evidence reference');
    else if (knownEvidenceIds && !knownEvidenceIds.has(ref)) fail('evidence reference is outside this investigation');
  }
  if (event.finding !== undefined && (typeof event.finding !== 'string' || event.finding.length > LIMITS.text)) fail('finding exceeds the text limit');
  if (event.observation !== undefined && (typeof event.observation !== 'string' || event.observation.length > LIMITS.text)) fail('observation exceeds the text limit');
  if (['navigation_observation', 'blocked_request'].includes(event.type) && event.telemetry === undefined) fail('structured telemetry is required for this event type');
  if (event.telemetry !== undefined) validateTelemetry(event.telemetry, event, fail);
  if (event.confidence !== undefined && (!Number.isFinite(event.confidence) || event.confidence < 0 || event.confidence > 1)) fail('confidence must be between 0 and 1');
  if (event.severity !== undefined && !['info', 'low', 'medium', 'high', 'critical', 'unknown'].includes(event.severity)) fail('invalid severity');
  const serialized = JSON.stringify(event);
  if (Buffer.byteLength(serialized, 'utf8') > 16 * 1024) fail('event exceeds the 16 KiB limit');
  const inspect = value => {
    if (!value || typeof value !== 'object') return;
    for (const [key, child] of Object.entries(value)) {
      if (SECRET_KEY.test(key)) fail('event contains a prohibited sensitive field');
      if (child && typeof child === 'object') inspect(child);
    }
  };
  inspect(event);
  return { valid: errors.length === 0, errors: [...new Set(errors)] };
}

export const INVESTIGATION_LIFECYCLE = Object.freeze(['created', 'queued', 'running', 'completed', 'failed', 'cancelled', 'timed_out']);

export function validateLifecycleTransition(from, to) {
  const allowed = {
    created: ['queued', 'running', 'failed', 'cancelled'],
    queued: ['running', 'failed', 'cancelled', 'timed_out'],
    running: ['completed', 'failed', 'cancelled', 'timed_out'],
    completed: [], failed: [], cancelled: [], timed_out: []
  };
  return INVESTIGATION_LIFECYCLE.includes(from) && allowed[from].includes(to);
}
