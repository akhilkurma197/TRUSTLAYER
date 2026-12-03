import { EVIDENCE_EVENT_TYPES, validateEvidenceEvent } from './evidence_event.js';
import { randomUUID } from 'node:crypto';
import { redactSensitiveUrl } from './investigators/url_redaction.js';
import { syncActionJourneys } from './action_trace_builder.js';

const MAX_EVENTS = 512;
const MAX_SUMMARY_ITEMS = 64;
const ACTION_ACCEPTED = /^Investigator ([a-z_]+) action accepted for worker validation\.$/;
const ACTION_COMPLETED = /^Investigator ([a-z_]+) action completed\.$/;

/** Summarize only structurally valid, case-scoped persisted Evidence Event v1 records. */
export function buildInteractiveObservationSummary(caseId, events, updatedAt = Date.now()) {
  const summary = {
    version: 1,
    caseId: typeof caseId === 'string' ? caseId : '',
    observationCount: 0,
    updatedAt: Number.isFinite(updatedAt) ? updatedAt : null,
    latestObservationAt: null,
    actions: [],
    navigation: [],
    networkRequests: [],
    blockedRequests: [],
    pageStateChanges: [],
    unknownOutcomes: [],
    limitations: [
      'Action acknowledgements do not establish that the intended page operation succeeded.',
      'Request and response observations do not establish expected data receipt or business operation success.',
      'A blocked request records a policy observation and does not establish server receipt.',
      'DOM change events are metadata and do not contain an exact content diff.'
    ]
  };
  if (!summary.caseId || !Array.isArray(events)) return summary;

  const ids = new Set();
  const sequences = new Set();
  const accepted = events.filter(event => {
    if (!event || typeof event !== 'object' || Array.isArray(event) ||
        event.version !== 1 || event.investigationId !== summary.caseId ||
        typeof event.eventId !== 'string' || !/^[A-Za-z0-9_-]{1,80}$/.test(event.eventId) || ids.has(event.eventId) ||
        !Number.isSafeInteger(event.sequence) || event.sequence < 1 || sequences.has(event.sequence) ||
        !Number.isFinite(event.timestamp) || event.timestamp <= 0 || !EVIDENCE_EVENT_TYPES.includes(event.type) ||
        !['browser', 'proxy', 'supervisor', 'operator', 'analysis'].includes(event.source) ||
        !['complete', 'partial', 'failed', 'missing'].includes(event.collectionStatus) ||
        !['live', 'replayed', 'stored'].includes(event.freshness) ||
        !['observed', 'inferred'].includes(event.kind) ||
        !Array.isArray(event.limitations) || !Array.isArray(event.evidenceRefs) ||
        (event.observation !== undefined && typeof event.observation !== 'string') ||
        (event.url !== undefined && typeof event.url !== 'string')) return false;
    ids.add(event.eventId);
    sequences.add(event.sequence);
    return true;
  }).sort((a, b) => a.sequence - b.sequence).slice(-MAX_EVENTS);

  summary.observationCount = accepted.length;
  summary.latestObservationAt = accepted.length ? accepted[accepted.length - 1].timestamp : null;
  const add = (key, item) => {
    const entries = summary[key];
    if (entries.length >= MAX_SUMMARY_ITEMS) entries.shift();
    entries.push(item);
  };
  for (const event of accepted) {
    const base = { sequence: event.sequence, timestamp: event.timestamp };
    const url = typeof event.url === 'string' ? event.url : null;
    const telemetry = event.telemetry && typeof event.telemetry === 'object' ? event.telemetry : null;
    const correlation = typeof telemetry?.actionCorrelationId === 'string' ? telemetry.actionCorrelationId : null;
    if (event.type === 'redirect' || event.type === 'navigation_observation') {
      add('navigation', { ...base, phase: telemetry?.phase || 'redirect', status: 'OBSERVED',
        outcome: telemetry?.outcome || 'UNKNOWN', url, actionCorrelationId: correlation });
    } else if (event.type === 'dom_change') {
      add('pageStateChanges', { ...base, status: 'INCOMPLETE', mutationCount: telemetry?.mutationCount ?? null,
        elementCategories: Array.isArray(telemetry?.elementCategories) ? telemetry.elementCategories : [],
        actionCorrelationId: correlation,
        description: 'DOM change metadata observed; exact content difference unavailable.' });
    } else if (event.type === 'blocked_request') {
      if (telemetry?.category === 'blocked_request' && telemetry.blocked === true) add('blockedRequests', {
        ...base, status: 'BLOCKED_BY_POLICY', method: telemetry.method, resourceType: telemetry.resourceType,
        url: telemetry.url || url, blockingSource: telemetry.blockingSource, blockingReason: telemetry.blockingReason,
        actionCorrelationId: correlation
      });
    } else if (event.type === 'network_observation') {
      if (telemetry?.category === 'network') add('networkRequests', {
        ...base, phase: telemetry.phase, method: telemetry.method || null, resourceType: telemetry.resourceType || null,
        responseStatus: telemetry.responseStatus ?? null, outcome: telemetry.outcome || 'UNKNOWN',
        url: telemetry.url || url, actionCorrelationId: correlation
      });
      else add('unknownOutcomes', { ...base, status: 'UNKNOWN', description: 'Network operation outcome is not structured in this observation.', url });
    } else if (event.type === 'user_action') {
      const text = typeof event.observation === 'string' ? event.observation : '';
      const acceptedMatch = ACTION_ACCEPTED.exec(text);
      const completedMatch = ACTION_COMPLETED.exec(text);
      const actionMatch = acceptedMatch || completedMatch;
      const actionTelemetry = telemetry?.category === 'action' ? telemetry : null;
      add('actions', {
        ...base,
        action: actionTelemetry?.actionType || actionMatch?.[1] || 'unknown',
        phase: actionTelemetry?.phase || (acceptedMatch ? 'REQUEST_ACCEPTED_FOR_VALIDATION' : completedMatch ? 'ACTION_RESPONSE_REPORTED' : 'ACKNOWLEDGEMENT_REPORTED'),
        acknowledgement: actionTelemetry?.phase === 'completed' ? 'COMPLETED_RESPONSE'
          : actionTelemetry?.phase === 'failed' || actionTelemetry?.phase === 'rejected' ? 'REJECTED_OR_FAILED_RESPONSE'
            : acceptedMatch ? 'ACCEPTED_FOR_WORKER_VALIDATION' : completedMatch ? 'COMPLETED_RESPONSE' : 'REJECTED_OR_UNSPECIFIED',
        operationOutcome: 'UNKNOWN',
        url, actionCorrelationId: correlation
      });
      if (!acceptedMatch && !completedMatch && !actionTelemetry) {
        add('unknownOutcomes', { ...base, status: 'UNKNOWN', description: 'Action outcome is not available as a structured result.', url });
      }
    } else if (event.type === 'screenshot') {
      // Retained in the count, but artifact display remains with the existing evidence UI.
    }
  }
  return summary;
}

/** Attach the single accepted-event publisher used by the interactive API lifecycle. */
export function createInteractiveObservationPublisher(icase) {
  let sequence = Math.max(0, ...(icase.schema.interactiveSession?.events || []).map(event => Number.isSafeInteger(event?.sequence) ? event.sequence : 0));
  const knownEventIds = new Set((icase.schema.interactiveSession?.events || []).map(event => event?.eventId).filter(value => typeof value === 'string'));
  return (observation = {}) => {
    const events = icase.schema.interactiveSession?.events;
    if (!Array.isArray(events) || events.length >= MAX_EVENTS) return false;
    const type = String(observation.type || '');
    const actionPhases = { action_accepted: 'accepted', action_rejected: 'rejected', action_started: 'started',
      action_completed: 'completed', action_failed: 'failed' };
    const actionEvent = Object.hasOwn(actionPhases, type) || /^action_(navigate|back|forward|reload|scroll|click|type|screenshot|pointer_move|pointer_click|pointer_scroll|type_focused|key)$/.test(type);
    const actionTelemetryPhase = actionPhases[type] || (actionEvent ? 'completed' : null);
    const workerTelemetry = observation.telemetry && typeof observation.telemetry === 'object' && !Array.isArray(observation.telemetry)
      ? observation.telemetry : null;
    const workerTypeMap = {
      navigation_started: 'navigation_observation', navigation_committed: 'navigation_observation',
      navigation_completed: 'navigation_observation', navigation_failed: 'navigation_observation', url_changed: 'navigation_observation',
      redirect: 'redirect', request_started: 'network_observation', response_received: 'network_observation',
      request_failed: 'network_observation', request_completed: 'network_observation',
      request_blocked: 'blocked_request', dom_change: 'dom_change', screenshot: 'screenshot'
    };
    const eventType = actionEvent ? 'user_action' : workerTypeMap[type];
    if (!eventType) return false;
    if (!actionEvent && eventType !== 'screenshot' && !workerTelemetry) return false;
    const nextSequence = sequence + 1;
    const safeUrl = value => {
      if (typeof value !== 'string') return undefined;
      const redacted = redactSensitiveUrl(value);
      return redacted.startsWith('http://') || redacted.startsWith('https://') ? redacted : undefined;
    };
    let telemetry = workerTelemetry ? { ...workerTelemetry } : null;
    const actionTypeCandidate = workerTelemetry?.actionType || (actionEvent ? type.replace(/^action_/, '') : null);
    const safeActionTypes = ['navigate', 'back', 'forward', 'reload', 'scroll', 'click', 'type', 'screenshot',
      'pointer_move', 'pointer_click', 'pointer_scroll', 'type_focused', 'key'];
    if (actionEvent) telemetry = { category: 'action', phase: actionTelemetryPhase,
      observedAt: Number.isFinite(workerTelemetry?.observedAt) ? workerTelemetry.observedAt : Date.now(),
      ...(safeActionTypes.includes(actionTypeCandidate) ? { actionType: actionTypeCandidate } : {}),
      ...(typeof (observation.actionCorrelationId || workerTelemetry?.actionCorrelationId) === 'string'
        ? { actionCorrelationId: observation.actionCorrelationId || workerTelemetry.actionCorrelationId } : {}) };
    else if (telemetry) {
      telemetry.observedAt = Number.isFinite(telemetry.observedAt) ? telemetry.observedAt : Date.now();
      telemetry.url = safeUrl(telemetry.url || observation.url);
      if (observation.actionCorrelationId && !telemetry.actionCorrelationId) telemetry.actionCorrelationId = observation.actionCorrelationId;
    }
    if (telemetry && telemetry.url === undefined) delete telemetry.url;
    const event = {
      version: 1, investigationId: icase.id, eventId: randomUUID().replaceAll('-', ''), timestamp: Date.now(), sequence: nextSequence,
      type: eventType,
      source: actionEvent && workerTelemetry?.category !== 'action' ? 'operator' : 'browser', collectionStatus: 'complete', limitations: [], freshness: 'live', kind: 'observed',
      ...(safeUrl(observation.url) ? { url: safeUrl(observation.url) } : {}),
      evidenceRefs: Array.isArray(observation.evidenceRefs) ? observation.evidenceRefs : [],
      observation: String(observation.observation || type || 'Browser observation').slice(0, 2048),
      ...(telemetry ? { telemetry } : {})
    };
    const validation = validateEvidenceEvent(event, {
      investigationId: icase.id,
      knownEvidenceIds: new Set((icase.schema.evidence || []).map(item => item?.id).filter(value => typeof value === 'string')),
      expectedSequence: nextSequence,
      knownEventIds
    });
    if (!validation.valid) return false;
    sequence = nextSequence;
    knownEventIds.add(event.eventId);
    events.push(event);
    icase.schema.interactiveObservationSummary = buildInteractiveObservationSummary(icase.id, events, Date.now());
    syncActionJourneys(icase.schema);
    icase.emit('evidence_event', event);
    return true;
  };
}

