import { createHash } from 'node:crypto';
import { validateEvidenceEvent } from '../evidence_event.js';
import { redactOperationalText } from '../log_redaction.js';
import { redactSensitiveUrl } from '../investigators/url_redaction.js';

const STATES = Object.freeze(['OBSERVED', 'DERIVED', 'INFERRED', 'UNAVAILABLE', 'INCOMPLETE', 'PARTIAL', 'FAILED', 'BLOCKED']);

function record(status, value, source, path, limitations = []) {
  if (!STATES.includes(status)) throw new TypeError(`Unsupported observation state: ${status}`);
  return {
    status,
    value,
    provenance: Array.isArray(source) ? source : (source ? [{ source, path }] : []),
    limitations: [...limitations]
  };
}

function safeUrl(value, base) {
  if (typeof value !== 'string' || !value) return null;
  let parsed;
  try { parsed = base ? new URL(value, base) : new URL(value); }
  catch { return redactSensitiveUrl(value, base); }
  if (!['http:', 'https:'].includes(parsed.protocol)) return redactSensitiveUrl(value, base);
  // Preserve host identity while redacting path/query/fragment. A short hash
  // keeps distinct raw URLs distinguishable; it is pseudonymous, not a privacy
  // guarantee (low-entropy values may be guessed).
  if (parsed.pathname === '/[path-redacted]' && !parsed.search && !parsed.hash) {
    return `${parsed.origin}/[path-redacted]`;
  }
  const fingerprint = createHash('sha256')
    .update(`${parsed.pathname}${parsed.search}${parsed.hash}`)
    .digest('hex').slice(0, 16);
  return `${parsed.origin}/[path-redacted-${fingerprint}]`;
}

function urlOrigin(value) {
  try { return new URL(value).origin; } catch { return null; }
}

function safeText(value) {
  if (typeof value !== 'string') return value;
  const urls = [];
  const withUrlTokens = value.replace(/\bhttps?:\/\/[^\s"'<>]+/gi, token => {
    const trailing = /[),.;]+$/.exec(token)?.[0] || '';
    const rawUrl = trailing ? token.slice(0, -trailing.length) : token;
    const marker = `__TL_OBS_URL_${urls.length}__`;
    urls.push(`${safeUrl(rawUrl)}${trailing}`);
    return marker;
  });
  const withBearerRedaction = withUrlTokens.replace(
    /\b(authorization|cookie|set-cookie|password|passwd|token|secret|api[_-]?key)\b\s*[:=]\s*Bearer\s+[^\s,;]+/gi,
    '$1=[REDACTED]'
  );
  let redacted = redactOperationalText(withBearerRedaction);
  urls.forEach((url, index) => { redacted = redacted.replace(`__TL_OBS_URL_${index}__`, url); });
  return redacted.slice(0, 2048);
}

function normalizeForm(form, baseUrl) {
  if (!form || typeof form !== 'object') return form;
  const actionConfigured = typeof form.action === 'string' && form.action.trim().length > 0 && form.action.trim() !== '(same-origin)';
  const action = actionConfigured ? safeUrl(form.action, baseUrl) : null;
  return {
    action,
    actionConfigured,
    method: typeof form.method === 'string' ? form.method.toUpperCase() : null,
    destinationHost: typeof form.destinationHost === 'string' ? form.destinationHost : null,
    fields: Array.isArray(form.inputs) ? form.inputs.map(input => ({
      name: safeText(input?.name || ''),
      type: safeText(input?.type || 'text'),
      placeholder: safeText(input?.placeholder || ''),
      isPassword: input?.isPassword === true,
      isSensitive: input?.isSensitive === true,
      isHidden: input?.isHidden === true,
      isDisabled: input?.isDisabled === true,
      isReadOnly: input?.isReadOnly === true,
      isSubmit: input?.isSubmit === true,
      isSystemParam: input?.isSystemParam === true,
      isUserEditable: typeof input?.isUserEditable === 'boolean' ? input.isUserEditable : null
    })) : Array.isArray(form.fields) ? form.fields.map(name => safeText(String(name))) : [],
    hasPassword: form.hasPassword === true,
    hasSensitive: form.hasSensitive === true,
    isExternal: form.isExternal === true,
    submissionStatus: 'NOT_OBSERVED'
  };
}

function normalizeEvent(event, caseId, evidenceIds, knownEventIds, expectedSequence) {
  if (!event || typeof event !== 'object') throw new TypeError('Interactive event must be an object.');
  if (event.investigationId !== caseId) throw new TypeError('Interactive event belongs to a different case.');
  const validation = validateEvidenceEvent(event, {
    investigationId: caseId,
    knownEvidenceIds: evidenceIds,
    expectedSequence,
    knownEventIds
  });
  if (!validation.valid) throw new TypeError(`Invalid interactive evidence event: ${validation.errors.join('; ')}`);
  knownEventIds.add(event.eventId);
  return event;
}

function validateScopedEvidenceRef(ref, caseId, evidenceIds) {
  if (ref && typeof ref === 'object') {
    const referenceCaseId = ref.investigationId ?? ref.caseId;
    if (referenceCaseId !== undefined && referenceCaseId !== caseId) {
      throw new TypeError('Evidence reference belongs to a different case.');
    }
  }
  const id = typeof ref === 'string' ? ref : (ref?.evidenceId || ref?.id);
  if (typeof id !== 'string' || id.length > 160 || !/^[A-Za-z0-9:_-]+$/.test(id) || !evidenceIds.has(id)) {
    throw new TypeError(`Evidence reference is invalid or outside case ${caseId}.`);
  }
  return id;
}

function parseCoarseState(event) {
  const text = typeof event.observation === 'string' ? event.observation : '';
  const marker = 'Page state metadata: ';
  const start = text.indexOf(marker);
  if (start < 0) return { eventId: event.eventId, summary: safeText(text) };
  const json = text.slice(start + marker.length).split(/\.(?:\s|$)/, 1)[0];
  try {
    const state = JSON.parse(json);
    return {
      eventId: event.eventId,
      titleLength: Number.isFinite(state.titleLength) ? state.titleLength : null,
      visibleTextLength: Number.isFinite(state.visibleTextLength) ? state.visibleTextLength : null,
      formCount: Number.isFinite(state.formCount) ? state.formCount : null,
      inputTypes: Array.isArray(state.inputTypes) ? state.inputTypes.slice(0, 32).map(String) : []
    };
  } catch {
    return { eventId: event.eventId, summary: safeText(text) };
  }
}

export class LiveObservationAdapter {
  /**
   * Snapshots start at sequence 1. For a standalone SSE event, pass the next
   * sequence expected by the consumer so Evidence Event v1 validation remains meaningful.
   */
  static normalize({
    caseSchema = null,
    liveInspection = null,
    interactiveEvents = null,
    expectedSequence = null,
    actionResponses = [],
    evidenceRefs = [],
    artifacts = []
  } = {}) {
    const schema = caseSchema && typeof caseSchema === 'object' ? caseSchema : {};
    const caseId = typeof schema.id === 'string' ? schema.id : null;
    if (!caseId) throw new TypeError('A case schema with a case ID is required.');

    const live = liveInspection ?? schema.liveInspection ?? null;
    const extraction = live?.pageExtraction ?? null;
    const page = schema.inspectionMode === 'ISOLATED_LIVE' && schema.pageAnalysis?.status === 'COMPLETED'
      ? schema.pageAnalysis : null;
    const session = schema.interactiveSession ?? null;
    const eventsInput = interactiveEvents ?? session?.events ?? [];
    if (!Array.isArray(eventsInput) || !Array.isArray(actionResponses) || !Array.isArray(evidenceRefs) || !Array.isArray(artifacts)) {
      throw new TypeError('Events, action responses, evidence references, and artifacts must be arrays.');
    }

    const ledger = Array.isArray(schema.evidence) ? schema.evidence : [];
    const evidenceIds = new Set(ledger.map(item => {
      const itemCaseId = item?.investigationId ?? item?.caseId;
      if (itemCaseId !== undefined && itemCaseId !== caseId) {
        throw new TypeError('Case evidence ledger contains an item from a different case.');
      }
      return item?.id;
    }).filter(id => typeof id === 'string'));
    const knownEventIds = new Set();
    const events = eventsInput.map((event, index) => {
      const unwrapped = event?.event === 'evidence_event' ? event.data : event;
      const previous = eventsInput[index - 1];
      const previousUnwrapped = previous?.event === 'evidence_event' ? previous.data : previous;
      const nextExpectedSequence = index === 0 ? (expectedSequence ?? 1) : previousUnwrapped?.sequence + 1;
      return normalizeEvent(unwrapped, caseId, evidenceIds, knownEventIds, nextExpectedSequence);
    });
    for (const response of actionResponses) {
      const responseCaseId = response?.investigationId ?? response?.caseId;
      if (responseCaseId !== undefined && responseCaseId !== caseId) {
        throw new TypeError('Interaction response belongs to a different case.');
      }
    }
    for (const artifact of artifacts) {
      const artifactCaseId = artifact?.investigationId ?? artifact?.caseId;
      if (artifactCaseId !== undefined && artifactCaseId !== caseId) {
        throw new TypeError('Artifact belongs to a different case.');
      }
      if (artifact?.evidenceId === undefined) {
        throw new TypeError('Artifact metadata requires a case-scoped evidence reference.');
      }
    }
    const referencedIds = new Set();
    const addEvidenceRef = ref => referencedIds.add(validateScopedEvidenceRef(ref, caseId, evidenceIds));
    for (const event of events) for (const id of event.evidenceRefs || []) addEvidenceRef(id);
    for (const ref of evidenceRefs) addEvidenceRef(ref);
    for (const response of actionResponses) if (response?.evidenceId !== undefined) addEvidenceRef(response);
    for (const artifact of artifacts) if (artifact?.evidenceId !== undefined) addEvidenceRef(artifact);

    const initialStatus = String(live?.status || 'UNAVAILABLE').toUpperCase();
    const extractionStatus = String(extraction?.renderStatus || live?.renderStatus || '').toUpperCase();
    const failed = ['FAILED', 'TIMEOUT', 'HTTP_ERROR'].includes(initialStatus) || extractionStatus === 'RENDER_FAILED';
    const blocked = initialStatus === 'BLOCKED' || extractionStatus === 'ACCESS_DENIED';
    const extractionPresent = Boolean(extraction || page);
    const extractionPartial = !extractionPresent || !extractionStatus || initialStatus === 'PARTIAL' ||
      ['RENDER_PARTIAL', 'RENDER_TIMEOUT', 'ACCESS_DENIED'].includes(extractionStatus);
    const baseUrl = live?.finalUrl || session?.currentUrl || schema.target || null;
    const statusForData = extractionPresent && !failed && !blocked && !extractionPartial ? 'OBSERVED' :
      (extractionPresent ? 'INCOMPLETE' : 'UNAVAILABLE');
    const sourceForPage = key => extraction && Object.hasOwn(extraction, key) ? 'liveInspection.pageExtraction' : 'pageAnalysis';
    const pathFor = key => extraction && Object.hasOwn(extraction, key) ? `pageExtraction.${key}` : `pageAnalysis.${key}`;
    const pageValue = key => extraction && Object.hasOwn(extraction, key) ? extraction[key] : page?.[key];
    const values = (key, transform = value => value, options = {}) => {
      const value = pageValue(key);
      const status = options.status || statusForData;
      const source = options.source || sourceForPage(key);
      const sourcePath = options.sourcePath || pathFor(key);
      return value === undefined || value === null
        ? record('UNAVAILABLE', null, null, null, [`${key} was not exposed by the supplied case result.`])
        : ((options.expectedType === 'array' && !Array.isArray(value)) ||
          (options.expectedType === 'string' && typeof value !== 'string'))
          ? record('INCOMPLETE', null, source, sourcePath, [`${key} had an unexpected shape.`])
        : record(status, transform(value), source, sourcePath, extractionPartial ? ['Page extraction is partial; this is not a complete page snapshot.'] : []);
    };
    const safeEvents = events.map(event => ({
      version: event.version,
      investigationId: event.investigationId,
      eventId: event.eventId,
      timestamp: event.timestamp,
      sequence: event.sequence,
      type: event.type,
      source: event.source,
      collectionStatus: event.collectionStatus,
      limitations: event.limitations.map(safeText),
      freshness: event.freshness,
      kind: event.kind,
      evidenceRefs: [...event.evidenceRefs],
      ...(event.url ? { url: safeUrl(event.url) } : {}),
      ...(event.observation ? { observation: safeText(event.observation) } : {}),
      ...(event.finding ? { finding: safeText(event.finding) } : {}),
      ...(Number.isFinite(event.confidence) ? { confidence: event.confidence } : {}),
      ...(event.severity ? { severity: event.severity } : {})
    }));
    const eventTimes = events.map(event => event.timestamp).filter(Number.isFinite);
    const timestamp = eventTimes.length ? events.at(-1).timestamp :
      (Number.isFinite(extraction?.screenshotMetadata?.capturedAt) ? extraction.screenshotMetadata.capturedAt : null);
    const sourceEvents = safeEvents.map(event => event.eventId);
    const observationId = live?.correlationId || (sourceEvents.length === 1 ? sourceEvents[0] : null);
    const latestActionUrl = actionResponses.findLast(response => response?.url || response?.body?.url);
    const currentPageEvents = safeEvents.filter(event => event.url &&
      /main frame navigation committed|initial browser page is ready|investigator .+ action completed/i.test(event.observation || ''));
    const latestEventUrl = currentPageEvents.at(-1);
    const currentUrlSource = session?.currentUrl ? ['interactiveSession', 'currentUrl']
      : (latestEventUrl ? ['interactiveSession.events', 'events[].url (navigation/action event)']
        : (latestActionUrl ? ['interactionResponses', latestActionUrl.url ? 'url' : 'body.url'] : ['liveInspection', 'finalUrl']));
    const currentUrl = session?.currentUrl || latestEventUrl?.url ||
      latestActionUrl?.url || latestActionUrl?.body?.url || live?.finalUrl || null;

    const redirects = Array.isArray(live?.redirectChain) ? live.redirectChain.map(hop => ({
      url: safeUrl(hop?.url, baseUrl),
      status: Number.isFinite(hop?.status) ? hop.status : null,
      location: hop?.location ? safeUrl(hop.location, hop.url || baseUrl) : null,
      final: hop?.final === true
    })) : [];
    const network = Array.isArray(live?.networkEvents) ? live.networkEvents : [];
    const interactiveNetworkEvents = safeEvents.filter(event => /^(?:HTTP \d{3}\b|Request failed\b|HTTP \d{3} redirect observed\b)/i.test(event.observation || ''));
    const destinations = [...new Set([
      ...network.map(item => urlOrigin(safeUrl(item?.url, baseUrl))),
      ...interactiveNetworkEvents.map(event => urlOrigin(event.url))
    ].filter(Boolean))];
    const blockedRequests = Array.isArray(live?.blockedRequests) ? live.blockedRequests.map(item => ({
      time: item?.time || null,
      method: item?.method || null,
      url: safeUrl(item?.url, baseUrl),
      resourceType: item?.resourceType || null,
      reason: safeText(item?.reason || '')
    })) : [];
    const actionEvents = safeEvents.filter(event => event.type === 'user_action');
    const interactions = [
      ...actionEvents.map(event => ({
        eventId: event.eventId,
        timestamp: event.timestamp,
        url: event.url || null,
        observation: event.observation || '',
        operationOutcome: 'NOT_ESTABLISHED_BY_EVENT_SUMMARY'
      })),
      ...actionResponses.map(response => ({
        action: safeText(response?.action || response?.body?.action || ''),
        actionAcknowledged: typeof response?.ok === 'boolean' ? response.ok
          : (typeof response?.body?.ok === 'boolean' ? response.body.ok : null),
        url: safeUrl(response?.url || response?.body?.url, baseUrl),
        targetKind: response?.targetKind || response?.body?.targetKind || null,
        navigationChanged: typeof response?.navigationChanged === 'boolean' ? response.navigationChanged
          : (typeof response?.body?.navigationChanged === 'boolean' ? response.body.navigationChanged : null),
        operationOutcome: 'ACTION_ACKNOWLEDGEMENT_DOES_NOT_PROVE_PAGE_OPERATION_SUCCESS'
      }))
    ];
    const domEvents = safeEvents.filter(event => event.type === 'dom_change');
    const screenshotEvidence = ledger.filter(item => item?.category === 'screenshot').map(item => ({
      evidenceId: validateScopedEvidenceRef(item.id, caseId, evidenceIds),
      artifactId: item.data?.artifactId || null,
      artifactUrl: item.data?.artifactUrl ? safeUrl(item.data.artifactUrl, baseUrl) : null,
      bytes: Number.isFinite(item.data?.bytes) ? item.data.bytes : null,
      sha256: item.data?.sha256 || null
    }));
    const screenshots = [...screenshotEvidence, ...artifacts.map(artifact => ({
      evidenceId: artifact?.evidenceId || null,
      artifactId: artifact?.artifactId || null,
      artifactUrl: artifact?.artifactUrl ? safeUrl(artifact.artifactUrl, baseUrl) : null,
      bytes: Number.isFinite(artifact?.bytes) ? artifact.bytes : null,
      sha256: artifact?.sha256 || null
    }))];
    const provenance = [
      { source: 'caseSchema', path: 'id' },
      ...(live ? [{ source: 'liveInspection', path: 'result' }] : []),
      ...(events.length ? [{ source: 'interactiveSession.events', path: 'events' }] : []),
      ...(actionResponses.length ? [{ source: 'interactionResponses', path: 'responses' }] : []),
      ...(ledger.length ? [{ source: 'caseSchema.evidence', path: 'evidence' }] : [])
    ];
    const completenessStatus = blocked ? 'BLOCKED' : failed ? 'FAILED' :
      ((!live || ['UNAVAILABLE', 'BUSY', 'CANCELLED'].includes(initialStatus)) && !extractionPresent && events.length === 0
        ? 'UNAVAILABLE' : 'PARTIAL');
    const limitations = [
      ...(Array.isArray(live?.limitations) ? live.limitations.map(safeText) : []),
      'The adapter does not receive a complete rendered DOM or visible page text.',
      'An HTTP response-body excerpt, when available, is distinct from rendered page content.',
      'Redacted URL fingerprints are pseudonymous and may be guessable; they are not a privacy guarantee.',
      'Some upstream Mode C URLs have already had their paths redacted; their original paths cannot be distinguished here.',
      'Configured form actions do not establish form submission or data transmission.',
      'Interactive event collectionStatus is not treated as proof of complete browser observation.'
    ];
    const actionNavigationResponses = actionResponses.filter(response => response?.navigationChanged || response?.body?.navigationChanged || ['navigate', 'back', 'forward', 'reload'].includes(response?.action || response?.body?.action));
    const navigationEvents = safeEvents.filter(event => /main frame navigation committed|initial browser page is ready/i.test(event.observation || ''));
    const errors = [
      ...(Array.isArray(live?.errors) ? live.errors.map(safeText) : []),
      ...actionResponses.filter(response => response?.ok === false || response?.body?.ok === false)
        .map(response => safeText(response.error || response.body?.error || 'Interaction action failed.'))
    ];

    return {
      caseId: record('OBSERVED', caseId, 'caseSchema', 'id'),
      observationId: observationId
        ? record('OBSERVED', observationId, live?.correlationId ? 'liveInspection' : 'interactiveSession.events', live?.correlationId ? 'correlationId' : 'eventId')
        : record('UNAVAILABLE', null, null, null, ['No single inspection or event identifier was supplied.']),
      timestamp: timestamp
        ? record(eventTimes.length > 1 ? 'DERIVED' : 'OBSERVED', timestamp,
          eventTimes.length ? 'interactiveSession.events' : 'liveInspection.pageExtraction',
          eventTimes.length ? (eventTimes.length > 1 ? 'events[last].timestamp by sequence' : 'events[0].timestamp') : 'screenshotMetadata.capturedAt')
        : record('UNAVAILABLE', null, null, null, ['No source timestamp was supplied.']),
      currentUrl: currentUrl
        ? record('DERIVED',
          safeUrl(currentUrl, baseUrl), currentUrlSource[0], currentUrlSource[1])
        : record('UNAVAILABLE', null, null, null),
      finalUrl: live?.finalUrl ? record('DERIVED', safeUrl(live.finalUrl), 'liveInspection', 'finalUrl') : record('UNAVAILABLE', null, null, null),
      pageTitle: values('title', safeText, { expectedType: 'string' }),
      responseBodyEvidence: record('UNAVAILABLE', null, null, null, ['HTTP response bodies are not collected by policy.']),
      headings: values('headings', list => list.map(safeText), { expectedType: 'array' }),
      buttons: values('buttons', list => list.map(safeText), { expectedType: 'array' }),
      links: values('links', list => Array.isArray(list) ? list.map(link => ({
        href: safeUrl(link?.href, baseUrl), text: safeText(link?.text || ''), isExternal: link?.isExternal === true
      })) : list, { expectedType: 'array' }),
      forms: values('forms', list => list.map(form => normalizeForm(form, baseUrl)), { expectedType: 'array' }),
      requestedInformation: values('forms', list => Array.isArray(list) ? list.flatMap(form =>
        (Array.isArray(form?.inputs) ? form.inputs : []).map(input => ({
          name: safeText(input?.name || ''), type: safeText(input?.type || 'text'),
          placeholder: safeText(input?.placeholder || ''), value: 'NOT_COLLECTED'
        }))) : [], { status: statusForData === 'OBSERVED' ? 'DERIVED' : statusForData, source: sourceForPage('forms'), sourcePath: pathFor('forms'), expectedType: 'array' }),
      navigation: navigationEvents.length || actionNavigationResponses.length || live?.finalUrl || session?.currentUrl
        ? record('INCOMPLETE', {
          currentUrl: safeUrl(currentUrl, baseUrl),
          finalUrl: live?.finalUrl ? safeUrl(live.finalUrl) : null,
          events: navigationEvents.map(event => ({ eventId: event.eventId, timestamp: event.timestamp, url: event.url || null, observation: event.observation })),
          actionResponses: actionNavigationResponses.map(response => ({
            action: safeText(response.action || response.body?.action || ''),
            url: safeUrl(response.url || response.body?.url, baseUrl),
            navigationChanged: response.navigationChanged === true || response.body?.navigationChanged === true
          }))
        }, [
          ...(navigationEvents.length ? [{ source: 'interactiveSession.events', path: 'navigation/action completion summaries' }] : []),
          ...(actionNavigationResponses.length ? [{ source: 'interactionResponses', path: 'navigation responses' }] : []),
          ...(live?.finalUrl ? [{ source: 'liveInspection', path: 'finalUrl' }] : []),
          ...(session?.currentUrl ? [{ source: 'interactiveSession', path: 'currentUrl' }] : [])
        ], null, ['No complete browser navigation history is exposed.'])
        : record('UNAVAILABLE', null, null, null),
      redirects: live?.redirectChain
        ? record('OBSERVED', redirects, 'liveInspection', 'redirectChain')
        : record('UNAVAILABLE', null, null, null),
      networkDestinations: network.length || interactiveNetworkEvents.length
        ? record('DERIVED', destinations, [
          ...(network.length ? [{ source: 'liveInspection', path: 'networkEvents[].url' }] : []),
          ...(interactiveNetworkEvents.length ? [{ source: 'interactiveSession.events', path: 'network summary url' }] : [])
        ], null, ['Destinations are derived from observed response/failure URLs; this does not prove data was transmitted.'])
        : record('UNAVAILABLE', null, null, null, ['No structured initial network events were supplied.']),
      blockedRequests: live?.blockedRequests
        ? record('OBSERVED', blockedRequests, 'liveInspection', 'blockedRequests', ['A blocked request records an attempt blocked by policy, not a server receipt.'])
        : record('UNAVAILABLE', null, null, null),
      interactions: events.length || actionResponses.length
        ? record('INCOMPLETE', interactions, events.length ? 'interactiveSession.events' : 'interactionResponses', 'user_action/action response', ['Action acceptance or completion does not prove the intended page operation succeeded.'])
        : record('UNAVAILABLE', null, null, null),
      resultingStateChange: domEvents.length
        ? record('INCOMPLETE', domEvents.map(parseCoarseState), 'interactiveSession.events', 'dom_change', ['These are coarse metadata samples, not a DOM diff or verified state transition.'])
        : record('UNAVAILABLE', null, null, null),
      screenshots: screenshots.length
        ? record('OBSERVED', screenshots, 'caseSchema.evidence', 'screenshot evidence metadata', ['Screenshots are artifact references; no hidden DOM structure is inferred.'])
        : record('UNAVAILABLE', null, null, null),
      evidenceRefs: record('OBSERVED', [...referencedIds], 'caseSchema.evidence and supplied references', 'evidence IDs'),
      completeness: record(completenessStatus, {
        status: completenessStatus,
        inspectionStatus: initialStatus,
        extractionStatus: extractionStatus || null,
        eventCount: events.length,
        collectionStatusClaim: events.some(event => event.collectionStatus === 'complete') ? 'EVENT_WRAPPER_SAYS_COMPLETE' : null
      }, [
        ...(live ? [{ source: 'liveInspection', path: 'status/renderStatus' }] : []),
        ...(events.length ? [{ source: 'interactiveSession.events', path: 'collectionStatus' }] : [])
      ], null, ['Overall COMPLETE is never inferred from Evidence Event collectionStatus.']),
      limitations: record('INCOMPLETE', [...new Set(limitations.filter(Boolean))], [
        ...(Array.isArray(live?.limitations) ? [{ source: 'liveInspection', path: 'limitations' }] : []),
        { source: 'adapter', path: 'documented observation constraints' }
      ], null),
      errors: errors.length ? record(failed ? 'INCOMPLETE' : 'OBSERVED', errors, [
        ...(Array.isArray(live?.errors) && live.errors.length ? [{ source: 'liveInspection', path: 'errors' }] : []),
        ...(actionResponses.some(response => response?.ok === false || response?.body?.ok === false)
          ? [{ source: 'interactionResponses', path: 'error' }] : [])
      ], null) : record('UNAVAILABLE', [], null, null),
      provenance: record('OBSERVED', provenance, 'adapter inputs', 'source fields')
    };
  }
}

export { STATES as LIVE_OBSERVATION_STATES };
