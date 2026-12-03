import {
  ACTION_TRACE_JOURNEY_VERSION,
  CAUSAL_ATTRIBUTION_TIER,
  ACTION_EXECUTION_STATUS,
  OBSERVATION_CAPTURE_STATUS,
  EVIDENCE_INTEGRITY_STATUS,
  TRANSPORT_STATUS,
  REMOTE_APPLICATION_EPISTEMIC_STATUS,
  ACTOR_TYPE,
  validateActionJourney
} from './action_trace.js';

const SAFE_ID = /^[A-Za-z0-9:_-]{1,160}$/;

function safeOrigin(value) {
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) ? url.origin : null;
  } catch {
    return null;
  }
}

function normalizeSafeUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) return null;
  try {
    const u = new URL(rawUrl);
    if (!['http:', 'https:'].includes(u.protocol)) return null;
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return null;
  }
}

function cleanSafeId(id, fallback) {
  if (typeof id === 'string') {
    const cleaned = id.replace(/[^A-Za-z0-9:_-]/g, '_').slice(0, 150);
    if (SAFE_ID.test(cleaned)) return cleaned;
  }
  return fallback;
}

function toIsoString(timestamp, fallback) {
  if (Number.isFinite(timestamp) && timestamp > 0) {
    return new Date(timestamp).toISOString();
  }
  if (typeof timestamp === 'string') {
    const d = new Date(timestamp);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  return fallback ? new Date(fallback).toISOString() : new Date().toISOString();
}

/**
 * Filter evidence references to include only those genuinely present in the case evidence ledger.
 * Rejects non-existent, cross-case, or unverified IDs.
 */
function resolveEvidenceRefs(candidateIds, caseSchema) {
  if (!Array.isArray(candidateIds) || !Array.isArray(caseSchema?.evidence)) return [];
  const knownIds = new Set(
    caseSchema.evidence
      .filter(item => item && (item.caseId === undefined || item.caseId === caseSchema.id))
      .map(item => item?.id)
      .filter(id => typeof id === 'string' && SAFE_ID.test(id))
  );
  const result = [];
  for (const id of candidateIds) {
    if (typeof id === 'string' && knownIds.has(id) && !result.includes(id)) {
      result.push(id);
    }
  }
  return result;
}

/**
 * Sanitize target element representation according to strict privacy and schema rules.
 * Never exposes passwords, entered secret text, or unsafe selectors.
 */
function buildTargetElement({ actionType, actionTarget, url, hoverElement } = {}) {
  const normUrl = normalizeSafeUrl(url);
  const origin = safeOrigin(url || '');

  if (actionType === 'navigate' || actionType === 'back' || actionType === 'forward' || actionType === 'reload') {
    return {
      kind: 'link',
      tag: 'a',
      label: actionType === 'navigate' ? `Navigation to ${origin || 'target origin'}` : `Browser ${actionType} operation`,
      visible: true,
      enabled: true,
      ...(normUrl ? { destinationUrl: normUrl } : {}),
      ...(origin ? { destinationOrigin: origin } : {})
    };
  }

  if (actionType === 'screenshot') {
    return {
      kind: 'button',
      tag: 'button',
      label: 'Viewport screenshot capture',
      visible: true,
      enabled: true
    };
  }

  if (actionType === 'scroll' || actionType === 'pointer_scroll') {
    return {
      kind: 'button',
      tag: 'button',
      label: 'Page scroll operation',
      visible: true,
      enabled: true
    };
  }

  if (actionType === 'type' || actionType === 'type_focused') {
    // Zero-data exposure: NEVER render typed input values, passwords, or tokens
    return {
      kind: 'field',
      tag: 'input',
      type: 'text',
      label: 'Input field (entered value redacted for security)',
      accessibleName: 'Input field (redacted)',
      visible: true,
      enabled: true
    };
  }

  if (actionType === 'click' || actionType === 'pointer_click') {
    const label = typeof actionTarget?.label === 'string' && actionTarget.label.trim()
      ? actionTarget.label.trim().slice(0, 160)
      : (hoverElement?.label ? hoverElement.label.slice(0, 160) : 'Interactive control');
    const kind = actionTarget?.kind === 'link' || hoverElement?.kind === 'link' ? 'link' : 'button';
    const tag = kind === 'link' ? 'a' : 'button';
    const destUrl = normalizeSafeUrl(actionTarget?.destinationUrl || hoverElement?.destinationUrl);
    const destOrigin = safeOrigin(destUrl || actionTarget?.destinationOrigin || hoverElement?.destinationOrigin || '');

    return {
      kind,
      tag,
      label,
      accessibleName: label,
      visible: true,
      enabled: true,
      ...(destUrl ? { destinationUrl: destUrl } : {}),
      ...(destOrigin ? { destinationOrigin: destOrigin } : {})
    };
  }

  if (hoverElement && typeof hoverElement === 'object') {
    const kind = ['link', 'field', 'button'].includes(hoverElement.kind) ? hoverElement.kind : 'button';
    const tag = hoverElement.tag && typeof hoverElement.tag === 'string' ? hoverElement.tag.toLowerCase().slice(0, 24) : (kind === 'link' ? 'a' : 'button');
    const label = typeof hoverElement.label === 'string' ? hoverElement.label.slice(0, 160) : 'Observed element';
    const destUrl = normalizeSafeUrl(hoverElement.destinationUrl);
    const destOrigin = safeOrigin(destUrl || hoverElement.destinationOrigin || '');
    return {
      kind,
      tag,
      label,
      accessibleName: label,
      visible: true,
      enabled: hoverElement.enabled !== false,
      ...(destUrl ? { destinationUrl: destUrl } : {}),
      ...(destOrigin ? { destinationOrigin: destOrigin } : {})
    };
  }

  return null;
}

/**
 * Generate genuine consequence predictions for an action step.
 * Strictly assigns knowledge: 'PREDICTED' and never claims unobserved outcomes.
 */
function buildConsequencePredictions({ actionType, targetElement, correlatedRequests } = {}) {
  const predictions = [];

  if (actionType === 'click' || actionType === 'pointer_click') {
    if (targetElement?.destinationOrigin) {
      predictions.push({
        title: 'Potential Destination Navigation',
        explanation: `Activation of this control was configured to navigate to ${targetElement.destinationOrigin}. Full cross-page navigation remains unverified.`,
        knowledge: 'PREDICTED'
      });
    }

    const hasBlocked = (correlatedRequests || []).some(r => r.transportStatus === TRANSPORT_STATUS.REQUEST_ABORTED_BY_CLIENT_POLICY);
    if (hasBlocked) {
      predictions.push({
        title: 'Prevented Destination Transmission',
        explanation: 'A client policy enforcement aborted the outbound network request before data reached the destination.',
        knowledge: 'PREDICTED'
      });
    } else {
      predictions.push({
        title: 'Potential Control Action',
        explanation: 'Activating this interactive element may trigger asynchronous scripts or application state transitions.',
        knowledge: 'PREDICTED'
      });
    }
  } else if (actionType === 'navigate') {
    predictions.push({
      title: 'Target Origin Loading',
      explanation: 'Navigation directs the browser renderer to load and execute HTML/scripts from the target origin.',
      knowledge: 'PREDICTED'
    });
  } else if (actionType === 'type' || actionType === 'type_focused') {
    predictions.push({
      title: 'Potential Form Submission Requirement',
      explanation: 'Entered form fields are typically required before triggering form actions; values remain unsubmitted until explicit submission.',
      knowledge: 'PREDICTED'
    });
  }

  return predictions.length > 0 ? predictions.slice(0, 3) : null;
}

/**
 * Build behavioral assessment for an action step.
 */
function buildBehavioralAssessment({ actionType, executionStatus, correlatedRequests } = {}) {
  const riskIndicators = [];
  let summary = `Observed ${actionType} interaction.`;

  const hasBlocked = (correlatedRequests || []).some(r => r.transportStatus === TRANSPORT_STATUS.REQUEST_ABORTED_BY_CLIENT_POLICY);
  if (hasBlocked) {
    riskIndicators.push('EGRESS_POLICY_BLOCKED');
    summary += ' Outbound network request was blocked by Trust Layer client policy.';
  }

  if (executionStatus === ACTION_EXECUTION_STATUS.POLICY_REJECTED) {
    riskIndicators.push('ACTION_POLICY_REJECTED');
    summary += ' The requested action was rejected by session isolation policy.';
  } else if (executionStatus === ACTION_EXECUTION_STATUS.DISPATCH_FAILED) {
    riskIndicators.push('ACTION_FAILED');
    summary += ' The browser action could not be completed.';
  }

  return {
    summary: summary.slice(0, 500),
    riskIndicators: riskIndicators.slice(0, 6)
  };
}

/**
 * Determine the accurate actor for an action.
 * Distinguishes OPERATOR, AUTONOMOUS_SCRIPT, and EXTENSION_PASSIVE.
 * Initial page load is NOT marked as an operator action!
 */
function resolveStepActor(event, defaultActor) {
  if (event.source === 'operator') return ACTOR_TYPE.OPERATOR;
  if (event.source === 'supervisor' || event.source === 'browser' || event.source === 'analysis') {
    return defaultActor === ACTOR_TYPE.AUTONOMOUS_SCRIPT ? ACTOR_TYPE.AUTONOMOUS_SCRIPT : ACTOR_TYPE.OPERATOR;
  }
  return defaultActor;
}

/**
 * Build canonical ActionJourney records from case schema and interactive session telemetry.
 */
export function buildActionJourneysFromCase(caseSchema) {
  if (!caseSchema || typeof caseSchema !== 'object') return [];

  const session = caseSchema.interactiveSession;
  const autonomous = caseSchema.autonomousInspection;
  const isInteractive = session?.enabled === true;
  const isAutonomous = autonomous?.enabled === true;

  if (!isInteractive && !isAutonomous) {
    return [];
  }

  const caseId = cleanSafeId(caseSchema.id, 'case-unknown');
  const targetOrigin = safeOrigin(caseSchema.target || caseSchema.liveInspection?.finalUrl || '') || 'https://unknown.invalid';
  const journeys = [];

  // Determine primary actor provenance
  const journeyActor = isInteractive
    ? ACTOR_TYPE.OPERATOR
    : ACTOR_TYPE.AUTONOMOUS_SCRIPT;

  // Determine mode
  const journeyMode = caseSchema.inspectionMode || 'ISOLATED_LIVE';

  if (isInteractive) {
    const rawEvents = Array.isArray(session.events) ? session.events : [];
    const journeyId = cleanSafeId(`journey-${caseId}-interactive`, `journey-${Date.now()}`);
    const sessionStartedAt = session.startedAt || caseSchema.createdAt || Date.now();
    const sessionEndedAt = session.endedAt || null;
    const sessionStatus = session.status || 'STARTING';

    // Group events by action correlation ID
    const actionGroups = new Map();
    const unassociatedEvents = [];
    const seenEventIds = new Set();

    for (const event of rawEvents) {
      if (!event || typeof event !== 'object' || seenEventIds.has(event.eventId)) continue;
      seenEventIds.add(event.eventId);

      const correlationId = event.telemetry?.actionCorrelationId || event.actionCorrelationId;
      if (correlationId && typeof correlationId === 'string') {
        if (!actionGroups.has(correlationId)) {
          actionGroups.set(correlationId, []);
        }
        actionGroups.get(correlationId).push(event);
      } else {
        unassociatedEvents.push(event);
      }
    }

    // Check for initial page readiness without action correlation ID
    const initialNavEvent = unassociatedEvents.find(e =>
      e.type === 'navigation_observation' &&
      (e.telemetry?.phase === 'completed' || e.telemetry?.outcome === 'COMPLETED')
    );

    const steps = [];
    let stepNumber = 1;

    // Step 1: Initial Page Load (if present)
    // Part 2: Initial navigation observation must NOT be fabricated as an operator action!
    if (initialNavEvent) {
      const initUrl = initialNavEvent.url || initialNavEvent.telemetry?.url || caseSchema.target;
      const normUrl = normalizeSafeUrl(initUrl);
      const initOrigin = safeOrigin(normUrl || '') || targetOrigin;
      const initTimestamp = toIsoString(initialNavEvent.timestamp, sessionStartedAt);

      steps.push({
        stepNumber: stepNumber++,
        actionId: cleanSafeId(`init-nav-${initialNavEvent.eventId || '0'}`, `step-init-nav-1`),
        actionType: 'navigate',
        actor: ACTOR_TYPE.AUTONOMOUS_SCRIPT, // System/autonomous initial page observation
        timestamp: initTimestamp,
        settledAt: initTimestamp,
        executionStatus: ACTION_EXECUTION_STATUS.DISPATCHED_AND_RESOLVED,
        observationStatus: OBSERVATION_CAPTURE_STATUS.COMPLETE,
        integrityStatus: EVIDENCE_INTEGRITY_STATUS.INTACT,
        targetElement: {
          kind: 'link',
          tag: 'a',
          label: `Initial page observation at ${initOrigin}`,
          visible: true,
          enabled: true,
          ...(normUrl ? { destinationUrl: normUrl } : {}),
          destinationOrigin: initOrigin
        },
        preState: null,
        postState: normUrl ? {
          snapshotId: `snap-init-${caseId}`,
          timestamp: initTimestamp,
          url: normUrl,
          origin: initOrigin,
          domNodeCount: Number.isInteger(caseSchema?.liveInspection?.pageExtraction?.autonomousObservation?.domNodeCount)
            ? caseSchema.liveInspection.pageExtraction.autonomousObservation.domNodeCount
            : (Number.isInteger(initialNavEvent?.telemetry?.domNodeCount) ? initialNavEvent.telemetry.domNodeCount : null),
          title: 'Initial Page'
        } : null,
        ...(normUrl ? {} : { postStateUnavailableReason: 'Initial page URL was not captured in normalized format.' }),
        structuralDiff: null,
        correlatedRequests: [],
        consequencePredictions: [
          {
            title: 'Initial Document Rendering',
            explanation: `Rendered DOM received from origin ${initOrigin}. Interactive controls and forms were not activated.`,
            knowledge: 'PREDICTED'
          }
        ],
        behavioralAssessment: {
          summary: `Initial page load completed for ${initOrigin}. Session ready for operator interaction.`,
          riskIndicators: []
        },
        evidenceRefs: resolveEvidenceRefs(initialNavEvent.evidenceRefs, caseSchema),
        unavailableReason: null
      });
    }

    // Assemble correlated action steps
    let previousStepUrl = initialNavEvent ? normalizeSafeUrl(initialNavEvent.url || caseSchema.target) : null;

    for (const [correlationId, events] of actionGroups.entries()) {
      events.sort((a, b) => (a.sequence || 0) - (b.sequence || 0));

      const firstEvent = events[0];
      const startEvent = events.find(e => e.type === 'user_action' && ['accepted', 'started'].includes(e.telemetry?.phase)) || firstEvent;
      const endEvent = [...events].reverse().find(e =>
        (e.type === 'user_action' && ['completed', 'failed', 'rejected'].includes(e.telemetry?.phase)) ||
        (e.type === 'screenshot' && Array.isArray(e.evidenceRefs) && e.evidenceRefs.length > 0)
      );

      const actionType = startEvent.telemetry?.actionType ||
        (startEvent.type === 'user_action' && startEvent.observation ? (startEvent.observation.match(/Investigator ([a-z_]+) action/)?.[1] || 'interaction') : null) ||
        (startEvent.type === 'screenshot' ? 'screenshot' : 'interaction');

      const startTimestampMs = startEvent.timestamp || firstEvent.timestamp || sessionStartedAt;
      const startTimestamp = toIsoString(startTimestampMs, sessionStartedAt);

      // Determine Execution Status and Settled Timestamp
      let executionStatus = ACTION_EXECUTION_STATUS.NOT_APPLICABLE;
      let observationStatus = OBSERVATION_CAPTURE_STATUS.PARTIAL;
      let settledAt = null;

      if (endEvent) {
        const phase = endEvent.telemetry?.phase;
        const endTimestampMs = Math.max(endEvent.timestamp || startTimestampMs, startTimestampMs);
        settledAt = toIsoString(endTimestampMs, startTimestampMs);

        if (phase === 'completed' || endEvent.type === 'screenshot') {
          executionStatus = ACTION_EXECUTION_STATUS.DISPATCHED_AND_RESOLVED;
          observationStatus = OBSERVATION_CAPTURE_STATUS.COMPLETE;
        } else if (phase === 'rejected') {
          executionStatus = ACTION_EXECUTION_STATUS.POLICY_REJECTED;
          observationStatus = OBSERVATION_CAPTURE_STATUS.COMPLETE;
        } else if (phase === 'failed') {
          executionStatus = ACTION_EXECUTION_STATUS.DISPATCH_FAILED;
          observationStatus = OBSERVATION_CAPTURE_STATUS.COMPLETE;
        }
      } else {
        // In-flight or interrupted action
        if (sessionStatus === 'ENDED' || sessionStatus === 'CANCELLED') {
          executionStatus = ACTION_EXECUTION_STATUS.DISPATCH_FAILED;
          observationStatus = OBSERVATION_CAPTURE_STATUS.WORKER_TERMINATED;
          settledAt = sessionEndedAt ? toIsoString(sessionEndedAt, startTimestampMs) : startTimestamp;
        } else if (sessionStatus === 'FAILED') {
          executionStatus = ACTION_EXECUTION_STATUS.DISPATCH_FAILED;
          observationStatus = OBSERVATION_CAPTURE_STATUS.WORKER_TERMINATED;
          settledAt = sessionEndedAt ? toIsoString(sessionEndedAt, startTimestampMs) : startTimestamp;
        }
      }

      // Step Actor
      const stepActor = resolveStepActor(startEvent, journeyActor);

      // Target Element
      const navEvent = events.find(e => e.type === 'navigation_observation' || e.type === 'redirect');
      const actionUrl = navEvent?.url || startEvent.url || endEvent?.url;
      const targetElement = buildTargetElement({
        actionType,
        url: actionUrl,
        hoverElement: null
      });

      // Structural Diff
      const domEvent = events.find(e => e.type === 'dom_change');
      let structuralDiff = null;
      if (domEvent?.telemetry?.category === 'dom_change') {
        const mCount = Number(domEvent.telemetry.mutationCount) || 0;
        const categories = Array.isArray(domEvent.telemetry.elementCategories)
          ? domEvent.telemetry.elementCategories.filter(c => typeof c === 'string')
          : [];
        structuralDiff = {
          addedNodesCount: mCount,
          removedNodesCount: 0,
          modifiedAttributes: categories,
          textChanged: false
        };
      }

      // Correlated Requests
      // Epistemological rule: Ordinary clicks/forms cannot establish direct causality.
      // All correlated requests without verified direct browser API bindings remain UNATTRIBUTED.
      const correlatedRequests = [];
      for (const e of events) {
        if (e.type === 'blocked_request' && e.telemetry?.category === 'blocked_request') {
          const reqUrl = normalizeSafeUrl(e.telemetry.url || e.url);
          const reqOrigin = safeOrigin(reqUrl || '') || targetOrigin;
          correlatedRequests.push({
            requestId: cleanSafeId(`req-blocked-${e.eventId}`, `req-${correlatedRequests.length + 1}`),
            method: typeof e.telemetry.method === 'string' ? e.telemetry.method.toUpperCase().slice(0, 16) : 'GET',
            destinationOrigin: reqOrigin,
            ...(reqUrl ? { url: reqUrl } : {}),
            transportStatus: TRANSPORT_STATUS.REQUEST_ABORTED_BY_CLIENT_POLICY,
            attributionTier: CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED,
            remoteEpistemicStatus: REMOTE_APPLICATION_EPISTEMIC_STATUS.UNKNOWN
          });
        } else if (e.type === 'network_observation' && e.telemetry?.category === 'network') {
          const reqUrl = normalizeSafeUrl(e.telemetry.url || e.url);
          const reqOrigin = safeOrigin(reqUrl || '') || targetOrigin;
          let transportStatus = TRANSPORT_STATUS.ENCRYPTED_TUNNEL_BYTES_WRITTEN;

          if (e.telemetry.phase === 'failed') {
            transportStatus = TRANSPORT_STATUS.UPSTREAM_CONNECTION_FAILED;
          } else if (e.telemetry.phase === 'response' || e.telemetry.phase === 'completed' || Number.isInteger(e.telemetry.responseStatus)) {
            transportStatus = TRANSPORT_STATUS.BROWSER_HTTP_RESPONSE_CAPTURED;
          }

          correlatedRequests.push({
            requestId: cleanSafeId(`req-net-${e.eventId}`, `req-${correlatedRequests.length + 1}`),
            method: typeof e.telemetry.method === 'string' ? e.telemetry.method.toUpperCase().slice(0, 16) : 'GET',
            destinationOrigin: reqOrigin,
            ...(reqUrl ? { url: reqUrl } : {}),
            transportStatus,
            attributionTier: CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED,
            remoteEpistemicStatus: REMOTE_APPLICATION_EPISTEMIC_STATUS.UNKNOWN
          });
        }
      }

      // Evidence References
      const stepEvidenceCandidates = [];
      for (const e of events) {
        if (Array.isArray(e.evidenceRefs)) {
          stepEvidenceCandidates.push(...e.evidenceRefs);
        }
      }
      const verifiedEvidenceRefs = resolveEvidenceRefs(stepEvidenceCandidates, caseSchema);

      // Part 3: Pre-State and Post-State Snapshots
      // Accuracy requirement: Never fabricate an estimated DOM node count under a field that implies direct measurement.
      // Total tree count is only populated when genuinely measured; otherwise null (unavailable at high-speed boundary).
      const preDomCount = Number.isInteger(startEvent?.telemetry?.domNodeCount) ? startEvent.telemetry.domNodeCount : null;
      const preUrl = previousStepUrl || normalizeSafeUrl(caseSchema.target);
      const preState = preUrl ? {
        snapshotId: `snap-pre-${correlationId}`,
        timestamp: startTimestamp,
        url: preUrl,
        origin: safeOrigin(preUrl) || targetOrigin,
        domNodeCount: preDomCount,
        title: 'Pre-interaction Page State'
      } : null;

      const postDomCount = Number.isInteger(domEvent?.telemetry?.domNodeCount)
        ? domEvent.telemetry.domNodeCount
        : (Number.isInteger(endEvent?.telemetry?.domNodeCount) ? endEvent.telemetry.domNodeCount : null);
      const postUrl = normalizeSafeUrl(endEvent?.url || navEvent?.url || startEvent.url) || preUrl;
      const postState = postUrl ? {
        snapshotId: `snap-post-${correlationId}`,
        timestamp: settledAt || startTimestamp,
        url: postUrl,
        origin: safeOrigin(postUrl) || targetOrigin,
        domNodeCount: postDomCount,
        title: 'Post-interaction Page State'
      } : null;

      const postStateUnavailableReason = postState ? undefined : 'Post-action DOM snapshot was not captured for this interaction.';
      if (postUrl) previousStepUrl = postUrl;

      // Part 6: Intent and Consequence Predictions
      const consequencePredictions = buildConsequencePredictions({
        actionType,
        targetElement,
        correlatedRequests
      });

      // Behavioral Assessment
      const behavioralAssessment = buildBehavioralAssessment({
        actionType,
        executionStatus,
        correlatedRequests
      });

      steps.push({
        stepNumber: stepNumber++,
        actionId: cleanSafeId(correlationId, `step-${stepNumber}`),
        actionType,
        actor: stepActor,
        timestamp: startTimestamp,
        settledAt,
        executionStatus,
        observationStatus,
        integrityStatus: EVIDENCE_INTEGRITY_STATUS.INTACT,
        targetElement,
        preState,
        postState,
        ...(postStateUnavailableReason ? { postStateUnavailableReason } : {}),
        structuralDiff,
        correlatedRequests,
        consequencePredictions,
        behavioralAssessment,
        evidenceRefs: verifiedEvidenceRefs,
        unavailableReason: null
      });
    }

    // Calculate journey-level statuses
    let journeyObservationStatus = OBSERVATION_CAPTURE_STATUS.COMPLETE;
    if (['STARTING', 'RUNNING'].includes(sessionStatus)) {
      journeyObservationStatus = OBSERVATION_CAPTURE_STATUS.PARTIAL;
    } else if (['CANCELLED', 'ENDED'].includes(sessionStatus)) {
      journeyObservationStatus = OBSERVATION_CAPTURE_STATUS.PARTIAL;
    } else if (sessionStatus === 'FAILED') {
      journeyObservationStatus = OBSERVATION_CAPTURE_STATUS.WORKER_TERMINATED;
    }

    const journeyStartedAtIso = toIsoString(sessionStartedAt);
    let journeyCompletedAtIso = sessionEndedAt ? toIsoString(sessionEndedAt, sessionStartedAt) : null;
    if (journeyCompletedAtIso && new Date(journeyCompletedAtIso).getTime() < new Date(journeyStartedAtIso).getTime()) {
      journeyCompletedAtIso = journeyStartedAtIso;
    }

    const allStepEvidenceRefs = [...new Set(steps.flatMap(s => s.evidenceRefs || []))];

    const journey = {
      version: ACTION_TRACE_JOURNEY_VERSION,
      journeyId,
      caseId,
      actor: journeyActor,
      mode: journeyMode,
      targetOrigin,
      startedAt: journeyStartedAtIso,
      completedAt: journeyCompletedAtIso,
      observationStatus: journeyObservationStatus,
      integrityStatus: EVIDENCE_INTEGRITY_STATUS.INTACT,
      evidenceRefs: allStepEvidenceRefs,
      limitations: [
        'Manual interactive session conducted in an isolated Mode C browser container.',
        'Ordinary user actions and clicks cannot establish direct causation of network requests.',
        'Unattributed network requests remain UNATTRIBUTED to preserve forensic integrity.',
        'Sensitive values, typed credentials, passwords, and tokens are strictly excluded.',
        'Form submissions and unauthorized destination navigation are blocked by policy.'
      ],
      steps
    };

    // Validate the journey against the canonical v2 schema
    const validation = validateActionJourney(journey, { caseSchema });
    if (validation.valid) {
      journeys.push(journey);
    } else {
      if (typeof process !== 'undefined' && process.stderr) {
        process.stderr.write(`[WARN] ActionJourney validation failed: ${validation.errors.join('; ')}\n`);
      }
    }
  }

  return journeys;
}

/**
 * Synchronize actionTraceJourneys in caseSchema in-place.
 */
export function syncActionJourneys(caseSchema) {
  if (!caseSchema || typeof caseSchema !== 'object') return [];
  const journeys = buildActionJourneysFromCase(caseSchema);
  caseSchema.actionTraceJourneys = journeys;
  return journeys;
}

/**
 * Project a deterministic, evidence-backed Causal Behavioural Graph from an ActionJourney.
 * Part 7: Not decorative; strictly reflects validated action and request relationships.
 */
export function projectActionTraceGraph(journey, caseSchema = null) {
  if (!journey || typeof journey !== 'object' || !Array.isArray(journey.steps)) {
    return { nodes: [], edges: [] };
  }

  const nodes = [];
  const edges = [];
  const seenNodeIds = new Set();

  const addNode = (id, type, label, details = {}) => {
    if (!seenNodeIds.has(id)) {
      seenNodeIds.add(id);
      nodes.push({ id, type, label, ...details });
    }
  };

  const addEdge = (source, target, relationship, attributionTier) => {
    edges.push({
      id: `edge-${edges.length + 1}`,
      source,
      target,
      relationship,
      attributionTier
    });
  };

  let previousStepNodeId = null;

  for (const step of journey.steps) {
    const stepNodeId = `step-${step.stepNumber}`;
    addNode(stepNodeId, 'ACTION', `Step ${step.stepNumber}: ${String(step.actionType).toUpperCase()}`, {
      stepNumber: step.stepNumber,
      actionId: step.actionId,
      actor: step.actor,
      executionStatus: step.executionStatus,
      observationStatus: step.observationStatus,
      targetLabel: step.targetElement?.label || null,
      timestamp: step.timestamp
    });

    if (previousStepNodeId) {
      addEdge(previousStepNodeId, stepNodeId, 'FOLLOWED_BY', CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED);
    }
    previousStepNodeId = stepNodeId;

    // Connect structural mutation node where mutations occurred
    if (step.structuralDiff && step.structuralDiff.addedNodesCount > 0) {
      const mutNodeId = `mut-${step.stepNumber}`;
      addNode(mutNodeId, 'MUTATION', `${step.structuralDiff.addedNodesCount} DOM Mutations`, {
        stepNumber: step.stepNumber,
        addedNodesCount: step.structuralDiff.addedNodesCount,
        modifiedAttributes: step.structuralDiff.modifiedAttributes || []
      });
      addEdge(stepNodeId, mutNodeId, 'MUTATED_DOM', CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED);
    }

    // Connect correlated network requests and policy blocks
    if (Array.isArray(step.correlatedRequests)) {
      for (const req of step.correlatedRequests) {
        const reqNodeId = `req-${req.requestId}`;
        const isBlocked = req.transportStatus === TRANSPORT_STATUS.REQUEST_ABORTED_BY_CLIENT_POLICY;
        addNode(reqNodeId, isBlocked ? 'POLICY_BLOCK' : 'REQUEST', `${req.method} ${req.destinationOrigin}`, {
          stepNumber: step.stepNumber,
          method: req.method,
          destinationOrigin: req.destinationOrigin,
          transportStatus: req.transportStatus,
          attributionTier: req.attributionTier,
          remoteEpistemicStatus: req.remoteEpistemicStatus,
          url: req.url || null
        });

        addEdge(
          stepNodeId,
          reqNodeId,
          isBlocked ? 'BLOCKED_BY_POLICY' : 'CORRELATED_REQUEST',
          req.attributionTier || CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED
        );
      }
    }

    // Connect verified evidence references (ledger-bound)
    if (Array.isArray(step.evidenceRefs) && step.evidenceRefs.length > 0) {
      const verifiedRefs = caseSchema ? resolveEvidenceRefs(step.evidenceRefs, caseSchema) : step.evidenceRefs;
      for (const evId of verifiedRefs) {
        const evNodeId = `ev-${evId}`;
        addNode(evNodeId, 'EVIDENCE', `Evidence ${evId}`, {
          stepNumber: step.stepNumber,
          evidenceId: evId
        });
        addEdge(stepNodeId, evNodeId, 'PRODUCED_EVIDENCE', CAUSAL_ATTRIBUTION_TIER.DIRECTLY_OBSERVED);
      }
    }

    // Connect consequence predictions
    if (Array.isArray(step.consequencePredictions)) {
      for (let pi = 0; pi < step.consequencePredictions.length; pi++) {
        const pred = step.consequencePredictions[pi];
        const predNodeId = `pred-${step.stepNumber}-${pi}`;
        addNode(predNodeId, 'PREDICTION', pred.title, {
          stepNumber: step.stepNumber,
          title: pred.title,
          explanation: pred.explanation,
          knowledge: pred.knowledge
        });

        addEdge(
          stepNodeId,
          predNodeId,
          'PREDICTED_CONSEQUENCE_OF',
          CAUSAL_ATTRIBUTION_TIER.PLAUSIBLE_INDIRECT
        );
      }
    }
  }

  return { nodes, edges };
}

/**
 * Compute investigation coverage, gaps, and uncertainty metrics.
 * Part 9: Never turns missing telemetry into positive security conclusions.
 */
export function computeInvestigationCoverage(journey, caseSchema) {
  if (!journey || typeof journey !== 'object' || !Array.isArray(journey.steps)) {
    return {
      actionsObserved: 0,
      completedActions: 0,
      failedOrBlockedActions: 0,
      networkObservations: 0,
      policyBlocks: 0,
      unattributedRequests: 0,
      screenshotArtifacts: 0,
      integrityStatus: EVIDENCE_INTEGRITY_STATUS.UNATTRIBUTED,
      observationStatus: OBSERVATION_CAPTURE_STATUS.NOT_CAPTURED,
      unexploredAreas: [
        'No interactive session executed.',
        'Target functionality has not been exercised.'
      ]
    };
  }

  let completedActions = 0;
  let failedOrBlockedActions = 0;
  let networkObservations = 0;
  let policyBlocks = 0;
  let unattributedRequests = 0;

  for (const step of journey.steps) {
    if (step.executionStatus === ACTION_EXECUTION_STATUS.DISPATCHED_AND_RESOLVED) {
      completedActions++;
    } else {
      failedOrBlockedActions++;
    }

    if (Array.isArray(step.correlatedRequests)) {
      networkObservations += step.correlatedRequests.length;
      for (const req of step.correlatedRequests) {
        if (req.transportStatus === TRANSPORT_STATUS.REQUEST_ABORTED_BY_CLIENT_POLICY) {
          policyBlocks++;
        }
        if (req.attributionTier === CAUSAL_ATTRIBUTION_TIER.UNATTRIBUTED) {
          unattributedRequests++;
        }
      }
    }
  }

  const screenshotsCount = Array.isArray(caseSchema?.evidence)
    ? caseSchema.evidence.filter(e => e?.category === 'screenshot').length
    : 0;

  const unexploredAreas = [
    'Unobserved behavior is NOT proof of harmlessness.',
    'Only exercised UI controls were inspected; unclicked elements and background timers remain unexecuted.',
    'Client-side policy blocks prevented data egress, but remote backend capabilities remain unobserved.',
    'DOM observations reflect tracked mutation events; full unmeasured tree hierarchies remain unindexed.'
  ];

  if (journey.observationStatus === OBSERVATION_CAPTURE_STATUS.PARTIAL) {
    unexploredAreas.push('Interactive session was interrupted or incomplete; further interactions were not captured.');
  }

  return {
    actionsObserved: journey.steps.length,
    completedActions,
    failedOrBlockedActions,
    networkObservations,
    policyBlocks,
    unattributedRequests,
    screenshotArtifacts: screenshotsCount,
    integrityStatus: journey.integrityStatus,
    observationStatus: journey.observationStatus,
    unexploredAreas
  };
}
