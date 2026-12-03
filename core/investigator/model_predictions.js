/**
 * Trust Layer — Typed predictions for model-proposed hypotheses.
 *
 * A model may only suggest WHICH of these fixed predictions to test, and on which observed
 * target. The statement shown to people is written here, the verdict is computed here from
 * the structured result of an experiment on exactly that target, and the model's own prose
 * is kept apart as an unverified explanation. Anything else cannot support a hypothesis.
 */

/** true = the observation matches; false = it contradicts; null = the observation cannot decide. */
function markerSentTo(relation, observation) {
  if (!['NO_TRANSMISSION_OBSERVED', 'OBSERVED_AT_FIRST_PARTY_DESTINATION', 'OBSERVED_AT_EXTERNAL_DESTINATION'].includes(observation.verdict)) return null;
  return (observation.destinations || []).some(d => d.relation === relation && (d.events || []).some(e => e.matchType === 'FULL' || e.matchType === 'ENCODED'));
}

function destinationIs(relation, observation) {
  if (!['FIRST_PARTY', 'THIRD_PARTY'].includes(observation.destinationRelation)) return null;
  return observation.destinationRelation === relation;
}

export const PREDICTIONS = Object.freeze({
  TRACE_DESTINATION_THIRD_PARTY: Object.freeze({ experimentType: 'TRACE_CONTROL', needs: 'targetRef',
    statement: label => `Activating ${label} leads, or is configured to lead, to another site.`, check: o => destinationIs('THIRD_PARTY', o) }),
  TRACE_DESTINATION_FIRST_PARTY: Object.freeze({ experimentType: 'TRACE_CONTROL', needs: 'targetRef',
    statement: label => `Activating ${label} leads, or is configured to lead, to this site.`, check: o => destinationIs('FIRST_PARTY', o) }),
  MARKER_SENT_THIRD_PARTY: Object.freeze({ experimentType: 'CANARY_FIELD', needs: 'targetRef',
    statement: label => `A synthetic value typed into ${label} is sent to another site before submission.`, check: o => markerSentTo('THIRD_PARTY', o) }),
  MARKER_SENT_FIRST_PARTY: Object.freeze({ experimentType: 'CANARY_FIELD', needs: 'targetRef',
    statement: label => `A synthetic value typed into ${label} is sent to this site before submission.`, check: o => markerSentTo('FIRST_PARTY', o) }),
  VARIANT_REQUEST_OR_DESTINATION_DIFFERS: Object.freeze({ experimentType: 'VARIANT_COMPARE', needs: 'profile',
    statement: label => `A visit as ${label} shows a different information request or destination from a desktop visit.`,
    check: o => (o.comparable ? o.classification === 'CONDITIONAL_INFORMATION_REQUEST_OR_DESTINATION' : null) })
});

export const PREDICTION_NAMES = Object.freeze(Object.keys(PREDICTIONS));

/** Own-property lookup only: names such as "constructor" or "__proto__" are not predictions. */
export const predictionSpec = name => (typeof name === 'string' && Object.hasOwn(PREDICTIONS, name) ? PREDICTIONS[name] : null);

/**
 * Does this observation come from an experiment on exactly the hypothesis' subject?
 * @returns {{ applies: boolean, value: true|false|null }}
 */
export function checkPrediction(subject, observation) {
  const none = { applies: false, value: null };
  const spec = predictionSpec(subject?.prediction);
  if (!spec || !observation || observation.experimentType !== spec.experimentType) return none;
  if (spec.needs === 'targetRef') {
    if (!subject.targetRef || observation.targetRef !== subject.targetRef) return none;
    // The same DOM path in another page state is a different element.
    if (!subject.stateId || observation.stateId !== subject.stateId) return none;
  } else if (!subject.profile || observation.profile !== subject.profile || (observation.visits || 1) !== 1) return none;
  return { applies: true, value: spec.check(observation) };
}
