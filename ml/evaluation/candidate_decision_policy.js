export const DECISION_STATUSES = Object.freeze({ PHISHING: 'PHISHING', LEGITIMATE: 'LEGITIMATE', UNDER_REVIEW: 'UNDER_REVIEW' });

export function classifyProbability(probability, threshold, abstentionMargin = 0) {
  if (![probability, threshold, abstentionMargin].every(Number.isFinite) || probability < 0 || probability > 1 || threshold < 0 || threshold > 1 || abstentionMargin < 0) {
    throw new TypeError('Probability, threshold and abstention margin must be valid finite numbers.');
  }
  if (Math.abs(probability - threshold) < abstentionMargin) return DECISION_STATUSES.UNDER_REVIEW;
  return probability >= threshold ? DECISION_STATUSES.PHISHING : DECISION_STATUSES.LEGITIMATE;
}

export function boundAbstentionMargin(threshold, proposedMargin) {
  if (![threshold, proposedMargin].every(Number.isFinite) || threshold < 0 || threshold > 1 || proposedMargin < 0) throw new TypeError('Threshold must be between 0 and 1 and margin must be non-negative.');
  if (threshold === 0 || threshold === 1) return 0;
  const largestUsableMargin = Math.max(0, Math.min(threshold, 1 - threshold) - 1e-9);
  return Math.min(proposedMargin, largestUsableMargin);
}

export function applyRulePolicy(policy, modelStatus, ruleStatus) {
  const valid = Object.values(DECISION_STATUSES);
  if (!valid.includes(modelStatus) || !['PHISHING', 'SAFE', 'UNDER_REVIEW'].includes(ruleStatus)) throw new TypeError('Unknown model or rule status.');
  if (policy === 'parallel_context') return modelStatus;
  if (policy === 'positive_rule_override') return ruleStatus === 'PHISHING' ? DECISION_STATUSES.PHISHING : modelStatus;
  if (policy === 'conservative_corroboration') {
    if (modelStatus === DECISION_STATUSES.PHISHING && ruleStatus === 'PHISHING') return DECISION_STATUSES.PHISHING;
    if (modelStatus === DECISION_STATUSES.LEGITIMATE && ruleStatus === 'SAFE') return DECISION_STATUSES.LEGITIMATE;
    return DECISION_STATUSES.UNDER_REVIEW;
  }
  if (policy === 'abstain_on_disagreement') {
    const conflict = (modelStatus === DECISION_STATUSES.PHISHING && ruleStatus === 'SAFE')
      || (modelStatus === DECISION_STATUSES.LEGITIMATE && ruleStatus === 'PHISHING');
    return conflict ? DECISION_STATUSES.UNDER_REVIEW : modelStatus;
  }
  throw new TypeError(`Unknown rule policy: ${policy}`);
}

export function summarizeDecisions(rows, statusKey = 'status') {
  let tp = 0, fp = 0, tn = 0, fn = 0, reviewPhishing = 0, reviewLegitimate = 0;
  let phishingCount = 0, legitimateCount = 0, reviewCount = 0;
  for (const row of rows) {
    const status = row[statusKey];
    if (![0, 1].includes(row.label) || !Object.values(DECISION_STATUSES).includes(status)) throw new TypeError('Each decision row requires a binary label and valid status.');
    if (status === DECISION_STATUSES.PHISHING) {
      phishingCount++;
      if (row.label === 1) tp++; else fp++;
    } else if (status === DECISION_STATUSES.LEGITIMATE) {
      legitimateCount++;
      if (row.label === 0) tn++; else fn++;
    } else {
      reviewCount++;
      if (row.label === 1) reviewPhishing++; else reviewLegitimate++;
    }
  }
  const ratio = (a, b) => b ? a / b : 0;
  const positives = tp + fn + reviewPhishing;
  const negatives = fp + tn + reviewLegitimate;
  const precision = ratio(tp, tp + fp);
  const recall = ratio(tp, positives);
  const legitimatePrecision = ratio(tn, tn + fn);
  const legitimateRecall = ratio(tn, negatives);
  const f1 = ratio(2 * precision * recall, precision + recall);
  const legitimateF1 = ratio(2 * legitimatePrecision * legitimateRecall, legitimatePrecision + legitimateRecall);
  return {
    samples: rows.length,
    precision,
    recall,
    f1,
    macroF1: (f1 + legitimateF1) / 2,
    falsePositiveRate: ratio(fp, negatives),
    falseNegativeRate: ratio(fn + reviewPhishing, positives),
    coverage: ratio(rows.length - reviewCount, rows.length),
    abstentionRate: ratio(reviewCount, rows.length),
    classCounts: { phishing: phishingCount, legitimate: legitimateCount, underReview: reviewCount },
    confusionMatrix: { tp, fp, tn, fn, reviewPhishing, reviewLegitimate }
  };
}

export function summarizeDisagreements(rows) {
  const counts = { agreement: 0, disagreement: 0, modelUnderReview: 0, rulesUnderReview: 0, bothUnderReview: 0 };
  const matrix = {};
  for (const row of rows) {
    const model = row.modelStatus;
    const rule = row.ruleStatus;
    matrix[model] ||= {};
    matrix[model][rule] = (matrix[model][rule] || 0) + 1;
    if (model === DECISION_STATUSES.UNDER_REVIEW) counts.modelUnderReview++;
    if (rule === 'UNDER_REVIEW') counts.rulesUnderReview++;
    if (model === DECISION_STATUSES.UNDER_REVIEW && rule === 'UNDER_REVIEW') counts.bothUnderReview++;
    if ((model === DECISION_STATUSES.PHISHING && rule === 'PHISHING') || (model === DECISION_STATUSES.LEGITIMATE && rule === 'SAFE')) counts.agreement++;
    if ((model === DECISION_STATUSES.PHISHING && rule === 'SAFE') || (model === DECISION_STATUSES.LEGITIMATE && rule === 'PHISHING')) counts.disagreement++;
  }
  return { counts, crossTab: matrix };
}
