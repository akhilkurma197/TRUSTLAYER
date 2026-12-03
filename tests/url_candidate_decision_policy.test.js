import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { applyRulePolicy, boundAbstentionMargin, classifyProbability, summarizeDecisions, summarizeDisagreements } from '../ml/evaluation/candidate_decision_policy.js';

describe('offline candidate decision policies', () => {
  it('applies threshold and abstention margin without changing the probability', () => {
    assert.equal(classifyProbability(0.8, 0.7, 0.05), 'PHISHING');
    assert.equal(classifyProbability(0.6, 0.7, 0.05), 'LEGITIMATE');
    assert.equal(classifyProbability(0.68, 0.7, 0.05), 'UNDER_REVIEW');
    assert.throws(() => classifyProbability(1.2, 0.7, 0.05), /valid finite numbers/);
  });

  it('bounds symmetric abstention so extreme thresholds retain both decision regions', () => {
    const margin = boundAbstentionMargin(0.98, 0.9);
    assert.ok(margin < 0.02);
    assert.equal(classifyProbability(1, 0.98, margin), 'PHISHING');
    assert.equal(classifyProbability(0.95, 0.98, margin), 'LEGITIMATE');
    assert.equal(boundAbstentionMargin(0.5, 0.9), 0.499999999);
    assert.equal(boundAbstentionMargin(1, 0.9), 0);
  });

  it('keeps parallel rules as context and does not interpret SAFE as proof', () => {
    assert.equal(applyRulePolicy('parallel_context', 'PHISHING', 'SAFE'), 'PHISHING');
    assert.equal(applyRulePolicy('parallel_context', 'LEGITIMATE', 'PHISHING'), 'LEGITIMATE');
    assert.equal(applyRulePolicy('positive_rule_override', 'LEGITIMATE', 'PHISHING'), 'PHISHING');
    assert.equal(applyRulePolicy('positive_rule_override', 'PHISHING', 'SAFE'), 'PHISHING');
  });

  it('sends non-corroborated signals and directional disagreement to review where specified', () => {
    assert.equal(applyRulePolicy('conservative_corroboration', 'PHISHING', 'PHISHING'), 'PHISHING');
    assert.equal(applyRulePolicy('conservative_corroboration', 'PHISHING', 'SAFE'), 'UNDER_REVIEW');
    assert.equal(applyRulePolicy('conservative_corroboration', 'LEGITIMATE', 'PHISHING'), 'UNDER_REVIEW');
    assert.equal(applyRulePolicy('conservative_corroboration', 'LEGITIMATE', 'SAFE'), 'LEGITIMATE');
    assert.equal(applyRulePolicy('abstain_on_disagreement', 'PHISHING', 'SAFE'), 'UNDER_REVIEW');
    assert.equal(applyRulePolicy('abstain_on_disagreement', 'LEGITIMATE', 'PHISHING'), 'UNDER_REVIEW');
    assert.equal(applyRulePolicy('abstain_on_disagreement', 'PHISHING', 'UNDER_REVIEW'), 'PHISHING');
  });

  it('counts review coverage and false-negative labels explicitly', () => {
    const result = summarizeDecisions([
      { label: 1, status: 'PHISHING' }, { label: 0, status: 'PHISHING' },
      { label: 0, status: 'LEGITIMATE' }, { label: 1, status: 'UNDER_REVIEW' }
    ]);
    assert.equal(result.samples, 4);
    assert.equal(result.precision, 0.5);
    assert.equal(result.recall, 0.5);
    assert.equal(result.falsePositiveRate, 0.5);
    assert.equal(result.falseNegativeRate, 0.5);
    assert.equal(result.coverage, 0.75);
    assert.equal(result.abstentionRate, 0.25);
    assert.deepEqual(result.confusionMatrix, { tp: 1, fp: 1, tn: 1, fn: 0, reviewPhishing: 1, reviewLegitimate: 0 });
  });

  it('reports model/rule agreement, conflict, and under-review cases separately', () => {
    const result = summarizeDisagreements([
      { modelStatus: 'PHISHING', ruleStatus: 'PHISHING' },
      { modelStatus: 'LEGITIMATE', ruleStatus: 'SAFE' },
      { modelStatus: 'PHISHING', ruleStatus: 'SAFE' },
      { modelStatus: 'UNDER_REVIEW', ruleStatus: 'UNDER_REVIEW' }
    ]);
    assert.deepEqual(result.counts, { agreement: 2, disagreement: 1, modelUnderReview: 1, rulesUnderReview: 1, bothUnderReview: 1 });
    assert.equal(result.crossTab.PHISHING.SAFE, 1);
  });
});
