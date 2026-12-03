import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { numericSummary, runPhiusiilFalseNegativeDiagnostics } from '../ml/evaluation/diagnose_phiusiil_false_negatives.js';

describe('PhiUSIIL false-negative diagnostics', () => {
  it('summarizes feature distributions and missing values without retaining source URLs', () => {
    const rows = [
      { features: { value: 0 } },
      { features: { value: 2 } },
      { features: { value: null } }
    ];
    const summary = numericSummary(rows, 'value');
    assert.equal(summary.count, 3);
    assert.equal(summary.missing, 1);
    assert.equal(summary.mean, 1);
    assert.equal(summary.min, 0);
    assert.equal(summary.max, 2);
  });

  it('reproduces the frozen holdout, feature alignment, false negatives, rules, and redacted diagnostics', async () => {
    const result = await runPhiusiilFalseNegativeDiagnostics();
    assert.equal(result.benchmark.sourceRows, 235795);
    assert.equal(result.benchmark.deduplicatedRows, 235370);
    assert.equal(result.reproduced.samples, 35179);
    // Re-frozen 2026-11-26. The original freeze (TP 5537 / FP 30 / TN 20192 / FN 9420)
    // used the pre-Milestone-6 extractor. The only changed input is num_subdomains, which
    // now excludes Public Suffix List labels (e.g. web.app). Model, thresholds, labels,
    // split and dataset are unchanged; 44 holdout predictions flipped to phishing, 0 flipped
    // away. See docs/phiusiil-url-benchmark-results.md "Addendum: feature-definition drift".
    assert.equal(result.reproduced.confusionMatrix.fn, 9377);
    assert.equal(result.reproduced.confusionMatrix.tp, 5580);
    assert.equal(result.reproduced.confusionMatrix.fp, 31);
    assert.equal(result.reproduced.confusionMatrix.tn, 20191);
    assert.equal(result.distributionConsistency.runtimeSchemaEqualsArtifactSchema, true);
    assert.equal(result.distributionConsistency.modelLengthsMatchRuntimeSchema, true);
    assert.equal(typeof result.distributionConsistency.modelTrainingMeansMatchRecomputedTrainerSplit, 'boolean');
    assert.equal(result.distributionConsistency.modelTrainingMeanMismatches.length > 0, true);
    assert.equal(result.distributionConsistency.trainingRows, 39);
    assert.equal(result.featureDistributions.length, 28);
    assert.equal(result.thresholds.find(row => row.threshold === 0.5).confusionMatrix.fn, 9377);
    assert.equal(result.falseNegativePatterns.some(row => row.dimension === 'URL length'), true);
    assert.equal(result.representativeFalseNegatives.length, 12);
    const serialized = JSON.stringify(result);
    assert.equal(serialized.includes('originalUrl'), false);
    assert.equal(serialized.includes('query values'), false);
    assert.equal(serialized.includes('https://'), false);
  });
});
