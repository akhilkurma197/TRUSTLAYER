import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { confusionMetrics, DOMAIN_SPLIT_SEED, evaluatePhiusiilBenchmark, splitByRegistrableDomain } from '../ml/evaluation/evaluate_phiusiil_benchmark.js';

describe('PhiUSIIL unseen-domain benchmark', () => {
  it('assigns deterministic, disjoint registrable-domain groups independent of row order', () => {
    const records = [
      { domain: 'alpha.example', label: 0 },
      { domain: 'beta.example', label: 1 },
      { domain: 'alpha.example', label: 1 },
      { domain: 'gamma.example', label: 0 },
      { domain: 'delta.example', label: 1 },
      { domain: 'epsilon.example', label: 0 }
    ];
    const first = splitByRegistrableDomain(records, DOMAIN_SPLIT_SEED);
    const reordered = splitByRegistrableDomain([...records].reverse(), DOMAIN_SPLIT_SEED);
    assert.deepEqual([...first.splitByDomain].sort(), [...reordered.splitByDomain].sort());
    assert.equal(first.groupCount, 5);
  });

  it('computes binary metrics without changing the threshold decision semantics', () => {
    const result = confusionMetrics([
      { label: 1, probability: 0.9 },
      { label: 0, probability: 0.8 },
      { label: 1, probability: 0.4 },
      { label: 0, probability: 0.1 }
    ]);
    assert.deepEqual(result.confusionMatrix, { tp: 1, fp: 1, tn: 1, fn: 1 });
    assert.equal(result.accuracy, 0.5);
    assert.equal(result.macroF1, 0.5);
  });

  it('evaluates the pinned benchmark, validates zero split leakage, and redacts all raw URL fields from results', async () => {
    const result = await evaluatePhiusiilBenchmark();
    assert.equal(result.dataSnapshot.rows, 235370);
    assert.equal(result.split.domainOverlap, 0);
    assert.equal(result.split.nearDuplicateGroupOverlap, 0);
    assert.ok(result.split.counts.test.records > 1000);
    assert.equal(result.testMetrics.threshold0_5.samples, result.split.counts.test.records);
    assert.equal(result.testMetrics.calibration.domainClusterConfidenceIntervals.iterations, 1000);
    assert.equal(result.quality.exactUrlLabelConflictGroups, 0);
    assert.equal(result.quality.exactDuplicateRowsCollapsed, 425);
    const serialized = JSON.stringify(result);
    assert.equal(serialized.includes('originalUrl'), false);
    assert.equal(serialized.includes('user:pass@'), false);
    assert.equal(serialized.includes('?token='), false);
  });

  it('pins the source manifest and retained benchmark snapshot', () => {
    const manifest = JSON.parse(fs.readFileSync(new URL('../data/benchmarks/phiusiil_uci_967_manifest.json', import.meta.url), 'utf8'));
    assert.equal(manifest.source.datasetId, 967);
    assert.equal(manifest.source.license, 'CC BY 4.0');
    assert.equal(manifest.quality.sourceRows, 235795);
    assert.equal(manifest.transformation.collectionTimestamp.includes('Unavailable'), true);
  });
});
