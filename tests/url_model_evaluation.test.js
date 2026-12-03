import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { evaluateDataset, splitByTrainerDomainOrder, summarizeBinaryRows } from '../ml/evaluation/evaluate_url_model.js';

describe('URL model evaluation helpers', () => {
  it('mirrors the trainer domain grouping and guarantees disjoint groups', () => {
    const rows = [
      { domain: 'a.example' }, { domain: 'a.example' }, { domain: 'b.example' },
      { domain: 'c.example' }, { domain: 'd.example' }
    ];
    const split = splitByTrainerDomainOrder(rows);
    assert.deepEqual(split.test.map(row => row.domain), ['a.example', 'a.example', 'd.example']);
    assert.equal([...split.trainDomains].some(domain => split.testDomains.has(domain)), false);
  });

  it('calculates binary, macro, ranking and uncertainty metrics with tied scores', () => {
    const result = summarizeBinaryRows([
      { label: 1, probability: 0.9 },
      { label: 0, probability: 0.5 },
      { label: 1, probability: 0.5 },
      { label: 0, probability: 0.1 }
    ]);
    assert.deepEqual(result.confusionMatrix, { tp: 2, fp: 1, tn: 1, fn: 0 });
    assert.equal(result.macroF1, 0.7333333333333334);
    assert.equal(result.rocAuc, 0.875);
    assert.equal(result.accuracy, 0.75);
    assert.deepEqual(result.accuracyWilson95, [0.3006, 0.9544]);
    assert.ok(result.prAuc > 0 && result.prAuc <= 1);
  });

  it('reports undefined class-dependent measures when a class is absent', () => {
    const result = summarizeBinaryRows([{ label: 0, probability: 0.2 }]);
    assert.equal(result.rocAuc, null);
    assert.equal(result.prAuc, null);
    assert.equal(result.falseNegativeRate, null);
    assert.equal(result.falsePositiveRate, 0);
  });

  it('rejects malformed evaluation rows', () => {
    assert.throws(() => summarizeBinaryRows([{ label: 2, probability: 0.2 }]), /binary labels/);
    assert.throws(() => splitByTrainerDomainOrder([{ domain: '' }]), /domain field/);
  });

  it('reproduces the checked-in corpus holdout without writing artifacts', () => {
    const dataset = JSON.parse(fs.readFileSync(new URL('../data/processed/labeled_urls.json', import.meta.url), 'utf8'));
    const metadata = JSON.parse(fs.readFileSync(new URL('../data/metadata/dataset_info.json', import.meta.url), 'utf8'));
    const result = evaluateDataset(dataset, metadata);
    assert.equal(result.dataset.rows, 60);
    assert.equal(result.dataset.metadataRecordCount, 120);
    assert.equal(result.split.testRows, 21);
    assert.equal(result.split.domainOverlap, 0);
    assert.deepEqual(result.metrics.confusionMatrix, { tp: 10, fp: 0, tn: 11, fn: 0 });
    assert.equal(result.metrics.rocAuc, 1);
    assert.equal(result.diagnostics.errors.length, 0);
    assert.equal(result.diagnostics.ruleModelDisagreementCount, 3);
  });
});
