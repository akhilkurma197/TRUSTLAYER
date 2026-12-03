#!/usr/bin/env node
/**
 * Reproducible V1 (production) vs V2 (candidate) URL model comparison.
 *
 * Evaluation sets, none of which either model saw during training or threshold selection:
 *  1. V2 final test partition (domain-disjoint, near-duplicate-disjoint; reconstructed and
 *     checked against the frozen V2 provenance).
 *  2. The earlier 35,179-row PhiUSIIL holdout (excluded from V2's partitions entirely).
 *  3. Confound-free slices of both: homepage-only URLs (no path, no query) in BOTH classes.
 *     PhiUSIIL legitimate URLs are all bare homepages, so path presence alone separates the
 *     classes; the homepage-only slice removes that artifact.
 *  4. A hand-selected legitimate deep-link probe (false-positive probe only).
 *
 * Read-only with respect to models and benchmark data. Writes one JSON report.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { URLClassifier } from '../../core/ml/url_classifier.js';
import { URLParser } from '../../core/ml/url_parser.js';
import { URLDecisionEngine } from '../../core/url/url_decision_engine.js';
import { loadCandidateModel } from '../candidate/url_model_candidate.js';
import { binaryMetrics, precisionRecallArea, rankAuc, selectThreshold, splitDomainGroups } from '../candidate/candidate_training_pipeline.js';
import { readJsonlGzip, splitByRegistrableDomain, DOMAIN_SPLIT_SEED } from './evaluate_phiusiil_benchmark.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const BENCHMARK_PATH = path.join(ROOT, 'data/benchmarks/phiusiil_uci_967_2024.jsonl.gz');
const LEGACY_PATH = path.join(ROOT, 'data/processed/labeled_urls.json');
const PROBE_PATH = path.join(ROOT, 'data/benchmarks/legit_deep_link_probe_v1.json');
const CANDIDATE_DIR = path.join(ROOT, 'models/url_model_candidate_v2');
const V1_ABSTAIN = [0.38, 0.62];

export function brierScore(rows) {
  return rows.length ? rows.reduce((sum, row) => sum + (row.score - row.label) ** 2, 0) / rows.length : null;
}

/** Expected calibration error with equal-width bins, plus the per-bin table. */
export function calibration(rows, bins = 10) {
  const table = Array.from({ length: bins }, (_, i) => ({ lower: i / bins, upper: (i + 1) / bins, count: 0, meanScore: 0, positiveRate: 0 }));
  for (const row of rows) {
    const bin = table[Math.min(bins - 1, Math.floor(row.score * bins))];
    bin.count++; bin.meanScore += row.score; bin.positiveRate += row.label;
  }
  let ece = 0;
  for (const bin of table) {
    if (!bin.count) continue;
    bin.meanScore /= bin.count; bin.positiveRate /= bin.count;
    ece += (bin.count / rows.length) * Math.abs(bin.meanScore - bin.positiveRate);
  }
  return { expectedCalibrationError: rows.length ? ece : null, bins: table.filter(bin => bin.count) };
}

/** Metrics when scores inside [low, high] abstain (sent to review). */
export function abstentionMetrics(rows, low, high, threshold) {
  const covered = rows.filter(row => row.score < low || row.score > high);
  const m = binaryMetrics(covered, threshold);
  const positives = rows.filter(row => row.label === 1).length;
  return { coverage: rows.length ? covered.length / rows.length : 0, abstained: rows.length - covered.length,
    coveredPrecision: m.precision, coveredRecall: m.recall, coveredFalsePositiveRate: m.falsePositiveRate,
    // All-row recall: phishing correctly flagged over all phishing, review counts as a miss.
    allRowRecall: positives ? m.confusionMatrix.tp / positives : 0 };
}

function summarize(rows, threshold, abstain) {
  return { ...binaryMetrics(rows, threshold), threshold, rocAuc: rankAuc(rows), prAuc: precisionRecallArea(rows),
    brier: brierScore(rows), calibration: calibration(rows), abstention: abstain ? abstentionMetrics(rows, abstain[0], abstain[1], threshold) : null };
}

const isHomepage = url => { try { const u = new URL(url); return (u.pathname === '/' || u.pathname === '') && !u.search; } catch { return false; } };

/** Production decision engine (rules + V1 + identity) mapped to a three-way outcome. */
function decisionOutcome(url) {
  const decision = URLDecisionEngine.evaluateUrl({ targetUrl: url }).decision;
  return decision === 'HIGH_RISK' ? 'PHISHING' : decision === 'LOW_CONCERN' ? 'LEGITIMATE' : 'REVIEW';
}

function decisionSummary(rows) {
  const counts = { tp: 0, fp: 0, tn: 0, fn: 0, reviewPhishing: 0, reviewLegitimate: 0 };
  for (const row of rows) {
    if (row.decision === 'PHISHING') row.label ? counts.tp++ : counts.fp++;
    else if (row.decision === 'LEGITIMATE') row.label ? counts.fn++ : counts.tn++;
    else row.label ? counts.reviewPhishing++ : counts.reviewLegitimate++;
  }
  const positives = counts.tp + counts.fn + counts.reviewPhishing;
  const negatives = counts.tn + counts.fp + counts.reviewLegitimate;
  return { counts, directPrecision: counts.tp + counts.fp ? counts.tp / (counts.tp + counts.fp) : 0,
    directRecall: positives ? counts.tp / positives : 0, directFalsePositiveRate: negatives ? counts.fp / negatives : 0,
    coverage: rows.length ? (rows.length - counts.reviewPhishing - counts.reviewLegitimate) / rows.length : 0 };
}

export async function compareUrlModels({ includeDecisionEngine = true, onProgress = () => {} } = {}) {
  const candidate = loadCandidateModel(CANDIDATE_DIR);
  const candidateModel = JSON.parse(fs.readFileSync(path.join(CANDIDATE_DIR, 'candidate_model.json'), 'utf8'));
  const v2Threshold = candidateModel.decisionPolicy.threshold;
  const v2Margin = candidateModel.decisionPolicy.abstentionMargin;

  const all = await readJsonlGzip(BENCHMARK_PATH);
  const legacyDomains = new Set(JSON.parse(fs.readFileSync(LEGACY_PATH, 'utf8')).map(row => row.domain));
  const valid = all.filter(row => URLParser.parse(row.originalUrl).isValid && !row.exactLabelConflict && !legacyDomains.has(row.domain));
  const prior = splitByRegistrableDomain(valid, DOMAIN_SPLIT_SEED);
  const priorTest = valid.filter(row => prior.splitByDomain.get(row.domain) === 'test');
  const priorTestDomains = new Set(priorTest.map(row => row.domain));
  const fresh = valid.filter(row => !priorTestDomains.has(row.domain));
  const { assignment } = splitDomainGroups(fresh);
  const v2Test = fresh.filter(row => assignment.get(row.domain) === 'test');
  const v2Validation = fresh.filter(row => assignment.get(row.domain) === 'validation');

  const score = (rows, label) => rows.map((row, index) => {
    if (index && index % 10000 === 0) onProgress(`${label}: ${index}/${rows.length}`);
    return { label: row.label, url: row.originalUrl, homepage: isHomepage(row.originalUrl),
      v1: URLClassifier.predict(row.originalUrl).probabilityPhishing, v2: candidate.predict(row.originalUrl).probabilityPhishing };
  });
  const sets = { v2FinalTest: score(v2Test, 'v2 final test'), earlierHoldout: score(priorTest, 'earlier holdout') };
  const validation = score(v2Validation, 'v2 validation');

  // Threshold for V2 that matches V1's operating FPR, chosen on VALIDATION only.
  const v1ValidationFpr = binaryMetrics(validation.map(r => ({ label: r.label, score: r.v1 })), 0.5).falsePositiveRate;
  const v2MatchedThreshold = selectThreshold(validation.map(r => ({ label: r.label, score: r.v2 })), Math.max(v1ValidationFpr, 0.001)).threshold;

  const evaluateSet = rows => {
    const as = key => rows.filter(r => Number.isFinite(r[key])).map(r => ({ label: r.label, score: r[key] }));
    return {
      records: rows.length, phishing: rows.filter(r => r.label === 1).length,
      v1: summarize(as('v1'), 0.5, V1_ABSTAIN),
      v2AtFrozenThreshold: summarize(as('v2'), v2Threshold, [v2Threshold - v2Margin, v2Threshold + v2Margin]),
      v2AtV1MatchedFpr: summarize(as('v2'), v2MatchedThreshold, null)
    };
  };
  const report = {
    generatedAt: new Date().toISOString(),
    models: { v1: 'URL-TABULAR-V1 (production; logistic regression trained on 39 URLs)', v2: candidate.metadata.artifactVersion },
    thresholds: { v1: 0.5, v1AbstentionBand: V1_ABSTAIN, v2Frozen: v2Threshold, v2AbstentionMargin: v2Margin,
      v2MatchedToV1ValidationFpr: v2MatchedThreshold, v1ValidationFpr },
    datasetBias: {
      legitimateRows: all.filter(r => r.label === 0).length,
      legitimateRowsWithPathOrQuery: all.filter(r => r.label === 0 && !isHomepage(r.originalUrl)).length,
      phishingRows: all.filter(r => r.label === 1).length,
      phishingRowsWithPathOrQuery: all.filter(r => r.label === 1 && !isHomepage(r.originalUrl)).length
    },
    sets: {}
  };
  for (const [name, rows] of Object.entries(sets)) {
    report.sets[name] = evaluateSet(rows);
    report.sets[`${name}_homepageOnly`] = evaluateSet(rows.filter(r => r.homepage));
  }

  const probe = JSON.parse(fs.readFileSync(PROBE_PATH, 'utf8'));
  const probeRows = probe.urls.map(url => ({ url, v1: URLClassifier.predict(url).probabilityPhishing, v2: candidate.predict(url).probabilityPhishing,
    decision: includeDecisionEngine ? decisionOutcome(url) : null }));
  report.deepLinkProbe = {
    name: probe.name, records: probeRows.length, note: probe.labelling,
    v1FalsePositivesAt050: probeRows.filter(r => r.v1 >= 0.5).length,
    v2FalsePositivesAtFrozen: probeRows.filter(r => r.v2 >= v2Threshold).length,
    v2FalsePositivesAtMatched: probeRows.filter(r => r.v2 >= v2MatchedThreshold).length,
    productionDecisionHighRisk: includeDecisionEngine ? probeRows.filter(r => r.decision === 'PHISHING').length : null,
    productionDecisionReview: includeDecisionEngine ? probeRows.filter(r => r.decision === 'REVIEW').length : null,
    // Registrable domain only: these are public pages, but keep the report compact.
    flagged: probeRows.filter(r => r.v1 >= 0.5 || r.v2 >= v2Threshold || r.decision === 'PHISHING')
      .map(r => ({ host: new URL(r.url).hostname, v1: Number(r.v1?.toFixed(4)), v2: Number(r.v2?.toFixed(4)), decision: r.decision }))
  };

  if (includeDecisionEngine) {
    onProgress('production decision engine on earlier holdout');
    const rows = sets.earlierHoldout.map(r => ({ label: r.label, decision: decisionOutcome(r.url) }));
    report.productionDecisionEngine = { set: 'earlierHoldout', ...decisionSummary(rows) };
  }
  return report;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const out = path.join(ROOT, 'reports/url_model_comparison_v1_v2.json');
  compareUrlModels({ onProgress: message => process.stderr.write(`${message}\n`) }).then(report => {
    fs.writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
    process.stdout.write(`Wrote ${path.relative(ROOT, out)}\n`);
  }).catch(error => { process.stderr.write(`${error.stack || error}\n`); process.exitCode = 1; });
}
