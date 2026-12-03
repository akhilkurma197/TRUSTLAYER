import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { URLClassifier } from '../../core/ml/url_classifier.js';
import { URLFeatureExtractor } from '../../core/ml/url_features.js';
import { URLParser } from '../../core/ml/url_parser.js';
import { URLRuleEngine } from '../../core/rules/url_rule_engine.js';
import { loadCandidateModel } from '../candidate/url_model_candidate.js';
import { assertSplitIntegrity, binaryMetrics, hashFile, selectAbstentionMargin, selectThreshold, sha256, splitDomainGroups } from '../candidate/candidate_training_pipeline.js';
import { applyRulePolicy, boundAbstentionMargin, classifyProbability, summarizeDecisions, summarizeDisagreements } from './candidate_decision_policy.js';
import { readJsonlGzip, splitByRegistrableDomain, DOMAIN_SPLIT_SEED } from './evaluate_phiusiil_benchmark.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const BENCHMARK_PATH = path.join(ROOT, 'data/benchmarks/phiusiil_uci_967_2024.jsonl.gz');
const MANIFEST_PATH = path.join(ROOT, 'data/benchmarks/phiusiil_uci_967_manifest.json');
const PSL_PATH = path.join(ROOT, 'data/benchmarks/public_suffix_list.dat');
const LEGACY_PATH = path.join(ROOT, 'data/processed/labeled_urls.json');
const CANDIDATE_DIR = path.join(ROOT, 'models/url_model_candidate_v2');
const DEFAULT_OUTPUT = path.join(ROOT, 'reports/candidate_url_decision_policies_v5.json');

const PROFILE_DEFS = [
  { name: 'conservative', validationMaximumFpr: 0.001, validationCoveredErrorTarget: 0.03 },
  { name: 'balanced', validationMaximumFpr: 0.01, validationCoveredErrorTarget: 0.05 },
  { name: 'high_sensitivity', validationMaximumFpr: 0.02, validationCoveredErrorTarget: 0.08 }
];
const THRESHOLD_FPR_GRID = [0.001, 0.0025, 0.005, 0.01, 0.02];

function partitionSummary(rows) {
  return { records: rows.length, domains: new Set(rows.map(row => row.domain)).size, labelCounts: { legitimate: rows.filter(row => row.label === 0).length, phishing: rows.filter(row => row.label === 1).length } };
}

function scoreReproduction(rows, key) {
  const scores = rows.map(row => row[key]);
  const fingerprint = rows.map(row => `${row.sourceRecordIds?.[0] || ''}\t${Number(row[key]).toPrecision(17)}`).join('\n');
  return { records: scores.length, minimum: Math.min(...scores), maximum: Math.max(...scores), mean: scores.reduce((sum, value) => sum + value, 0) / scores.length, orderedSourceScoreSha256: sha256(fingerprint) };
}

function predictionFingerprint(rows, selector) {
  return sha256(rows.map(row => `${row.sourceRecordIds?.[0] || ''}\t${selector(row)}`).join('\n'));
}

function getStatus(probability, threshold, margin) {
  return classifyProbability(probability, threshold, margin);
}

function resultsForThreshold(rows, threshold, margin) {
  return rows.map(row => ({ ...row, status: getStatus(row.candidateProbability ?? row.score, threshold, margin) }));
}

function profileResult(profile, validationRows, testRows) {
  const selected = selectThreshold(validationRows, profile.validationMaximumFpr);
  const threshold = Math.min(1, selected.threshold);
  const requestedMargin = selectAbstentionMargin(validationRows, threshold, profile.validationCoveredErrorTarget);
  const margin = boundAbstentionMargin(threshold, requestedMargin.margin);
  const validationDecisions = resultsForThreshold(validationRows, threshold, margin);
  const validationMetrics = summarizeDecisions(validationDecisions);
  const validationCoveredErrorRate = validationMetrics.coverage ? (validationMetrics.confusionMatrix.fp + validationMetrics.confusionMatrix.fn) / (validationRows.length * validationMetrics.coverage) : null;
  const decisions = resultsForThreshold(testRows, threshold, margin);
  return {
    name: profile.name,
    selection: { validationMaximumFpr: profile.validationMaximumFpr, validationCoveredErrorTarget: profile.validationCoveredErrorTarget, validationThreshold: threshold, validationRecall: selected.recall, validationFpr: selected.fpr, validationPrecision: selected.precision, proposedAbstentionMargin: requestedMargin.margin, abstentionMargin: margin, validationCoverage: validationMetrics.coverage, validationCoveredErrorRate, coveredErrorTargetMet: validationCoveredErrorRate !== null && validationCoveredErrorRate <= profile.validationCoveredErrorTarget, validationClassCounts: validationMetrics.classCounts },
    test: summarizeDecisions(decisions)
  };
}

function bucket(value, edges) {
  const edge = edges.find(item => value < item);
  return edge === undefined ? `${edges.at(-1)}+` : `<${edge}`;
}

function makeFalsePositiveAnalysis(rows, threshold, validationMargin, modelArtifact) {
  const baseFalsePositives = rows.filter(row => row.label === 0 && row.candidateProbability >= threshold);
  const labeledLegitimateRows = rows.filter(row => row.label === 0);
  const reviewAtValidationMargin = rows.filter(row => row.label === 0 && Math.abs(row.candidateProbability - threshold) < validationMargin).length;
  const grouped = { probabilityBand: {}, urlLength: {}, hostnameLength: {}, subdomains: {}, pathSegments: {}, queryParameters: {}, ruleClassification: {}, tld: {}, featurePatterns: {} };
  const add = (group, key) => { group[key] = (group[key] || 0) + 1; };
  const patternDefinitions = {
    ipAddress: features => features.has_ip_address === 1,
    punycode: features => features.has_punycode === 1,
    suspiciousTld: features => features.has_suspicious_tld === 1,
    brandTokenMismatch: features => features.has_brand_token_mismatch === 1,
    sensitiveKeyword: features => features.has_sensitive_keyword === 1,
    highHostnameEntropy: features => features.hostname_entropy > 3.75,
    deepSubdomains: features => features.num_subdomains >= 3,
    longUrl: features => features.url_length > 100,
    highDigitRatio: features => features.digit_ratio > 0.22,
    hasHttps: features => features.has_https === 1,
    shortener: features => features.is_url_shortener === 1
  };
  for (const row of baseFalsePositives) {
    add(grouped.probabilityBand, bucket(row.candidateProbability, [0.5, 0.65, threshold, 0.85, 0.95]));
    add(grouped.urlLength, bucket(row.features.url_length, [30, 50, 75, 100]));
    add(grouped.hostnameLength, bucket(row.features.hostname_length, [15, 25, 35, 50]));
    add(grouped.subdomains, bucket(row.features.num_subdomains, [1, 2, 3, 5]));
    add(grouped.pathSegments, bucket(row.features.num_path_segments, [1, 2, 4, 7]));
    add(grouped.queryParameters, bucket(row.features.num_parameters, [1, 2, 4, 8]));
    add(grouped.ruleClassification, row.ruleStatus);
    add(grouped.tld, row.tld || '(none / IP)');
    for (const [name, predicate] of Object.entries(patternDefinitions)) if (predicate(row.features)) add(grouped.featurePatterns, name);
  }
  const examples = baseFalsePositives.slice(0, 12).map(row => ({
    sourceRecordId: row.sourceRecordIds?.[0] || null,
    probability: row.candidateProbability,
    ruleClassification: row.ruleStatus,
    urlLength: row.features.url_length,
    hostnameLength: row.features.hostname_length,
    subdomainCount: row.features.num_subdomains,
    pathSegmentCount: row.features.num_path_segments,
    parameterCount: row.features.num_parameters,
    featurePatterns: Object.entries(patternDefinitions).filter(([, predicate]) => predicate(row.features)).map(([name]) => name)
  }));
  const featurePrevalence = Object.fromEntries(Object.entries(patternDefinitions).map(([name, predicate]) => {
    const falsePositiveCount = baseFalsePositives.filter(row => predicate(row.features)).length;
    const legitimateCount = labeledLegitimateRows.filter(row => predicate(row.features)).length;
    const falsePositiveRate = baseFalsePositives.length ? falsePositiveCount / baseFalsePositives.length : 0;
    const legitimateRate = labeledLegitimateRows.length ? legitimateCount / labeledLegitimateRows.length : 0;
    return [name, { falsePositiveCount, falsePositiveRate, labeledLegitimateCount: legitimateCount, labeledLegitimateRate: legitimateRate, prevalenceRatio: legitimateRate ? falsePositiveRate / legitimateRate : null }];
  }));
  const featureNames = URLFeatureExtractor.SCHEMA.map(feature => feature.name);
  const topModelWeights = modelArtifact.weights.map((weight, index) => ({ feature: featureNames[index], standardizedWeight: weight })).sort((a, b) => Math.abs(b.standardizedWeight) - Math.abs(a.standardizedWeight)).slice(0, 10);
  return { operatingPoint: 'candidate binary at the frozen v2 threshold, before abstention', threshold, falsePositiveCount: baseFalsePositives.length, falseNegativeCount: rows.filter(row => row.label === 1 && row.candidateProbability < threshold).length, falsePositiveRowsSentToReviewByFrozenMargin: reviewAtValidationMargin, groups: grouped, featurePrevalenceComparedWithAllTestLegitimateLabels: featurePrevalence, largestAbsoluteStandardizedModelWeights: topModelWeights, redactedExamples: examples, caveat: 'Groups and model weights describe URL structure/model associations relative to dataset labels. They do not establish why a label is correct or prove real-world benignness.' };
}

function policyMetrics(testRows, candidateThreshold, candidateMargin) {
  const modelStatuses = resultsForThreshold(testRows, candidateThreshold, candidateMargin);
  const output = {
    candidateOnly: summarizeDecisions(modelStatuses),
    candidateRuleDisagreement: summarizeDisagreements(modelStatuses.map(row => ({ modelStatus: row.status, ruleStatus: row.ruleStatus }))),
    policies: {}
  };
  for (const [name, fn] of [
    ['C_candidate_parallel_rules', 'parallel_context'],
    ['C_candidate_positive_rule_override', 'positive_rule_override'],
    ['D_conservative_rule_corroboration', 'conservative_corroboration'],
    ['E_abstain_on_directional_disagreement', 'abstain_on_disagreement']
  ]) {
    const decisions = modelStatuses.map(row => ({ ...row, status: applyRulePolicy(fn, row.status, row.ruleStatus) }));
    output.policies[name] = { metrics: summarizeDecisions(decisions), disagreement: summarizeDisagreements(decisions.map(row => ({ modelStatus: row.status, ruleStatus: row.ruleStatus }))) };
  }
  return output;
}

export async function evaluateCandidateDecisionPolicies({ outputFile = DEFAULT_OUTPUT, onProgress = () => {} } = {}) {
  const destination = path.resolve(outputFile);
  if (!destination.startsWith(`${ROOT}${path.sep}`)) throw new Error('Policy evaluation output must remain inside the repository.');
  if (fs.existsSync(destination)) throw new Error(`Refusing to overwrite existing policy results: ${destination}`);
  const benchmarkManifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  const provenance = JSON.parse(fs.readFileSync(path.join(CANDIDATE_DIR, 'provenance.json'), 'utf8'));
  const candidateArtifactManifest = JSON.parse(fs.readFileSync(path.join(CANDIDATE_DIR, 'manifest.json'), 'utf8'));
  const candidate = loadCandidateModel(CANDIDATE_DIR);
  if (hashFile(BENCHMARK_PATH) !== benchmarkManifest.benchmarkSha256 || benchmarkManifest.benchmarkSha256 !== provenance.dataset.benchmarkSha256) throw new Error('Benchmark identity does not match the frozen candidate provenance.');
  if (hashFile(PSL_PATH) !== benchmarkManifest.publicSuffixList.sha256 || benchmarkManifest.publicSuffixList.sha256 !== provenance.files.publicSuffixListSha256) throw new Error('Public Suffix List identity does not match the frozen candidate provenance.');
  if (candidateArtifactManifest.artifactVersion !== 'url-model-candidate-v2.0.0') throw new Error('Unexpected candidate artifact version.');

  const allRecords = await readJsonlGzip(BENCHMARK_PATH);
  const runtimeValid = allRecords.filter(row => URLParser.parse(row.originalUrl).isValid);
  const legacyRows = JSON.parse(fs.readFileSync(LEGACY_PATH, 'utf8'));
  const legacyDomains = new Set(legacyRows.map(row => row.domain));
  const eligible = runtimeValid.filter(row => !row.exactLabelConflict && !legacyDomains.has(row.domain));
  const priorSplit = splitByRegistrableDomain(eligible, DOMAIN_SPLIT_SEED);
  const priorTestDomains = new Set(eligible.filter(row => priorSplit.splitByDomain.get(row.domain) === 'test').map(row => row.domain));
  const freshRows = eligible.filter(row => !priorTestDomains.has(row.domain));
  const { assignment } = splitDomainGroups(freshRows);
  const partitions = Object.fromEntries(['train', 'validation', 'calibration', 'test'].map(name => [name, freshRows.filter(row => assignment.get(row.domain) === name)]));
  const integrityPartitions = Object.fromEntries(Object.entries(partitions).map(([name, rows]) => [name, rows.map(row => ({ ...row, exactUrlHash: sha256(row.originalUrl) }))]));
  const splitIntegrity = assertSplitIntegrity(integrityPartitions);
  const currentPartitionSummaries = Object.fromEntries(Object.entries(partitions).map(([name, rows]) => [name, partitionSummary(rows)]));
  if (JSON.stringify(currentPartitionSummaries) !== JSON.stringify(provenance.split.partitions)) throw new Error('Reconstructed candidate partitions do not match frozen provenance.');
  if (JSON.stringify(splitIntegrity) !== JSON.stringify(provenance.split.integrity)) throw new Error('Reconstructed partition integrity differs from frozen provenance.');
  onProgress(`Reconstructed split: ${partitions.test.length} final-test rows, ${currentPartitionSummaries.test.domains} domains.`);

  const sourceById = new Map(allRecords.flatMap(row => (row.sourceRecordIds || []).map(id => [id, row])));
  async function observe(rows, label) {
    const output = [];
    for (let index = 0; index < rows.length; index++) {
      const row = rows[index];
      if (priorTestDomains.has(row.domain)) throw new Error('Previously inspected benchmark holdout domain entered candidate partition.');
      const source = sourceById.get(row.sourceRecordIds?.[0]);
      if (!source) throw new Error(`Missing source record for ${label} row.`);
      const candidatePrediction = candidate.predict(source.originalUrl);
      const extraction = URLFeatureExtractor.extract(source.originalUrl);
      if (candidatePrediction.status !== 'SUCCESS' || extraction.extractionStatus !== 'SUCCESS') throw new Error('Runtime URL extraction failed while reproducing the frozen split.');
      const production = URLClassifier.predict(source.originalUrl);
      const rules = URLRuleEngine.evaluate(URLParser.parse(source.originalUrl), extraction.features);
      const parsed = URLParser.parse(source.originalUrl);
      output.push({ label: row.label, domain: row.domain, sourceRecordIds: row.sourceRecordIds, candidateProbability: candidatePrediction.probabilityPhishing, productionProbability: production.probabilityPhishing, productionAbstain: production.abstain, ruleStatus: rules.classification, features: extraction.features, tld: parsed.tld || '' });
      if (index && index % 5000 === 0) onProgress(`Reproduced ${index} ${label} rows.`);
    }
    return output;
  }
  const validationRows = await observe(partitions.validation, 'validation');
  const testRows = await observe(partitions.test, 'final test');
  const frozenModel = JSON.parse(fs.readFileSync(path.join(CANDIDATE_DIR, 'candidate_model.json'), 'utf8'));
  const frozenThreshold = frozenModel.decisionPolicy.threshold;
  const frozenMargin = frozenModel.decisionPolicy.abstentionMargin;
  const candidateFinalStatuses = resultsForThreshold(testRows, frozenThreshold, frozenMargin);
  const productionFinalStatuses = testRows.map(row => ({ ...row, status: row.productionAbstain ? 'UNDER_REVIEW' : row.productionProbability >= 0.5 ? 'PHISHING' : 'LEGITIMATE' }));
  const ruleFinalStatuses = testRows.map(row => ({ ...row, status: row.ruleStatus }));
  const candidateBinary = binaryMetrics(testRows.map(row => ({ label: row.label, score: row.candidateProbability })), frozenThreshold);
  const productionBinary = binaryMetrics(testRows.map(row => ({ label: row.label, score: row.productionProbability })), 0.5);
  const frozenEvaluation = JSON.parse(fs.readFileSync(path.join(CANDIDATE_DIR, 'evaluation.json'), 'utf8'));
  for (const [actual, expected, label] of [[candidateBinary, frozenEvaluation.candidate.binaryAtSelectedThreshold, 'candidate'], [productionBinary, frozenEvaluation.production.binaryAt0_5, 'production']]) {
    if (JSON.stringify(actual.confusionMatrix) !== JSON.stringify(expected.confusionMatrix)) throw new Error(`${label} predictions do not reproduce the frozen candidate evaluation.`);
  }
  const selectedProfiles = PROFILE_DEFS.map(profile => profileResult(profile, validationRows.map(row => ({ label: row.label, score: row.candidateProbability })), testRows));
  const thresholdGrid = THRESHOLD_FPR_GRID.map(maximumFalsePositiveRate => {
    const selected = selectThreshold(validationRows.map(row => ({ label: row.label, score: row.candidateProbability })), maximumFalsePositiveRate);
    const threshold = Math.min(1, selected.threshold);
    const abstention = selectAbstentionMargin(validationRows.map(row => ({ label: row.label, score: row.candidateProbability })), threshold, 0.05);
    const margin = boundAbstentionMargin(threshold, abstention.margin);
    const validationCovered = summarizeDecisions(resultsForThreshold(validationRows, threshold, margin));
    const validationCoveredErrorRate = validationCovered.coverage ? (validationCovered.confusionMatrix.fp + validationCovered.confusionMatrix.fn) / (validationRows.length * validationCovered.coverage) : null;
    return { validationMaximumFpr: maximumFalsePositiveRate, validationSelection: selected, validationAbstention: { proposedMargin: abstention.margin, selectedMargin: margin, coverage: validationCovered.coverage, coveredErrorRate: validationCoveredErrorRate, targetCoveredErrorRate: 0.05, targetMet: validationCoveredErrorRate !== null && validationCoveredErrorRate <= 0.05, classCounts: validationCovered.classCounts }, testBinaryWithoutAbstention: summarizeDecisions(resultsForThreshold(testRows, threshold, 0)), testWithValidationSelectedAbstention: summarizeDecisions(resultsForThreshold(testRows, threshold, margin)), operatingPoint: { threshold, abstentionMargin: margin } };
  });
  const fixedMarginGrid = [0, 0.05, 0.1, 0.15, frozenMargin, 0.2].filter((margin, index, list) => list.indexOf(margin) === index).sort((a, b) => a - b).map(margin => ({ threshold: frozenThreshold, abstentionMargin: margin, test: summarizeDecisions(resultsForThreshold(testRows, frozenThreshold, margin)) }));
  const combined = policyMetrics(testRows, frozenThreshold, frozenMargin);
  const output = {
    reportVersion: 'candidate-url-decision-policies-v1',
    generatedAt: new Date().toISOString(),
    status: 'OFFLINE_EVALUATION_ONLY',
    datasetLabelsAreNotVerifiedOutcomes: true,
    identity: { candidateArtifactVersion: candidate.metadata.artifactVersion, candidateArtifactManifestSha256: hashFile(path.join(CANDIDATE_DIR, 'manifest.json')), benchmarkSha256: hashFile(BENCHMARK_PATH), publicSuffixListSha256: hashFile(PSL_PATH), legacyCorpusSha256: hashFile(LEGACY_PATH), splitSeed: provenance.split.seed, splitIntegrity, partitions: currentPartitionSummaries, earlierInspectedTestDomainsExcluded: provenance.exclusions.previouslyInspectedBenchmarkTestDomains, productionModelSha256: provenance.files.productionModelSha256 },
    frozenReproduction: {
      candidateBinaryAtFrozenThreshold: candidateBinary,
      productionBinaryAt0_5: productionBinary,
      candidateWithFrozenAbstention: summarizeDecisions(candidateFinalStatuses),
      productionWithExistingAbstention: summarizeDecisions(productionFinalStatuses),
      productionRuleDisagreement: summarizeDisagreements(productionFinalStatuses.map(row => ({ modelStatus: row.status, ruleStatus: row.ruleStatus }))),
      existingProductionAbstentionCount: productionFinalStatuses.filter(row => row.status === 'UNDER_REVIEW').length,
      ruleClassCounts: Object.fromEntries(['PHISHING', 'SAFE', 'UNDER_REVIEW'].map(name => [name, testRows.filter(row => row.ruleStatus === name).length])),
      probabilityReproduction: { candidateCalibrated: scoreReproduction(testRows, 'candidateProbability'), production: scoreReproduction(testRows, 'productionProbability') },
      orderedPredictionSha256: {
        candidate: predictionFingerprint(candidateFinalStatuses, row => `${row.candidateProbability.toPrecision(17)}\t${row.status}`),
        production: predictionFingerprint(productionFinalStatuses, row => `${row.productionProbability.toPrecision(17)}\t${row.status}`),
        rules: predictionFingerprint(ruleFinalStatuses, row => row.status)
      },
      candidateStoredEvaluationMatched: true
    },
    thresholdAndAbstentionGrid: thresholdGrid,
    fixedMarginGridAtFrozenThreshold: fixedMarginGrid,
    recommendedValidationSelectedProfiles: selectedProfiles,
    combinedPoliciesAtFrozenCandidatePolicy: {
      A_production_alone: { metrics: summarizeDecisions(productionFinalStatuses), binaryAt0_5: productionBinary },
      B_candidate_alone: { metrics: summarizeDecisions(candidateFinalStatuses), binaryAtThreshold: candidateBinary },
      ...combined.policies
    },
    candidateRuleDisagreement: combined.candidateRuleDisagreement,
    falsePositiveAnalysis: makeFalsePositiveAnalysis(testRows, frozenThreshold, frozenMargin, frozenModel),
    semantics: { statusMeanings: { PHISHING: 'Model or named policy classified the URL as phishing-labelled class; not proof of fraud.', LEGITIMATE: 'Model classified the URL as legitimate-labelled class; not a declaration that the URL is safe.', UNDER_REVIEW: 'Policy withheld a binary result.' }, ruleMeaning: 'URL rule classifications are deterministic structural signals, not ground truth. Rule SAFE does not establish safety.' }
  };
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.writeFileSync(destination, `${JSON.stringify(output, null, 2)}\n`, { encoding: 'utf8', flag: 'wx' });
  return output;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const index = process.argv.indexOf('--out');
  const outputFile = index >= 0 ? path.resolve(process.cwd(), process.argv[index + 1] || '') : DEFAULT_OUTPUT;
  if (index >= 0 && !process.argv[index + 1]) {
    process.stderr.write('Usage: node ml/evaluation/evaluate_url_candidate_policies.js [--out reports/candidate_url_decision_policies_v5.json]\n');
    process.exitCode = 2;
  } else {
    try {
      const result = await evaluateCandidateDecisionPolicies({ outputFile, onProgress: message => process.stdout.write(`${message}\n`) });
      process.stdout.write(`Policy report: ${path.relative(ROOT, outputFile)}\n`);
      process.stdout.write(`Test rows: ${result.identity.partitions.test.records}; frozen candidate FPR=${result.frozenReproduction.candidateBinaryAtFrozenThreshold.falsePositiveRate.toFixed(4)}\n`);
    } catch (error) {
      process.stderr.write(`Policy evaluation failed: ${error.stack || error.message}\n`);
      process.exitCode = 1;
    }
  }
}
