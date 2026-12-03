import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildAndEvaluateCandidate } from '../candidate/candidate_training_pipeline.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const outputIndex = process.argv.indexOf('--out');
const outputDirectory = outputIndex >= 0 ? path.resolve(process.cwd(), process.argv[outputIndex + 1] || '') : path.join(root, 'models/url_model_candidate_v2');
if (outputIndex >= 0 && (!process.argv[outputIndex + 1] || !outputDirectory.startsWith(`${root}${path.sep}`))) {
  process.stderr.write('Usage: node ml/training/train_url_model_candidate.js [--out models/url_model_candidate_v2]\n');
  process.exitCode = 2;
} else {
  try {
    const result = await buildAndEvaluateCandidate({ outputDirectory, onProgress: message => process.stdout.write(`${message}\n`) });
    process.stdout.write(`Candidate artifacts: ${path.relative(root, result.outDir)}\n`);
    process.stdout.write(`Selected lambda=${result.selectedLambda}; candidate recall=${result.evaluation.candidate.binaryAtSelectedThreshold.recall.toFixed(4)}; production recall=${result.evaluation.production.binaryAt0_5.recall.toFixed(4)}\n`);
  } catch (error) {
    process.stderr.write(`Candidate training failed: ${error.stack || error.message}\n`);
    process.exitCode = 1;
  }
}
