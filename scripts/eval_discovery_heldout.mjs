// Runs the held-out discovery scenarios through the real service-worker code and reports misses and false positives separately.
//   node scripts/eval_discovery_heldout.mjs
import { createRequire } from 'node:module';
import { createPipeline } from '../tests/helpers/oracle_pipeline.mjs';

const set = createRequire(import.meta.url)('../tests/fixtures/discovery_site/heldout_scenarios.cjs');
const rows = [];
for (const s of set) {
  const r = await createPipeline().run(s); const top = r.findings[0];
  rows.push({ id: s.id, kind: s.kind, level: r.level, by: top?.playbookId || '-', evidence: top ? top.evidence.map(e => e.id).join(' ') : '' });
}
const warned = r => r.level >= 2;
const unseen = rows.filter(r => r.kind === 'unseen'), benign = rows.filter(r => r.kind !== 'unseen');
for (const r of rows) console.log(`${r.id.padEnd(18)} ${r.kind.padEnd(9)} level ${r.level}  ${r.by.padEnd(13)} ${r.evidence}`);
console.log(`\nSuspicious scenarios warned: ${unseen.filter(warned).length} of ${unseen.length}. Missed: ${unseen.filter(r => !warned(r)).map(r => r.id).join(', ') || 'none'}`);
console.log(`Legitimate or harmless scenarios warned (false positives): ${benign.filter(warned).length} of ${benign.length}: ${benign.filter(warned).map(r => r.id).join(', ') || 'none'}`);
