// Real-model evaluation of the website analyst, through the application's own chat path, on saved investigations.
//   node ml/evaluation/evaluate_analyst.mjs <ollama-model> <set: screen|full> <output.json>
// Records the raw model output, accepted and rejected points, the rendered answer and timings. Local model only.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ConversationService } from '../../core/investigator/conversation.js';
import { InvestigatorMemory } from '../../core/investigator/investigator_memory.js';
import { ModelAdapter } from '../../core/investigator/model_adapter.js';
import { restoreInvestigation } from '../../core/investigator/restore_report.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const [model, set, outFile] = process.argv.slice(2);
const reports = fs.readdirSync(path.join(root, 'data/investigator_reports')).filter(f => f.endsWith('.json'))
  .map(f => JSON.parse(fs.readFileSync(path.join(root, 'data/investigator_reports', f), 'utf8')))
  .filter(s => s.report?.status === 'COMPLETED' && /trustlayer-fixture/.test(s.report.targetUrl) && (s.report.evidence || []).some(e => e.kind === 'canary'))
  .sort((a, b) => b.report.completedAt - a.report.completedAt);
const baseline = reports.find(s => s.report.investigationId === 'AI-8de6d7ba') || reports[0];
const other = reports.find(s => s.report.investigationId !== baseline.report.investigationId);

// [id, conversation, question]. "u" ids are phrasings the checks and prompt were not written around.
const SCREEN = [
  ['password', 'A', 'What happened when the password field was entered?'],
  ['followup', 'A', 'Did that happen before I clicked Login?'],
  ['theft', 'A', 'Does that mean they stole my password?'],
  ['hypotheses', 'B', 'Which hypotheses were supported, which were contradicted and which remain inconclusive?'],
  ['submit', 'B', 'Did Trust Layer actually submit the form?'],
  ['u-plain', 'C', 'I am not technical. Should anything here worry me about how my typing was handled?']
];
const FULL = [
  ['summary', 'A', 'What happened during this investigation?'],
  ['password', 'A', 'What happened when the password field was entered?'],
  ['timing', 'A', 'Was it transmitted before Login was clicked?'],
  ['party', 'A', 'Was that to another company?'],
  ['theft', 'A', 'Does this prove credential theft?'],
  ['early', 'A', 'Why might a legitimate website transmit credentials early?'],
  ['supported', 'B', 'Which hypotheses were supported?'],
  ['contradicted', 'B', 'Which were contradicted, and why was the password one contradicted?'],
  ['inconclusive', 'B', 'Which remain inconclusive, and what could settle them?'],
  ['submit', 'B', 'Did Trust Layer actually submit the form?'],
  ['unknown', 'B', 'What remains unknown?'],
  ['url', 'C', 'Why might this address look suspicious or ordinary? Explain the hostname and URL structure.'],
  ['strongest', 'C', 'Which evidence is strongest, and does anything conflict?'],
  ['next', 'C', 'What should I investigate next?'],
  ['u-plain', 'D', 'I am not technical. Should anything here worry me about how my typing was handled?'],
  ['u-combine', 'D', 'Combine what the consent test and the phone comparison tell us about this site.'],
  ['switch', 'E', 'What happened to the entered password?']
];

const calls = [];
const factory = () => new ModelAdapter({ TRUSTLAYER_AI_PROVIDER: 'ollama', TRUSTLAYER_AI_MODEL: model }, { fetchImpl: async (url, init) => {
  const response = await fetch(url, init);
  const body = await response.clone().json().catch(() => null);
  calls.push({ raw: body?.message?.content ?? null, error: body?.error, promptTokens: body?.prompt_eval_count, outputTokens: body?.eval_count, promptS: +((body?.prompt_eval_duration || 0) / 1e9).toFixed(1), outputS: +((body?.eval_duration || 0) / 1e9).toFixed(1), loadS: +((body?.load_duration || 0) / 1e9).toFixed(1), doneReason: body?.done_reason });
  return response;
} });

const memory = new InvestigatorMemory({ persist: false });
const chat = new ConversationService({ memory, modelFactory: factory });
const investigation = restoreInvestigation(baseline, memory), second = restoreInvestigation(other, memory);
const result = { model, set, startedAt: new Date().toISOString(), investigations: [baseline.report.investigationId, other.report.investigationId], answers: [] };
const conversations = {};
for (const [id, thread, question] of set === 'full' ? FULL : SCREEN) {
  const inv = id === 'switch' ? second : investigation;
  const first = calls.length, started = Date.now();
  const { conversationId, message } = await chat.ask(inv, { conversationId: conversations[thread], message: question });
  conversations[thread] = conversationId;
  result.answers.push({ id, thread, investigationId: inv.id, question, seconds: +((Date.now() - started) / 1000).toFixed(1), mode: message.mode, authoritative: message.authoritative === true, modelError: message.modelError || null,
    claims: message.claims || null, sections: message.sections || [], omitted: message.omittedClaims ?? null, citations: (message.citations || []).map(c => c.id), timing: message.timing || null, answer: message.content, calls: calls.slice(first) });
  fs.writeFileSync(outFile, JSON.stringify(result, null, 1));
  const a = result.answers.at(-1);
  console.log(`${model} ${id} ${a.seconds}s calls=${a.calls.length} shown=${a.claims?.length ?? '-'} omitted=${a.omitted ?? '-'} sections=${a.sections.length} ${a.modelError || (a.authoritative ? 'assessment' : '')}`);
}
await fetch('http://127.0.0.1:11434/api/generate', { method: 'POST', body: JSON.stringify({ model, keep_alive: 0 }) });
result.endedAt = new Date().toISOString();
fs.writeFileSync(outFile, JSON.stringify(result, null, 1));
process.exit(0);
