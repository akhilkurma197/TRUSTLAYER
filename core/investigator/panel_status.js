/**
 * Trust Layer — What the extension side panel may know about the cases it created.
 *
 * Read-only projection of the case chain (the case the panel created plus the follow-on cases the user started
 * from it in the Console). It states each stage's actual outcome: a blocked probe is not a completed one, and a
 * stopped or interrupted run is never reported as completed.
 */
export const STAGE_STATE = Object.freeze({ NOT_STARTED: 'NOT_STARTED', RUNNING: 'RUNNING', COMPLETED: 'COMPLETED', BLOCKED: 'BLOCKED', FAILED: 'FAILED', STOPPED: 'STOPPED', INTERRUPTED: 'INTERRUPTED' });
const S = STAGE_STATE;
const stage = (key, label, state, detail = null) => ({ key, label, state, detail });
const reasonText = value => (value ? String(value).replace(/[\u0000-\u001f]/g, ' ').slice(0, 160) : null);

/** The case and every case started from it, oldest first. */
export function caseChain(origin, cases, limit = 12) {
  const chain = [origin];
  for (let i = 0; i < chain.length && chain.length < limit; i++) {
    for (const id of chain[i]._followOnCaseIds || []) {
      const next = cases.get(id);
      if (next && !chain.includes(next)) chain.push(next);
    }
  }
  return chain;
}

function httpStage(icase) {
  const schema = icase.schema;
  const probe = schema.priorHttpRecon || schema.redirectAssessment || schema.orchestrationResult?.taskResults?.task_comm?.output?.redirectAssessment || null;
  const label = 'HTTP reconnaissance';
  // A browser inspection records its own navigation status; that is not HTTP reconnaissance and must not replace it.
  if (!schema.priorHttpRecon && (schema.inspectionMode === 'ISOLATED_LIVE' || (schema.inspectionMode !== 'MODE_B' && !probe))) return stage('http', label, S.NOT_STARTED);
  if (probe?.status) {
    const why = reasonText(probe.error || probe.blockedReason || probe.limitations?.find(l => /block|refus|ssrf|not (?:permitted|allowed)/i.test(l)));
    if (probe.status === 'SUCCESS') return stage('http', label, S.COMPLETED, `${Number(probe.hopsCount) || 0} redirect(s) traced`);
    if (probe.status === 'BLOCKED') return stage('http', label, S.BLOCKED, why || 'refused by the outbound-request protection');
    return stage('http', label, S.FAILED, why || 'the probe did not complete');
  }
  if (schema.httpAnalysis?.statusCode) return stage('http', label, S.COMPLETED, `HTTP ${Number(schema.httpAnalysis.statusCode)}`);
  if (schema.lifecycleState === 'cancelled') return stage('http', label, S.STOPPED);
  if (!schema.completedAt) return stage('http', label, S.RUNNING);
  return stage('http', label, S.FAILED, reasonText(schema.httpAnalysis?.error) || 'no probe result was recorded');
}

function browserStage(icase) {
  const schema = icase.schema;
  if (schema.inspectionMode !== 'ISOLATED_LIVE') return stage('browser', 'Isolated browser inspection', S.NOT_STARTED);
  const session = schema.interactiveSession;
  if (session?.enabled) {
    const state = { STARTING: S.RUNNING, RUNNING: S.RUNNING, CANCELLED: S.STOPPED, FAILED: S.FAILED, ENDED: S.COMPLETED, COMPLETED: S.COMPLETED }[session.status] || S.INTERRUPTED;
    return stage('browser', 'Interactive browser investigation', state, `session ${String(session.status).toLowerCase()}`);
  }
  const label = 'Isolated browser inspection';
  if (schema.lifecycleState === 'cancelled') return stage('browser', label, S.STOPPED);
  if (!schema.completedAt) return stage('browser', label, S.RUNNING);
  if (schema.status === 'COMPLETED') return stage('browser', label, S.COMPLETED);
  if (schema.status === 'BLOCKED') return stage('browser', label, S.BLOCKED, reasonText(schema.liveInspection?.error));
  if (schema.status === 'FAILED') return stage('browser', label, S.FAILED, reasonText(schema.liveInspection?.error));
  return stage('browser', label, S.INTERRUPTED, reasonText(schema.liveInspection?.error));
}

export const AI_STATE = Object.freeze({ RUNNING: S.RUNNING, COMPLETED: S.COMPLETED, STOPPED: S.COMPLETED, CANCELLED: S.STOPPED, FAILED: S.FAILED, NEEDS_HUMAN: S.INTERRUPTED });
const AI_DETAIL = { STOPPED: 'ended at its stop condition', NEEDS_HUMAN: 'waiting for a person', CANCELLED: 'stopped by the operator' };

/** Every investigation run in the chain, oldest first. */
export function investigationHistory(chain) {
  return chain.flatMap(icase => (icase._aiInvestigations || (icase._aiInvestigator ? [icase._aiInvestigator] : [])).map(inv => ({
    caseId: icase.id, investigationId: inv.id, state: AI_STATE[inv.status] || S.INTERRUPTED, status: inv.status, startedAt: inv.startedAt || null,
    reportAvailable: Boolean(inv.report) && inv.status !== 'RUNNING', concernLevel: inv.status !== 'RUNNING' ? inv.report?.concernLevel || null : null,
    inv }))).sort((a, b) => (a.startedAt || 0) - (b.startedAt || 0));
}

const URL_DONE = icase => stage('url', 'URL analysis', icase.schema.coverage?.url === 'FAILED' ? S.FAILED : icase.schema.completedAt || icase.schema.coverage?.url === 'COMPLETED' ? S.COMPLETED : S.RUNNING);

/**
 * What a Peek Safely (isolated browser inspection) found, for the side panel: counts and findings, never page content or images.
 * Reconstruction is reported honestly: it needs the AI investigation, which the person starts in the Console.
 */
export function peekSummary(chain) {
  const c = [...chain].reverse().find(x => x.schema?.inspectionMode === 'ISOLATED_LIVE'); if (!c) return null;
  const s = c.schema, live = s.liveInspection || {}, content = s.pageContentAssessment || null, state = browserStage(c).state;
  const hostOf = u => { try { return new URL(u).host; } catch { return null; } };
  const events = Array.isArray(live.networkEvents) ? live.networkEvents : [];
  const finalHost = hostOf(live.finalUrl || c.target);
  const external = new Set(events.map(e => hostOf(e.url)).filter(h => h && h !== finalHost));
  const history = investigationHistory([c]); const ran = [...history].reverse().find(h => h.reportAvailable);
  const outcome = ran?.inv.report?.reconstructionOutcome || null;
  return { caseId: c.id, state,
    screenshot: { available: Boolean(s.screenshotArtifactUrl || s.initialScreenshotUrl), status: reasonText(s.screenshotStatus) },
    http: { statusCode: Number.isInteger(live.httpStatus) ? live.httpStatus : null, renderStatus: reasonText(s.renderStatus), failureCategory: reasonText(live.failureCategory || live.failureSummary?.failureCategory), requests: events.length,
      blocked: Array.isArray(live.blockedRequests) ? live.blockedRequests.length : 0, externalHosts: external.size },
    content: content && state === S.COMPLETED ? { riskLevel: reasonText(content.riskLevel), outcome: reasonText(content.outcome), headline: reasonText(s.assessment?.headline),
      signals: (Array.isArray(content.signals) ? content.signals : []).slice(0, 5).map(x => ({ code: reasonText(x.code), description: reasonText(x.description) })) } : null,
    reconstruction: outcome ? { state: 'AVAILABLE', kind: reasonText(outcome.kind), headline: reasonText(outcome.headline) } : { state: 'NOT_RUN', note: 'Reconstruction needs the AI investigation, which you start in the Console with your consent.' } };
}

export function panelStatus(origin, cases) {
  const chain = caseChain(origin, cases);
  // For each stage, the most recent case in which it was actually started speaks for it.
  const latest = make => [...chain].reverse().map(make).find(s => s.state !== S.NOT_STARTED) || make(origin);
  const history = investigationHistory(chain);
  const current = history.at(-1) || null;
  const ai = current ? stage('ai', 'AI investigation', current.state, AI_DETAIL[current.status] || null) : stage('ai', 'AI investigation', S.NOT_STARTED);
  // A later stopped or failed run never replaces the last finished report.
  const finished = [...history].reverse().find(h => h.reportAvailable && (h.status === 'COMPLETED' || h.status === 'STOPPED')) || [...history].reverse().find(h => h.reportAvailable) || null;
  const report = finished?.inv.report;
  const active = chain.at(-1);
  return {
    caseId: origin.id, activeCaseId: active.id, completed: Boolean(active.schema.completedAt),
    stages: [URL_DONE(origin), latest(httpStage), latest(browserStage), ai],
    peek: peekSummary(chain),
    report: report ? { caseId: finished.caseId, investigationId: finished.investigationId, status: finished.status, concernLevel: report.concernLevel, concernLevelNote: report.concernLevelNote,
      summary: String(report.narrative?.deterministicSummary || report.narrative?.summary || '').slice(0, 900) } : null,
    history: history.slice(-8).reverse().map(({ inv, ...entry }) => entry),
    // Where the website's AI analyst should open: the finished investigation if there is one, else the current run.
    analyst: finished ? { caseId: finished.caseId, investigationId: finished.investigationId } : current ? { caseId: current.caseId, investigationId: current.investigationId } : null
  };
}
