// What the side panel says about an assessment. Pure functions over the service worker's tab entry: nothing here
// decides a verdict or invents a finding; it only words what the backend returned, what this device worked out, and
// what was not checked.

export const STALE_AFTER_MS = 5 * 60_000;

/** The URL model is not calibrated, so percentages and raw scores in server text are not shown. */
export function plainText(value) {
  return String(value || '')
    // The two reason sentences the server's aggregator writes with a probability or a raw score.
    .replace(/URL classification model flagged risk \([\d.]+% P\(Phishing\)\)\.?/gi, 'The URL model (uncalibrated) flagged this URL as a risk.')
    .replace(/URL rules evaluated suspicious score:\s*[\d.]+\.?/gi, 'The URL rules marked this URL as suspicious.')
    .replace(/Production URL model indicated [\d.]+% phishing probability\.?/gi, 'The URL model (uncalibrated) predicted phishing.')
    .replace(/,?\s*P\(Phishing\):\s*[\d.]+%/gi, '')
    .replace(/Calibrated:\s*false/gi, 'uncalibrated model')
    .replace(/\s*\((?:Score:\s*\d+(?:\.\d+)?|[\d.]+%)\)/gi, '')
    .replace(/\bscore:?\s*\d+(?:\.\d+)?/gi, '')
    .replace(/\b\d+(?:\.\d+)?%/g, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
}

const LABELS = { LOW_CONCERN: 'No major indicators detected', CAUTION: 'Caution', HIGH_RISK: 'High risk', INSUFFICIENT_INFORMATION: 'Insufficient evidence' };
const CATEGORY_LABELS = { NO_MAJOR_INDICATORS: 'No major indicators detected', CAUTION: 'Caution', SUSPICIOUS: 'Suspicious', HIGH_RISK: 'High risk', INSUFFICIENT_EVIDENCE: 'Insufficient evidence' };
// How a risk category is coloured. It is the colour of the category, never a claim that anything is safe.
const DECISION_OF = { NO_MAJOR_INDICATORS: 'LOW_CONCERN', CAUTION: 'CAUTION', SUSPICIOUS: 'CAUTION', HIGH_RISK: 'HIGH_RISK', INSUFFICIENT_EVIDENCE: 'INSUFFICIENT_INFORMATION' };

/** The one-line wording of what this device found. */
export function offlineNote(local) {
  if (!local?.modelVersion) return '';
  const category = CATEGORY_LABELS[local.riskCategory];
  const found = ['HIGH_RISK', 'SUSPICIOUS', 'CAUTION'].includes(local.riskCategory) ? `${category.toLowerCase()}` : 'no clear warning sign, which is not a statement that the site is safe';
  return `Offline estimate on this device (URL model ${local.modelVersion}, not checked by the server): ${found}.`;
}

const OFFLINE_LIMITS = 'An estimate from the web address alone, made on this device. It cannot include server reputation, brand checks, domain age, certificates or the page itself, and it is not proof that a site is safe.';

/** What the panel shows for an offline estimate, whether or not a server answer exists beside it. */
export function offlineView(local) {
  if (!local?.riskCategory) return null;
  const category = local.riskCategory;
  const label = CATEGORY_LABELS[category] || 'Insufficient evidence';
  const quiet = category === 'NO_MAJOR_INDICATORS';
  const none = category === 'INSUFFICIENT_EVIDENCE';
  const headline = none ? 'The offline URL check could not reach a conclusion for this address.'
    : quiet ? 'No major indicators were found in this address by the offline URL checks.'
      : `The offline URL checks rate this address: ${label.toLowerCase()}.`;
  const summary = none ? plainText(local.unavailableReason || local.explanation || 'The URL model could not score this address.')
    : plainText(local.explanation || '');
  return { category, decision: DECISION_OF[category] || 'INSUFFICIENT_INFORMATION', label, headline, summary, modelVersion: local.modelVersion || null, limits: OFFLINE_LIMITS,
    signals: (local.signals || []).slice(0, 6).map(s => ({ title: plainText(s.title), line: plainText(s.line), basis: s.basis })), unavailable: none ? plainText(local.unavailableReason || '') : null };
}

export function quickView(entry, { protectionOn = true, safeUrl = null } = {}) {
  const view = (decision, label, headline, summary, extra = {}) => ({ decision, label, headline, summary, checkedAt: null, modeA: false, canRetry: false, source: null, offline: null, serverNote: null, comparison: null, ...extra });
  const current = entry && (!safeUrl || entry.url === safeUrl) ? entry : null;
  if (!current) {
    return protectionOn ? view('ANALYSIS_FAILED', 'Not checked yet', 'Waiting for a URL check of this page.', '', { canRetry: true })
      : view('ANALYSIS_FAILED', 'Not checked', 'Protection is off, so this page was not checked automatically.', 'Use "Check this URL" to check it once.', { canRetry: true });
  }
  const offline = offlineView(current.offline || (current.source !== 'BACKEND' ? current.assessment : null));
  if (current.status === 'ANALYZING') {
    // The estimate made on this device is shown at once; the server's answer, if there is one, replaces nothing of it.
    return offline ? view(offline.decision, offline.label, offline.headline, offline.summary, { checking: true, source: 'OFFLINE', offline, modelVersion: offline.modelVersion, serverNote: 'Checking with the Trust Layer server…', checkedAt: current.updatedAt })
      : view('INSUFFICIENT_INFORMATION', 'Checking', 'Checking this URL…', '', { checking: true });
  }
  if (current.source !== 'BACKEND') {
    const unpaired = current.source === 'LOCAL_NOT_PAIRED';
    const serverNote = unpaired ? 'Server assessment unavailable: the extension is not connected to the Console. Pair it under Settings to add server reputation and brand checks.'
      : `Server assessment unavailable: ${plainText(current.error || 'the Trust Layer server could not be reached').replace(/[.\s]+$/, '')}.`;
    if (offline) {
      return view(offline.decision, offline.label, offline.headline, offline.summary, { checkedAt: current.updatedAt, canRetry: true, source: 'OFFLINE', offline, modelVersion: offline.modelVersion, serverNote });
    }
    // Nothing could be worked out here either: say exactly why.
    return view('ANALYSIS_FAILED', 'No assessment', 'No assessment could be made for this address.', plainText(current.assessment?.summary || current.assessment?.unavailableReason || 'The offline URL check did not return a result.'),
      { checkedAt: current.updatedAt, canRetry: true, source: null, serverNote });
  }
  const assessment = current.assessment || {};
  const decision = LABELS[current.status] ? current.status : 'INSUFFICIENT_INFORMATION';
  const headline = decision === 'LOW_CONCERN' ? 'No major indicators detected in the URL checks performed.' : plainText(assessment.headline) || LABELS[decision];
  const summary = decision === 'LOW_CONCERN' ? 'This is not proof the site is safe: the page itself was not fetched or opened.' : plainText(assessment.summary);
  // "Suspicious" is shown only when the assessment itself is at least caution.
  const category = assessment.urlAssessment?.riskCategory;
  const label = decision === 'CAUTION' && category === 'SUSPICIOUS' ? CATEGORY_LABELS.SUSPICIOUS : LABELS[decision];
  const serverCategory = category || ({ LOW_CONCERN: 'NO_MAJOR_INDICATORS', CAUTION: 'CAUTION', HIGH_RISK: 'HIGH_RISK', INSUFFICIENT_INFORMATION: 'INSUFFICIENT_EVIDENCE' }[decision]);
  const comparison = offline && serverCategory && offline.category !== serverCategory
    ? `The offline estimate on this device says "${offline.label}"; the server says "${CATEGORY_LABELS[serverCategory] || label}". The server result is the authoritative one.` : null;
  return view(decision, label, headline, summary, { checkedAt: current.updatedAt, modeA: true, source: 'SERVER', cached: current.cached === true, modelVersion: assessment.urlAssessment?.ml?.modelVersion || null, offline, comparison,
    stale: Date.now() - (current.updatedAt || 0) > STALE_AFTER_MS });
}

const basisOf = evidence => (evidence.type === 'MODEL' ? ['Model prediction', 'PREDICTED']
  : evidence.type === 'DERIVED' ? ['Derived from the URL', 'INFERRED']
    : evidence.epistemicTier === 'PREDICTED' ? ['Predicted', 'PREDICTED']
      : evidence.epistemicTier === 'INFERRED' ? ['Inferred', 'INFERRED']
        : ['OBSERVED', 'DIRECTLY_OBSERVED'].includes(evidence.epistemicTier) ? ['Observed', 'DIRECTLY_OBSERVED']
          : ['Basis not stated', 'UNKNOWN']);

/** Findings from a completed server assessment. */
export function findings(entry, safeUrl = null) {
  if (!entry || entry.source !== 'BACKEND' || entry.status === 'ANALYZING' || (safeUrl && entry.url !== safeUrl)) return [];
  const fromEvidence = (entry.evidence || []).filter(e => e.title && e.detail).map(e => {
    const [basis, tier] = basisOf(e);
    return { title: plainText(e.title), line: plainText(e.detail), ref: e.id || null, basis, tier };
  });
  const reasons = (entry.assessment?.reasons || []).map(reason => ({ title: 'Assessment reason', line: plainText(reason), ref: null, basis: 'Derived from the URL', tier: 'INFERRED' }));
  return [...reasons, ...fromEvidence].slice(0, 12);
}

/** Warning signals found on this device, each tagged as an offline estimate. Shown when the server has not answered. */
export function offlineFindings(entry, safeUrl = null) {
  if (!entry || entry.source === 'BACKEND' || (safeUrl && entry.url !== safeUrl)) return [];
  const view = offlineView(entry.offline || entry.assessment);
  return (view?.signals || []).map(s => ({ title: s.title, line: s.line, ref: null, basis: 'Offline estimate', tier: s.basis === 'model' ? 'PREDICTED' : 'INFERRED' }));
}

export function describeUrl(raw) {
  try {
    const url = new URL(raw);
    if (!['http:', 'https:'].includes(url.protocol)) return { supported: false, host: null };
    return { supported: true, host: url.hostname };
  } catch {
    return { supported: false, host: null };
  }
}
