/**
 * Trust Layer — content and behaviour intelligence.
 *
 * Reads what the isolated browser SHOWED (visible text, controls, overlays, embedded frames, windows it opened) and what
 * the requests did, and says what that means, in terms a person can check. It never fetches anything and never acts.
 *
 * Every statement keeps its epistemic status apart:
 *   FACT             something observed ("a control labelled X leads to another origin").
 *   INDICATOR        something that is often seen on deceptive pages and also on honest ones.
 *   INFERENCE        a conclusion drawn from several observations, with the reasoning shown.
 *   UNVERIFIED_CLAIM something the page says about itself that cannot be checked from here ("100% safe").
 *   CONFIRMED        reserved for evidence that settles the matter. Content alone never reaches it.
 *
 * A single feature is never a verdict. "Free" wording, a third-party advertisement, a countdown, or a download link are all
 * ordinary. Concern rises only when independent kinds of evidence agree: a claim, a control that does not do what it says, and
 * behaviour that the visitor did not ask for.
 */

export const STATUS = Object.freeze({ FACT: 'FACT', INDICATOR: 'INDICATOR', INFERENCE: 'INFERENCE', UNVERIFIED_CLAIM: 'UNVERIFIED_CLAIM', CONFIRMED: 'CONFIRMED' });
export const STRENGTH = Object.freeze({ WEAK: 1, MEDIUM: 2, STRONG: 3 });
const STRENGTH_NAME = { 1: 'weak', 2: 'moderate', 3: 'strong' };

const EXECUTABLE = /\.(exe|msi|scr|bat|cmd|jar|apk|dmg|pkg|vbs|ps1|iso)(?:$|[?#])/i;
const ARCHIVE_OR_DOC = /\.(zip|rar|7z|pdf|docx?|xlsx?|pptx?|csv|txt|png|jpe?g|mp[34])(?:$|[?#])/i;
const DOWNLOAD_LABEL = /\b(download|install|get (it|the app|started)|update now|free download|save as)\b/i;
const NEUTRAL_CONTROL = /^(close|x|×|skip|skip ad|continue|ok|okay|no thanks|cancel|play|watch|dismiss|not now|later)$/i;

const CLAIMS = [
  { id: 'SAFETY_CLAIM', status: STATUS.UNVERIFIED_CLAIM, strength: STRENGTH.WEAK, group: 'claim', re: /\b(100\s?% ?(safe|secure|virus[- ]free|guaranteed|clean|legit)|completely safe|guaranteed safe|virus[- ]free|no (viruses|malware|adware))\b/i,
    what: 'The page states that it is safe or free of malware.', why: 'A statement about safety written on the page is not evidence of safety, and such wording is more often a reassurance than a measurement.', unknown: 'Whether the claim is true cannot be checked from the page itself.' },
  { id: 'FAKE_SYSTEM_WARNING', status: STATUS.INDICATOR, strength: STRENGTH.STRONG, group: 'claim', re: /\b(your (computer|device|phone|pc|system|browser) (is|has been|may be|might be) (infected|compromised|at risk|damaged|hacked)|virus(es)? (detected|found)|malware (detected|found)|\d+ viruses|security (alert|warning)!|system (has been )?locked|call (microsoft|apple|tech(nical)?) support|windows defender (alert|warning)|trojan (detected|found))\b/i,
    what: 'The page shows a warning that claims the visitor\'s device is infected or at risk.', why: 'A website cannot scan a visitor\'s device. A warning like this, written into the page, is a well-known way to push people toward a download or a phone call.', unknown: 'No scan took place; the page may still belong to a genuine security vendor describing a threat in general terms.' },
  { id: 'REWARD_CLAIM', status: STATUS.INDICATOR, strength: STRENGTH.MEDIUM, group: 'claim', re: /\b(you('| ha)ve (won|been selected|been chosen)|congratulations[,!]|claim your (prize|reward|gift|bonus)|lucky (visitor|winner|user)|you are (the )?(winner|1,?000,?000th)|free (iphone|gift card|samsung))\b/i,
    what: 'The page announces a prize or reward for the visitor.', why: 'Unrequested prize announcements are a common lure; honest promotions usually name the contest and its rules.', unknown: 'Whether any promotion exists was not established.' },
  { id: 'URGENCY', status: STATUS.INDICATOR, strength: STRENGTH.WEAK, group: 'claim', re: /\b(act now|limited time|hurry( up)?|last chance|offer (ends|expires)|expires? (in|soon|today)|only \d+ (left|remaining)|don'?t miss (out|this)|(time )?(left|remaining)\s*[:\-]?\s*\d{1,2}:\d{2})/i,
    what: 'The page applies time pressure (a countdown or "act now" wording).', why: 'Urgency discourages checking before acting. It is also normal in genuine sales, so on its own it means little.', unknown: 'Whether the countdown is real or resets was not tested.' },
  { id: 'PERMISSION_PROMPT', status: STATUS.INDICATOR, strength: STRENGTH.MEDIUM, group: 'claim', re: /\b(click (the )?allow|press allow|tap allow|allow notifications? to (continue|watch|verify|proceed)|enable notifications? to (continue|watch|download)|to continue,? (click|press) allow)\b/i,
    what: 'The page asks the visitor to grant a browser permission in order to continue.', why: 'Making an unrelated permission the price of continuing is a known way to obtain notification access for later unwanted messages.', unknown: 'No permission was granted; the browser refuses them in this isolated session.' }
];

const hostOf = raw => { try { return new URL(raw).host; } catch { return null; } };
const originOf = raw => { try { return new URL(raw).origin; } catch { return null; } };
const quote = (text, n = 90) => String(text || '').replace(/[\w.+-]+@[\w-]+\.[\w.]+/g, '[email]').replace(/\d{6,}/g, '[digits]').replace(/\s+/g, ' ').trim().slice(0, n);
const around = (text, match, n = 70) => { const i = text.toLowerCase().indexOf(match.toLowerCase()); if (i < 0) return quote(match); return quote(text.slice(Math.max(0, i - 15), i + Math.min(match.length + n, 140)), 90); };

/** @param {{ pages: object[], http?: object|null, relation?: (origin: string) => string }} input */
export function analyzeContent({ pages = [], http = null, relation = () => 'THIRD_PARTY' } = {}) {
  const signals = [], deception = [], benign = [];
  const seen = new Set();
  const add = signal => { const key = `${signal.id}|${signal.page}|${signal.where}`; if (seen.has(key)) return; seen.add(key); signals.push({ evidenceRefs: [], unknowns: [], ...signal, strengthName: STRENGTH_NAME[signal.strength] }); };

  for (const page of pages) {
    const p = page.perception || {};
    const route = p.route?.routeShape || page.route || '/';
    const text = String(p.visibleTextExcerpt || '');
    const refs = page.evidenceRef ? [page.evidenceRef] : [];
    const where = what => `${what} on ${route}`;

    for (const claim of CLAIMS) {
      const m = claim.re.exec(text);
      if (!m) continue;
      add({ id: claim.id, status: claim.status, strength: claim.strength, group: claim.group, page: route, where: where('visible text'), what: claim.what, why: claim.why, quote: around(text, m[0]), evidenceRefs: refs, unknowns: [claim.unknown] });
    }

    // Controls: what they promise (their label) against what they do (where they lead, what they fetch).
    for (const el of p.elements || []) {
      if (!el.href || !el.visible) continue;
      const label = quote(el.name, 60);
      const dest = el.hrefRoute || null;
      const destOrigin = originOf(el.href) || dest?.origin || null;
      const third = destOrigin ? relation(destOrigin) === 'THIRD_PARTY' : false;
      const destText = destOrigin ? `${hostOf(destOrigin) || destOrigin}${dest?.routeShape && dest.routeShape !== '/' ? dest.routeShape : ''}` : 'an unknown address';
      const executable = EXECUTABLE.test(el.href), downloadish = DOWNLOAD_LABEL.test(el.name || '') || executable || ARCHIVE_OR_DOC.test(el.href);
      if (downloadish) {
        const mismatch = third || (executable && !/\b(app|installer|setup|software|program|client|update|driver)\b/i.test(el.name || '') && /\b(video|player|document|pdf|photo|image|codec|flash)\b/i.test(el.name || ''));
        if (!mismatch) benign.push({ id: 'ORDINARY_DOWNLOAD', page: route, label, destination: destText, note: 'A download control whose destination is part of the same site and whose label matches. This is ordinary on its own.' });
        else {
          add({ id: 'DOWNLOAD_DESTINATION_MISMATCH', status: STATUS.INDICATOR, strength: executable && third ? STRENGTH.STRONG : STRENGTH.MEDIUM, group: 'control', page: route, where: where(`control "${label}"`),
            what: `A control labelled "${label}" leads to ${destText}${executable ? ', and the address names a program file' : ''}.`, why: third ? 'The file would come from a different site than the one the visitor is on, which the label does not say.' : 'The file type does not match what the label offers.',
            evidenceRefs: refs, unknowns: ['The control was not activated and nothing was downloaded; what the file contains is not known.'] });
          deception.push({ kind: 'DOWNLOAD_DESTINATION_MISMATCH', page: route, promise: label, actual: `${executable ? 'A program file' : 'A download'} from ${destText}`, strength: executable && third ? 'strong' : 'moderate', status: STATUS.INDICATOR, evidenceRefs: refs, observed: true });
        }
      } else if (NEUTRAL_CONTROL.test((el.name || '').trim()) && third) {
        add({ id: 'DECEPTIVE_CONTROL', status: STATUS.INDICATOR, strength: STRENGTH.MEDIUM, group: 'control', page: route, where: where(`control "${label}"`),
          what: `A control labelled "${label}", which normally dismisses or continues something on this page, leads to ${destText}.`, why: 'Controls of this kind are expected to stay on the site; one that leaves for another site may be disguised advertising or a redirect.',
          evidenceRefs: refs, unknowns: ['The control was not activated; the destination is known only from its address.'] });
        deception.push({ kind: 'CONTROL_LEADS_ELSEWHERE', page: route, promise: label, actual: `Navigation to ${destText}`, strength: 'moderate', status: STATUS.INDICATOR, evidenceRefs: refs, observed: true });
      } else {
        // A label that names a different site from the one it links to.
        const named = /\b([a-z0-9-]+\.(?:com|net|org|io|in|co|app|bank|info))\b/i.exec(el.name || '');
        if (named && destOrigin && !(hostOf(destOrigin) || '').endsWith(named[1].toLowerCase())) {
          add({ id: 'LABEL_NAMES_OTHER_SITE', status: STATUS.INDICATOR, strength: STRENGTH.MEDIUM, group: 'control', page: route, where: where(`link "${label}"`), what: `A link whose text names ${named[1]} leads to ${destText}.`,
            why: 'Link text that names one site while pointing at another is a standard way to disguise a destination.', evidenceRefs: refs, unknowns: ['The link was not followed.'] });
          deception.push({ kind: 'LABEL_NAMES_OTHER_SITE', page: route, promise: `${named[1]}`, actual: destText, strength: 'moderate', status: STATUS.INDICATOR, evidenceRefs: refs, observed: true });
        }
      }
    }

    // Layers that sit over the page.
    const overlays = Array.isArray(p.overlays) ? p.overlays : [];
    const blocking = overlays.filter(o => o.coverage >= 0.5 && (o.position === 'fixed' || o.position === 'sticky' || o.zIndex >= 1000));
    for (const o of blocking) {
      const frameOrigin = o.isFrame ? originOf(o.src || '') : null;
      const thirdFrame = frameOrigin ? relation(frameOrigin) === 'THIRD_PARTY' : false;
      add({ id: thirdFrame ? 'THIRD_PARTY_LAYER_OVER_PAGE' : 'BLOCKING_OVERLAY', status: STATUS.FACT, strength: thirdFrame ? STRENGTH.MEDIUM : STRENGTH.WEAK, group: 'behaviour', page: route, where: where('a layer covering the page'),
        what: `A layer covering about ${Math.round(o.coverage * 100)}% of the window sits over the page${thirdFrame ? `, and it is content from ${hostOf(frameOrigin)}` : ''}${o.hasCloseControl === false ? ', with no visible way to close it' : ''}.`,
        why: o.hasCloseControl === false ? 'A layer that covers the page and offers no way out interrupts the visitor.' : 'Overlays such as cookie notices and sign-up prompts are common; concern depends on whether it can be dismissed and what it asks.',
        quote: o.text ? quote(o.text) : null, evidenceRefs: refs, unknowns: [] });
      if (o.hasCloseControl === false) add({ id: 'NO_WAY_TO_CLOSE', status: STATUS.INDICATOR, strength: STRENGTH.MEDIUM, group: 'behaviour', page: route, where: where('the covering layer'), what: 'The covering layer shows no control that closes it.', why: 'Visitors are not given a way to continue without interacting with it.', evidenceRefs: refs, unknowns: [] });
    }
    const popups = Number(p.health?.popups || 0);
    if (popups >= 1) add({ id: popups >= 3 ? 'REPEATED_POPUPS' : 'POPUP_OPENED', status: popups >= 3 ? STATUS.INDICATOR : STATUS.FACT, strength: popups >= 3 ? STRENGTH.MEDIUM : STRENGTH.WEAK, group: 'behaviour', page: route, where: where('browser windows'),
      what: `The page opened ${popups} additional window${popups > 1 ? 's' : ''} without the visitor asking.`, why: popups >= 3 ? 'Repeated windows opened by a page are a typical advertising or redirection technique.' : 'One extra window can be an ordinary feature such as a payment or help window.', evidenceRefs: refs,
      unknowns: ['The windows were not followed.'] });
    const ads = (p.overlays || []).filter(o => o.isFrame && o.coverage < 0.5 && relation(originOf(o.src || '') || '') === 'THIRD_PARTY');
    if (ads.length) benign.push({ id: 'EMBEDDED_THIRD_PARTY_CONTENT', page: route, count: ads.length, note: 'Embedded third-party frames (for example advertisements) that do not cover the page. These are ordinary on their own.' });
  }

  // Redirect behaviour comes from the observed requests, not from text.
  const crossRedirects = (http?.redirects || []).filter(r => r.crossOrigin);
  if (crossRedirects.length >= 2) add({ id: 'REPEATED_REDIRECTS', status: STATUS.INDICATOR, strength: STRENGTH.MEDIUM, group: 'behaviour', page: crossRedirects[0].page, where: 'observed redirects', what: `${crossRedirects.length} requests were redirected to other sites (${[...new Set(crossRedirects.map(r => r.to.split('/')[0]))].slice(0, 3).join(', ')}).`,
    why: 'Several hops between sites is typical of tracking and ad-delivery chains, and also of pages that hide their final destination.', evidenceRefs: [], unknowns: ['Where the visitor would finally land was not followed beyond what the browser itself requested.'] });
  else if (crossRedirects.length === 1) add({ id: 'CROSS_SITE_REDIRECT', status: STATUS.FACT, strength: STRENGTH.WEAK, group: 'behaviour', page: crossRedirects[0].page, where: 'observed redirect', what: `A request was redirected to another site (${crossRedirects[0].to.split('/')[0]}).`, why: 'One cross-site redirect is common (for example sign-in or tracking).', evidenceRefs: [], unknowns: [] });
  const dataSignals = (http?.privacy || []).filter(f => f.level >= 3);
  for (const f of dataSignals.slice(0, 4)) add({ id: f.level >= 4 ? 'SYNTHETIC_VALUE_IN_REQUEST' : 'SENSITIVE_PARAMETER_NAME', status: f.level >= 4 ? STATUS.FACT : STATUS.INDICATOR, strength: f.level >= 4 ? STRENGTH.STRONG : STRENGTH.WEAK, group: 'data', page: f.page || '/', where: `request to ${f.destinationHost}`,
    what: f.explanation, why: f.level >= 4 ? 'Typed input was seen in an outgoing request.' : 'The name of an address parameter hints at a kind of personal data.', evidenceRefs: f.evidenceRefs || [], unknowns: ['Receipt by the destination is not established.'] });

  // Combination: independent kinds of evidence, not the count of features.
  const groups = new Set(signals.filter(s => s.status !== STATUS.FACT || s.strength >= 2).map(s => s.group));
  const score = signals.filter(s => s.status !== STATUS.FACT || s.strength >= 2).reduce((n, s) => n + s.strength, 0);
  const strongOne = signals.some(s => s.strength === STRENGTH.STRONG && s.status === STATUS.INDICATOR);
  let level = 'NONE';
  if (signals.length) level = 'NOTES_ONLY';
  if (score >= 3 && (groups.size >= 2 || strongOne)) level = 'ELEVATED';
  if (groups.size >= 2 && score >= 6) level = 'HIGH';

  const inferences = [];
  const has = id => signals.some(s => s.id === id);
  if (has('FAKE_SYSTEM_WARNING') && (has('DOWNLOAD_DESTINATION_MISMATCH') || has('REPEATED_REDIRECTS'))) inferences.push({ status: STATUS.INFERENCE, text: 'The page tells the visitor their device is at risk and, at the same time, offers a download that comes from elsewhere. Together, this resembles a scareware lure. It is an inference from these observations, not a confirmed finding.', basedOn: ['FAKE_SYSTEM_WARNING', has('DOWNLOAD_DESTINATION_MISMATCH') ? 'DOWNLOAD_DESTINATION_MISMATCH' : 'REPEATED_REDIRECTS'] });
  if (has('REWARD_CLAIM') && (has('DECEPTIVE_CONTROL') || has('LABEL_NAMES_OTHER_SITE') || has('REPEATED_POPUPS'))) inferences.push({ status: STATUS.INFERENCE, text: 'A prize announcement is paired with controls or windows that lead away from the site. This resembles a reward-scam funnel. It is an inference; no payment or form was submitted or observed.', basedOn: ['REWARD_CLAIM'] });
  if (has('SAFETY_CLAIM') && level !== 'NONE' && level !== 'NOTES_ONLY') inferences.push({ status: STATUS.INFERENCE, text: 'Safety is asserted on a page that also shows other indicators. The assertion is the page\'s own statement and does not reduce the concern.', basedOn: ['SAFETY_CLAIM'] });

  return { level, score, groups: [...groups], signals: signals.sort((a, b) => b.strength - a.strength), inferences, benign, deception, pagesAnalysed: pages.length,
    limits: ['Only what was visible and requested while the browser observed the pages is considered.', 'Nothing was clicked to test a claim, and no download, form or permission was accepted.', 'Page wording is read as text; images of text are not read.'] };
}

/** Plain, evidence-backed sentences for the Overview. */
export function explainContent(content, { url = null, dataFlow = null } = {}) {
  const lines = [];
  const urlWeak = !url || !['PHISHING', 'SUSPICIOUS', 'UNDER_REVIEW'].includes(url.classification || url.riskCategory);
  const top = (content.signals || []).filter(s => s.status !== STATUS.FACT || s.strength >= 2).slice(0, 4);
  if (url && urlWeak && top.length) lines.push('The URL itself did not produce a strong phishing signal.');
  if (top.length) {
    const things = top.map(s => s.what.replace(/\.$/, '')).join('; ');
    lines.push(`${url && urlWeak ? 'However, the' : 'The'} rendered page showed: ${things}.`);
  }
  for (const i of content.inferences || []) lines.push(i.text);
  const sensitive = (dataFlow?.privacy || []).filter(f => f.level >= 4);
  if (top.some(s => s.id === 'FAKE_SYSTEM_WARNING' || s.id === 'REWARD_CLAIM') || top.length) {
    if (!sensitive.length) lines.push('No credential or personal-data transmission was observed, so this evidence does not establish credential theft or data loss.');
  }
  if (!top.length && !(content.signals || []).length) lines.push('No deceptive wording, mismatched controls or unwanted windows were observed on the pages inspected. That describes what was seen; it is not a guarantee of safety.');
  return lines;
}

/**
 * The investigation assessment: separate components, none of which replaces the URL model's own verdict. The combined line is
 * context for a reader; it is not a score and does not change how the URL is classified.
 */
export function buildInvestigationAssessment({ url = null, domain = null, http = null, content = null, modeB = null } = {}) {
  const level = (s) => ({ NONE: 'NO_CONCERN', NOTES_ONLY: 'NOTES', ELEVATED: 'ELEVATED', HIGH: 'HIGH' }[s] || 'NOT_ASSESSED');
  const redirectsAcross = (http?.redirects || []).filter(r => r.crossOrigin).length;
  const interactionSignals = (content?.signals || []).filter(s => s.group === 'behaviour' || s.group === 'control');
  const components = {
    urlRisk: { name: 'URL risk', level: url?.riskCategory || url?.classification || 'NOT_ASSESSED', summary: url ? `The URL model and rules reported ${String(url.riskCategory || url.classification || 'no result').toLowerCase().replace(/_/g, ' ')}${Number.isFinite(url.probability) ? ` (probability ${url.probability})` : ''}. This is unchanged by the page investigation.` : 'No URL assessment was available.', basis: 'URL Model 4.0.0 and URL rules' },
    domain: { name: 'Domain and reputation', level: domain?.level || 'NOT_ASSESSED', summary: domain?.summary || 'Domain age and reputation were not looked up in this investigation.', basis: 'Existing domain checks, where they ran' },
    http: { name: 'HTTP findings', level: http?.observed ? (http.health?.level || 'UNKNOWN') : 'NOT_OBSERVED', summary: http?.observed ? `${http.totals.requests} request(s) observed across ${http.pages.length} page(s); ${http.totals.failed} failed. ${http.health?.meaning || ''}` : 'No request inventory was available.',
      basis: modeB?.available ? 'Observed requests and Mode B reconnaissance' : 'Observed requests (Mode B result unavailable)' },
    content: { name: 'Page content', level: level(content?.level), summary: content ? (content.signals.length ? `${content.signals.length} content or behaviour observation(s); ${content.signals.filter(s => s.status === STATUS.INDICATOR).length} indicator(s).` : 'No deceptive wording or controls observed.') : 'Page content was not analysed.', basis: 'Rendered page text, controls and layers' },
    interaction: { name: 'Interaction and navigation', level: interactionSignals.some(s => s.strength >= 2) ? 'NOTES' : 'NO_CONCERN', summary: interactionSignals.length ? `${interactionSignals.length} observation(s) about controls, windows or layers${redirectsAcross ? `; ${redirectsAcross} cross-site redirect(s)` : ''}.` : (redirectsAcross ? `${redirectsAcross} cross-site redirect(s) were observed.` : 'No unusual navigation or unwanted windows observed.'), basis: 'Observed controls, windows and redirects' },
    dataFlow: { name: 'Data flow', level: http?.privacyLevels ? (http.privacyLevels[4] ? 'SYNTHETIC_VALUE_SEEN' : http.privacyLevels[3] ? 'POTENTIAL_EXPOSURE' : http.privacyLevels[2] || http.privacyLevels[1] ? 'EXTERNAL_DEPENDENCIES' : 'NONE_OBSERVED') : 'NOT_OBSERVED',
      summary: http?.privacyLevels ? `External dependencies: ${http.privacyLevels[1]}; cross-origin requests: ${http.privacyLevels[2]}; potential exposures: ${http.privacyLevels[3]}; synthetic values seen in requests: ${http.privacyLevels[4]}. A confirmed incident cannot be established from here.` : 'No data-flow observations.', basis: 'Observed requests; names of parameters only' }
  };
  const explanation = content ? explainContent(content, { url, dataFlow: http }) : [];
  const combinedLevel = content?.level === 'HIGH' ? 'HIGH_CONCERN_FROM_CONTENT' : content?.level === 'ELEVATED' ? 'ELEVATED_CONCERN_FROM_CONTENT' : (['PHISHING', 'SUSPICIOUS'].includes(url?.riskCategory || url?.classification) ? 'URL_INDICATORS_ONLY' : (content?.signals?.length ? 'OBSERVATIONS_ONLY' : (http?.observed || content ? 'NO_CONCERN_OBSERVED' : 'NOT_ASSESSED')));
  const headline = {
    HIGH_CONCERN_FROM_CONTENT: 'Several independent signs of a deceptive page were observed',
    ELEVATED_CONCERN_FROM_CONTENT: 'Page behaviour warrants attention',
    URL_INDICATORS_ONLY: 'URL indicators only; the page showed nothing further',
    OBSERVATIONS_ONLY: 'Observations noted; they do not add up to a concern',
    NO_CONCERN_OBSERVED: 'No concerning behaviour observed on the pages inspected',
    NOT_ASSESSED: 'Not enough was observed to assess the page'
  }[combinedLevel];
  return { components, combined: { level: combinedLevel, headline, explanation, note: 'This combines context from the components. It is not a score, and it does not replace or override the URL model\'s classification.' } };
}
