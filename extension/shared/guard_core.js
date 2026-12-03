/**
 * Trust Layer guard core: the decisions behind Quiet-by-default, Link Lens, Credential Guard and My Sites Guard.
 *
 * Pure functions only. No DOM, no network, no chrome.* APIs, no storage. Where the URL engine is needed it is passed in
 * (the background owns it), so this file adds no second classifier: every risk statement here is the existing URL
 * Intelligence V2 result (CanonicalUrlParser, BrandRegistry, URLDecisionEngine) combined with page metadata.
 *
 * Privacy contract, enforced by the shape of the inputs: forms are described by method, action and field KINDS and
 * names; nothing here accepts, returns or stores a field value.
 */
(() => {
  const SEVERITY = Object.freeze({ NONE: 0, CAUTION: 1, WARNING: 2, CRITICAL: 3 });
  const SEVERITY_NAME = Object.freeze(['NONE', 'CAUTION', 'WARNING', 'CRITICAL']);
  const maxSeverity = (...values) => Math.max(0, ...values.filter(Number.isFinite));

  const LOCAL_HOST = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\]|[^.]+\.localhost)$/i;
  const FILE_EXTENSIONS = /\.(pdf|docx?|xlsx?|pptx?|csv|txt|zip|png|jpe?g|gif|svg|mp[34]|exe|js|css|html?|json|xml)$/i;
  const clip = (value, n = 120) => String(value ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);

  // ── URL anatomy, from the existing parser ─────────────────────────────────────────────────────────────────────────
  /** What an address is made of, with the real registrable domain separated from any prefix that could mislead. */
  function anatomyOf(engine, rawUrl, baseUrl) {
    let absolute;
    try { absolute = new URL(rawUrl, baseUrl).href; } catch { return { ok: false, reason: 'unparseable' }; }
    const parsed = engine.CanonicalUrlParser.parse(absolute);
    if (!parsed?.isValid || !parsed.hostname) return { ok: false, reason: 'unparseable' };
    const url = new URL(absolute);
    const registrable = parsed.registrableDomain || parsed.hostname;
    const host = parsed.hostname;
    const prefix = host.endsWith(`.${registrable}`) ? host.slice(0, host.length - registrable.length - 1) : '';
    return { ok: true, href: absolute, origin: url.origin, protocol: url.protocol, https: url.protocol === 'https:', hostname: host, registrableDomain: registrable, prefix,
      publicSuffix: parsed.publicSuffix || '', isIp: Boolean(parsed.isIp), isPunycode: Boolean(parsed.isPunycode), path: clip(`${url.pathname}`, 80), local: LOCAL_HOST.test(url.hostname) };
  }

  /** The earlier word of a prefix that names a brand or looks like another domain ("paypal.com.evil.top"). */
  function misleadingPrefix(engine, anatomy) {
    if (!anatomy?.ok || !anatomy.prefix) return null;
    const lower = anatomy.prefix.toLowerCase();
    for (const word of lower.split(/[.\-_]/).filter(w => w.length >= 4)) {
      const brand = brandForWord(engine, word);
      if (brand && !isOfficialFor(brand, anatomy.registrableDomain)) return { kind: 'BRAND_IN_PREFIX', brand: brand.name, text: anatomy.prefix };
    }
    if (/(^|\.)[a-z0-9-]+\.(com|net|org|co|in|io)(\.|$)/.test(lower)) return { kind: 'DOMAIN_IN_PREFIX', text: anatomy.prefix };
    return null;
  }

  // ── Brands, from the existing registry ───────────────────────────────────────────────────────────────────────────
  const brandForWord = (engine, word) => {
    const w = String(word || '').toLowerCase();
    if (w.length < 4) return null;
    const brand = engine.BrandRegistry.findBrandByName(w);
    return brand && (brand.keywords || []).includes(w) ? brand : null;
  };
  const isOfficialFor = (brand, registrable) => (brand.officialDomains || []).some(d => registrable === d || registrable.endsWith(`.${d}`));
  /** The brand a piece of page wording claims to be, by whole word only. */
  function brandInText(engine, text) {
    for (const word of String(text || '').toLowerCase().match(/[a-z0-9]{4,}/g) || []) { const brand = brandForWord(engine, word); if (brand) return brand; }
    return null;
  }
  const mentionsDomain = text => { for (const m of String(text || '').toLowerCase().matchAll(/\b([a-z0-9-]{2,}(?:\.[a-z0-9-]{2,})+)\b/g)) if (!FILE_EXTENSIONS.test(m[1])) return m[1]; return null; };

  // ── The existing URL assessment, reduced to what the guard shows ──────────────────────────────────────────────────
  function assessUrl(engine, safeUrl) {
    let result;
    try { result = engine.URLDecisionEngine.evaluateUrl({ targetUrl: safeUrl }); } catch { return null; }
    const rules = (result.rules?.rulesTriggered || []).slice().sort((a, b) => (b.contribution || 0) - (a.contribution || 0));
    const top = rules[0] ? { name: String(rules[0].name || rules[0].ruleId || '').slice(0, 60), points: Number.isFinite(rules[0].contribution) ? rules[0].contribution : null, explanation: clip(rules[0].explanation, 200) } : null;
    const ml = result.ml?.status === 'SUCCESS' && !result.ml.abstain ? { probabilityPhishing: result.ml.probabilityPhishing ?? null, version: result.ml.modelVersion || null } : null;
    return { decision: result.decision || 'INSUFFICIENT_INFORMATION', riskCategory: result.riskCategory || 'INSUFFICIENT_EVIDENCE', riskIndex: result.riskIndex ?? null, ruleScore: result.rules?.ruleScore ?? 0,
      rulesTriggered: rules.length, topRule: top, model: ml, impersonation: result.identity?.isImpersonation ? { brand: result.identity.targetedBrand, type: result.identity.impersonationType } : null,
      modelVersion: result.ml?.modelVersion || engine.modelVersion || null };
  }
  const severityOfCategory = category => ({ HIGH_RISK: SEVERITY.WARNING, SUSPICIOUS: SEVERITY.WARNING, CAUTION: SEVERITY.CAUTION }[category] || SEVERITY.NONE);

  // ── Link Lens ─────────────────────────────────────────────────────────────────────────────────────────────────────
  /**
   * @param {object} engine URL Intelligence V2
   * @param {{ href: string, text: string, pageUrl: string, assessment?: object|null }} link
   */
  function assessLink(engine, { href, text, pageUrl, assessment = null }) {
    const anatomy = anatomyOf(engine, href, pageUrl);
    if (!anatomy.ok || !/^https?:$/.test(anatomy.protocol)) return { ok: false, severity: SEVERITY.NONE, noteworthy: false, reason: 'not a web address' };
    const page = anatomyOf(engine, pageUrl);
    const external = Boolean(page.ok) && page.registrableDomain !== anatomy.registrableDomain;
    const visible = clip(text, 100);
    const result = assessment || null;
    let mismatch = null;
    const named = mentionsDomain(visible);
    if (named && external) {
      const claimed = engine.CanonicalUrlParser.parse(`https://${named}/`);
      if (claimed?.isValid && claimed.registrableDomain && claimed.registrableDomain !== anatomy.registrableDomain) mismatch = { kind: 'TEXT_NAMES_OTHER_SITE', claimed: claimed.registrableDomain, actual: anatomy.registrableDomain };
    }
    if (!mismatch && external) {
      const brand = brandInText(engine, visible);
      if (brand && !isOfficialFor(brand, anatomy.registrableDomain)) mismatch = { kind: 'TEXT_NAMES_BRAND', claimed: brand.name, actual: anatomy.registrableDomain };
    }
    const prefix = misleadingPrefix(engine, anatomy);
    const base = result ? severityOfCategory(result.riskCategory) : SEVERITY.NONE;
    let severity = base;
    if (mismatch) severity = Math.max(severity, base >= SEVERITY.WARNING ? SEVERITY.CRITICAL : base >= SEVERITY.CAUTION ? SEVERITY.WARNING : SEVERITY.CAUTION);
    if (prefix && severity === SEVERITY.NONE) severity = SEVERITY.CAUTION;
    if (!anatomy.https && !anatomy.local && severity === SEVERITY.NONE && external) severity = SEVERITY.CAUTION;
    return { ok: true, severity, severityName: SEVERITY_NAME[severity], noteworthy: severity >= SEVERITY.CAUTION || Boolean(mismatch) || Boolean(prefix), text: visible, anatomy, mismatch, prefix, external,
      assessment: result, insecure: !anatomy.https && !anatomy.local };
  }

  // ── Credential Guard ──────────────────────────────────────────────────────────────────────────────────────────────
  const FIELD_KINDS = Object.freeze({ PASSWORD: 'PASSWORD', OTP: 'OTP', PAYMENT: 'PAYMENT' });
  /** Describes a field from attributes only. Never from its value. */
  function fieldKindOf({ type = '', name = '', id = '', autocomplete = '', placeholder = '', label = '', inputMode = '' } = {}) {
    const t = String(type).toLowerCase(), ac = String(autocomplete).toLowerCase();
    const d = `${name} ${id} ${placeholder} ${label}`.toLowerCase().replace(/[_-]+/g, ' ');
    if (t === 'password' || /current-password|new-password/.test(ac)) return FIELD_KINDS.PASSWORD;
    if (/one-time-code/.test(ac) || /\b(otp|one[ -]?time|verification[ -]?code|2fa|mfa|totp|security[ -]?code|auth(?:entication)?[ -]?code)\b/.test(d)) return FIELD_KINDS.OTP;
    if (/^cc-/.test(ac) || /\b(card[ -]?number|cardnumber|cc[ -]?num|cvv|cvc|card[ -]?code|expiry|exp[ -]?date)\b/.test(d)) return FIELD_KINDS.PAYMENT;
    return null;
  }

  /**
   * @param {object} engine
   * @param {{ pageUrl: string, fieldKind: string, form: { method?: string, actionUrl?: string|null, actionConfigured?: boolean }|null, claims: string[], pageAssessment?: object|null, pinned?: object|null }} ctx
   */
  function assessCredentialContext(engine, { pageUrl, fieldKind, form, claims = [], pageAssessment = null, destinationAssessment = null }) {
    const page = anatomyOf(engine, pageUrl);
    if (!page.ok || page.local) return { severity: SEVERITY.NONE, severityName: 'NONE', reasons: [], evidence: [], limits: [] };  // local development pages are never judged
    const actionAnatomy = form?.actionConfigured && form.actionUrl ? anatomyOf(engine, form.actionUrl, pageUrl) : null;
    const crossOrigin = Boolean(actionAnatomy?.ok) && actionAnatomy.origin !== page.origin;
    const crossSite = Boolean(actionAnatomy?.ok) && actionAnatomy.registrableDomain !== page.registrableDomain;
    const provider = actionAnatomy?.ok ? engine.BrandRegistry.classifyProvider(actionAnatomy.hostname) : null;
    const destBrand = actionAnatomy?.ok ? engine.BrandRegistry.findBrandByDomain(actionAnatomy.registrableDomain) : null;
    // A hand-off to a known payment or identity provider, or to the official domain of a known brand, is ordinary integration.
    const trustedHandoff = crossSite && Boolean((provider && provider.isKnownProvider) || destBrand);
    const unexplainedCrossSite = crossSite && !trustedHandoff;
    let brand = null; for (const claim of claims) { brand = brandInText(engine, claim); if (brand) break; }
    const brandMismatch = Boolean(brand) && !isOfficialFor(brand, page.registrableDomain);
    const insecurePage = !page.https && !page.local;
    const insecureAction = Boolean(actionAnatomy?.ok) && !actionAnatomy.https && !actionAnatomy.local;
    const category = pageAssessment?.riskCategory || 'INSUFFICIENT_EVIDENCE';
    const urlSeverity = severityOfCategory(category);
    // Where the form sends data is judged on its own address too, by the same URL assessment: a form that sends to a site that shows signs of deception is a concern even on a page that looks ordinary.
    const destSeverity = unexplainedCrossSite ? severityOfCategory(destinationAssessment?.riskCategory) : SEVERITY.NONE;

    let severity = SEVERITY.NONE;
    if (brandMismatch && (unexplainedCrossSite || insecurePage || insecureAction || urlSeverity >= SEVERITY.WARNING)) severity = SEVERITY.CRITICAL;
    else if (urlSeverity >= SEVERITY.WARNING && (unexplainedCrossSite || insecurePage)) severity = SEVERITY.CRITICAL;
    // The URL result alone, with nothing else about the page or form, is a note: path words can look alarming on an honest site.
    else if (brandMismatch || insecurePage || insecureAction || (unexplainedCrossSite && urlSeverity >= SEVERITY.CAUTION)) severity = SEVERITY.WARNING;
    else if (unexplainedCrossSite || urlSeverity >= SEVERITY.CAUTION) severity = SEVERITY.CAUTION;
    if (destSeverity >= SEVERITY.WARNING) severity = Math.max(severity, (brandMismatch || urlSeverity >= SEVERITY.CAUTION) ? SEVERITY.CRITICAL : SEVERITY.WARNING);

    const evidence = [{ label: 'Page address', detail: `${page.prefix ? `${page.prefix}.` : ''}${page.registrableDomain}`, status: 'OBSERVED' }];
    evidence.push({ label: 'Connection', detail: page.https ? 'HTTPS' : (page.local ? 'local development' : 'not encrypted (HTTP)'), status: 'OBSERVED' });
    if (form) evidence.push({ label: 'Form', detail: `${(form.method || 'GET').toUpperCase()} to ${actionAnatomy?.ok ? actionAnatomy.origin.replace(/^https?:\/\//, '') : 'this same page (no explicit destination)'}`, status: 'OBSERVED' });
    if (crossOrigin) evidence.push({ label: 'Destination', detail: trustedHandoff ? `another site, a recognised ${provider?.name || destBrand?.name || 'provider'}` : 'another site (not recognised)', status: 'OBSERVED' });
    if (brand) evidence.push({ label: 'Page wording', detail: `${brand.name}${brandMismatch ? ', but the address is not an official domain' : ', and the address is official'}`, status: 'INFERRED' });
    if (destSeverity >= SEVERITY.WARNING) evidence.push({ label: 'Destination assessment', detail: `${String(destinationAssessment.riskCategory).toLowerCase().replace(/_/g, ' ')}${destinationAssessment.topRule ? `, top rule ${destinationAssessment.topRule.name}` : ''}`, status: 'OBSERVED' });
    if (pageAssessment) evidence.push({ label: 'URL assessment', detail: `${String(category).toLowerCase().replace(/_/g, ' ')}${pageAssessment.topRule ? `, top rule ${pageAssessment.topRule.name}` : ''}`, status: 'OBSERVED' });

    const what = fieldKind === FIELD_KINDS.PASSWORD ? 'credentials' : fieldKind === FIELD_KINDS.OTP ? 'a verification code' : 'payment details';
    const parts = [];
    if (brandMismatch) parts.push(`This page appears to represent ${brand.name}, but it is hosted on an unrelated domain (${page.registrableDomain})`);
    else if (urlSeverity >= SEVERITY.WARNING) parts.push(`The address of this page (${page.registrableDomain}) shows signs of deception`);
    else if (insecurePage) parts.push('This page asks for sensitive input over an unencrypted connection');
    else if (unexplainedCrossSite) parts.push(destSeverity >= SEVERITY.WARNING ? `This form sends its contents to a site that shows signs of deception (${actionAnatomy.registrableDomain})` : 'This form sends its contents to another site');
    if (brandMismatch || urlSeverity >= SEVERITY.WARNING) {
      if (unexplainedCrossSite) parts.push(`sends the form to another origin (${actionAnatomy.hostname})`);
      else if (insecurePage || insecureAction) parts.push('does not use an encrypted connection');
    }
    const headline = severity === SEVERITY.NONE ? '' : `${parts.join(' and ')}. Verify the destination before entering ${what}.`;
    const reasons = []; if (destSeverity >= SEVERITY.WARNING) reasons.push('DESTINATION_SHOWS_DECEPTION'); if (brandMismatch) reasons.push('BRAND_DOMAIN_MISMATCH'); if (unexplainedCrossSite) reasons.push('CROSS_SITE_FORM'); if (insecurePage) reasons.push('INSECURE_PAGE'); if (insecureAction) reasons.push('INSECURE_FORM_ACTION'); if (urlSeverity >= SEVERITY.CAUTION) reasons.push(`URL_${category}`);
    return { severity, severityName: SEVERITY_NAME[severity], headline, reasons, evidence, brand: brand ? { name: brand.name, official: !brandMismatch } : null, crossOrigin, crossSite, trustedHandoff,
      limits: ['Only the page address, wording and form configuration were read. No field value was read or stored.', 'This is not a statement that the site is safe or unsafe.'] };
  }

  // ── Quiet by default ──────────────────────────────────────────────────────────────────────────────────────────────
  /** Which surface a finding earns. Critical findings are never suppressed; a per-site mute only quietens ordinary ones. */
  function surfaceFor(severity, { muted = false } = {}) {
    if (severity >= SEVERITY.CRITICAL) return { surface: 'STRONG', suppressible: false };
    if (severity === SEVERITY.WARNING) return { surface: muted ? 'BADGE' : 'BANNER', suppressible: true };
    if (severity === SEVERITY.CAUTION) return { surface: muted ? 'NONE' : 'BADGE', suppressible: true };
    return { surface: 'NONE', suppressible: true };
  }
  const todayKey = (now = Date.now()) => new Date(now).toISOString().slice(0, 10);
  /** Minimum local counters: a count per kind for today, nothing about which sites. */
  function bumpCounters(daily, kind, now = Date.now()) {
    const day = todayKey(now);
    const base = daily && daily.date === day ? { ...daily } : { date: day, urlsChecked: 0, linksFlagged: 0, credentialWarnings: 0, criticalWarnings: 0 };
    if (kind in base) base[kind] = Math.min(1_000_000, (base[kind] || 0) + 1);
    return base;
  }

  // ── My Sites Guard ────────────────────────────────────────────────────────────────────────────────────────────────
  /** A canonical description of a form from structure only: method, where it goes, and the KINDS and names of its fields. */
  function fingerprintInput(form) {
    const fields = (form.fields || []).map(f => `${clip(f.kind || f.type, 16).toLowerCase()}:${clip(f.name, 32).toLowerCase()}`).sort();
    return `${String(form.method || 'GET').toUpperCase()}|${form.actionOrigin || 'self'}|${fields.join(',')}`;
  }
  const hex = buffer => [...new Uint8Array(buffer)].map(b => b.toString(16).padStart(2, '0')).join('');
  async function fingerprint(form, subtle = globalThis.crypto?.subtle) {
    const input = fingerprintInput(form);
    if (!subtle) return input.length.toString(16);
    return hex(await subtle.digest('SHA-256', new TextEncoder().encode(input))).slice(0, 24);
  }
  /** Differences between what the user approved and what the page shows now. Only credential forms matter. */
  function compareToBaseline(baseline, current) {
    const drift = [];
    const approvedOrigins = new Set(baseline.approvedActionOrigins || []);
    const approvedPrints = new Set((baseline.forms || []).map(f => f.fingerprint));
    for (const form of current) {
      if (!form.hasCredentialField) continue;
      const origin = form.actionOrigin || 'self';
      if (origin !== 'self' && !approvedOrigins.has(origin)) drift.push({ kind: 'ACTION_ORIGIN_CHANGED', actionOrigin: origin, approved: [...approvedOrigins].slice(0, 4), severity: SEVERITY.CRITICAL });
      else if (!approvedPrints.has(form.fingerprint)) drift.push({ kind: 'FORM_STRUCTURE_CHANGED', actionOrigin: origin, severity: SEVERITY.CAUTION });
    }
    return drift;
  }
  const CONFUSABLE = [['rn', 'm'], ['vv', 'w'], ['cl', 'd'], ['0', 'o'], ['1', 'l'], ['i', 'l'], ['5', 's'], ['3', 'e'], ['q', 'g']];
  const skeleton = label => { let s = String(label || '').toLowerCase().replace(/[-_]/g, ''); for (const [a, b] of CONFUSABLE) s = s.split(a).join(b); return s; };
  function editDistance(a, b) {
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...new Array(b.length).fill(0)]);
    for (let j = 1; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) {
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
    return d[a.length][b.length];
  }
  /** Is this registrable domain a near copy of one the user pinned? Never true for the pinned domain itself. */
  function lookalikeOf(pinnedDomains, registrable) {
    const candidate = String(registrable || '').toLowerCase();
    for (const pinned of pinnedDomains) {
      if (candidate === pinned || candidate.endsWith(`.${pinned}`)) return null;
      const [pl, ...pt] = pinned.split('.'), [cl, ...ct] = candidate.split('.');
      if (!pl || !cl || pl.length < 4) continue;
      if (skeleton(pl) === skeleton(cl) && pl !== cl) return { pinned, kind: 'CONFUSABLE_CHARACTERS' };
      if (pl.length >= 5 && editDistance(pl, cl) <= 1 && pl !== cl) return { pinned, kind: 'ONE_CHARACTER_AWAY' };
      if (pl === cl && pt.join('.') !== ct.join('.')) return { pinned, kind: 'SAME_NAME_OTHER_ENDING' };
    }
    return null;
  }

  // ── False-alarm report: a local file the person chooses to save ───────────────────────────────────────────────────────────
  // A finding is reduced to an allow-listed summary the moment it is raised, so the report can only ever contain these fields.
  function findingSummary(kind, d = {}) {
    const a = d.assessment || null;
    return { kind, severity: SEVERITY_NAME[d.severity] || 'NONE', headline: clip(d.headline, 400), reasons: (d.reasons || []).slice(0, 8).map(r => clip(r, 60)),
      evidence: (d.evidence || []).slice(0, 10).map(e => ({ label: clip(e.label, 60), detail: clip(e.detail, 200), status: clip(e.status, 12) })),
      assessment: a ? { riskCategory: clip(a.riskCategory, 30), riskIndex: Number.isFinite(a.riskIndex) ? a.riskIndex : null, ruleScore: Number.isFinite(a.ruleScore) ? a.ruleScore : null,
        topRule: a.topRule ? { name: clip(a.topRule.name, 60), points: Number.isFinite(a.topRule.points) ? a.topRule.points : null } : null, modelPhishingScore: a.model && Number.isFinite(a.model.probabilityPhishing) ? a.model.probabilityPhishing : null } : null,
      fieldKind: d.fieldKind ? clip(d.fieldKind, 12) : null, inFrame: d.inFrame === true };
  }
  const withoutQuery = raw => { try { const u = new URL(raw); u.search = ''; u.hash = ''; u.username = ''; u.password = ''; return u.href; } catch { return null; } };
  /**
   * @param {{ finding: object, subject: { registrableDomain?: string, hostname?: string, address?: string }, includeAddress?: boolean, note?: string, versions?: { extension?: string, model?: string }, now?: number }} input
   * The report names only the flagged page's site (and, only if asked, its path without query or fragment). It never holds other
   * pages, tabs or history, a field value, page text, or a secret.
   */
  function buildFalseAlarmReport({ finding, subject = {}, includeAddress = false, note = '', versions = {}, now = Date.now() }) {
    const address = includeAddress ? withoutQuery(subject.address) : null;
    return { schema: 'trustlayer.false-alarm.v1', createdAt: new Date(now).toISOString(), extensionVersion: clip(versions.extension, 20), urlModelVersion: clip(versions.model, 20), note: clip(note, 500),
      subject: { registrableDomain: clip(subject.registrableDomain, 120), hostname: clip(subject.hostname, 160), ...(address ? { addressWithoutQuery: clip(address, 300) } : {}) }, finding,
      includes: ['the flagged finding as described above', 'the site it was raised on', 'your note, if you wrote one'],
      excludes: ['browsing history', 'other tabs and pages', 'field values, passwords, one-time codes, card numbers', 'page text', 'query strings and fragments'] };
  }

  /** Whether an address belongs to the person's own Trust Layer Console: the exact origin set under Settings, with the loopback names treated as one. Any other port or host is not. */
  function isOwnConsole(url, consoleUrl) {
    const key = value => { try { const u = new URL(value); if (!/^https?:$/.test(u.protocol) || u.username || u.password) return null; const host = ['localhost', '[::1]'].includes(u.hostname) ? '127.0.0.1' : u.hostname; return `${u.protocol}//${host}:${u.port || (u.protocol === 'https:' ? 443 : 80)}`; } catch { return null; } };
    const mine = key(consoleUrl || 'http://127.0.0.1:3000'); return Boolean(mine) && key(url) === mine;
  }

  globalThis.TrustLayerGuard = Object.freeze({ isOwnConsole, findingSummary, buildFalseAlarmReport, SEVERITY, SEVERITY_NAME, maxSeverity, FIELD_KINDS, anatomyOf, misleadingPrefix, brandInText, assessUrl, assessLink, fieldKindOf, assessCredentialContext, surfaceFor, todayKey, bumpCounters,
    fingerprintInput, fingerprint, compareToBaseline, skeleton, editDistance, lookalikeOf, clip });
})();
