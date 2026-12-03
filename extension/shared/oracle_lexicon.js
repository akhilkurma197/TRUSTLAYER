/**
 * Scam Oracle: versioned context data and the evidence lexicon.
 *
 * Page wording is UNTRUSTED INPUT. Nothing here follows or executes what a page says: wording is only matched against fixed patterns, and what
 * leaves this file is a short list of NORMALISED CONCEPT IDS with counts (never the matched text, never the page text). A concept is one kind of
 * evidence; the playbooks decide what a combination of them means.
 *
 * Pure: no DOM, no network, no chrome APIs, no storage. Loaded in the page (to scan text) and in the service worker (to test).
 */
(() => {
  const VERSION = 1;

  // ── Context data: who an organisation really is. Used only to tell "claims to be X" from "is X". ─────────────────────────────
  const ORGANISATIONS = [
    { id: 'carrier:dhl', kind: 'CARRIER', names: ['dhl'], domains: ['dhl.com', 'dhl.de', 'dhl.co.uk', 'dhl.com.au'] },
    { id: 'carrier:fedex', kind: 'CARRIER', names: ['fedex'], domains: ['fedex.com'] },
    { id: 'carrier:ups', kind: 'CARRIER', names: ['ups', 'united parcel service'], domains: ['ups.com'] },
    { id: 'carrier:usps', kind: 'CARRIER', names: ['usps', 'us postal service', 'united states postal service'], domains: ['usps.com'] },
    { id: 'carrier:royalmail', kind: 'CARRIER', names: ['royal mail'], domains: ['royalmail.com'] },
    { id: 'carrier:indiapost', kind: 'CARRIER', names: ['india post', 'speed post'], domains: ['indiapost.gov.in', 'epostoffice.gov.in'] },
    { id: 'carrier:bluedart', kind: 'CARRIER', names: ['blue dart', 'bluedart'], domains: ['bluedart.com'] },
    { id: 'carrier:delhivery', kind: 'CARRIER', names: ['delhivery'], domains: ['delhivery.com'] },
    { id: 'carrier:dtdc', kind: 'CARRIER', names: ['dtdc'], domains: ['dtdc.in', 'dtdc.com'] },
    { id: 'carrier:aramex', kind: 'CARRIER', names: ['aramex'], domains: ['aramex.com'] },
    { id: 'carrier:auspost', kind: 'CARRIER', names: ['australia post', 'auspost'], domains: ['auspost.com.au'] },
    { id: 'bank:sbi', kind: 'BANK', names: ['state bank of india', 'sbi', 'yono'], domains: ['sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.com', 'sbi.bank.in'] },
    { id: 'bank:hdfc', kind: 'BANK', names: ['hdfc bank', 'hdfc'], domains: ['hdfcbank.com', 'hdfc.com'] },
    { id: 'bank:icici', kind: 'BANK', names: ['icici bank', 'icici'], domains: ['icicibank.com'] },
    { id: 'bank:axis', kind: 'BANK', names: ['axis bank'], domains: ['axisbank.com'] },
    { id: 'bank:kotak', kind: 'BANK', names: ['kotak mahindra', 'kotak bank', 'kotak'], domains: ['kotak.com'] },
    { id: 'bank:pnb', kind: 'BANK', names: ['punjab national bank'], domains: ['pnbindia.in'] },
    { id: 'bank:bob', kind: 'BANK', names: ['bank of baroda'], domains: ['bankofbaroda.in', 'bankofbaroda.com'] },
    { id: 'bank:canara', kind: 'BANK', names: ['canara bank'], domains: ['canarabank.com'] },
    { id: 'bank:paytm', kind: 'BANK', names: ['paytm payments bank', 'paytm'], domains: ['paytm.com', 'paytmbank.com'] },
    { id: 'bank:chase', kind: 'BANK', names: ['chase bank', 'jpmorgan chase', 'chase'], domains: ['chase.com', 'jpmorganchase.com', 'jpmorgan.com'] },
    { id: 'bank:bofa', kind: 'BANK', names: ['bank of america'], domains: ['bankofamerica.com', 'bofa.com'] },
    { id: 'bank:wellsfargo', kind: 'BANK', names: ['wells fargo'], domains: ['wellsfargo.com'] },
    { id: 'bank:citi', kind: 'BANK', names: ['citibank', 'citi bank'], domains: ['citi.com', 'citibank.com'] },
    { id: 'bank:hsbc', kind: 'BANK', names: ['hsbc'], domains: ['hsbc.com', 'hsbc.co.uk', 'hsbc.co.in'] },
    { id: 'bank:barclays', kind: 'BANK', names: ['barclays'], domains: ['barclays.co.uk', 'barclays.com'] },
    { id: 'bank:lloyds', kind: 'BANK', names: ['lloyds bank'], domains: ['lloydsbank.com', 'lloydsbank.co.uk'] },
    { id: 'bank:natwest', kind: 'BANK', names: ['natwest'], domains: ['natwest.com'] },
    { id: 'tech:microsoft', kind: 'TECH', names: ['microsoft', 'windows security', 'windows defender'], domains: ['microsoft.com', 'live.com', 'office.com', 'windows.com'] },
    { id: 'tech:apple', kind: 'TECH', names: ['apple support', 'apple'], domains: ['apple.com', 'icloud.com'] }
  ];
  /** Remote-access tools. Visiting one is ordinary (IT staff, family help); it is only one signal among others. */
  const REMOTE_ACCESS_DOMAINS = ['anydesk.com', 'teamviewer.com', 'rustdesk.com', 'splashtop.com', 'screenconnect.com', 'connectwise.com', 'logmein.com', 'gotoassist.com', 'getscreen.me', 'ultraviewer.net', 'supremocontrol.com', 'remotepc.com', 'ammyy.com', 'dwservice.net'];
  const REMOTE_ACCESS_STRICT = REMOTE_ACCESS_DOMAINS;
  /** Embedded verification widgets an ordinary CAPTCHA comes from. */
  const KNOWN_CAPTCHA_HOSTS = ['google.com/recaptcha', 'recaptcha.net', 'hcaptcha.com', 'challenges.cloudflare.com', 'arkoselabs.com', 'geetest.com'];

  // ── The lexicon ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  // strength: how much one sighting of this wording says by itself, 0..1. Ordinary words are weak on purpose.
  const c = (id, strength, ...patterns) => ({ id, strength, patterns: patterns.map(p => new RegExp(p, 'gi')) });
  const CURRENCY = '(?:₹|rs\\.?|inr|\\$|£|€|usd|eur|gbp)';
  const CONCEPTS = [
    // pressure and consequence (shared)
    c('pressure.deadline', 0.45, '\\b(?:within|in|before)\\s+(?:the\\s+next\\s+)?\\d{1,2}\\s*(?:hours?|hrs?|minutes?|mins?)\\b', '\\b(?:last chance|final notice|act now|act immediately|immediate action|urgent(?:ly)?|expires?\\s+(?:today|tonight|soon|in)|before midnight|today only|time[- ]sensitive)\\b'),
    c('pressure.consequence', 0.45, '\\b(?:will|shall|may)\\s+be\\s+(?:suspended|blocked|returned to sender|returned|cancelled|closed|terminated|deactivated|frozen|forfeited|disabled|locked)\\b', '\\bfailure to .{0,60}(?:will|may) result\\b'),

    // parcel-fee
    c('delivery.failure_claim', 0.55, '\\b(?:delivery|parcel|package|shipment|consignment|courier)\\b.{0,50}\\b(?:failed|unsuccessful|could not be (?:delivered|completed)|couldn.?t be (?:delivered|completed)|unable to (?:be )?deliver\\w*|undeliverable|not delivered|missed)\\b', '\\b(?:failed|missed|unsuccessful) delivery(?: attempt)?\\b', '\\bwe (?:were )?(?:unable|not able) to deliver\\b'),
    c('delivery.held_claim', 0.5, '\\b(?:parcel|package|shipment|consignment)\\b.{0,50}\\b(?:on hold|is held|has been held|held at|awaiting (?:payment|release|confirmation|your)|pending (?:delivery|release|payment))\\b', '\\b(?:re-?deliver\\w*|re-?schedule (?:the )?delivery|delivery retry|reattempt delivery)\\b'),
    c('delivery.tracking_view', 0.1, '\\b(?:track (?:your )?(?:parcel|package|shipment|order)|tracking (?:number|id|status)|out for delivery|estimated delivery|delivered on|in transit)\\b'),
    c('fee.customs_or_delivery', 0.5, '\\b(?:customs|import duty|duties|handling|redelivery|re-delivery|delivery|shipping|clearance|postage|release)\\s+(?:fee|fees|charge|charges|duty|payment)\\b', '\\b(?:pay|payment of|fee of|charge of|only)\\s+(?:a\\s+)?(?:small\\s+)?(?:fee|charge)\\b'),
    c('fee.small_amount', 0.35, `${CURRENCY}\\s?\\d{1,3}(?:\\.\\d{1,2})?\\b(?!\\d)`, `\\b\\d{1,3}(?:\\.\\d{1,2})?\\s?(?:rupees|inr|usd|dollars|pounds|gbp|euros)\\b`),
    c('payment.request_text', 0.4, '\\b(?:pay(?:ment)?|settle|remit)\\b.{0,40}\\b(?:now|to (?:release|continue|receive|proceed|reschedule)|before|within)\\b', '\\b(?:enter|provide|confirm)\\b.{0,25}\\b(?:card (?:details|number)|payment (?:details|information)|credit card|debit card)\\b'),
    c('card.verification_text', 0.45, '\\b(?:verify|confirm|validate|authenticate)\\b.{0,25}\\b(?:your )?(?:card|payment method|credit card|debit card)\\b', '\\b(?:card verification|3-?d secure|secure(?:d)? payment verification)\\b'),
    c('otp.request_text', 0.5, '\\b(?:enter|provide|confirm|verify|submit|share)\\b.{0,35}\\b(?:otp|one[- ]time (?:password|code|pin|passcode)|verification code|authentication code|sms code|security code)\\b', '\\b(?:otp|one[- ]time (?:password|code)|verification code)\\b.{0,20}\\b(?:has been|was|is being) sent\\b'),

    // fake KYC
    c('kyc.update_request', 0.5, '\\bkyc\\b.{0,70}\\b(?:update|updat\\w+|verify|verification|expired|expir\\w+|pending|incomplete|renew\\w*|re-?kyc|mandatory|compulsory)\\b', '\\b(?:update|complete|verify|renew|re-?do)\\b.{0,30}\\bkyc\\b', '\\bknow your customer\\b.{0,50}\\b(?:update|expired|pending|verification)\\b'),
    c('account.suspension_claim', 0.55, '\\b(?:account|card|wallet|upi|net ?banking|internet banking|mobile banking|netbanking)\\b.{0,60}\\b(?:suspend\\w*|blocked|restricted|frozen|deactivat\\w+|limited|locked|will be (?:closed|blocked|suspended)|has been (?:blocked|restricted|suspended))\\b'),
    c('identity.document_request', 0.45, '\\b(?:pan(?: card)?|aadhaar|aadhar|passport|driving licen[cs]e|national id|ssn|social security|date of birth|dob|photo id|selfie|id proof|address proof)\\b.{0,45}\\b(?:upload|enter|provide|submit|required|mandatory|attach|share)\\b', '\\b(?:upload|enter|provide|submit|attach|share)\\b.{0,35}\\b(?:pan|aadhaar|aadhar|passport|driving licen[cs]e|national id|ssn|id proof|address proof|selfie)\\b'),
    c('financial.credentials_request', 0.5, '\\b(?:net ?banking|internet banking)\\s+(?:user ?id|username|password|login|credentials)\\b', '\\b(?:atm pin|debit card pin|card (?:number|pin)|cvv|cvc|upi pin|m-?pin|account number|customer id)\\b.{0,30}\\b(?:enter|provide|required|confirm|update)\\b', '\\b(?:enter|provide|confirm|update)\\b.{0,30}\\b(?:atm pin|card number|cvv|cvc|upi pin|m-?pin|account number|customer id)\\b'),
    c('kyc.legit_informational', 0.6, '\\b(?:what is kyc|about kyc|kyc (?:policy|guidelines|faq|faqs|requirements|documents required|norms)|documents required for kyc|visit (?:your|the nearest|a) (?:home )?branch)\\b', '\\b(?:we|the bank) (?:never|will never|do not|does not|don.?t) (?:ask|request|require|call)\\b.{0,60}\\b(?:otp|pin|password|cvv|card number)\\b', '\\bbeware of (?:fraud|phishing|fake|scam)\\w*\\b'),

    // fake CAPTCHA / ClickFix
    c('captcha.fake_ui', 0.3, '\\b(?:verify you are (?:a )?human|verify that you are (?:a )?human|i.?m not a robot|i am not a robot|human verification|checking your browser|verification (?:required|failed|needed)|security check|additional verification|captcha)\\b'),
    c('instruction.open_run', 0.45, '\\b(?:press|hit|use|open)\\b.{0,25}(?:\\bwin(?:dows)?\\s*(?:key)?\\s*\\+\\s*[rx]\\b|\\bwindows\\s*\\+\\s*r\\b)', '\\b(?:open|launch|start)\\b.{0,25}\\b(?:the )?(?:run (?:dialog|window|box|command)|windows powershell|powershell|terminal|command prompt|\\bcmd\\b)\\b'),
    c('instruction.paste', 0.4, '\\b(?:press|hit|use)\\s*(?:ctrl|control|cmd|command)\\s*\\+\\s*v\\b', '\\bpaste\\b.{0,25}\\b(?:the |this |that |it|copied|command|code|into)\\b'),
    c('pretext.error_fix', 0.3, '\\bto (?:fix|resolve|repair|correct) (?:this|the|that) (?:error|issue|problem)\\b', '\\b(?:page|website|document) (?:did not|didn.?t|failed to) (?:load|display|open) (?:correctly|properly)\\b', '\\b(?:install|update|run) (?:the |a )?(?:required )?(?:certificate|security update|browser update|fix)\\b.{0,30}\\b(?:to continue|to view|to access)\\b'),
    c('instruction.execute', 0.35, '\\b(?:press|hit)\\s+(?:the\\s+)?(?:enter|return)(?:\\s+key)?\\b', '\\b(?:run|execute)\\s+(?:the |this |that |it|command)\\b'),
    c('download.instruction', 0.35, '\\b(?:download|save|run|open|install)\\b.{0,40}(?:\\.exe|\\.msi|\\.ps1|\\.bat|\\.cmd|\\.vbs|\\.js\\b|\\.zip|\\binstaller\\b|\\bsetup file\\b)'),
    c('captcha.image_challenge', 0.6, '\\b(?:select all (?:images|squares|tiles)|click (?:on )?(?:each|all) (?:image|square)|traffic lights?|crosswalks?|identify all)\\b'),

    // tech-support / refund
    c('support.infection_warning', 0.55, '\\b(?:your )?(?:computer|pc|device|system|browser|windows|mac|ip address)\\b.{0,50}\\b(?:infected|compromised|hacked|has a virus|virus(?:es)?|malware|locked|at risk|blocked)\\b', '\\b(?:virus|malware|trojan|spyware|ransomware)\\b.{0,15}\\b(?:detected|found|alert|warning)\\b', '\\b(?:windows|microsoft|apple) (?:defender|security|support)\\b.{0,25}\\b(?:alert|warning|detected)\\b'),
    c('support.call_number', 0.5, '\\b(?:call|dial|contact|ring)\\b.{0,45}\\b(?:toll[- ]?free|helpline|support|technician|microsoft|apple|certified|immediately|now)\\b.{0,45}\\+?\\d[\\d\\s().-]{8,}', '\\b(?:toll[- ]?free|helpline)\\b.{0,30}\\+?\\d[\\d\\s().-]{8,}'),
    c('support.browser_lock', 0.5, '\\b(?:do not|don.?t) (?:close|restart|shut ?down|turn off)\\b.{0,40}\\b(?:computer|pc|browser|page|window)\\b', '\\bbrowser (?:has been |is )?locked\\b'),
    c('refund.claim', 0.45, '\\b(?:refund|overpa(?:id|yment)|excess (?:amount|payment)|reimburs\\w+)\\b.{0,60}(?:\\d|\\$|₹|£|€)', '\\byou (?:are|have been|were) (?:due|owed|eligible for|entitled to)\\b.{0,25}\\brefund\\b'),
    c('remote.install_instruction', 0.55, '\\b(?:download|install|open|run|launch|use|start)\\b.{0,45}\\b(?:anydesk|teamviewer|rustdesk|ultraviewer|supremo|splashtop|screenconnect|connectwise|logmein|quick ?assist|ammyy|remote (?:support|desktop|access|assist(?:ance)?|control) (?:software|tool|app|client|session|program))\\b'),
    c('remote.session_code', 0.55, '\\b(?:share|give|tell|read out|send|provide)\\b.{0,35}\\b(?:your )?(?:\\d+[- ]digit )?(?:access code|session (?:id|code)|remote (?:id|code)|id and password|\\bcode\\b|\\bid\\b)\\b.{0,50}\\b(?:technician|agent|support|representative|executive|us|our team)\\b', '\\b(?:enter|type|input) (?:the )?(?:code|id|pin) (?:given|provided|shared) (?:by|to) (?:you|us|the)\\b'),
    c('support.documentation', 0.5, '\\b(?:how to (?:use|install|set up|configure)|user (?:guide|manual)|documentation|knowledge base|release notes|system requirements|getting started)\\b'),

    // job-deposit
    c('job.unrealistic_income', 0.5, `\\b(?:earn|make|income|salary|pay)\\b.{0,30}${CURRENCY}\\s?\\d[\\d,]{3,}.{0,30}(?:per (?:day|week|hour)|daily|weekly|/\\s?day|a day|every day)`, '\\b(?:work from home|online job|part[- ]time job|data entry|typing job|like (?:and )?(?:share|review)|task[- ]based)\\b.{0,80}\\b(?:earn|income|daily|weekly|commission|payout)\\b', '\\bno experience (?:needed|required|necessary)\\b.{0,80}\\b(?:earn|salary|income|guaranteed)\\b'),
    c('job.onboarding_claim', 0.3, '\\b(?:onboarding|offer letter|appointment letter|selected for|shortlisted|congratulations.{0,40}(?:selected|hired)|joining (?:formalities|kit|letter)|recruitment (?:process|drive))\\b'),
    c('job.fee_request', 0.6, '\\b(?:registration|training|onboarding|joining|processing|verification|security|refundable|kit|uniform|equipment|laptop|background check|id card)\\s+(?:fee|fees|charge|charges|deposit|amount)\\b', '\\b(?:pay|deposit|transfer|remit)\\b.{0,45}\\b(?:before|to|prior to)\\s+(?:you\\s+)?(?:join|joining|start|starting|begin|receiv\\w+ (?:the )?(?:offer|appointment|laptop|kit))\\b', '\\brefundable (?:security )?deposit\\b'),
    c('job.bank_details_request', 0.4, '\\b(?:bank (?:account )?(?:details|number|statement)|upi id|cancelled cheque|account holder name)\\b.{0,60}\\b(?:send|share|provide|submit|enter)\\b', '\\b(?:send|share|provide|submit|enter)\\b.{0,40}\\b(?:bank (?:account )?(?:details|number)|upi id|cancelled cheque|aadhaar|pan card)\\b'),
    c('job.no_fee_policy', 0.7, '\\b(?:we|company|employer) (?:never|do not|does not|don.?t|will never) (?:ask|charge|require|collect)\\b.{0,60}\\b(?:fee|fees|payment|deposit|money)\\b', '\\b(?:free|no fee|no charge|never any fee)\\b.{0,25}\\b(?:to apply|application|to join)\\b', '\\bequal opportunity employer\\b'),
    c('job.legit_application', 0.3, '\\b(?:apply now|submit (?:your )?(?:resume|cv|application)|upload (?:your )?(?:resume|cv)|job (?:description|requirements)|responsibilities|qualifications|benefits)\\b'),

    // General speech acts, used by pattern discovery. They name what the wording DOES, never what kind of scam it might be.
    c('act.time_limit', 0.35, '\\bwithin (?:the )?(?:next )?\\d{1,3} ?(?:seconds?|minutes?|mins?|hours?|hrs?|days?)\\b', '\\b(?:before midnight|by tonight|today only|time (?:is )?running out|expires? (?:soon|today|tonight|shortly|in \\d+))\\b', '\\b(?:en|dentro de) (?:las próximas )?\\d{1,3} ?(?:horas|minutos|días)\\b', '\\d{1,3} ?(?:घंटे|मिनट|दिन) के (?:अंदर|भीतर)'),
    c('act.loss', 0.45, '\\b(?:you (?:will|may|could) (?:lose|forfeit)|will be (?:removed|deleted|disabled|cancell?ed|terminated|revoked|forfeited|cut ?off|disconnected|impounded|seized)|penalt(?:y|ies)|legal (?:action|proceedings)|arrest warrant|permanently (?:lose|removed|closed|deleted))\\b', '\\b(?:ser[aá] (?:cortado|suspendido|bloqueado|eliminado|cancelado)|perder[aá]|multa|acciones legales)\\b', '(?:काट दिया जाएगा|बंद (?:हो|कर दिया) ?जाएगा|ब्लॉक|निलंबित|जुर्माना|कानूनी कार्रवाई)'),
    c('act.problem', 0.4, '\\b(?:unusual (?:activity|sign.?in|login)|unauthori[sz]ed (?:access|activity|transaction)|(?:has been|was) (?:compromised|flagged|detected|reported)|(?:violation|irregularity|inconsistency|discrepancy) (?:was |has been )?(?:detected|found|recorded)|(?:outstanding|unpaid|overdue) (?:balance|amount|bill|charge|fine|toll)|failed (?:to (?:process|verify|deliver)|verification)|is (?:on hold|at risk))\\b', '\\b(?:actividad inusual|pago pendiente|deuda pendiente|se ha detectado)\\b', '(?:बकाया|असामान्य गतिविधि|समस्या पाई गई)'),
    c('act.reward', 0.4, '\\b(?:you(?:.ve| have)? (?:won|been (?:chosen|selected)|are (?:the )?winner)|claim (?:your )?(?:prize|reward|bonus|gift|airdrop|payout)|free (?:gift|tokens?|airdrop)|double your|guaranteed (?:returns?|profit|income))\\b', '\\b(?:has ganado|reclama (?:tu|su) premio)\\b', '(?:आपने जीता|इनाम)'),
    c('act.secrecy', 0.5, '\\b(?:do not|don.?t) (?:tell|inform|mention this to|discuss this with) (?:anyone|your bank|family|others)\\b', '\\bkeep this (?:confidential|secret|between us)\\b', '(?:किसी को न बताएं)'),
    c('act.pay', 0.4, '\\b(?:pay|send|deposit|transfer|settle)\\b.{0,30}(?:\\bfee\\b|\\bamount\\b|\\bbalance\\b|\\bfine\\b|\\bcharge\\b|[$₹€£]\\s?\\d)', '\\b(?:pague|abone|env[ií]e)\\b.{0,30}(?:\\bimporte\\b|\\bmulta\\b|\\bpago\\b|[$€]\\s?\\d)', '(?:भुगतान करें|शुल्क (?:जमा|भरें))'),
    c('act.unrecoverable_payment', 0.55, '\\b(?:pay|send|buy|deposit|transfer)\\b.{0,40}\\b(?:gift ?cards?|usdt|bitcoin|btc|crypto(?:currency)?|western union|moneygram)\\b'),
    c('act.install', 0.4, '\\b(?:download|install|run|open)\\b.{0,35}\\b(?:our |the |this )?(?:app|application|tool|software|update|plug.?in|extension|viewer|client|installer|certificate)\\b.{0,60}\\b(?:to (?:continue|proceed|verify|unlock|view|claim|restore|avoid|fix)|now|immediately)\\b', '\\b(?:descargue|instale)\\b.{0,35}\\b(?:la aplicaci[oó]n|el programa)\\b'),
    c('act.contact', 0.3, '\\b(?:call|contact|whatsapp|message|text)\\b.{0,30}(?:\\+?\\d[\\d ()-]{7,}\\d)'),
    c('act.safety_advice', 0.5, '\\b(?:we (?:will )?never (?:ask|request|call)|never share (?:your )?(?:password|pin|otp|code)|beware of (?:fraud|scams?|phishing)|this is (?:a|an) (?:training|educational) (?:example|exercise))\\b', '\\b(?:how to (?:spot|avoid|recogni[sz]e|report) (?:a )?(?:scams?|fraud|phishing))\\b')
  ];
  const BY_ID = new Map(CONCEPTS.map(x => [x.id, x]));

  // Composite wording: several instructions close together ("press Win+R, paste, press Enter") say much more than any one of them.
  const COMPOSITES = [{ id: 'instruction.clickfix_sequence', strength: 0.8, parts: ['instruction.open_run', 'instruction.paste', 'instruction.execute'], minParts: 2, window: 420 }];

  const MAX_CHARS = 24000;
  const normalise = text => String(text || '').replace(/[​-‏⁠﻿]/g, '').replace(/\s+/g, ' ').toLowerCase().slice(0, MAX_CHARS);

  /** @returns {{ concepts: {id:string,count:number}[], scanned: number }} concept ids only: no matched text leaves this function */
  function scanText(text) {
    const t = normalise(text); const counts = new Map(), positions = new Map();
    for (const concept of CONCEPTS) {
      let total = 0; const at = [];
      for (const re of concept.patterns) { re.lastIndex = 0; let m, guard = 0; while ((m = re.exec(t)) && guard++ < 6) { total++; at.push(m.index); if (m[0].length === 0) re.lastIndex++; } }
      if (total) { counts.set(concept.id, Math.min(total, 5)); positions.set(concept.id, at); }
    }
    for (const comp of COMPOSITES) {
      const present = comp.parts.filter(p => positions.has(p)); if (present.length < comp.minParts) continue;
      const all = present.flatMap(p => positions.get(p).map(pos => ({ p, pos }))).sort((a, b) => a.pos - b.pos);
      let hit = false; for (let i = 0; i < all.length && !hit; i++) { const inWindow = new Set([all[i].p]); for (let j = i + 1; j < all.length && all[j].pos - all[i].pos <= comp.window; j++) inWindow.add(all[j].p); if (inWindow.size >= comp.minParts) hit = true; }
      if (hit) counts.set(comp.id, 1);
    }
    return { concepts: [...counts].map(([id, count]) => ({ id, count })), scanned: t.length };
  }
  const strengthOf = id => BY_ID.get(id)?.strength ?? COMPOSITES.find(x => x.id === id)?.strength ?? 0.3;

  // ── Organisation claims and context ──────────────────────────────────────────────────────────────────────────────────────────
  const escape = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const ORG_PATTERNS = ORGANISATIONS.map(o => ({ org: o, re: new RegExp(`(?:^|[^a-z0-9])(?:${o.names.map(escape).join('|')})(?:[^a-z0-9]|$)`, 'i') }));
  /** The organisations a short piece of wording says it is (a title, a heading, a logo's alt text). Whole words only. */
  function organisationsClaimed(claims) {
    const text = (claims || []).join(' | ').slice(0, 1200); const found = new Set();
    for (const { org, re } of ORG_PATTERNS) if (re.test(text)) found.add(org.id);
    return [...found].slice(0, 4);
  }
  const orgById = id => ORGANISATIONS.find(o => o.id === id) || null;
  const isOfficialFor = (org, registrable) => Boolean(org) && org.domains.some(d => registrable === d || registrable.endsWith(`.${d}`));
  const isRemoteAccessDomain = registrable => REMOTE_ACCESS_STRICT.some(d => registrable === d || registrable.endsWith(`.${d}`));
  const orgKindOfDomain = registrable => ORGANISATIONS.find(o => isOfficialFor(o, registrable))?.kind || null;

  /** Field kinds seen in a page's forms (counts only) -> evidence ids, so a form is judged from structure, never from what is typed. */
  function formEvidence(forms = {}) {
    const out = [];
    if (forms.payment > 0) out.push('form.payment_field');
    if (forms.otp > 0) out.push('form.otp_field');
    if (forms.password > 0) out.push('form.password_field');
    if (forms.identity > 0) out.push('form.identity_field');
    if (forms.personal > 0) out.push('form.personal_field');
    if (forms.crossSite) out.push('form.cross_site_destination');
    if (forms.insecure) out.push('form.insecure_destination');
    return out;
  }

  /**
   * What kind of information a field asks for, from its attributes only (never a value). Password, one-time-code and payment kinds come from Credential
   * Guard's own classifier so the two never disagree; identity and personal details are added here.
   */
  function fieldBucket(f) {
    const guard = globalThis.TrustLayerGuard; const kind = guard?.fieldKindOf ? guard.fieldKindOf(f) : null;
    if (kind === 'PASSWORD') return 'password'; if (kind === 'OTP') return 'otp'; if (kind === 'PAYMENT') return 'payment';
    const d = `${f.name || ''} ${f.id || ''} ${f.placeholder || ''} ${f.label || ''}`.toLowerCase().replace(/[_-]+/g, ' ');
    if (/\b(?:pan|aadhaar|aadhar|passport|ssn|social security|dob|date of birth|national id|driving licen[cs]e|id proof|account number|iban|routing)\b/.test(d)) return 'identity';
    if (/\b(?:full name|first name|last name|surname|address|phone|mobile|city|pin ?code|zip|postal)\b/.test(d)) return 'personal';
    return null;
  }
  const emptyCounts = () => ({ payment: 0, otp: 0, password: 0, identity: 0, personal: 0, crossSite: false, insecure: false });
  /** Counts of field kinds across a page's forms. The caller adds crossSite / insecure from the form destinations. */
  function formCounts(fields) { const out = emptyCounts(); for (const f of fields || []) { const b = fieldBucket(f); if (b) out[b]++; } return out; }

  globalThis.TrustLayerOracleLexicon = Object.freeze({ fieldBucket, formCounts, VERSION, CONCEPTS: CONCEPTS.map(x => x.id), COMPOSITE_IDS: COMPOSITES.map(x => x.id), scanText, strengthOf, organisationsClaimed, orgById, isOfficialFor, isRemoteAccessDomain, orgKindOfDomain,
    formEvidence, ORGANISATIONS: Object.freeze(ORGANISATIONS.map(o => Object.freeze({ ...o }))), KNOWN_CAPTCHA_HOSTS: Object.freeze([...KNOWN_CAPTCHA_HOSTS]), REMOTE_ACCESS_DOMAINS: Object.freeze([...REMOTE_ACCESS_STRICT]) });
})();
