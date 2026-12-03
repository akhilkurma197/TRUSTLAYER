/**
 * Scam Oracle playbooks, version 1. Data, not code: each playbook states what evidence means, which stages exist, what commonly follows, what
 * argues against a scam, and what to do. The engine (oracle_core.js) reads these and nothing else decides a match.
 *
 * Evidence ids are normalised concepts (see oracle_lexicon.js) or structural/context evidence:
 *   TEXT     wording on the page (weak on its own, by design)        FORM     the page's form structure (field KINDS, destinations, never values)
 *   URL      the existing URL Model 4.0.0 and rule results           BRAND    an organisation the page claims to be, against what the address is
 *   LINK     a link whose text and destination disagree (Link Lens)  CLIPBOARD a command pattern in a page-made clipboard write (never its content)
 *   EVENT    something the person did (focused a payment field)      CONTEXT  facts about the page (it is a known CAPTCHA widget, a remote-access site)
 *   REDIRECT a navigation the page caused
 */
(() => {
  const LEVEL_NAMES = ['NONE', 'INFORMATIONAL', 'SUSPICIOUS', 'HIGH_CONFIDENCE', 'IMMEDIATE'];
  const EVIDENCE_LABELS = {
    'delivery.failure_claim': 'Delivery failure claim', 'delivery.held_claim': 'Parcel held or redelivery claim', 'delivery.tracking_view': 'Ordinary tracking wording',
    'pressure.deadline': 'Urgent deadline', 'pressure.consequence': 'Threat of a consequence', 'fee.customs_or_delivery': 'Delivery or customs fee', 'fee.small_amount': 'Small amount requested',
    'payment.request_text': 'Payment requested in the wording', 'card.verification_text': 'Card verification wording', 'otp.request_text': 'One-time-code request in the wording',
    'form.payment_field': 'Payment field on the page', 'form.otp_field': 'Verification-code field on the page', 'form.password_field': 'Password field on the page',
    'form.identity_field': 'Identity-detail field on the page', 'form.personal_field': 'Personal-detail field on the page', 'form.cross_site_destination': 'Form sends to another site', 'form.insecure_destination': 'Form sent without encryption',
    'url.deception': 'Address shows signs of deception', 'link.mismatch': 'Link text and destination disagree', 'brand.org_mismatch': 'Claims to be an organisation the address does not belong to', 'context.official_domain': 'The address belongs to the organisation it names',
    'redirect.after_payment': 'Redirected after submitting', 'event.payment_focus': 'You focused a payment field', 'event.otp_focus': 'You focused a verification-code field',
    'kyc.update_request': 'KYC update demanded', 'account.suspension_claim': 'Account restriction claim', 'identity.document_request': 'Identity documents requested', 'financial.credentials_request': 'Banking credentials requested', 'kyc.legit_informational': 'Informational or anti-fraud KYC wording',
    'captcha.fake_ui': 'Verification or CAPTCHA wording', 'pretext.error_fix': 'A fix-this-error story', 'clipboard.command_stealth': 'Clipboard write runs hidden or bypasses safety settings', 'captcha.image_challenge': 'Ordinary image challenge', 'context.known_captcha_provider': 'Known CAPTCHA provider widget',
    'instruction.open_run': 'Instruction to open Run, PowerShell or a terminal', 'instruction.paste': 'Instruction to paste', 'instruction.execute': 'Instruction to run or press Enter', 'instruction.clickfix_sequence': 'Open, paste and run instructions together', 'download.instruction': 'Instruction to download or run a file',
    'clipboard.programmatic_write': 'Page wrote to your clipboard', 'clipboard.command_powershell': 'Clipboard write looks like a PowerShell command', 'clipboard.command_cmd': 'Clipboard write looks like a Command Prompt command', 'clipboard.command_script': 'Clipboard write looks like a script-interpreter command',
    'clipboard.command_encoded': 'Clipboard write contains an encoded command', 'clipboard.command_download_execute': 'Clipboard write downloads and runs remote content', 'clipboard.command_remote_access': 'Clipboard write launches a remote-access tool',
    'support.infection_warning': 'Infection or lock warning', 'support.call_number': 'Support phone number', 'support.browser_lock': 'Do-not-close pressure', 'refund.claim': 'Refund or overpayment claim', 'remote.install_instruction': 'Instruction to install remote-access software',
    'remote.session_code': 'Request to share a remote-access code', 'support.documentation': 'Support documentation wording', 'context.remote_access_provider': 'On a remote-access tool’s own site',
    'job.unrealistic_income': 'Unrealistic income claim', 'job.onboarding_claim': 'Recruitment or onboarding claim', 'job.fee_request': 'Fee or deposit before employment', 'job.bank_details_request': 'Bank details requested', 'job.no_fee_policy': 'No-fee policy stated', 'job.legit_application': 'Ordinary application wording'
  };

  const COMMON_NEXT = (stage, text, why) => ({ stage, text, why });
  const PLAYBOOKS = [
    {
      id: 'parcel-fee', version: 1, category: 'DELIVERY_FEE_SCAM', title: 'parcel-fee scam',
      description: 'A fake missed-delivery notice that asks for a small fee, then uses the payment to collect card details and a one-time code.',
      indicators: {
        'delivery.failure_claim': { w: 0.5, role: 'initial' }, 'delivery.held_claim': { w: 0.42, role: 'initial' }, 'pressure.deadline': { w: 0.28 }, 'pressure.consequence': { w: 0.2 }, 'fee.customs_or_delivery': { w: 0.38 }, 'fee.small_amount': { w: 0.2 },
        'payment.request_text': { w: 0.26 }, 'card.verification_text': { w: 0.3 }, 'otp.request_text': { w: 0.3 }, 'form.payment_field': { w: 0.42 }, 'form.otp_field': { w: 0.36 }, 'form.cross_site_destination': { w: 0.3 }, 'url.deception': { w: 0.34 },
        'brand.org_mismatch': { w: 0.4 }, 'link.mismatch': { w: 0.2 }, 'redirect.after_payment': { w: 0.3 }, 'event.payment_focus': { w: 0.22 }
      },
      stages: [
        { id: 'claim', label: 'Delivery problem claimed', requires: { any: ['delivery.failure_claim', 'delivery.held_claim'] } },
        { id: 'urgency', label: 'Urgent redelivery deadline', requires: { any: ['pressure.deadline', 'pressure.consequence'] } },
        { id: 'fee', label: 'Small fee requested', requires: { any: ['fee.customs_or_delivery', 'fee.small_amount'] } },
        { id: 'payment', label: 'Payment requested', requires: { any: ['form.payment_field'] }, mentionedBy: ['payment.request_text'] },
        { id: 'verification', label: 'Card verification or code requested', requires: { any: ['form.otp_field'] }, mentionedBy: ['card.verification_text', 'otp.request_text'] },
        { id: 'redirect', label: 'Redirected after payment', requires: { any: ['redirect.after_payment'] } }
      ],
      next: {
        claim: [COMMON_NEXT('urgency', 'A short deadline to rush you.', 'Pressure reduces the time people take to check.'), COMMON_NEXT('payment', 'A small fee or payment form.', 'The fee is the way in; it is rarely the real goal.')],
        urgency: [COMMON_NEXT('payment', 'A small fee or payment form.', 'The fee is the way in; it is rarely the real goal.')],
        fee: [COMMON_NEXT('payment', 'A payment form asking for card details.', 'Card details are what this kind of scam collects.')],
        payment: [COMMON_NEXT('verification', 'Card verification or a one-time-code (OTP) request.', 'Some parcel-fee scams use small payments to obtain payment credentials and additional verification information.'), COMMON_NEXT('redirect', 'A redirect to a page that looks like a confirmation.', 'Similar scams may send you on to a harmless-looking page after taking the details.')],
        verification: [COMMON_NEXT('redirect', 'A redirect to a page that looks like a confirmation.', 'Similar scams may send you on to a harmless-looking page after taking the details.')]
      },
      contradictions: { 'context.official_domain': 0.9, 'delivery.tracking_view': 0.1 },
      dangerous: [{ evidence: ['event.payment_focus', 'event.otp_focus'], label: 'You are about to enter payment or verification details' }],
      thresholds: { info: 0.3, suspicious: 0.5, high: 0.72 },
      risk: 'Payment details and one-time codes entered here could be used to take money from your account.',
      action: 'Verify the delivery through the carrier’s own website, which you open yourself. Do not use the payment link on this page.'
    },
    {
      id: 'kyc-update', version: 1, category: 'KYC_IMPERSONATION', title: 'fake KYC update scam',
      description: 'A message or page, usually posing as a bank, that says an account will be restricted unless KYC is updated now, then collects identity details, banking credentials and a one-time code.',
      indicators: {
        'kyc.update_request': { w: 0.4, role: 'initial' }, 'account.suspension_claim': { w: 0.42, role: 'initial' }, 'pressure.deadline': { w: 0.22 }, 'pressure.consequence': { w: 0.2 }, 'brand.org_mismatch': { w: 0.5 }, 'identity.document_request': { w: 0.3 },
        'financial.credentials_request': { w: 0.36 }, 'form.identity_field': { w: 0.46 }, 'form.password_field': { w: 0.24 }, 'form.otp_field': { w: 0.3 }, 'otp.request_text': { w: 0.25 }, 'form.cross_site_destination': { w: 0.3 }, 'url.deception': { w: 0.34 }, 'link.mismatch': { w: 0.2 }, 'event.otp_focus': { w: 0.2 }
      },
      stages: [
        { id: 'claim', label: 'Account restriction or KYC demand', requires: { any: ['kyc.update_request', 'account.suspension_claim'] } },
        { id: 'urgency', label: 'Urgent deadline', requires: { any: ['pressure.deadline', 'pressure.consequence'] } },
        { id: 'identity', label: 'Identity details requested', requires: { any: ['form.identity_field'] }, mentionedBy: ['identity.document_request'] },
        { id: 'credentials', label: 'Banking credentials requested', requires: { any: ['form.password_field'] }, mentionedBy: ['financial.credentials_request'] },
        { id: 'otp', label: 'One-time code requested', requires: { any: ['form.otp_field'] }, mentionedBy: ['otp.request_text'] }
      ],
      next: {
        claim: [COMMON_NEXT('identity', 'A form asking for identity documents or numbers.', 'Identity details can be used to take over accounts or open new ones.')],
        urgency: [COMMON_NEXT('identity', 'A form asking for identity documents or numbers.', 'Identity details can be used to take over accounts or open new ones.')],
        identity: [COMMON_NEXT('credentials', 'Your net-banking login or card details.', 'Similar scams may follow identity details with login or card details.'), COMMON_NEXT('otp', 'A one-time-code (OTP) request.', 'A code sent by your real bank, once typed here, can authorise a transaction.')],
        credentials: [COMMON_NEXT('otp', 'A one-time-code (OTP) request.', 'A code sent by your real bank, once typed here, can authorise a transaction.')]
      },
      contradictions: { 'context.official_domain': 0.92, 'kyc.legit_informational': 0.55 },
      dangerous: [{ evidence: ['event.otp_focus'], label: 'You are about to enter a one-time code' }],
      thresholds: { info: 0.3, suspicious: 0.5, high: 0.72 },
      risk: 'Identity details, banking logins and codes entered here could be used to take over your account.',
      action: 'Do not use this page. Open your bank’s official app or the website you type in yourself, and check for any KYC notice there.'
    },
    {
      id: 'clickfix', version: 1, category: 'CLIPBOARD_COMMAND_EXECUTION', title: 'fake CAPTCHA (ClickFix) scam',
      description: 'A fake verification step that tells you to open Run, PowerShell or a terminal, paste what the page copied for you, and press Enter. The pasted text is a command that installs malware.',
      indicators: {
        'instruction.clickfix_sequence': { w: 0.75, role: 'initial' }, 'captcha.fake_ui': { w: 0.3, role: 'initial' }, 'pretext.error_fix': { w: 0.25 }, 'clipboard.command_stealth': { w: 0.6 }, 'instruction.open_run': { w: 0.4 }, 'instruction.paste': { w: 0.28 }, 'instruction.execute': { w: 0.2 }, 'download.instruction': { w: 0.25 },
        'clipboard.programmatic_write': { w: 0.25 }, 'clipboard.command_powershell': { w: 0.55 }, 'clipboard.command_cmd': { w: 0.45 }, 'clipboard.command_script': { w: 0.5 }, 'clipboard.command_encoded': { w: 0.65 }, 'clipboard.command_download_execute': { w: 0.7 }, 'clipboard.command_remote_access': { w: 0.65 }, 'url.deception': { w: 0.2 }
      },
      stages: [
        { id: 'fake_check', label: 'Fake verification shown', requires: { any: ['captcha.fake_ui', 'pretext.error_fix'] } },
        { id: 'run_instruction', label: 'Told to open Run or a terminal and paste', requires: { any: ['instruction.clickfix_sequence'] }, mentionedBy: ['instruction.open_run', 'instruction.paste'] },
        { id: 'command_copied', label: 'Command placed on your clipboard', requires: { any: ['clipboard.command_powershell', 'clipboard.command_cmd', 'clipboard.command_script', 'clipboard.command_encoded', 'clipboard.command_download_execute', 'clipboard.command_remote_access', 'clipboard.command_stealth'] }, mentionedBy: ['clipboard.programmatic_write'] }
      ],
      next: {
        fake_check: [COMMON_NEXT('run_instruction', 'Instructions to open Run or a terminal and paste.', 'A real CAPTCHA never asks you to run anything on your computer.')],
        run_instruction: [COMMON_NEXT('command_copied', 'The page copying a command to your clipboard.', 'The command is what you are meant to paste and run.')],
        command_copied: [COMMON_NEXT('executed', 'You pasting and running it.', 'Similar scams use this to download and run malware that can steal passwords and files.')]
      },
      contradictions: { 'context.known_captcha_provider': 0.55, 'captcha.image_challenge': 0.6 },
      // Paste-and-run instructions are ordinary in installation guides. They only matter with a pretext (a fake check, a fix-this-error story) or a deceptive address.
      suppress: [{ whenAll: ['instruction.clickfix_sequence'], unlessAny: ['captcha.fake_ui', 'pretext.error_fix', 'url.deception'], reason: 'Instructions to paste and run a command, with no verification pretext, are ordinary documentation.' }],
      singleTypeCap: 0.62, needsStructure: false,   // the instructions themselves are the request
      dangerous: [{ evidence: ['clipboard.command_powershell', 'clipboard.command_cmd', 'clipboard.command_script', 'clipboard.command_encoded', 'clipboard.command_download_execute', 'clipboard.command_remote_access', 'clipboard.command_stealth'], label: 'A command was placed on your clipboard' }],
      thresholds: { info: 0.3, suspicious: 0.5, high: 0.72 },
      risk: 'Running the pasted command can install malware that steals passwords, files and cryptocurrency.',
      action: 'Do not press Windows + R, do not paste, and do not run anything. Close this page. If you already pasted and ran it, disconnect from the internet and ask for help.'
    },
    {
      id: 'tech-support', version: 1, category: 'TECH_SUPPORT_REFUND', title: 'tech-support or refund scam',
      description: 'A fake virus or lock warning, or a refund you did not expect, that leads to a phone call and then to installing remote-access software and sharing its code.',
      indicators: {
        'support.infection_warning': { w: 0.45, role: 'initial' }, 'refund.claim': { w: 0.38, role: 'initial' }, 'support.browser_lock': { w: 0.34 }, 'support.call_number': { w: 0.4 }, 'remote.install_instruction': { w: 0.5 }, 'remote.session_code': { w: 0.55 },
        'context.remote_access_provider': { w: 0.2 }, 'pressure.deadline': { w: 0.15 }, 'url.deception': { w: 0.26 }, 'form.payment_field': { w: 0.2 }, 'link.mismatch': { w: 0.15 }
      },
      stages: [
        { id: 'warning', label: 'Fake warning or refund claim', requires: { any: ['support.infection_warning', 'support.browser_lock', 'refund.claim'] } },
        { id: 'contact', label: 'Told to call a number', requires: { any: ['support.call_number'] } },
        { id: 'remote', label: 'Told to install remote-access software', requires: { any: ['remote.install_instruction', 'context.remote_access_provider'] } },
        { id: 'access', label: 'Asked to share a remote-access code', requires: { any: ['remote.session_code'] } },
        { id: 'payment', label: 'Payment requested', requires: { any: ['form.payment_field'] } }
      ],
      next: {
        warning: [COMMON_NEXT('contact', 'A phone number to call.', 'The call is where the pressure and the coaching happen.')],
        contact: [COMMON_NEXT('remote', 'A request to install remote-access software.', 'Similar scams ask you to install a remote-access tool so the caller can see and control your screen.')],
        remote: [COMMON_NEXT('access', 'A request to read out a session code.', 'The code gives the caller control of your computer.'), COMMON_NEXT('payment', 'A request to log in to your bank or make a payment.', 'Similar scams then steer you to your banking site while watching your screen.')],
        access: [COMMON_NEXT('payment', 'A request to log in to your bank or make a payment.', 'Similar scams then steer you to your banking site while watching your screen.')]
      },
      contradictions: { 'support.documentation': 0.55, 'context.official_domain': 0.85 },
      needsStructure: false,   // the warning, the number and the instructions are all wording; they are the request
      suppress: [{ whenAll: ['context.remote_access_provider'], unlessAny: ['support.infection_warning', 'support.call_number', 'support.browser_lock', 'refund.claim'], reason: 'An ordinary remote-access tool’s own pages are not a scam.' }],
      dangerous: [{ evidence: ['remote.session_code'], label: 'You are being asked to share a remote-access code' }],
      thresholds: { info: 0.3, suspicious: 0.5, high: 0.72 },
      risk: 'Giving someone remote access lets them see your screen, move money and read codes sent to you.',
      action: 'Hang up. Do not install anything or share any code. Real companies do not show phone numbers in browser warnings. If you already shared access, disconnect from the internet and call your bank using the number on your card.'
    },
    {
      id: 'job-deposit', version: 1, category: 'ADVANCE_FEE_JOB', title: 'job-deposit scam',
      description: 'A too-good job offer that asks for a registration, training or security fee before you start, then for bank and identity details.',
      indicators: {
        'job.unrealistic_income': { w: 0.42, role: 'initial' }, 'job.fee_request': { w: 0.62, role: 'initial' }, 'job.onboarding_claim': { w: 0.16 }, 'pressure.deadline': { w: 0.16 }, 'job.bank_details_request': { w: 0.3 },
        'form.payment_field': { w: 0.38 }, 'form.identity_field': { w: 0.26 }, 'form.personal_field': { w: 0.1 }, 'form.cross_site_destination': { w: 0.25 }, 'url.deception': { w: 0.26 }, 'brand.org_mismatch': { w: 0.3 }
      },
      stages: [
        { id: 'offer', label: 'Too-good job offer', requires: { any: ['job.unrealistic_income', 'job.onboarding_claim'] } },
        { id: 'fee', label: 'Fee demanded before employment', requires: { any: ['job.fee_request'] } },
        { id: 'payment', label: 'Payment requested', requires: { any: ['form.payment_field'] } },
        { id: 'details', label: 'Bank or identity details requested', requires: { any: ['form.identity_field'] }, mentionedBy: ['job.bank_details_request'] }
      ],
      next: {
        offer: [COMMON_NEXT('fee', 'A registration, training or security fee.', 'Similar scams ask for money before any work, then keep asking.')],
        fee: [COMMON_NEXT('payment', 'A payment form.', 'Payment is the goal; the job does not exist.'), COMMON_NEXT('details', 'A request for bank and identity details.', 'Similar scams collect these to use in other fraud.')],
        payment: [COMMON_NEXT('details', 'A request for bank and identity details.', 'Similar scams collect these to use in other fraud.')]
      },
      contradictions: { 'job.no_fee_policy': 0.6, 'job.legit_application': 0.15 },
      dangerous: [],
      thresholds: { info: 0.3, suspicious: 0.5, high: 0.72 },
      risk: 'Fees and bank or identity details given for a job that does not exist are lost or misused.',
      action: 'Do not pay anything to get a job. Look up the company yourself and apply only through its own official careers page.'
    }
  ];

  /** A playbook must be complete before the engine will use it. Returns { ok, errors }. */
  function validatePlaybook(pb) {
    const errors = []; const need = (cond, msg) => { if (!cond) errors.push(msg); };
    need(pb && typeof pb.id === 'string' && /^[a-z0-9-]{3,40}$/.test(pb.id), 'id');
    need(Number.isInteger(pb?.version) && pb.version >= 1, 'version');
    for (const f of ['category', 'title', 'description', 'risk', 'action']) need(typeof pb?.[f] === 'string' && pb[f].length > 5, f);
    need(pb?.indicators && Object.keys(pb.indicators).length >= 4, 'indicators');
    const ids = Object.keys(pb?.indicators || {});
    need(ids.some(i => pb.indicators[i].role === 'initial'), 'at least one initial indicator');
    for (const i of ids) need(Number.isFinite(pb.indicators[i].w) && pb.indicators[i].w > 0 && pb.indicators[i].w <= 1, `weight of ${i}`);
    need(Array.isArray(pb?.stages) && pb.stages.length >= 3, 'stages');
    const stageIds = new Set((pb?.stages || []).map(s => s.id)); need(stageIds.size === (pb?.stages || []).length, 'unique stage ids');
    for (const s of pb?.stages || []) { need(s.id && s.label && s.requires && (s.requires.any || s.requires.all), `stage ${s.id}`); for (const e of [...(s.requires?.any || []), ...(s.requires?.all || []), ...(s.mentionedBy || [])]) need(ids.includes(e), `stage ${s.id} uses an evidence id that is not an indicator: ${e}`); }
    for (const [from, list] of Object.entries(pb?.next || {})) { need(stageIds.has(from), `next from unknown stage ${from}`); for (const n of list) need(n.text && n.why && n.stage, `prediction text for ${from}`); }
    for (const [id, penalty] of Object.entries(pb?.contradictions || {})) need(penalty > 0 && penalty < 1, `contradiction ${id}`);
    need(pb?.thresholds && pb.thresholds.info < pb.thresholds.suspicious && pb.thresholds.suspicious < pb.thresholds.high, 'thresholds');
    need(pb?.needsStructure === undefined || typeof pb.needsStructure === 'boolean', 'needsStructure is a boolean');
    need(pb?.singleTypeCap === undefined || (pb.singleTypeCap >= pb.thresholds.info && pb.singleTypeCap < pb.thresholds.high), 'singleTypeCap stays below high');
    return { ok: errors.length === 0, errors };
  }

  globalThis.TrustLayerOraclePlaybooks = Object.freeze({ VERSION: 1, LEVEL_NAMES: Object.freeze(LEVEL_NAMES), EVIDENCE_LABELS: Object.freeze(EVIDENCE_LABELS), PLAYBOOKS: Object.freeze(PLAYBOOKS), validatePlaybook });
})();
