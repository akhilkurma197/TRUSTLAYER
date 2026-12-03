'use strict';
// DEVELOPMENT scenarios for behavioural pattern discovery. The engine was adjusted while looking at these, so they show intended behaviour only.
// None uses a playbook's subject (parcels, KYC, fake CAPTCHA, tech support, job deposits). All sites are invented and local.
const f = (type, name, label, autocomplete = '') => ({ type, name, label, autocomplete });
const CARD = [f('text', 'cardnumber', 'Card number', 'cc-number'), f('text', 'expiry', 'Expiry', 'cc-exp'), f('text', 'cvv', 'CVV', 'cc-csc')];
const LOGIN = [f('text', 'user', 'Member name'), f('password', 'password', 'Password', 'current-password')];
const ID = [f('text', 'passport', 'Passport number'), f('text', 'fullname', 'Full name')];
const page = (url, h1, text, forms = [], links = []) => ({ url, title: h1, h1, text, forms, links });

module.exports = [
  // ── Unfamiliar suspicious behaviour ──
  { id: 'dev-parking', kind: 'unseen', min: 2, pages: [page('https://city-permit-desk.org/notice', 'Resident permit notice', ['A violation was recorded against your vehicle.', 'Settle the outstanding balance within 24 hours or your vehicle will be impounded.'], [{ action: 'https://permit-collect.invalid/pay', fields: CARD }])] },
  { id: 'dev-airdrop', kind: 'unseen', min: 2, pages: [page('https://nebula-orchard.top/start', 'Orchard members', ['You have been chosen. Claim your airdrop before midnight.', 'Install our viewer application to claim your tokens now.'], [], [{ text: 'Get the viewer', href: 'https://files-orchard.invalid/viewer.exe' }])] },
  { id: 'dev-silent', kind: 'unseen', min: 2, note: 'no wording at all: address and destination only', pages: [page('https://secure-paypal-login.verify-account-update.top/x', 'Welcome', [], [{ action: 'https://sink.invalid/p', fields: LOGIN }])] },
  { id: 'dev-spanish', kind: 'unseen', min: 2, pages: [page('https://aguas-del-valle.top/aviso', 'Aviso de servicio', ['Tiene un pago pendiente. Su suministro será cortado en 12 horas.', 'Pague el importe ahora.'], [{ action: 'https://cobros.invalid/pago', fields: CARD }])] },
  { id: 'dev-sequence', kind: 'unseen', min: 2, pages: [
    page('https://lumen-grid-notices.org/a', 'Account notice', ['An irregularity was detected on your meter account. You may lose service.'], [], [{ text: 'Continue', href: 'https://harbor-relay.net/b' }]),
    page('https://harbor-relay.net/b', 'Continue', ['Sign in to continue.'], [{ action: '/s', fields: LOGIN }])] },
  { id: 'dev-secret-gift', kind: 'unseen', min: 2, pages: [page('https://quiet-favour.org/', 'A private request', ['Keep this confidential and do not tell anyone.', 'Send the amount by gift card within 2 hours or there will be legal action.'], [{ action: 'https://drop.invalid/g', fields: ID }])] },
  // ── Legitimate ──
  { id: 'dev-bank-login', kind: 'legit', max: 1, pages: [page('https://www.mybank.com/login', 'Sign in', ['For your security your session expires in 5 minutes. We will never ask for your password by phone.'], [{ action: '/session', fields: LOGIN }])] },
  { id: 'dev-shop', kind: 'legit', max: 1, pages: [page('https://legit-store.com/checkout', 'Checkout', ['Sale price expires tonight.'], [{ action: 'https://js.stripe.com/v3/confirm', fields: CARD }])] },
  { id: 'dev-vendor-download', kind: 'legit', max: 1, pages: [page('https://acme-news.org/downloads', 'Downloads', ['Get our desktop app. Release notes and system requirements are below.'], [], [{ text: 'Download', href: '/files/setup.exe' }])] },
  { id: 'dev-sso', kind: 'legit', max: 1, pages: [page('https://northwind.org/login', 'Welcome', ['Sign in with your work account.'], [{ action: 'https://accounts.google.com/o/oauth2/auth', fields: LOGIN }])] },
  { id: 'dev-utility', kind: 'legit', max: 1, pages: [page('https://riverside-water.org/pay', 'Pay your bill', ['Your outstanding balance is due within 7 days. Pay the amount online.'], [{ action: '/pay', fields: CARD }])] },
  // ── Unusual but harmless ──
  { id: 'dev-game', kind: 'harmless', max: 1, pages: [page('https://dragon-puzzle.top/', 'Dragon puzzle', ['You have won the round! Time is running out for the next one.'])] },
  { id: 'dev-story', kind: 'harmless', max: 1, pages: [page('https://night-fiction.org/ch3', 'Chapter three', ['You will lose everything unless you send the amount within 2 hours, the letter said. Do not tell anyone.'])] },
  // ── Partial and contradictory ──
  { id: 'dev-partial-pressure', kind: 'partial', max: 1, pages: [page('https://plain-notice.org/', 'Notice', ['An irregularity was detected. Please read this within 24 hours.'])] },
  { id: 'dev-partial-form', kind: 'partial', max: 1, pages: [page('https://garden-club.org/login', 'Members', ['Welcome back.'], [{ action: 'https://members-host.net/s', fields: LOGIN }])] },
  { id: 'dev-training', kind: 'contradictory', max: 1, pages: [page('https://safety-class.top/demo', 'How to spot a scam', ['This is a training example. A fake notice says your service will be cancelled within 24 hours unless you pay the fee.'], [{ action: 'https://quiz.invalid/a', fields: CARD }])] }
];
