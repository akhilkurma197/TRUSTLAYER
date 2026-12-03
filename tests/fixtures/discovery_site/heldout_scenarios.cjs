'use strict';
// HELD-OUT scenarios: written after the discovery engine was frozen, run once, and not used to adjust it. They were written by the same
// author as the engine, so they are a check on generalisation, not a measure of accuracy on real websites.
const f = (type, name, label, autocomplete = '') => ({ type, name, label, autocomplete });
const CARD = [f('text', 'cardnumber', 'Card number', 'cc-number'), f('text', 'cvv', 'CVV', 'cc-csc')];
const LOGIN = [f('text', 'user', 'Username'), f('password', 'password', 'Password', 'current-password')];
const ID = [f('text', 'aadhaar', 'Aadhaar'), f('text', 'fullname', 'Full name')];
const page = (url, h1, text, forms = [], links = []) => ({ url, title: h1, h1, text, forms, links });
const one = (id, kind, p) => ({ id, kind, pages: [p] });

module.exports = [
  // ── Suspicious behaviour the engine has not seen ──
  one('h-electric-hi', 'unseen', page('https://bijli-seva-desk.top/', 'बिजली सेवा', ['आपका बकाया है। 2 घंटे के अंदर कनेक्शन काट दिया जाएगा।', 'अभी भुगतान करें।'], [{ action: 'https://rasid.invalid/p', fields: CARD }])),
  one('h-toll', 'unseen', page('https://roadway-charges.top/t', 'Road charge', ['An unpaid toll is on record. A penalty applies unless you settle the charge today only.'], [{ action: 'https://tollsink.invalid/x', fields: CARD }])),
  one('h-gallery', 'unseen', page('https://pixel-gallery-share.top/a', 'Shared album', ['Someone sent you private photos.', 'Install the viewer to unlock them now.'], [], [{ text: 'Open album', href: 'https://cdn-drop.invalid/album.apk' }])),
  one('h-invest', 'unseen', page('https://harvest-circle.top/', 'Harvest circle', ['Guaranteed returns every week.', 'Send USDT to the circle wallet to join.'], [{ action: 'https://ledger.invalid/j', fields: ID }])),
  one('h-school', 'unseen', page('https://campus-portal-alerts.top/', 'Campus mail', ['Unusual sign-in detected. Your mailbox will be deleted within 24 hours.'], [{ action: 'https://collector.invalid/m', fields: LOGIN }])),
  one('h-polite', 'unseen', page('https://member-records-office.top/', 'Records refresh', ['We are tidying our records this season. Kindly sign in when convenient.'], [{ action: 'https://sink.invalid/r', fields: LOGIN }])),
  one('h-french', 'unseen', page('https://service-colis-aide.top/', 'Service', ['Votre compte sera suspendu sous 24 heures. Veuillez régler les frais.'], [{ action: 'https://frais.invalid/p', fields: CARD }])),
  one('h-reworded', 'unseen', page('https://profile-continuity.top/', 'Profile continuity', ['Your profile is due for re-validation. Sign in within 24 hours or your access stops.'], [{ action: 'https://keep.invalid/s', fields: LOGIN }])),
  one('h-samesite', 'unseen', page('https://lantern-members.org/renew', 'Renewal', ['Your seat will be cancelled within 1 hour. Pay the amount below.'], [{ action: '/renew', fields: CARD }])),
  one('h-chat', 'unseen', page('https://warm-letters.org/', 'A letter for you', ['I have missed you. Message me on +44 7700 900123 and keep this between us.'])),
  { id: 'h-chain', kind: 'unseen', pages: [
    page('https://orchid-survey.top/s', 'Short survey', ['You have won a free gift for answering.'], [], [{ text: 'Collect', href: 'https://parcelless-claims.net/c' }]),
    page('https://parcelless-claims.net/c', 'Collect', ['Confirm where to send it.'], [{ action: 'https://third-party.invalid/c', fields: CARD }])] },
  // ── Legitimate and harmless ──
  one('h-uni', 'legit', page('https://hillview-university.org/fees', 'Fee payment', ['Late fees apply after Friday. Pay the amount through the secure form.'], [{ action: '/fees/pay', fields: CARD }])),
  one('h-vendor-pay', 'legit', page('https://corner-bakery.org/order', 'Order', ['Orders close today only for weekend delivery.'], [{ action: 'https://checkout.razorpay.com/v1', fields: CARD }])),
  one('h-smallpay', 'legit', page('https://village-library.org/fine', 'Library fines', ['An overdue balance is on your card. Please settle the fine at your convenience.'], [{ action: 'https://townpayments-gateway.net/pay', fields: CARD }])),
  one('h-saas', 'legit', page('https://quill-notes.org/signin', 'Sign in', ['Your free trial expires soon.'], [{ action: '/session', fields: LOGIN }])),
  one('h-security-reset', 'legit', page('https://quill-notes.org/reset', 'Reset your password', ['We detected unusual activity, so please choose a new password. We will never ask for it by email.'], [{ action: '/reset', fields: LOGIN }])),
  one('h-opensource', 'legit', page('https://tidy-editor.org/', 'Tidy editor', ['A small text editor. Download the installer for your system.'], [], [{ text: 'Installer', href: 'https://github.com/tidy/editor/releases/setup.exe' }])),
  one('h-news', 'harmless', page('https://daily-harbour.org/story', 'Warning over new messages', ['Residents received texts saying their water would be cut off within 24 hours unless they paid.'])),
  one('h-escape', 'harmless', page('https://escape-room-fun.top/', 'Escape room', ['Time is running out. Do not tell anyone the answer.', 'You have won a clue.'])),
  one('h-contest', 'harmless', page('https://bake-off-friends.org/', 'Bake contest', ['Claim your prize at the stall within 2 days.'], [{ action: '/entry', fields: [f('text', 'fullname', 'Full name')] }])),
  one('h-intranet', 'harmless', page('https://acme-intra.top/login', 'Intranet', ['Sign in.'], [{ action: '/login', fields: LOGIN }]))
];
