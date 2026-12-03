/**
 * Trust Layer — privacy-preserving route shapes.
 *
 * Page and link URLs leave the worker path-redacted. To reconstruct an application without exposing secrets or
 * identities, the worker derives:
 *   - routeShape:   the route TEMPLATE. Ordinary route words and slugs are kept; values that vary or identify are
 *     typed placeholders (:id, :date, :token, :user, :email, :value). Common file extensions are retained.
 *   - observedPath: the path as seen, with numbers and dates kept but tokens, names, addresses and unreadable
 *     values still replaced.
 *   - routeKey:     a one-way SHA-256 prefix of origin+path, used only to recognise the same page again.
 * Queries and fragments are never used.
 */
import { createHash } from 'node:crypto';

export const ROUTE_VOCABULARY = new Set(['about', 'account', 'accounts', 'auth', 'billing', 'blog', 'callback', 'cancel', 'cart', 'checkout', 'confirm', 'consent', 'contact',
  'cookies', 'dashboard', 'docs', 'download', 'faq', 'forgot', 'help', 'home', 'index', 'login', 'logout', 'news', 'oauth', 'order', 'orders', 'password', 'payment', 'preferences',
  'pricing', 'privacy', 'products', 'profile', 'register', 'reset', 'search', 'secure', 'security', 'settings', 'signin', 'signup', 'sign-in', 'sign-up', 'log-in', 'subscribe',
  'support', 'terms', 'unsubscribe', 'update', 'validate', 'verify', 'verification', 'wallet', 'webmail', 'admin', 'api', 'app', 'en', 'in', 'us', 'uk']);
export const DOWNLOAD_EXT = /\.(zip|exe|msi|dmg|apk|pdf|iso|tar|gz|docx?|xlsx?)$/i;
const EXT = /\.(php|aspx?|jsp|html?|cgi|zip|exe|msi|dmg|apk|pdf|iso|tar|gz|docx?|xlsx?|json|xml)$/i;

// What follows these usually names a person, or is a secret.
const NAMES_A_PERSON = new Set(['user', 'users', 'u', 'profile', 'profiles', 'member', 'members', 'people', 'author', 'customer', 'customers']);
const CARRIES_A_SECRET = new Set(['reset', 'verify', 'verification', 'confirm', 'token', 'invite', 'invitation', 'session', 'key', 'magic', 'activate', 'unsubscribe', 'auth', 'share']);

/** @returns {{ template: string, observed: string }} for one decoded segment without its extension */
function classify(base, previous) {
  const same = value => ({ template: value, observed: value });
  const hidden = kind => ({ template: kind, observed: kind });
  const lower = base.toLowerCase();
  if (ROUTE_VOCABULARY.has(lower)) return same(lower);
  if (/@.+\./.test(base)) return hidden(':email');
  if (/^[@~]/.test(base)) return hidden(':user');
  if (/^\d{4}-\d{2}(-\d{2})?$/.test(base)) return { template: ':date', observed: base };
  // Nine or more digits can be a phone or account number, so those are not shown.
  if (/^\d+$/.test(base)) return base.length >= 9 ? hidden(':id') : { template: ':id', observed: base };
  if (NAMES_A_PERSON.has(previous)) return hidden(':user');
  if (CARRIES_A_SECRET.has(previous)) return hidden(':token');
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(base) || /^(?=.*\d)[0-9a-f]{8,}$/i.test(base)) return hidden(':token');
  const parts = base.split(/[-_.]/).filter(Boolean);
  // A readable slug: short parts, each a word or a short number ("iphone-15-pro", "Computer_security", "v2").
  const readable = base.length <= 60 && parts.length && parts.every(p => /^\p{L}{1,19}$/u.test(p) || /^\d{1,4}$/.test(p) || /^\p{L}{1,10}\d{1,3}$/u.test(p));
  if (readable && /\p{L}/u.test(base) && !/^(?=[^a-z]*[a-z])(?=[^A-Z]*[A-Z])[A-Za-z]{14,}$/.test(base)) return same(base);
  if (base.length >= 12 && /\d/.test(base) && /[a-z]/i.test(base)) return hidden(':token');
  return hidden(':value');
}

export function routeInfo(url) {
  let u;
  try { u = new URL(url); } catch { return null; }
  if (!['http:', 'https:'].includes(u.protocol)) return null;
  const segments = u.pathname.split('/').filter(Boolean).slice(0, 12);
  let previous = '';
  const parts = segments.map(raw => {
    let seg = raw;
    try { seg = decodeURIComponent(raw); } catch {}
    seg = seg.replace(/[\u0000-\u001f<>"'\s/]/g, '_');
    const ext = (seg.match(EXT) || [''])[0].toLowerCase();
    const base = ext ? seg.slice(0, -ext.length) : seg;
    const part = classify(base, previous);
    previous = base.toLowerCase();
    return { template: part.template + ext, observed: part.observed + ext };
  });
  return { origin: u.origin, routeShape: `/${parts.map(p => p.template).join('/')}`, observedPath: `/${parts.map(p => p.observed).join('/')}`,
    routeKey: createHash('sha256').update(`${u.origin}${u.pathname}`).digest('hex').slice(0, 16), depth: segments.length };
}
