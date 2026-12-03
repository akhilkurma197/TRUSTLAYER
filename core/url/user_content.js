/**
 * Trust Layer — Hosts where anyone can publish. Reference data about hosting, not about brands: such a host never
 * inherits trust from the company that runs the platform.
 */
const PLATFORM_SUFFIXES = ['github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com', 'vercel.app', 'netlify.app', 'herokuapp.com', 'azurewebsites.net', 'blob.core.windows.net', 'web.core.windows.net',
  's3.amazonaws.com', 'cloudfront.net', 'amplifyapp.com', 'appspot.com', 'blogspot.com', 'wordpress.com', 'weebly.com', 'wixsite.com', 'webflow.io', 'square.site', 'glitch.me', 'repl.co', 'replit.app', 'surge.sh', 'onrender.com', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'r2.dev', '000webhostapp.com', 'duckdns.org', 'sharepoint.com'];
const PUBLISHING_HOSTS = ['sites.google.com', 'docs.google.com', 'drive.google.com', 'forms.gle', 'forms.office.com', 'storage.googleapis.com'];

export function isUserPublishedHost(value, isPrivateSuffix = false) {
  const host = String(value || '').toLowerCase().replace(/\.+$/, '');
  if (!host) return false;
  return Boolean(isPrivateSuffix) || PUBLISHING_HOSTS.includes(host) || PLATFORM_SUFFIXES.some(suffix => host.endsWith(`.${suffix}`));
}
