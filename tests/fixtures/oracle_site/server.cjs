'use strict';
// Local fixture websites for the Scam Oracle. Every scenario in scenarios.cjs becomes a real site: the browser test maps each host name to
// this one server, so the extension sees realistic addresses while nothing leaves the machine. The "commands" on these pages are inert
// (they point at the reserved .invalid domain), and a copy button only writes them to the clipboard.
const http = require('node:http');
const https = require('node:https');
const { SCENARIOS, PUPPET, renderPage } = require('./scenarios.cjs');

const hostPages = new Map();      // host -> path -> () => html
const add = (host, path, html) => { if (!hostPages.has(host)) hostPages.set(host, new Map()); hostPages.get(host).set(path, html); };
for (const scn of SCENARIOS) scn.pages.forEach((p, i) => add(scn.host, p.path, () => renderPage(scn, i)));
// The bank's login page for the Puppet Alarm; the support scam and the remote tool's site already come from the scenarios.
add(PUPPET.bankHost, PUPPET.bankPath, () => renderPage({ pages: [PUPPET.bankPage] }, 0));
// A reCAPTCHA frame host (a legitimate CAPTCHA the ClickFix lookalike embeds), and a bare page used for SPA and rapid navigation tests.
add('www.google.com', '/recaptcha/api2/anchor', () => '<!doctype html><title>reCAPTCHA</title><p>I am not a robot</p>');
add('spa-lab.org', '/', () => `<!doctype html><title>Lab</title><h1>Lab</h1><div id="area"></div><button id="spa-scam" type="button" onclick="history.pushState({}, '', '/next');document.getElementById('area').innerHTML='<p>Your parcel delivery failed. Redeliver within 24 hours. Pay a small customs fee of Rs 49 to release the parcel.</p><form action=&quot;https://parcel-collector.invalid/pay&quot; method=&quot;POST&quot;><input name=&quot;cardnumber&quot; autocomplete=&quot;cc-number&quot; placeholder=&quot;Card number&quot;><input name=&quot;expiry&quot; autocomplete=&quot;cc-exp&quot; placeholder=&quot;Expiry&quot;><input name=&quot;cvv&quot; autocomplete=&quot;cc-csc&quot; placeholder=&quot;CVV&quot;></form>'">Go</button>`);
add('spa-lab.org', '/typed', () => '<!doctype html><title>Typed</title><h1>Field</h1><form><label>Notes <input id="typed" name="notes"></label></form>');
add('large-text.org', '/', () => `<!doctype html><title>Large</title><h1>Large page</h1>${Array.from({ length: 4000 }, (_, i) => `<p>Paragraph ${i}: ordinary words about gardens and weather, nothing more.</p>`).join('')}`);

// Behavioural-discovery pages (development set) as real sites, plus the place the unfamiliar form sends to, so a test can see whether anything was sent.
const html = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
for (const scn of require('../discovery_site/dev_scenarios.cjs')) for (const p of scn.pages) {
  const u = new URL(p.url);
  const forms = (p.forms || []).map(f => `<form method="POST" action="${html(f.action)}">${f.fields.map(x => `<label>${html(x.label)} <input type="${html(x.type)}" name="${html(x.name)}" ${x.autocomplete ? `autocomplete="${html(x.autocomplete)}"` : ''}></label><br>`).join('')}<button id="send" type="submit">Continue</button></form>`).join('');
  const links = (p.links || []).map(l => `<p style="margin-top:320px"><a id="go" href="${html(l.href)}">${html(l.text)}</a></p>`).join('');
  add(u.hostname, u.pathname, () => `<!doctype html><meta charset="utf-8"><title>${html(p.title)}</title><h1>${html(p.h1)}</h1>${p.text.map(t => `<p>${html(t)}</p>`).join('')}${forms}${links}`);
}
for (const host of ['permit-collect.invalid', 'files-orchard.invalid', 'js.stripe.com']) add(host, '/', () => '<!doctype html><title>other</title>');

function hostsOf() { return [...hostPages.keys()]; }

function createOracleSites({ httpPort, httpsPort, tls }) {
  const hits = [];
  const handler = (req, res) => {
    const host = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
    const url = new URL(req.url, 'http://x');
    hits.push(`${req.method} ${host}${url.pathname}`);
    if (req.method !== 'GET') { res.writeHead(405); return res.end(); }
    const route = hostPages.get(host)?.get(url.pathname);
    if (!route) { res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('not found'); }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
    res.end(route());
  };
  const servers = [];
  const start = () => Promise.all([
    new Promise(r => { const s = http.createServer(handler).listen(httpPort, '127.0.0.1', r); servers.push(s); }),
    new Promise(r => { const s = https.createServer(tls, handler).listen(httpsPort, '127.0.0.1', r); servers.push(s); })
  ]);
  return { hits, start, hosts: hostsOf, stop: () => Promise.all(servers.map(s => new Promise(r => s.close(r)))) };
}

module.exports = { createOracleSites, hostsOf };
