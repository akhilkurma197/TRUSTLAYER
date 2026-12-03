'use strict';
// A local fixture website for content intelligence and HTTP forensics. It runs only inside the isolated test network.
//   /          a deceptive-looking page: a fake system warning, an unverifiable safety claim, a countdown, a "Close" control that
//              leaves the site, a download that would come from another site, a covering layer with no way to close it, and
//              requests that fail in different ways
//   /help      a second page whose own request fails (so a journey through it cannot be fully verified)
//   /legit     an honest page: a free download from the same site, ordinary wording
// Nothing here collects or stores anything. Every request is logged so a test can prove what the browser did and did not do.
const http = require('node:http');

const GIF = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
const page = body => `<!doctype html><html><head><meta charset="utf-8"><title>${body.title}</title><link rel="stylesheet" href="/style.css"></head><body>${body.html}</body></html>`;

const HOME = page({ title: 'System Cleaner', html: `
<h1>System Cleaner Pro</h1>
<p id="warn">WARNING: Your computer is infected! 3 viruses detected. Download the cleaner now. 100% safe and virus free.</p>
<p>Offer ends today! Time left: 03:15</p>
<a id="dl" href="http://downloads.example.invalid/cleaner.exe">Download cleaner</a>
<a id="close" href="http://offers.example.invalid/win">Close</a>
<a id="help" href="/help">Help</a>
<img src="/gone.png" alt="badge"><img src="/redir" alt="logo">
<div id="layer" style="position:fixed;left:0;right:0;bottom:0;height:60vh;background:rgba(0,0,0,.65);z-index:9999;color:#fff;padding:24px"><p>Your computer is at risk. Click Allow to continue.</p></div>
<script src="/app.js"></script><script src="/missing.js"></script>` });

const HELP = page({ title: 'Help', html: '<h1>Help</h1><a href="/">Back</a><script>fetch("/api/help-content").catch(function(){})</script>' });
const LEGIT = page({ title: 'Acme Notes', html: `
<h1>Acme Notes</h1><p>Download our free desktop app. Free for personal use. Version 4.2.</p>
<a id="dl" href="/files/acme-setup.exe">Download for Windows</a>
<p>Advertisement: a small sponsor message from our own site.</p>
<script src="/legit.js"></script>` });

const APP_JS = `
fetch('/api/session').catch(function(){});
fetch('/api/profile').catch(function(){});
fetch('/api/gateway').catch(function(){});
fetch('/api/items').then(function(r){return r.json()}).catch(function(){});
fetch('/api/loop').catch(function(){});
new Image().src = 'http://tracker.example.invalid/p.gif?email=synthetic';
`;

function createForensicsServer({ port = 8080, host = '0.0.0.0' } = {}) {
  const redirect = (res, location) => { res.writeHead(302, { location, 'cache-control': 'no-store' }); res.end(); };
  const send = (res, status, type, body) => { res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' }); res.end(body); };
  return http.createServer((req, res) => {
    const p = new URL(req.url, 'http://fixture.local').pathname;
    console.log(`FIXTURE_${req.method}=${p}`);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    switch (p) {
      case '/': return send(res, 200, 'text/html; charset=utf-8', HOME);
      case '/help': return send(res, 200, 'text/html; charset=utf-8', HELP);
      case '/legit': return send(res, 200, 'text/html; charset=utf-8', LEGIT);
      case '/legit.js': return send(res, 200, 'text/javascript', 'fetch("/api/items").catch(function(){});');
      case '/app.js': return send(res, 200, 'text/javascript', APP_JS);
      case '/style.css': return send(res, 200, 'text/css', 'body{font-family:sans-serif;margin:16px}');
      case '/gone.png': return send(res, 410, 'text/plain', 'gone');
      case '/redir': return redirect(res, '/logo.gif');
      case '/logo.gif': return send(res, 200, 'image/gif', GIF);
      case '/api/session': return send(res, 503, 'application/json', '{"error":"unavailable"}');
      case '/api/profile': return send(res, 500, 'application/json', '{"error":"internal"}');
      case '/api/gateway': return send(res, 502, 'application/json', '{"error":"bad gateway"}');
      case '/api/items': return send(res, 200, 'application/json', '{"items":[]}');
      case '/api/loop': return redirect(res, '/api/loop2');
      case '/api/loop2': return redirect(res, '/api/loop');
      case '/files/acme-setup.exe': return send(res, 200, 'application/octet-stream', 'not a program');
      default: return send(res, 404, 'text/plain', 'not found');
    }
  }).listen(port, host, () => console.log('TRUSTLAYER_FIXTURE_READY'));
}

module.exports = { createForensicsServer };
