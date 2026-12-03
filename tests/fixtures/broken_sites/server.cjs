// Twelve synthetic websites that are reachable and look valid to a URL check but are broken or incomplete in practice.
// No dependencies, so the same file runs on this machine and inside the isolated Docker fixture container.
//   node server.cjs [port]          (default 8080)
//   module: createBrokenSitesServer({ port }) -> { server, hits, reset }
// Every page is synthetic. Nothing here collects or needs credentials.
'use strict';
const http = require('node:http');

const page = (title, body, head = '') => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${title}</title>${head}</head><body style="font-family:sans-serif;margin:0;padding:24px">${body}</body></html>`;
const html = (res, status, body, headers = {}) => { res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', ...headers }); res.end(body); };

// A tiny client-side router used by the SPA fixtures. Routes are decided in the browser, not on the server.
const ROUTER = routes => `<div id="app"></div><script>
const routes = ${JSON.stringify(routes)};
function render(path) {
  const r = routes[path];
  const app = document.getElementById('app');
  if (r === undefined) { app.innerHTML = '<p id="route-error">Route not found: ' + path.replace(/</g, '') + '</p>'; return; }
  if (r === null) { throw new Error('router crashed on ' + path); }
  app.innerHTML = r;
  for (const a of app.querySelectorAll('a[data-route]')) a.onclick = e => { e.preventDefault(); history.pushState({}, '', a.dataset.route); try { render(a.dataset.route); } catch (err) { app.innerHTML = ''; throw err; } };
}
render(location.pathname);
window.addEventListener('popstate', () => render(location.pathname));
</script>`;

function createBrokenSitesServer({ port = 8080, host = '0.0.0.0' } = {}) {
  const hits = [];
  let sessionCount = 0;
  const reset = () => { hits.length = 0; sessionCount = 0; };

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://fixture.invalid');
    const p = url.pathname;
    hits.push(`${req.method} ${p}`);
    console.log(`FIXTURE_${req.method} ${p}`);
    const cookies = Object.fromEntries(String(req.headers.cookie || '').split(/;\s*/).filter(Boolean).map(c => c.split('=')));

    // ── A: blank website ─ HTTP 200, a valid empty document.
    if (p === '/blank' || p === '/blank/') return html(res, 200, '<!doctype html><html><head><title></title></head><body></body></html>');

    // ── B: JavaScript crash ─ the page loads and its script throws before anything renders.
    if (p === '/jscrash' || p === '/jscrash/') return html(res, 200, page('Acme Portal', '<div id="root"></div><script src="/jscrash/app.js"></script><script>throw new Error("fixture: main bundle failed to start")</script>'));
    if (p === '/jscrash/app.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return res.end('window.__boot = function () { return undefinedFunction(); }; window.__boot();'); }

    // ── C: broken SPA ─ the shell loads; one route works, one renders blank, one reports an error.
    if (p === '/spa' || p.startsWith('/spa/')) return html(res, 200, page('Acme SPA', ROUTER({
      '/spa': '<h1>Acme SPA</h1><nav><a data-route="/spa/home" href="/spa/home">Home</a> <a data-route="/spa/reports" href="/spa/reports">Reports</a> <a data-route="/spa/settings" href="/spa/settings">Settings</a></nav>',
      '/spa/': '<h1>Acme SPA</h1><nav><a data-route="/spa/home" href="/spa/home">Home</a> <a data-route="/spa/reports" href="/spa/reports">Reports</a> <a data-route="/spa/settings" href="/spa/settings">Settings</a></nav>',
      '/spa/home': '<h1>Home</h1><p>Welcome to the dashboard.</p><nav><a data-route="/spa/reports" href="/spa/reports">Reports</a> <a data-route="/spa/settings" href="/spa/settings">Settings</a></nav>',
      '/spa/reports': null,
      '/spa/settings': ''
    })));

    // ── D: infinite loading ─ a loading screen that never resolves.
    if (p === '/loading' || p === '/loading/') return html(res, 200, page('Loading', '<div id="spinner" role="status" aria-busy="true"><p>Loading your workspace…</p></div><script>let n=0;setInterval(()=>{n=(n+1)%4;document.querySelector("#spinner p").textContent="Loading your workspace"+".".repeat(n+1)},400);fetch("/loading/api/workspace").catch(()=>{})</script>'));
    if (p === '/loading/api/workspace') return; // accepted and never answered

    // ── E: broken navigation ─ a normal homepage whose links lead to missing pages.
    if (p === '/nav' || p === '/nav/') return html(res, 200, page('Northwind Home', '<h1>Northwind</h1><p>Welcome. Choose a section.</p><nav><a href="/nav/products">Products</a> <a href="/nav/pricing">Pricing</a> <a href="/nav/help">Help</a> <a href="/nav/about">About</a></nav>'));
    if (p === '/nav/about') return html(res, 200, page('About', '<h1>About Northwind</h1><p>Founded as a synthetic example.</p><a href="/nav/">Home</a>'));
    if (p.startsWith('/nav/')) return html(res, 404, page('Not found', '<h1>404</h1><p>The page was not found.</p>'));

    // ── F: missing resources ─ the document loads, its stylesheet, script and image do not.
    if (p === '/resources' || p === '/resources/') return html(res, 200, page('Contoso Shop', '<div id="app"><h1>Contoso Shop</h1><img src="/resources/hero.png" alt="Hero" width="300" height="120"><p>Our catalogue is loading from <b>app.js</b>.</p></div><script src="/resources/app.js"></script>',
      '<link rel="stylesheet" href="/resources/app.css">'));
    if (p.startsWith('/resources/')) return html(res, 404, 'missing', { 'content-type': 'text/plain' });

    // ── G: server error after initial success ─ a fresh session gets the homepage once; every later request fails.
    if (p === '/flaky' || p === '/flaky/') {
      if (!cookies.flaky) return html(res, 200, page('Fabrikam', '<h1>Fabrikam</h1><nav><a href="/flaky/orders">Orders</a> <a href="/flaky/customers">Customers</a> <a href="/flaky/status">Status</a></nav>'), { 'set-cookie': 'flaky=1; Path=/; HttpOnly' });
      return html(res, 503, page('Server error', '<h1>Service unavailable</h1>'), { 'retry-after': '120' });
    }
    if (p.startsWith('/flaky/')) return html(res, p.length % 2 ? 503 : 500, page('Server error', '<h1>Service unavailable</h1>'));

    // ── H: authentication barrier ─ the homepage is open, the inside is not.
    if (p === '/auth' || p === '/auth/') return html(res, 200, page('Adventure Works', '<h1>Adventure Works</h1><p>Public information.</p><nav><a href="/auth/dashboard">Dashboard</a> <a href="/auth/reports">Reports</a> <a href="/auth/login">Sign in</a></nav>'));
    if (p === '/auth/login') return html(res, 200, page('Sign in', '<h1>Sign in</h1><form method="post" action="/auth/session"><label>Email <input type="email" name="email"></label><label>Password <input type="password" name="password"></label><button>Sign in</button></form>'));
    if (p === '/auth/dashboard' || p === '/auth/reports') { res.writeHead(302, { location: '/auth/login?next=' + encodeURIComponent(p) }); return res.end(); }
    if (p === '/auth/session') return html(res, 401, page('Unauthorised', '<h1>401</h1>'));

    // ── I: redirect loop ─ two paths that send the browser to each other.
    if (p === '/loop' || p === '/loop/') return html(res, 200, page('Loop Home', '<h1>Loop Home</h1><nav><a href="/loop/a">Portal</a> <a href="/loop/info">Info</a></nav>'));
    if (p === '/loop/info') return html(res, 200, page('Info', '<h1>Info</h1><a href="/loop/">Home</a>'));
    if (p === '/loop/a') { res.writeHead(302, { location: '/loop/b' }); return res.end(); }
    if (p === '/loop/b' || p === '/loop/start') { res.writeHead(302, { location: '/loop/a' }); return res.end(); }

    // ── J: delayed rendering ─ almost empty at first; some content arrives, some never does.
    if (p === '/delayed' || p === '/delayed/') return html(res, 200, page('Delayed', '<div id="root"></div><div id="reports"><p>Reports are loading…</p></div><script>setTimeout(function(){document.getElementById("root").innerHTML="<h1>Delayed app</h1><nav><a href=\\"/delayed/page2\\">Details</a></nav><p>Main content arrived.</p>"},2500)</script>'));
    if (p === '/delayed/page2') return html(res, 200, page('Details', '<h1>Details</h1><a href="/delayed/">Back</a>'));

    // ── K: session-dependent ─ each fresh session is given one of two structures.
    if (p === '/session' || p === '/session/') {
      let variant = cookies.variant;
      const headers = {};
      if (!variant) { variant = ++sessionCount % 2 ? 'one' : 'two'; headers['set-cookie'] = `variant=${variant}; Path=/; HttpOnly`; }
      const nav = variant === 'one' ? '<a href="/session/products">Products</a> <a href="/session/about">About</a>' : '<a href="/session/pricing">Pricing</a> <a href="/session/contact">Contact</a>';
      return html(res, 200, page(`Session site (${variant})`, `<h1>Session site</h1><p>Layout ${variant}.</p><nav>${nav}</nav>`), headers);
    }
    if (p.startsWith('/session/')) return html(res, 200, page('Section', `<h1>${p.split('/').pop()}</h1><a href="/session/">Home</a>`));

    // ── L: broken nested routes ─ client-side navigation works; direct requests to the same routes are 404.
    if (p === '/nested' || p === '/nested/') return html(res, 200, page('Nested app', ROUTER({
      '/nested': '<h1>Nested app</h1><nav><a data-route="/nested/app/items" href="/nested/app/items">Items</a></nav>',
      '/nested/': '<h1>Nested app</h1><nav><a data-route="/nested/app/items" href="/nested/app/items">Items</a></nav>',
      '/nested/app/items': '<h1>Items</h1><ul><li><a data-route="/nested/app/items/1" href="/nested/app/items/1">Item 1</a></li><li><a data-route="/nested/app/items/2" href="/nested/app/items/2">Item 2</a></li></ul>',
      '/nested/app/items/1': '<h1>Item 1</h1><p>Only reachable by client-side navigation.</p>',
      '/nested/app/items/2': '<h1>Item 2</h1><p>Only reachable by client-side navigation.</p>'
    })));
    if (p.startsWith('/nested/')) return html(res, 404, page('Not found', '<h1>404</h1><p>No such route on the server.</p>'));

    // ── index and everything else
    if (p === '/') return html(res, 200, page('Broken sites', '<h1>Broken sites</h1><ul>' + ['blank', 'jscrash', 'spa', 'loading', 'nav', 'resources', 'flaky', 'auth', 'loop', 'delayed', 'session', 'nested'].map(n => `<li><a href="/${n}/">${n}</a></li>`).join('') + '</ul>'));
    return html(res, 404, page('Not found', '<h1>404</h1>'));
  });
  const listening = new Promise(resolve => server.listen(port, host, () => { console.log('TRUSTLAYER_FIXTURE_READY'); resolve(); }));
  return { server, hits, reset, listening };
}

module.exports = { createBrokenSitesServer };
if (require.main === module) createBrokenSitesServer({ port: Number(process.argv[2]) || 8080 });
