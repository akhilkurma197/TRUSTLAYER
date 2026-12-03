import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chromium } from 'playwright';
import http from 'node:http';
import { traceElementAtPoint } from '../worker/element_trace.js';
import { buildElementJourney } from '../core/element_trace_journey.js';
import { assessElementActivation } from '../core/element_trace_policy.js';

const START = `<!doctype html><html><head><title>Start</title></head><body>
<a id="nav" href="/next.html">Next page</a><br>
<a id="redir" href="/r1">Partner offer</a><br>
<button id="js" onclick="location.href='/account/verify'">Continue</button><br>
<form action="http://collector.test/login" method="post"><input name="email" type="email"><input name="pw" type="password"><button id="signin">Sign in</button></form>
<button id="modal" onclick="document.getElementById('dlg').hidden=false">Show details</button>
<div id="dlg" role="dialog" hidden><p>Details</p></div><br>
<button id="toggle" onclick="const p=document.createElement('p');p.textContent='Expanded';document.body.appendChild(p)">Toggle</button><br>
<a id="blocked" href="http://blocked.test/">Claim reward</a><br>
<button id="like">Like</button>
<button id="pay">Pay now</button>
<script>if (location.hash === '#poll') setInterval(() => fetch('/poll'), 150);</script>
</body></html>`;

const PAGES = {
  'http://site.example/start.html': { body: START },
  'http://site.example/next.html': { body: '<title>Next</title><h1>Next</h1>' },
  'http://site.example/account/verify': { body: '<title>Verify account</title><h1>Verify</h1>' },
  'http://site.example/r1': { status: 302, headers: { location: 'http://hop.test/r2' } },
  'http://hop.test/r2': { status: 302, headers: { location: 'http://final.test/landing.html' } },
  'http://final.test/landing.html': { body: '<title>Landing</title><h1>Welcome</h1>' },
  'http://blocked.test/': { status: 403, headers: { 'x-test-egress-policy': 'blocked' }, body: 'blocked' },
  'http://site.example/poll': { body: '{}' }
};

// Real HTTP server; Chromium maps every fixture hostname to it, so redirects are
// genuine network redirects (page.route does not intercept redirected requests).
let server, port;
async function ensureServer() {
  if (server) return;
  server = http.createServer((req, res) => {
    const entry = PAGES[`http://${req.headers.host.split(':')[0]}${req.url}`];
    if (!entry) { res.writeHead(404); return res.end(); }
    res.writeHead(entry.status || 200, { 'content-type': 'text/html', ...(entry.headers || {}) });
    res.end(entry.body || '');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  port = server.address().port;
}
test.after(() => server?.close());

async function run(selector, { hash = '' } = {}) {
  await ensureServer();
  const browser = await chromium.launch({ headless: true, args: [`--host-resolver-rules=MAP * 127.0.0.1:${port}`] });
  try {
    const page = await (await browser.newContext()).newPage();
    await page.goto(`http://site.example/start.html${hash}`);
    await page.fill('input[name="pw"]', 'SECRET-PW-7781'); // the trace must never read or submit this
    const box = await page.locator(selector).boundingBox();
    const record = await traceElementAtPoint(page, { x: box.x + box.width / 2, y: box.y + box.height / 2 }, {
      settleMs: 1200, isPolicyBlockedResponse: response => response.headers()['x-test-egress-policy'] === 'blocked' });
    assert.equal(JSON.stringify(record).includes('SECRET-PW-7781'), false, 'field values must never be captured');
    return buildElementJourney(record, { caseId: 'TL-TEST' });
  } finally { await browser.close(); }
}

test('ordinary navigation link: navigation is directly observed', async () => {
  const j = await run('#nav');
  assert.equal(j.decision, 'ACTIVATE');
  assert.match(j.outcome.summary, /navigated to http:\/\/site\.example\/next\.html/);
  assert.ok(j.steps.some(s => s.action === 'Navigation request' && s.classification === 'DIRECTLY_OBSERVED'));
});

test('multi-hop redirect link: each hop is recorded and the final cross-site page is identified', async () => {
  const j = await run('#redir');
  const hops = j.steps.filter(s => s.action === 'Redirect');
  assert.equal(hops.length, 2);
  assert.match(j.outcome.summary, /final\.test\/landing\.html via 2 redirect/);
  assert.equal(j.steps.find(s => s.action === 'Examine resulting page identity').result, 'CROSS_SITE');
});

test('JavaScript-driven button: script navigation is observed', async () => {
  const j = await run('#js');
  assert.equal(j.decision, 'ACTIVATE');
  assert.match(j.outcome.summary, /navigated to http:\/\/site\.example\/account\/verify/);
});

test('external POST credential form: stopped before submission, configured destination reported', async () => {
  const j = await run('#signin');
  assert.equal(j.decision, 'STOP');
  assert.equal(j.stopCode, 'FORM_SUBMISSION');
  const cfg = j.steps.find(s => s.action === 'Read form configuration');
  assert.equal(cfg.result, 'CONFIGURED');
  assert.match(cfg.destination, /collector\.test\/login/);
  assert.ok(!j.steps.some(s => s.action.startsWith('Activate')), 'no activation step may exist');
});

test('modal-opening button: dialog opened without navigation', async () => {
  const j = await run('#modal');
  assert.match(j.outcome.summary, /opened a dialog without navigating/);
});

test('state-changing button: DOM change without navigation', async () => {
  const j = await run('#toggle');
  assert.match(j.outcome.summary, /changed the page content without navigating/);
  assert.equal(j.steps.find(s => s.action === 'Resulting state').result, 'STATE_CHANGED');
});

test('blocked destination: recorded as POLICY_BLOCKED, never as a successful visit', async () => {
  const j = await run('#blocked');
  assert.ok(j.steps.some(s => s.result === 'POLICY_BLOCKED'));
  assert.match(j.outcome.summary, /egress policy blocked/);
});

test('ambiguous background activity: polling is CORRELATED passive activity, not part of the element journey', async () => {
  const j = await run('#like', { hash: '#poll' });
  assert.ok(j.correlatedActivity.length > 0);
  for (const r of j.correlatedActivity) { assert.equal(r.classification, 'CORRELATED'); assert.equal(r.activity, 'PASSIVE_OBSERVATION'); }
  assert.ok(!j.steps.some(s => /example\/poll/.test(s.observation || '')), 'background requests must not appear as causal steps');
  assert.match(j.attributionCaveat || '', /background activity/);
});

test('irreversible control is stopped before activation', async () => {
  const j = await run('#pay');
  assert.equal(j.stopCode, 'IRREVERSIBLE_ACTION');
});

test('policy unit cases', () => {
  assert.equal(assessElementActivation({ interactive: true, tag: 'a', href: 'javascript:alert(1)' }).code, 'NON_WEB_DESTINATION');
  assert.equal(assessElementActivation({ interactive: true, tag: 'a', href: 'http://x.example/f.exe', download: true }).code, 'DOWNLOAD');
  assert.equal(assessElementActivation({ interactive: true, tag: 'button', submitsForm: true, form: { method: 'GET', fields: [{ type: 'search', name: 'q' }] } }).activation, 'SUBMIT_GET_FORM');
  assert.equal(assessElementActivation({ interactive: true, tag: 'button', submitsForm: true, form: { method: 'GET', fields: [{ type: 'password', name: 'p' }] } }).code, 'SENSITIVE_FORM');
  assert.equal(assessElementActivation({ interactive: false, tag: 'div' }).code, 'NOT_INTERACTIVE');
  assert.equal(assessElementActivation({ interactive: true, tag: 'a', href: 'http://shop.example/checkout', label: 'Proceed to checkout' }).decision, 'ACTIVATE');
});
