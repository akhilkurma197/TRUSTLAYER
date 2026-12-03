// The broken-website fixtures behave as documented, over real HTTP. Local only.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const { createBrokenSitesServer } = createRequire(import.meta.url)('./fixtures/broken_sites/server.cjs');

async function withFixtures(run) {
  const site = createBrokenSitesServer({ port: 0, host: '127.0.0.1' });
  await site.listening;
  const base = `http://127.0.0.1:${site.server.address().port}`;
  try { await run({ base, site }); } finally { site.server.closeAllConnections?.(); await new Promise(r => site.server.close(r)); }
}
const get = (url, init = {}) => fetch(url, { redirect: 'manual', ...init });

test('A blank, B script crash and C SPA shells are valid 200 documents', async () => {
  await withFixtures(async ({ base }) => {
    const blank = await get(`${base}/blank/`);
    assert.equal(blank.status, 200);
    assert.doesNotMatch(await blank.text(), /<h1|<p|<a /);
    const crash = await (await get(`${base}/jscrash/`)).text();
    assert.match(crash, /throw new Error/);
    assert.equal((await get(`${base}/spa/home`)).status, 200, 'the shell answers for client routes');
  });
});

test('E broken navigation and F missing resources return real 404s', async () => {
  await withFixtures(async ({ base }) => {
    assert.equal((await get(`${base}/nav/`)).status, 200);
    for (const route of ['products', 'pricing', 'help']) assert.equal((await get(`${base}/nav/${route}`)).status, 404, route);
    assert.equal((await get(`${base}/nav/about`)).status, 200);
    assert.equal((await get(`${base}/resources/`)).status, 200);
    for (const file of ['app.css', 'app.js', 'hero.png']) assert.equal((await get(`${base}/resources/${file}`)).status, 404, file);
  });
});

test('G a fresh session gets the homepage once, then the server fails', async () => {
  await withFixtures(async ({ base }) => {
    const first = await get(`${base}/flaky/`);
    assert.equal(first.status, 200);
    const cookie = first.headers.get('set-cookie').split(';')[0];
    assert.deepEqual([(await get(`${base}/flaky/`, { headers: { cookie } })).status, [500, 503].includes((await get(`${base}/flaky/orders`)).status)], [503, true]);
    assert.equal((await get(`${base}/flaky/`)).status, 200, 'another fresh session starts again');
  });
});

test('H authentication barrier and I redirect loop', async () => {
  await withFixtures(async ({ base }) => {
    const inside = await get(`${base}/auth/dashboard`);
    assert.deepEqual([inside.status, inside.headers.get('location')], [302, '/auth/login?next=%2Fauth%2Fdashboard']);
    assert.equal((await get(`${base}/auth/login`)).status, 200);
    assert.deepEqual([(await get(`${base}/loop/a`)).headers.get('location'), (await get(`${base}/loop/b`)).headers.get('location')], ['/loop/b', '/loop/a']);
  });
});

test('K fresh sessions get different structures and a session keeps its own', async () => {
  await withFixtures(async ({ base }) => {
    const first = await get(`${base}/session/`);
    const cookie = first.headers.get('set-cookie').split(';')[0];
    const second = await get(`${base}/session/`);
    const [a, b] = [await first.text(), await second.text()];
    assert.notEqual(/Products/.test(a), /Products/.test(b), 'two fresh sessions differ');
    assert.equal(/Products/.test(await (await get(`${base}/session/`, { headers: { cookie } })).text()), /Products/.test(a), 'a session is stable');
  });
});

test('L nested routes exist only on the client; D never answers its API', async () => {
  await withFixtures(async ({ base }) => {
    assert.equal((await get(`${base}/nested/`)).status, 200);
    assert.equal((await get(`${base}/nested/app/items/1`)).status, 404);
    const controller = new AbortController(); setTimeout(() => controller.abort(), 400);
    await assert.rejects(get(`${base}/loading/api/workspace`, { signal: controller.signal }), /abort/i);
  });
});
