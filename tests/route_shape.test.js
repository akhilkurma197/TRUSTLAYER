// Route templates keep the structure readable and keep secrets and identities out.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { routeInfo } from '../core/investigator/route_shape.js';

const shape = path => routeInfo(`https://shop.example${path}`).routeShape;
const seen = path => routeInfo(`https://shop.example${path}`).observedPath;

test('ordinary words and slugs stay; values that vary become typed placeholders', () => {
  assert.equal(shape('/user/123/profile'), '/user/:id/profile');
  assert.equal(shape('/user/456/profile'), '/user/:id/profile');
  assert.equal(seen('/user/456/profile'), '/user/456/profile');
  assert.equal(shape('/wiki/Computer_security'), '/wiki/Computer_security');
  assert.equal(shape('/w/index.php'), '/w/index.php');
  assert.equal(shape('/products/101/details'), '/products/:id/details');
  assert.equal(shape('/blog/2026-05/iphone-15-pro'), '/blog/:date/iphone-15-pro');
  assert.doesNotMatch(shape('/anything/at/all'), /\{seg\}|undefined|null/);
});

test('tokens, names, addresses and long numbers are never retained', () => {
  for (const path of ['/reset/s3cr3tTokenValue99', '/users/john-smith', '/u/jdoe', '/mail/jane@example.com', '/session/QwErTyUiOpAsDfGh', '/pay/9876543210123', '/o/9f86d081884c7d659a2feaa0c55ad015',
    '/x/123e4567-e89b-12d3-a456-426614174000', '/@someone', '/k/AbCdEfGhIjKlMnOpQrSt']) {
    const info = routeInfo(`https://shop.example${path}`);
    const last = path.split('/').pop();
    assert.ok(!info.routeShape.includes(last) && !info.observedPath.includes(last), `${path} -> ${info.routeShape} ${info.observedPath}`);
  }
  assert.equal(routeInfo('about:blank'), null);
});
