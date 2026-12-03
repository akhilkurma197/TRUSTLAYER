// The person's own Console is exempt from warnings; nothing else on this machine or elsewhere is.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';

const ctx = { URL }; ctx.globalThis = ctx; vm.createContext(ctx); vm.runInContext(fs.readFileSync('extension/shared/guard_core.js', 'utf8'), ctx);
const own = ctx.TrustLayerGuard.isOwnConsole;

test('only the configured Console origin is the person’s own', () => {
  const mine = 'http://127.0.0.1:3000';
  for (const url of ['http://127.0.0.1:3000/investigation.html', 'http://localhost:3000/', 'http://[::1]:3000/x']) assert.equal(own(url, mine), true, url);
  for (const url of ['http://127.0.0.1:8080/login', 'https://127.0.0.1:3000/', 'http://192.168.1.5:3000/', 'http://127.0.0.1.evil.top:3000/', 'http://evil.top/?u=http://127.0.0.1:3000', 'http://user@127.0.0.1:3000/', 'javascript:1', '']) assert.equal(own(url, mine), false, url);
  assert.equal(own('http://127.0.0.1:3000/', undefined), true, 'the default Console address applies when none is saved');
  assert.equal(own('https://console.example.org/a', 'https://console.example.org'), true);
  assert.equal(own('http://127.0.0.1:3000/', 'https://console.example.org'), false);
});
