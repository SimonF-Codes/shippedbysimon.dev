// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Tests for the gate Worker, run with `npm test` in gate/ (Node 22, no packages).
// Google's token endpoint and Firestore are faked in memory.

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash } from 'node:crypto';
import worker, { allowed, safePath } from '../src/worker.js';

const ORIGIN = 'https://shippedbysimon.dev';
const ADMIN = 'admin-key-for-tests-only-0123456789';
const DEMO1 = 'demo-one-password-xyz';
const proof = (pw) => createHash('sha256').update(`shippedbysimon-gate-v1\n${pw}`).digest('base64');
const verifier = (pw) => createHash('sha256').update(proof(pw)).digest('hex');

const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const SA = { project_id: 'test-proj', client_email: 'logger@test-proj.iam.gserviceaccount.com', private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }) };

const manifest = { v: 1, iterations: 600000, admin: { salt: 'a', iv: 'b', data: 'c' }, gates: [{ id: 'demo-01', salt: 's1', iv: 'i', data: 'd' }, { id: 'demo-02', salt: 's2', iv: 'i', data: 'd' }] };
const files = new Map([
  ['/demos/manifest.json', JSON.stringify(manifest)],
  ['/demos/demo-01.json', '{"iv":"x","data":"y"}'],
  ['/demos/demo-01/ab12.bin', 'BIN1'],
  ['/demos/demo-02.json', '{"iv":"x","data":"z"}'],
  ['/museum/museum.sealed.json', '{"salt":"s","iv":"i","ct":"c"}'],
  ['/museum/m/abc.bin', 'PIC'],
]);

let docs; // Firestore fake: "col/id" -> fields
let env;
let waits;

function fakeFetch(url, init = {}) {
  const u = String(url);
  if (u === 'https://oauth2.googleapis.com/token') {
    assert.match(String(init.body), /assertion=[\w-]+\.[\w-]+\.[\w-]+/);
    return Promise.resolve(Response.json({ access_token: 'fake-google-token', expires_in: 3600 }));
  }
  const m = u.match(/documents\/(\w+)(?:\/([^?]+))?(\?.*)?$/);
  if (!m) throw new Error('unexpected fetch ' + u);
  assert.equal(init.headers.Authorization, 'Bearer fake-google-token');
  const [, col, id, q] = m;
  const method = init.method || 'GET';
  if (method === 'POST') {
    const key = `${col}/${crypto.randomUUID()}`;
    docs.set(key, JSON.parse(init.body).fields);
    return Promise.resolve(Response.json({ name: `x/${key}` }));
  }
  if (method === 'PATCH') {
    docs.set(`${col}/${decodeURIComponent(id)}`, JSON.parse(init.body).fields);
    return Promise.resolve(Response.json({}));
  }
  if (id) {
    const f = docs.get(`${col}/${decodeURIComponent(id)}`);
    return Promise.resolve(f ? Response.json({ name: `x/${col}/${id}`, fields: f }) : new Response('{}', { status: 404 }));
  }
  assert.match(q, /orderBy=at%20desc/);
  const list = [...docs].filter(([k]) => k.startsWith(col + '/')).map(([k, f]) => ({ name: `x/${k}`, fields: f }));
  list.sort((a, b) => b.fields.at.timestampValue.localeCompare(a.fields.at.timestampValue));
  return Promise.resolve(Response.json({ documents: list }));
}

beforeEach(() => {
  docs = new Map();
  waits = [];
  globalThis.fetch = fakeFetch;
  env = {
    GATE_VERIFIERS: JSON.stringify({ admin: verifier(ADMIN), 'demo-01': verifier(DEMO1), 'demo-02': verifier('another-demo-password') }),
    GATE_SESSION_SECRET: 'session-secret-for-tests-only-0123456789abcdef',
    FIREBASE_LOG_SA: JSON.stringify(SA),
    ALLOWED_ORIGINS: ORIGIN,
    ASSETS: { fetch: async (req) => (files.has(new URL(req.url).pathname) ? new Response(files.get(new URL(req.url).pathname)) : new Response('nope', { status: 404 })) },
  };
});

const ctx = () => ({ waitUntil: (p) => waits.push(p) });
const settle = () => Promise.all(waits.splice(0));
async function call(path, { method = 'GET', body, token, origin = ORIGIN, ip = '203.0.113.7' } = {}) {
  const headers = { 'CF-Connecting-IP': ip, 'User-Agent': 'TestBrowser/1.0' };
  if (origin) headers.Origin = origin;
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body) headers['Content-Type'] = 'application/json';
  const req = new Request('https://gate.example' + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  Object.defineProperty(req, 'cf', { value: { country: 'US', region: 'New York', city: 'Brooklyn', asOrganization: 'Example ISP' } });
  const res = await worker.fetch(req, env, ctx());
  await settle();
  return res;
}
const unlock = (pw, extra = {}) => call('/unlock', { method: 'POST', body: { proof: proof(pw), target: 'demo-01' }, ...extra });
const logRows = () => [...docs].filter(([k]) => k.startsWith('accessLog/')).map(([, f]) => Object.fromEntries(Object.entries(f).map(([k, v]) => [k, Object.values(v)[0]])));

test('a wrong password is refused and logged, without the password', async () => {
  const res = await unlock('nope-not-it');
  assert.equal(res.status, 401);
  const rows = logRows();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].event, 'unlock');
  assert.equal(rows[0].result, 'wrong');
  assert.equal(rows[0].target, 'demo-01');
  assert.equal(rows[0].country, 'US');
  assert.equal(rows[0].city, 'Brooklyn');
  assert.match(rows[0].ipHash, /^[0-9a-f]{16}$/);
  assert.equal(rows[0].ip, undefined);
  const all = JSON.stringify([...docs]);
  assert.ok(!all.includes('nope-not-it') && !all.includes(proof('nope-not-it')) && !all.includes('203.0.113.7'));
});

test('the admin key unlocks, is logged, and gets the whole manifest', async () => {
  const res = await unlock(ADMIN);
  assert.equal(res.status, 200);
  const { token, scope } = await res.json();
  assert.equal(scope, 'admin');
  const m = await (await call('/b/demos/manifest.json', { token })).json();
  assert.equal(m.gates.length, 2);
  assert.ok(m.admin);
  assert.equal((await call('/b/museum/museum.sealed.json', { token })).status, 200);
  const rows = logRows();
  assert.ok(rows.some((r) => r.result === 'ok' && r.scope === 'admin'));
  assert.ok(rows.some((r) => r.event === 'open' && r.target === 'museum'));
});

test("a demo's password opens only that demo", async () => {
  const { token, scope } = await (await unlock(DEMO1)).json();
  assert.equal(scope, 'demo-01');
  const m = await (await call('/b/demos/manifest.json', { token })).json();
  assert.deepEqual(m.gates.map((g) => g.id), ['demo-01']);
  assert.equal(m.admin, undefined);
  assert.equal((await call('/b/demos/demo-01.json', { token })).status, 200);
  assert.equal(await (await call('/b/demos/demo-01/ab12.bin', { token })).text(), 'BIN1');
  assert.equal((await call('/b/demos/demo-02.json', { token })).status, 403);
  assert.equal((await call('/b/museum/museum.sealed.json', { token })).status, 403);
  assert.ok(logRows().some((r) => r.event === 'open' && r.target === 'demo-01' && r.scope === 'demo-01'));
});

test('a museum password of its own opens the museum and nothing else', async () => {
  env.GATE_VERIFIERS = JSON.stringify({ admin: verifier(ADMIN), museum: verifier('museum-only-password'), 'demo-01': verifier(DEMO1) });
  const res = await call('/unlock', { method: 'POST', body: { proof: proof('museum-only-password'), target: 'museum' } });
  const { token, scope } = await res.json();
  assert.equal(scope, 'museum');
  assert.equal((await call('/b/museum/m/abc.bin', { token })).status, 200);
  assert.equal((await call('/b/demos/manifest.json', { token })).status, 403);
  assert.equal((await call('/log', { token })).status, 403);
  assert.ok(logRows().some((r) => r.result === 'ok' && r.scope === 'museum' && r.target === 'museum'));
});

test('nothing is served without a valid token', async () => {
  assert.equal((await call('/b/demos/manifest.json')).status, 401);
  const { token } = await (await unlock(DEMO1)).json();
  const [body, sig] = token.split('.');
  const forged = Buffer.from(JSON.stringify({ s: 'admin', e: 9e9, i: 'x', v: 'x' })).toString('base64url');
  assert.equal((await call('/b/demos/manifest.json', { token: `${forged}.${sig}` })).status, 401);
  assert.equal((await call('/b/demos/manifest.json', { token: `${body}.${sig.slice(0, -2)}AA` })).status, 401);
});

test('a changed password ends the sessions it opened', async () => {
  const { token } = await (await unlock(DEMO1)).json();
  env.GATE_VERIFIERS = JSON.stringify({ admin: verifier(ADMIN), 'demo-01': verifier('a-brand-new-password') });
  assert.equal((await call('/b/demos/demo-01.json', { token })).status, 401);
});

test('five wrong tries lock that visitor out for a while, even with the right password', async () => {
  for (let i = 0; i < 5; i++) assert.equal((await unlock('wrong-' + i)).status, 401);
  const res = await unlock(ADMIN);
  assert.equal(res.status, 429);
  assert.ok(Number(res.headers.get('Retry-After')) > 800);
  assert.ok(logRows().some((r) => r.result === 'limited'));
  assert.equal((await unlock(ADMIN, { ip: '198.51.100.9' })).status, 200); // someone else isn't affected
});

test('paths outside the sealed files are refused', async () => {
  const { token } = await (await unlock(ADMIN)).json();
  for (const p of ['/b/demos/../wrangler.toml', '/b/demos/%2e%2e/x', '/b/demos/a//b', '/b/other/x', '/b/demos/']) {
    assert.equal((await call(p, { token })).status, 404, p);
  }
  assert.equal(safePath('demo-01/ab12.bin'), true);
  assert.equal(safePath('assets/index-DxY_1.js'), true);
  assert.equal(safePath('a/../b'), false);
  assert.equal(allowed('demo-01', 'demos', 'demo-011.json'), false);
  assert.equal(allowed('demo-01', 'demos', 'demo-01/x.bin'), true);
});

test('other sites can’t call the gate from a browser', async () => {
  assert.equal((await unlock(ADMIN, { origin: 'https://evil.example' })).status, 403);
  const pre = await call('/unlock', { method: 'OPTIONS' });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('Access-Control-Allow-Origin'), ORIGIN);
});

test('only the admin can read the log, newest first', async () => {
  await unlock('wrong-one');
  const admin = (await (await unlock(ADMIN)).json()).token;
  const visitor = (await (await unlock(DEMO1)).json()).token;
  assert.equal((await call('/log', { token: visitor })).status, 403);
  assert.equal((await call('/log')).status, 401);
  const { rows } = await (await call('/log?limit=10', { token: admin })).json();
  assert.equal(rows.length, 3);
  assert.equal(rows[2].result, 'wrong');
});

test('without Firestore it still works and logs to the Worker console', async () => {
  delete env.FIREBASE_LOG_SA;
  const lines = [];
  const orig = console.log;
  console.log = (...a) => lines.push(a.join(' '));
  try {
    assert.equal((await unlock('wrong')).status, 401);
    assert.equal((await unlock(DEMO1)).status, 200);
  } finally {
    console.log = orig;
  }
  assert.equal(lines.filter((l) => l.startsWith('access ')).length, 2);
});
