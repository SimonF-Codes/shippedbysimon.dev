// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Tests for the gate Worker, run with `npm test` in gate/ (Node 22, no packages).
// Google's token endpoint and Firestore are faked in memory.

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash, createHmac, createSign } from 'node:crypto';
import worker, { allowed, safePath, accountOf } from '../src/worker.js';
import { companyMessage, reduceCompany } from '../src/company.js';
import { demoKey } from '../src/demo-keys.js';
import { pushEndpoint } from '../src/push.js';

const ORIGIN = 'https://shippedbysimon.dev';
const SEAL = 'seal-key-for-tests-only-0123456789abcdef0123456789';
const SESSION = 'session-secret-for-tests-only-0123456789abcdef';

const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
// Stands in for Google's token signing key (published at the JWKS address).
const google = generateKeyPairSync('rsa', { modulusLength: 2048 });
const GOOGLE_JWK = { ...google.publicKey.export({ format: 'jwk' }), kid: 'test-kid', alg: 'RS256', use: 'sig' };
const PROJECT = 'test-proj';
const ADMIN_EMAIL = 'owner@example.com';
function idToken(claims = {}, { key = google.privateKey, kid = 'test-kid' } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const body = `${b({ alg: 'RS256', kid, typ: 'JWT' })}.${b({
    iss: `https://securetoken.google.com/${PROJECT}`, aud: PROJECT, sub: 'uid-1', iat: now - 10, exp: now + 3600, auth_time: now - 10,
    email: ADMIN_EMAIL, email_verified: true, firebase: { sign_in_provider: 'google.com' }, ...claims,
  })}`;
  return `${body}.${createSign('RSA-SHA256').update(body).sign(key).toString('base64url')}`;
}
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
let pushes; // what the browsers' push services were sent

function fakeFetch(url, init = {}) {
  const u = String(url);
  if (u.startsWith('https://www.googleapis.com/service_accounts/v1/jwk/')) {
    return Promise.resolve(new Response(JSON.stringify({ keys: [GOOGLE_JWK] }), { headers: { 'Cache-Control': 'public, max-age=20000' } }));
  }
  if (u === 'https://oauth2.googleapis.com/token') {
    assert.match(String(init.body), /assertion=[\w-]+\.[\w-]+\.[\w-]+/);
    return Promise.resolve(Response.json({ access_token: 'fake-google-token', expires_in: 3600 }));
  }
  if (pushes && pushEndpoint(u)) {
    pushes.push({ url: u, ...init });
    return Promise.resolve(new Response(null, { status: u.includes('gone') ? 410 : 201 }));
  }
  if (u.endsWith('/documents:commit')) {
    const [{ transform }] = JSON.parse(init.body).writes;
    const key = transform.document.split('/documents/')[1];
    const n = Number(docs.get(key)?.count?.integerValue || 0) + 1;
    docs.set(key, { count: { integerValue: String(n) } });
    return Promise.resolve(Response.json({ writeResults: [{ transformResults: [{ integerValue: String(n) }, { timestampValue: new Date().toISOString() }] }] }));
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
  if (method === 'DELETE') {
    docs.delete(`${col}/${decodeURIComponent(id)}`);
    return Promise.resolve(Response.json({}));
  }
  if (method === 'PATCH') {
    const key = `${col}/${decodeURIComponent(id)}`;
    docs.set(key, { ...(q?.includes('updateMask') ? docs.get(key) : {}), ...JSON.parse(init.body).fields });
    return Promise.resolve(Response.json({}));
  }
  if (id) {
    const f = docs.get(`${col}/${decodeURIComponent(id)}`);
    return Promise.resolve(f ? Response.json({ name: `x/${col}/${id}`, fields: f }) : new Response('{}', { status: 404 }));
  }
  const list = [...docs].filter(([k]) => k.startsWith(col + '/')).map(([k, f]) => ({ name: `x/${k}`, fields: f }));
  if (!q.includes('orderBy')) return Promise.resolve(Response.json({ documents: list }));
  assert.match(q, /orderBy=at%20desc/);
  list.sort((a, b) => b.fields.at.timestampValue.localeCompare(a.fields.at.timestampValue));
  return Promise.resolve(Response.json({ documents: list }));
}

const matchFor = (...names) => names.map((n) => createHmac('sha256', SESSION).update(companyMessage(n)).digest('hex'));

beforeEach(() => {
  docs = new Map();
  waits = [];
  pushes = [];
  globalThis.fetch = fakeFetch;
  env = {
    GATE_SESSION_SECRET: SESSION,
    SEAL_KEY: SEAL,
    DEMO_MATCH: JSON.stringify({ 'demo-01': matchFor('Acme Bakery'), 'demo-02': matchFor('Birch & Co', 'birchwood') }),
    FIREBASE_LOG_SA: JSON.stringify(SA),
    ALLOWED_ORIGINS: ORIGIN,
    GATE_ADMIN_EMAIL: ADMIN_EMAIL,
    TERMS_VERSION: '1',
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
const logRows = () => [...docs].filter(([k]) => k.startsWith('accessLog/')).map(([, f]) => Object.fromEntries(Object.entries(f).map(([k, v]) => [k, Object.values(v)[0]])));

test('there is no password route any more', async () => {
  for (const path of ['/unlock', '/unlock/']) assert.equal((await call(path, { method: 'POST', body: { proof: 'x', target: 'demo-01' } })).status, 405);
});

test('nothing is served without a valid token', async () => {
  for (const p of ['/b/demos/manifest.json', '/keys', '/admin', '/log']) assert.equal((await call(p)).status, 401, p);
  assert.equal((await call('/admin', { method: 'POST', body: { do: 'share', email: 'a@example.org' } })).status, 401);
  const token = await theirToken('client@example.org', ['demo-01']);
  const [body, sig] = token.split('.');
  const forged = Buffer.from(JSON.stringify({ s: 'admin', d: [], u: ADMIN_EMAIL, e: 9e9, i: 'x' })).toString('base64url');
  assert.equal((await call('/b/demos/manifest.json', { token: `${forged}.${sig}` })).status, 401);
  assert.equal((await call('/b/demos/manifest.json', { token: `${body}.${sig.slice(0, -2)}AA` })).status, 401);
});

test('paths outside the sealed files are refused', async () => {
  const token = await adminToken();
  for (const p of ['/b/demos/../wrangler.toml', '/b/demos/%2e%2e/x', '/b/demos/a//b', '/b/other/x', '/b/demos/']) {
    assert.equal((await call(p, { token })).status, 404, p);
  }
  assert.equal(safePath('demo-01/ab12.bin'), true);
  assert.equal(safePath('assets/index-DxY_1.js'), true);
  assert.equal(safePath('a/../b'), false);
  const one = { s: 'invited', d: ['demo-01'] };
  assert.equal(allowed(one, 'demos', 'demo-011.json'), false);
  assert.equal(allowed(one, 'demos', 'demo-01/x.bin'), true);
});

test('other sites can’t call the gate from a browser', async () => {
  assert.equal((await signIn(idToken(), { origin: 'https://evil.example' })).status, 403);
  const pre = await call('/session', { method: 'OPTIONS' });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('Access-Control-Allow-Origin'), ORIGIN);
});

test('only the admin can read the log, newest first', async () => {
  const admin = await adminToken();
  const visitor = await theirToken('client@example.org', ['demo-01']);
  assert.equal((await call('/log', { token: visitor })).status, 403);
  const { rows } = await (await call('/log?limit=10', { token: admin })).json();
  assert.equal(rows.length, 2);
  for (let i = 1; i < rows.length; i++) assert.ok(rows[i - 1].at >= rows[i].at, 'newest first'); // rows can share a millisecond
});

test('without Firestore the admin still gets in, and it logs to the Worker console', async () => {
  delete env.FIREBASE_LOG_SA;
  env.FIREBASE_PROJECT_ID = PROJECT;
  const lines = [];
  const orig = console.log;
  console.log = (...a) => lines.push(a.join(' '));
  try {
    assert.equal((await signIn(idToken())).status, 200);
    assert.equal((await signIn(idToken({ email: 'x@example.org' }))).status, 403);
  } finally {
    console.log = orig;
  }
  assert.equal(lines.filter((l) => l.startsWith('access ')).length, 2);
});

// ---------- sign-in sessions ----------

const TERMS = { v: '1', at: '2026-12-26T06:00:00.000Z' };
const signIn = (token, extra = {}) => call('/session', { method: 'POST', body: { idToken: token, terms: TERMS }, ...extra });
function grant(email, demos) {
  docs.set(`grants/${email}`, { demos: { mapValue: { fields: Object.fromEntries(demos.map((id) => [id, { mapValue: { fields: { name: { stringValue: id } } } }])) } } });
}

test('the admin signed in with Google gets everything, and the log names them', async () => {
  const res = await signIn(idToken());
  assert.equal(res.status, 200);
  const s = await res.json();
  assert.equal(s.scope, 'admin');
  assert.equal(s.email, ADMIN_EMAIL);
  assert.ok(s.expires - Date.now() / 1000 <= 12 * 3600 + 5);
  assert.equal((await (await call('/b/demos/manifest.json', { token: s.token })).json()).gates.length, 2);
  assert.equal((await call('/b/museum/museum.sealed.json', { token: s.token })).status, 200);
  assert.equal((await call('/log', { token: s.token })).status, 200);
  const rows = logRows();
  assert.ok(rows.some((r) => r.event === 'signin' && r.result === 'ok' && r.email === ADMIN_EMAIL && r.provider === 'google.com' && r.termsVersion === '1'));
  assert.ok(rows.some((r) => r.event === 'open' && r.target === 'museum' && r.email === ADMIN_EMAIL));
});

test("the admin's address signed in by emailed link is not the admin", async () => {
  const res = await signIn(idToken({ firebase: { sign_in_provider: 'password' } }));
  assert.equal(res.status, 403);
});

test('an invited address gets only the demos shared with it', async () => {
  grant('client@example.org', ['demo-01']);
  const res = await signIn(idToken({ email: 'Client@Example.org', firebase: { sign_in_provider: 'password' } }));
  assert.equal(res.status, 200);
  const s = await res.json();
  assert.deepEqual([s.scope, s.demos], ['invited', ['demo-01']]);
  const m = await (await call('/b/demos/manifest.json', { token: s.token })).json();
  assert.deepEqual(m.gates.map((g) => g.id), ['demo-01']);
  assert.equal(m.admin, undefined);
  assert.equal((await call('/b/demos/demo-01.json', { token: s.token })).status, 200);
  assert.equal((await call('/b/demos/demo-01/ab12.bin', { token: s.token })).status, 200);
  assert.equal((await call('/b/demos/demo-02.json', { token: s.token })).status, 403);
  assert.equal((await call('/b/museum/museum.sealed.json', { token: s.token })).status, 403);
  assert.equal((await call('/log', { token: s.token })).status, 403);
  assert.ok(logRows().some((r) => r.event === 'open' && r.target === 'demo-01' && r.email === 'client@example.org'));
});

test('strangers, bad tokens and missing terms are turned away and logged', async () => {
  assert.equal((await call('/session', { method: 'POST', body: { idToken: idToken() } })).status, 428);
  assert.equal((await signIn(idToken({ email: 'stranger@example.net' }))).status, 403);
  assert.equal((await signIn(idToken({ email_verified: false }))).status, 403);
  assert.equal((await signIn(idToken({ aud: 'other-project' }))).status, 401);
  assert.equal((await signIn(idToken({ exp: Math.floor(Date.now() / 1000) - 5 }))).status, 401);
  const forged = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  assert.equal((await signIn(idToken({}, { key: forged }))).status, 401);
  const results = logRows().map((r) => r.result);
  assert.ok(results.includes('not-invited') && results.includes('unverified') && results.includes('bad-sign-in') && results.includes('no-terms'));
});

test('repeated failed sign-ins are slowed down too', async () => {
  for (let i = 0; i < 5; i++) await signIn(idToken({ email: `nobody${i}@example.net` }));
  assert.equal((await signIn(idToken())).status, 429);
});

test('a share link lets anyone signed in open that one demo, and records them', async () => {
  const secret = 'S3cretSecretSecretSecret_x';
  docs.set('shareLinks/abc12345', {
    demo: { stringValue: 'demo-01' }, name: { stringValue: 'Store finder' },
    active: { booleanValue: true }, expires: { stringValue: '2099-01-01' },
    secretHash: { stringValue: createHash('sha256').update(secret).digest('hex') },
  });
  const guest = idToken({ email: 'guest@example.com' });
  assert.equal((await signIn(guest)).status, 403); // no link, no access
  const res = await call('/session', { method: 'POST', body: { idToken: guest, terms: TERMS, share: `abc12345.${secret}` } });
  assert.equal(res.status, 200);
  const s = await res.json();
  assert.deepEqual(s.demos, ['demo-01']);
  const g = docs.get('grants/guest@example.com');
  assert.equal(g.demos.mapValue.fields['demo-01'].mapValue.fields.via.stringValue, 'share:abc12345');
  // Later visits work without the link (it's their grant now), until the admin removes it.
  assert.equal((await signIn(guest)).status, 200);
  assert.ok(!JSON.stringify([...docs].filter(([k]) => k.startsWith('accessLog/'))).includes(secret), 'the secret is never logged');
  assert.ok(logRows().some((r) => r.result === 'ok' && r.via === 'share:abc12345' && r.email === 'guest@example.com'));
});

test('a wrong, switched-off or expired share link opens nothing', async () => {
  const secret = 'S3cretSecretSecretSecret_y';
  const link = (active, expires) => docs.set('shareLinks/def67890', {
    demo: { stringValue: 'demo-01' }, active: { booleanValue: active }, expires: { stringValue: expires },
    secretHash: { stringValue: createHash('sha256').update(secret).digest('hex') },
  });
  const t = idToken({ email: 'other@example.com' });
  const tryLink = (code) => call('/session', { method: 'POST', body: { idToken: t, terms: TERMS, share: code } });
  link(true, '2099-01-01');
  assert.equal((await tryLink('def67890.' + 'x'.repeat(26))).status, 403);
  link(false, '2099-01-01');
  assert.equal((await tryLink(`def67890.${secret}`)).status, 403);
  link(true, '2020-01-01');
  assert.equal((await tryLink(`def67890.${secret}`)).status, 403);
  assert.equal(docs.has('grants/other@example.com'), false);
});

const theirToken = async (email, demos) => {
  grant(email, demos);
  return (await (await signIn(idToken({ email }))).json()).token;
};

// ---------- client view ----------

const adminToken = async () => (await (await signIn(idToken())).json()).token;
const viewAs = (as, token) => call('/view', { method: 'POST', body: { as }, token });
const opens = async (token) => {
  const out = {};
  for (const p of ['/b/demos/manifest.json', '/b/demos/demo-01.json', '/b/demos/demo-01/ab12.bin', '/b/demos/demo-02.json', '/b/museum/museum.sealed.json', '/b/museum/m/abc.bin', '/b/projects/manifest.json', '/log']) out[p] = (await call(p, { token })).status;
  return out;
};
const CLIENT = 'client@example.org';

test('the admin sees what an invited person can open: the same files as their own sign-in, no more', async () => {
  grant(CLIENT, ['demo-01']);
  const res = await viewAs('Client@Example.org', await adminToken());
  assert.equal(res.status, 200);
  const v = await res.json();
  assert.deepEqual([v.scope, v.demos, v.as], ['invited', ['demo-01'], CLIENT]);
  assert.ok(v.expires - Date.now() / 1000 <= 3600 + 5);
  const theirs = (await (await signIn(idToken({ email: CLIENT }))).json()).token;
  assert.deepEqual(await opens(v.token), await opens(theirs));
  assert.equal((await opens(v.token))['/b/demos/demo-02.json'], 403);
  const read = async (token) => (await call('/b/demos/manifest.json', { token })).json();
  assert.deepEqual(await read(v.token), await read(theirs));
});

test('only the admin can start a client view, and a refused try is logged', async () => {
  grant(CLIENT, ['demo-01']);
  grant('other@example.org', ['demo-02']);
  assert.equal((await viewAs('other@example.org')).status, 401);
  const theirs = (await (await signIn(idToken({ email: CLIENT }))).json()).token;
  assert.equal((await viewAs('other@example.org', theirs)).status, 403);
  assert.equal((await viewAs(CLIENT, theirs)).status, 403);
  assert.ok(logRows().some((r) => r.event === 'view-as' && r.result === 'forbidden' && r.email === CLIENT));
});

test('a client view can’t start another one, and ends when its maker stops being the admin', async () => {
  grant(CLIENT, ['demo-01']);
  const { token } = await (await viewAs(CLIENT, await adminToken())).json();
  assert.equal((await viewAs('signed-out', token)).status, 403);
  env.GATE_ADMIN_EMAIL = 'someone-new@example.com';
  assert.equal((await call('/b/demos/demo-01.json', { token })).status, 401);
});

test('the log shows a client view as the admin’s, never as a visit by that person', async () => {
  grant(CLIENT, ['demo-01']);
  const { token } = await (await viewAs(CLIENT, await adminToken())).json();
  await call('/b/demos/demo-01.json', { token });
  const rows = logRows();
  assert.ok(!rows.some((r) => r.email === CLIENT));
  assert.ok(rows.some((r) => r.event === 'view-as' && r.result === 'ok' && r.email === ADMIN_EMAIL && r.viewingAs === CLIENT));
  assert.ok(rows.some((r) => r.event === 'open' && r.target === 'demo-01' && r.email === ADMIN_EMAIL && r.scope === 'admin' && r.viewingAs === CLIENT));
});

test('kinds of visitor work before anyone is invited, and change nothing', async () => {
  const admin = await adminToken();
  const kept = () => [...docs.keys()].filter((k) => !k.startsWith('accessLog/'));
  for (const as of ['signed-out', 'share-landing', 'no-access', 'never-invited@example.net']) {
    const v = await (await viewAs(as, admin)).json();
    assert.deepEqual([v.scope, v.demos], ['none', []], as);
    assert.ok(Object.values(await opens(v.token)).every((s) => s === 403), as);
  }
  const v = await (await viewAs('demo:demo-02', admin)).json();
  assert.deepEqual(v.demos, ['demo-02']);
  assert.equal((await opens(v.token))['/b/demos/demo-01.json'], 403);
  docs.set('shareLinks/abc12345', { demo: { stringValue: 'demo-01' }, active: { booleanValue: true }, expires: { stringValue: '2099-01-01' } });
  assert.deepEqual((await (await viewAs('share:abc12345', admin)).json()).demos, ['demo-01']);
  docs.get('shareLinks/abc12345').active.booleanValue = false;
  assert.equal((await viewAs('share:abc12345', admin)).status, 404);
  assert.deepEqual(kept(), ['shareLinks/abc12345'], 'no grant or anything else was written');
});

test('a client view of nonsense, of yourself or of a missing demo is refused', async () => {
  const admin = await adminToken();
  for (const as of ['', 'admin', 'a/b@example.com', '../secrets/admin', 'x@y', null, { s: 'admin' }]) assert.equal((await viewAs(as, admin)).status, 400, String(as));
  assert.equal((await viewAs(ADMIN_EMAIL.toUpperCase(), admin)).status, 400);
  assert.equal((await viewAs('demo:demo-99', admin)).status, 404);
});

test('a database that can’t be read isn’t shown as “nothing shared”', async () => {
  const admin = await adminToken();
  globalThis.fetch = (u, i) => (/documents\/grants\//.test(String(u)) ? Promise.resolve(new Response('{}', { status: 500 })) : fakeFetch(u, i));
  assert.equal((await viewAs(CLIENT, admin)).status, 503);
});

// ---------- keys ----------

test('the admin gets this deploy’s key; anyone else only their own demos’ keys', async () => {
  const mine = await (await call('/keys', { token: await adminToken() })).json();
  assert.equal(mine.admin, SEAL);
  assert.match(mine.vault, /^[0-9a-f]{64}$/);
  const token = await theirToken('keys1@example.org', ['demo-01']);
  const theirs = await (await call('/keys', { token })).json();
  assert.deepEqual(theirs, { demos: { 'demo-01': await demoKey(SEAL, 'demo-01') } });
  // In a client view the admin gets what that person gets, not everything.
  const { token: view } = await (await viewAs('keys1@example.org', await adminToken())).json();
  assert.deepEqual(await (await call('/keys', { token: view })).json(), theirs);
  const { token: none } = await (await viewAs('no-access', await adminToken())).json();
  assert.deepEqual(await (await call('/keys', { token: none })).json(), { demos: {} });
  // A new deploy has a new key, and the one that seals the device's token stays.
  env.SEAL_KEY = 'another-seal-key-for-tests-0123456789abcdef01234';
  const later = await (await call('/keys', { token: await adminToken() })).json();
  assert.notEqual(later.admin, SEAL);
  assert.equal(later.vault, mine.vault);
  delete env.SEAL_KEY;
  assert.equal((await call('/keys', { token })).status, 503);
});

test('a session stops working when its access is removed, without waiting for it to run out', async (t) => {
  const token = await theirToken('gone@example.org', ['demo-01', 'demo-02']);
  assert.equal((await call('/b/demos/demo-02.json', { token })).status, 200);
  grant('gone@example.org', ['demo-01']);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 61_000 });
  assert.equal((await call('/b/demos/demo-02.json', { token })).status, 401);
  assert.equal((await call('/b/demos/demo-01.json', { token })).status, 200);
  assert.deepEqual((await (await call('/b/demos/manifest.json', { token })).json()).gates.map((g) => g.id), ['demo-01']);
  docs.delete('grants/gone@example.org');
  t.mock.timers.setTime(Date.now() + 61_000);
  assert.equal((await call('/b/demos/demo-01.json', { token })).status, 401);
});

test('when grants can’t be read again, a visitor’s session opens nothing', async (t) => {
  const token = await theirToken('down@example.org', ['demo-01']);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 61_000 });
  globalThis.fetch = (u, i) => (/documents\/(grants|blocked)\//.test(String(u)) ? Promise.resolve(new Response('{}', { status: 500 })) : fakeFetch(u, i));
  assert.equal((await call('/b/demos/demo-01.json', { token })).status, 503);
  assert.equal((await signIn(idToken({ email: 'down@example.org' }))).status, 503);
});

// ---------- demo requests ----------

const DANA = 'dana@example.org';
const ask = (step, body = {}, { email = DANA, ...extra } = {}) => call(`/requests/${step}`, { method: 'POST', body: { idToken: idToken({ email }), terms: TERMS, ...body }, ...extra });
const requests = () => [...docs].filter(([k]) => k.startsWith('requests/')).map(([k, f]) => ({ id: k.slice(9), ...Object.fromEntries(Object.entries(f).map(([k, v]) => [k, Object.values(v)[0]])) }));
const change = async (act, extra = {}, token) => call('/admin', { method: 'POST', body: { do: act, ...extra }, token: token ?? (await adminToken()) });

test('company names are compared without case, punctuation, Inc. or a web address, and no looser', () => {
  for (const n of ['Acme Bakery', 'acme-bakery', 'ACME  BAKERY, LLC', 'The Acme Bakery Co.', 'www.acmebakery.com', 'https://acme-bakery.co.uk/', 'Acmé Bakery']) assert.equal(reduceCompany(n), 'acmebakery', n);
  for (const n of ['Acme', 'Acme Bakers', 'bakery', '', '...', null]) assert.notEqual(reduceCompany(n), 'acmebakery', String(n));
  assert.equal(reduceCompany('The Company'), 'thecompany');
  assert.equal(reduceCompany('Пекарня №1'), 'пекарняno1');
});

test('naming a company says only whether it has a demo, never which or whose', async () => {
  const yes = await ask('check', { company: 'acme bakery inc', name: 'Dana' });
  assert.equal(yes.status, 200);
  assert.equal(await yes.text(), '{"match":true}');
  assert.equal(await (await ask('check', { company: 'Birchwood', name: 'Dana' })).text(), '{"match":true}');
  assert.equal(await (await ask('check', { company: 'Acme', name: 'Dana' })).text(), '{"match":false}');
  // The names themselves aren't on the gate at all.
  assert.ok(!/acme|birch/i.test(JSON.stringify(env)));
  assert.deepEqual(requests(), [], 'checking sends nothing');
  assert.ok(logRows().some((r) => r.event === 'request-check' && r.result === 'match' && r.email === DANA && r.company === 'acme bakery inc'));
});

test('names can’t be guessed one after another, or many at once', async () => {
  const tries = await Promise.all(Array.from({ length: 12 }, (_, i) => ask('check', { company: i === 11 ? 'Acme Bakery' : `Guess ${i}`, name: 'Dana' })));
  assert.deepEqual(tries.map((r) => r.status).sort(), [...Array(3).fill(200), ...Array(9).fill(429)]);
  // More accounts on the same network don't help for long; the limit is per network too.
  let more = 0;
  for (let i = 0; i < 6; i++) more += (await ask('check', { company: 'x y', name: 'Dana' }, { email: `other${i}@example.org` })).status === 200;
  assert.equal(more, 0);
  assert.equal((await ask('check', { company: 'Acme Bakery', name: 'Dana' }, { email: 'd.a.n.a+2@example.org', ip: '198.51.100.20' })).status, 200);
  // The same mailbox under another spelling is the same account.
  for (let i = 0; i < 3; i++) await ask('check', { company: 'abc', name: 'Dana' }, { email: `j.oe+${i}@gmail.com`, ip: `198.51.100.${30 + i}` });
  assert.equal((await ask('check', { company: 'Acme Bakery', name: 'Joe' }, { email: 'joe@googlemail.com', ip: '198.51.100.40' })).status, 429);
});

test('a request needs a real sign-in and the terms', async () => {
  const body = { company: 'Acme Bakery', name: 'Dana', kind: 'existing' };
  assert.equal((await call('/requests/send', { method: 'POST', body: { ...body, terms: TERMS } })).status, 401);
  assert.equal((await call('/requests/send', { method: 'POST', body: { ...body, idToken: idToken({ email: DANA }) } })).status, 428);
  assert.equal((await call('/requests/send', { method: 'POST', body: { ...body, terms: TERMS, idToken: idToken({ email: DANA, email_verified: false }) } })).status, 403);
  assert.equal((await ask('send', { ...body, company: ' ' })).status, 400);
  assert.equal((await ask('send', { ...body, kind: 'new', details: 'short' })).status, 400);
  assert.equal((await ask('send', { ...body, details: 'x'.repeat(13_000) })).status, 413);
  assert.deepEqual(requests(), []);
});

test('a request is kept for the admin and opens nothing by itself', async () => {
  const res = await ask('send', { company: 'Acme  Bakery\u0000', name: 'Dana\nLee', kind: 'existing' });
  assert.equal(await res.text(), '{"ok":true}');
  const [r] = requests();
  assert.deepEqual([r.company, r.name, r.kind, r.email, r.status, r.demo], ['Acme Bakery', 'Dana Lee', 'existing', DANA, 'open', 'demo-01']);
  assert.equal((await signIn(idToken({ email: DANA }))).status, 403);
  assert.equal(docs.has(`grants/${DANA}`), false);
  // Asking again while it waits changes nothing; the person can see their own requests only.
  assert.equal((await (await ask('send', { company: 'ACME BAKERY', name: 'Dana', kind: 'existing' })).json()).waiting, true);
  assert.equal(requests().length, 1);
  const mine = await (await ask('mine')).json();
  assert.deepEqual(Object.keys(mine.requests[0]).sort(), ['at', 'company', 'kind', 'status']);
  assert.deepEqual((await (await ask('mine', {}, { email: 'else@example.org' })).json()).requests, []);
});

test('a request for a new demo is answered the same whether or not the company has one', async () => {
  const a = await ask('send', { company: 'Acme Bakery', name: 'Dana', kind: 'new', details: 'A page that takes cake orders.', website: 'acme.example' });
  const b = await ask('send', { company: 'Nobody Yet', name: 'Dana', kind: 'new', details: 'A page that takes cake orders.\n\nWith photos.' });
  const c = await ask('send', { company: 'Never Heard Of', name: 'Dana', kind: 'existing' });
  assert.deepEqual([await a.text(), await b.text(), await c.text()], Array(3).fill('{"ok":true}'));
  const demo = Object.fromEntries(requests().map((r) => [r.company, r.demo]));
  assert.equal(demo['Acme Bakery'], 'demo-01');
  assert.ok(!demo['Nobody Yet'] && !demo['Never Heard Of']);
  assert.equal(requests().find((r) => r.company === 'Nobody Yet').details, 'A page that takes cake orders.\n\nWith photos.');
  assert.equal((await ask('send', { company: 'Fourth', name: 'Dana', kind: 'existing' })).status, 429, 'three a day');
});

// ---------- the dashboard ----------

test('only the admin’s own session can read or change anything on the dashboard', async () => {
  const theirs = await theirToken('client@example.org', ['demo-01']);
  const { token: view } = await (await viewAs('client@example.org', await adminToken())).json();
  for (const token of [theirs, view]) {
    assert.equal((await call('/admin', { token })).status, 403);
    for (const act of ['approve', 'share', 'remove', 'block', 'unblock', 'notify-on', 'notify-key']) assert.equal((await change(act, { email: 'x@example.org' }, token)).status, 403, act);
  }
  // The admin's address by emailed link is not the admin, and neither is a former admin's session.
  assert.equal((await signIn(idToken({ firebase: { sign_in_provider: 'password' } }))).status, 403);
  const old = await adminToken();
  env.GATE_ADMIN_EMAIL = 'someone-new@example.com';
  assert.equal((await call('/admin', { token: old })).status, 401);
  assert.ok(logRows().some((r) => r.event === 'admin' && r.result === 'forbidden' && r.act === 'share'));
});

test('approving a request opens exactly the picked demo for the person who asked', async () => {
  await ask('send', { company: 'Acme Bakery', name: 'Dana', kind: 'existing' });
  const { id } = requests()[0];
  assert.equal((await change('approve', { id, demos: [{ id: 'demo-99', name: 'x' }] })).status, 400);
  assert.equal((await change('approve', { id: 'f'.repeat(24), demos: [{ id: 'demo-01', name: 'x' }] })).status, 400);
  assert.equal((await change('approve', { id, demos: [{ id: 'demo-01', name: 'Order page' }] })).status, 200);
  const s = await (await signIn(idToken({ email: DANA }))).json();
  assert.deepEqual(s.demos, ['demo-01']);
  assert.equal(requests()[0].status, 'approved');
  assert.equal((await (await ask('mine')).json()).requests[0].status, 'approved');
  const state = await (await call('/admin', { token: await adminToken() })).json();
  assert.deepEqual(state.people, [{ email: DANA, demos: [{ id: 'demo-01', name: 'Order page', via: `request:${id}` }] }]);
  assert.ok(state.seen[DANA].at && !state.seen[ADMIN_EMAIL]?.viewingAs);
  assert.ok(logRows().some((r) => r.event === 'admin' && r.act === 'approve' && r.about === DANA && r.email === ADMIN_EMAIL));
});

test('declining or answering opens nothing, and a finished request can be deleted', async () => {
  await ask('send', { company: 'Acme Bakery', name: 'Dana', kind: 'existing' });
  const { id } = requests()[0];
  assert.equal((await change('forget', { id })).status, 400, 'not while it waits');
  await change('decline', { id });
  assert.equal(requests()[0].status, 'declined');
  assert.equal((await signIn(idToken({ email: DANA }))).status, 403);
  await change('forget', { id });
  assert.deepEqual(requests(), []);
});

test('giving and removing access by hand', async () => {
  assert.equal((await change('share', { email: 'New@Example.org', demos: [{ id: 'demo-02', name: 'Two' }] })).status, 200);
  assert.deepEqual((await (await signIn(idToken({ email: 'new@example.org' }))).json()).demos, ['demo-02']);
  await change('share', { email: 'new@example.org', demos: [{ id: 'demo-01', name: 'One' }] });
  assert.deepEqual((await (await signIn(idToken({ email: 'new@example.org' }))).json()).demos, ['demo-01', 'demo-02'], 'adds to what they had');
  await change('remove', { email: 'new@example.org' });
  assert.equal((await signIn(idToken({ email: 'new@example.org' }))).status, 403);
  for (const email of ['', 'nope', ADMIN_EMAIL, 'a/b@example.org']) assert.equal((await change('share', { email, demos: [{ id: 'demo-01', name: 'One' }] })).status, 400, email);
  assert.equal((await change('nonsense')).status, 400);
});

test('someone blocked can’t get back in: not by an open session, a share link, asking, or respelling', async () => {
  const secret = 'S3cretSecretSecretSecret_z';
  docs.set('shareLinks/feed1234', {
    demo: { stringValue: 'demo-01' }, name: { stringValue: 'One' }, active: { booleanValue: true }, expires: { stringValue: '2099-01-01' },
    secretHash: { stringValue: createHash('sha256').update(secret).digest('hex') },
  });
  const enter = (email, share = `feed1234.${secret}`) => call('/session', { method: 'POST', body: { idToken: idToken({ email }), terms: TERMS, share } });
  const BAD = 'sam.smith@gmail.com';
  const { token } = await (await enter(BAD)).json();
  assert.equal((await call('/b/demos/demo-01.json', { token })).status, 200);
  await ask('send', { company: 'Acme Bakery', name: 'Sam', kind: 'existing' }, { email: BAD });

  const res = await (await change('block', { email: BAD, networks: ['0123456789abcdef', 'junk'] })).json();
  assert.equal(res.linksOff, 1);
  assert.equal((await call('/b/demos/demo-01.json', { token })).status, 401, 'the open session is over');
  assert.equal((await call('/keys', { token })).status === 200 && Object.keys((await (await call('/keys', { token })).json()).demos).length, 0);
  assert.equal(docs.has(`grants/${BAD}`), false);
  assert.equal(requests()[0].status, 'declined');
  assert.equal(docs.get('shareLinks/feed1234').active.booleanValue, false);
  assert.ok(docs.get('shareLinks/feed1234').secretHash, 'only the switch changed');
  docs.get('shareLinks/feed1234').active.booleanValue = true; // even a link that's on doesn't let them in
  for (const email of [BAD, 'samsmith+new@gmail.com', 's.a.m.smith@googlemail.com']) {
    const r = await enter(email);
    assert.equal(r.status, 403, email);
    assert.equal((await r.json()).error, 'not-invited', 'told only that nothing is shared');
    docs.forEach((_, k) => k.startsWith('gateLimits/') && docs.delete(k));
    for (const step of ['check', 'send', 'mine']) assert.equal((await ask(step, { company: 'Acme Bakery', name: 'Sam', kind: 'existing' }, { email })).status, 403, step);
  }
  assert.equal((await change('share', { email: BAD, demos: [{ id: 'demo-01', name: 'One' }] })).status, 409);
  assert.equal((await (await viewAs(BAD, await adminToken())).json()).scope, 'none');
  assert.ok(logRows().some((r) => r.result === 'blocked' && r.email === BAD));
  const state = await (await call('/admin', { token: await adminToken() })).json();
  assert.deepEqual(state.blocked.map((b) => [b.email, b.networks]), [[BAD, ['0123456789abcdef']]]);

  await change('unblock', { email: BAD });
  assert.equal((await enter(BAD, undefined)).status, 200, 'the link is on in this test, so it works again');
  assert.equal(accountOf('A.b+c@Example.org'), 'a.b@example.org');
  assert.equal((await change('block', { email: 'owner+x@example.com' })).status, 400, 'the admin can’t block the admin');
});

// ---------- alerts ----------

test('a request reaches the admin’s devices as an empty, signed push', async () => {
  const { key } = await (await change('notify-key')).json();
  const raw = Buffer.from(key, 'base64url');
  assert.deepEqual([raw.length, raw[0]], [65, 4]);
  assert.equal((await (await change('notify-key')).json()).key, key, 'made once');
  assert.equal((await change('notify-on', { endpoint: 'https://evil.example/x' })).status, 400);
  await change('notify-on', { endpoint: 'https://fcm.googleapis.com/fcm/send/abc', label: 'Chrome on Android' });
  await change('notify-on', { endpoint: 'https://updates.push.services.mozilla.com/gone', label: 'Old one' });
  await ask('send', { company: 'Acme Bakery', name: 'Dana', kind: 'existing' });
  assert.equal(pushes.length, 2);
  const p = pushes.find((x) => x.url.includes('fcm'));
  assert.equal(p.body, undefined, 'nothing about the request leaves the gate');
  const [, jwt, k] = /^vapid t=([^,]+), k=(.+)$/.exec(p.headers.Authorization);
  assert.equal(k, key);
  const [h, b, sig] = jwt.split('.');
  const pub = await crypto.subtle.importKey('raw', raw, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  assert.ok(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, Buffer.from(sig, 'base64url'), Buffer.from(`${h}.${b}`)));
  const claims = JSON.parse(Buffer.from(b, 'base64url'));
  assert.equal(claims.aud, 'https://fcm.googleapis.com');
  assert.equal(claims.sub, ORIGIN);
  assert.ok(claims.exp - Date.now() / 1000 <= 24 * 3600);
  const { devices } = await (await call('/admin', { token: await adminToken() })).json();
  assert.deepEqual(devices.map((d) => d.label), ['Chrome on Android'], 'a device that’s gone is dropped');
  assert.ok(!JSON.stringify(devices).includes('fcm'), 'the page never gets the address back');
  await change('notify-off', { endpoint: 'https://fcm.googleapis.com/fcm/send/abc' });
  assert.equal((await (await change('notify-test')).json()).sent, 0);
});

test('only browsers’ own push services can be called', () => {
  assert.ok(pushEndpoint('https://web.push.apple.com/abc') && pushEndpoint('https://wns2-by3p.notify.windows.com/w/?token=x'));
  for (const bad of ['http://fcm.googleapis.com/x', 'https://fcm.googleapis.com.evil.example/x', 'https://evilpush.apple.com.example/x', 'https://notpush.apple.com/', 'https://fcm.googleapis.com:8443/x', 'x', null]) assert.equal(pushEndpoint(bad), '', String(bad));
});
