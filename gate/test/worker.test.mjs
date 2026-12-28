// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Tests for the gate Worker, run with `npm test` in gate/ (Node 22, no packages).
// Google's token endpoint and Firestore are faked in memory.

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash, createSign } from 'node:crypto';
import worker, { allowed, safePath } from '../src/worker.js';

const ORIGIN = 'https://shippedbysimon.dev';
const ADMIN = 'admin-key-for-tests-only-0123456789';
const DEMO1 = 'demo-one-password-xyz';
const proof = (pw) => createHash('sha256').update(`shippedbysimon-gate-v1\n${pw}`).digest('base64');
const verifier = (pw) => createHash('sha256').update(proof(pw)).digest('hex');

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

function fakeFetch(url, init = {}) {
  const u = String(url);
  if (u.startsWith('https://www.googleapis.com/service_accounts/v1/jwk/')) {
    return Promise.resolve(new Response(JSON.stringify({ keys: [GOOGLE_JWK] }), { headers: { 'Cache-Control': 'public, max-age=20000' } }));
  }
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
    ALLOW_PASSWORD_UNLOCK: 'true',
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
  assert.ok(rows.some((r) => r.result === 'wrong'));
  for (let i = 1; i < rows.length; i++) assert.ok(rows[i - 1].at >= rows[i].at, 'newest first'); // rows can share a millisecond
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

// ---------- sign-in sessions ----------

const TERMS = { v: '1', at: '2026-12-26T06:00:00.000Z' };
const signIn = (token, extra = {}) => call('/session', { method: 'POST', body: { idToken: token, terms: TERMS }, ...extra });
function grant(email, demos) {
  docs.set(`grants/${email}`, { demos: { mapValue: { fields: Object.fromEntries(demos.map((id) => [id, { mapValue: { fields: { name: { stringValue: id }, password: { stringValue: 'x' } } } }])) } } });
}

test('the admin signed in with Google gets everything, and the log names them', async () => {
  delete env.ALLOW_PASSWORD_UNLOCK;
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

test('with the password route off, passwords and old password sessions do nothing', async () => {
  const { token } = await (await unlock(DEMO1)).json(); // made while the route was on
  delete env.ALLOW_PASSWORD_UNLOCK;
  assert.equal((await unlock(DEMO1)).status, 410);
  assert.equal((await call('/b/demos/demo-01.json', { token })).status, 401);
});

test('a share link lets anyone signed in open that one demo, and records them', async () => {
  const secret = 'S3cretSecretSecretSecret_x';
  docs.set('shareLinks/abc12345', {
    demo: { stringValue: 'demo-01' }, name: { stringValue: 'Store finder' }, password: { stringValue: 'pw-from-admin' },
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
    demo: { stringValue: 'demo-01' }, password: { stringValue: 'p' }, active: { booleanValue: active }, expires: { stringValue: expires },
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
  delete env.ALLOW_PASSWORD_UNLOCK;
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
  delete env.ALLOW_PASSWORD_UNLOCK;
  grant(CLIENT, ['demo-01']);
  grant('other@example.org', ['demo-02']);
  assert.equal((await viewAs('other@example.org')).status, 401);
  const theirs = (await (await signIn(idToken({ email: CLIENT }))).json()).token;
  assert.equal((await viewAs('other@example.org', theirs)).status, 403);
  assert.equal((await viewAs(CLIENT, theirs)).status, 403);
  assert.ok(logRows().some((r) => r.event === 'view-as' && r.result === 'forbidden' && r.email === CLIENT));
  // Not even with a session made by the old password route.
  env.ALLOW_PASSWORD_UNLOCK = 'true';
  const { token } = await (await unlock(ADMIN)).json();
  assert.equal((await viewAs(CLIENT, token)).status, 403);
});

test('a client view can’t start another one, and ends when its maker stops being the admin', async () => {
  delete env.ALLOW_PASSWORD_UNLOCK;
  grant(CLIENT, ['demo-01']);
  const { token } = await (await viewAs(CLIENT, await adminToken())).json();
  assert.equal((await viewAs('signed-out', token)).status, 403);
  env.GATE_ADMIN_EMAIL = 'someone-new@example.com';
  assert.equal((await call('/b/demos/demo-01.json', { token })).status, 401);
});

test('the log shows a client view as the admin’s, never as a visit by that person', async () => {
  delete env.ALLOW_PASSWORD_UNLOCK;
  grant(CLIENT, ['demo-01']);
  const { token } = await (await viewAs(CLIENT, await adminToken())).json();
  await call('/b/demos/demo-01.json', { token });
  const rows = logRows();
  assert.ok(!rows.some((r) => r.email === CLIENT));
  assert.ok(rows.some((r) => r.event === 'view-as' && r.result === 'ok' && r.email === ADMIN_EMAIL && r.viewingAs === CLIENT));
  assert.ok(rows.some((r) => r.event === 'open' && r.target === 'demo-01' && r.email === ADMIN_EMAIL && r.scope === 'admin' && r.viewingAs === CLIENT));
});

test('kinds of visitor work before anyone is invited, and change nothing', async () => {
  delete env.ALLOW_PASSWORD_UNLOCK;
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
