// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// The gate: a Cloudflare Worker that holds the site's sealed (encrypted) private
// files and hands them out only after a password check, logging every try.
//
// Why: on GitHub Pages the sealed files are public, so anyone can copy them and
// guess passwords offline forever, with no record. Behind the gate the files are
// only served to a browser that has just proven it knows a password, wrong tries
// are limited per visitor, and each unlock and each opened demo is written to the
// Firestore collection `accessLog` (read on /demos/ by the admin, or in the
// Firebase console). The files stay encrypted here too: the gate never sees a
// password or plain content.
//
//   POST /unlock          { proof, target }  ->  { token, scope, expires }
//   GET  /b/<bundle>/...  sealed files, with  Authorization: Bearer <token>
//   GET  /log?limit=100   the access log (admin token only)
//
// proof = base64(SHA-256("shippedbysimon-gate-v1\n" + password)), made in the
// browser, so the password itself never leaves it. GATE_VERIFIERS holds
// hex(SHA-256(proof)) for each scope ("admin", "demo-01", ...), computed in the
// deploy workflow from the Actions secrets (scripts/gate-deploy.mjs).
//
// Settings (wrangler.toml vars and secrets):
//   GATE_VERIFIERS       secret, JSON { scope: hex }
//   GATE_SESSION_SECRET  secret, signs session tokens and salts visitor hashes
//   FIREBASE_LOG_SA      secret, the service account JSON that writes the log
//                        (left out: rows only go to the Worker's own logs)
//   ALLOWED_ORIGINS      var, comma-separated (default https://shippedbysimon.dev)
//   LOG_RAW_IP           var, "true" to store visitors' IP addresses (default: hashed only)

const enc = new TextEncoder();
const MAX_WRONG = 5; // wrong passwords per visitor ...
const WINDOW_MS = 15 * 60 * 1000; // ... per 15 minutes
const TOKEN_TTL_S = 7 * 24 * 3600;
const SCOPE = /^(admin|museum|demo-[a-z0-9]+(-[a-z0-9]+)*)$/;
const BUNDLES = {
  // Demos: the admin opens all of them, a demo's own password only that demo.
  demos: { scopes: null },
  // The museum's sealed data and pictures: the admin key, or a museum password if it has its own.
  museum: { scopes: ['admin', 'museum'] },
  // The private project list: admin only.
  projects: { scopes: ['admin'] },
};

export default {
  async fetch(request, env, ctx) {
    try {
      return await handle(request, env, ctx);
    } catch (e) {
      console.error('gate error', e && e.stack ? e.stack : e);
      return json({ error: 'server' }, 500, cors(request, env));
    }
  },
};

async function handle(request, env, ctx) {
  const url = new URL(request.url);
  const head = cors(request, env);
  if (request.method === 'OPTIONS') return new Response(null, { status: head['Access-Control-Allow-Origin'] ? 204 : 403, headers: head });
  const origin = request.headers.get('Origin');
  if (origin && !head['Access-Control-Allow-Origin']) return json({ error: 'origin' }, 403, head);

  if (url.pathname === '/robots.txt') return new Response('User-agent: *\nDisallow: /\n', { headers: { 'Content-Type': 'text/plain' } });
  if (url.pathname === '/unlock' && request.method === 'POST') return unlock(request, env, ctx, head);
  if (request.method !== 'GET' && request.method !== 'HEAD') return json({ error: 'method' }, 405, head);
  if (url.pathname === '/log') return readLog(request, env, head, url);
  if (url.pathname.startsWith('/b/')) return serve(request, env, ctx, head, url);
  return json({ error: 'not found' }, 404, head);
}

// ---------- unlock ----------

async function unlock(request, env, ctx, head) {
  const meta = await visitor(request, env);
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: 'bad request' }, 400, head);
  }
  const proof = typeof body?.proof === 'string' ? body.proof : '';
  const target = typeof body?.target === 'string' && /^[a-z0-9-]{1,40}$/.test(body.target) ? body.target : ''; // what the visitor was opening, as the page says
  if (!/^[A-Za-z0-9+/]{43}=$/.test(proof)) return json({ error: 'bad request' }, 400, head);

  const limits = limiter(env);
  const wait = await limits.check(meta.ipHash);
  if (wait > 0) {
    log(env, ctx, { event: 'unlock', result: 'limited', target, ...meta.row });
    return json({ error: 'limited', retryAfter: wait }, 429, { ...head, 'Retry-After': String(wait) });
  }

  const verifiers = readVerifiers(env);
  const mine = await sha256Hex(proof);
  let scope = '';
  for (const [s, v] of Object.entries(verifiers)) {
    if (safeEqual(mine, v) && !scope) scope = s; // compare against every one, so timing says nothing
  }
  if (!scope) {
    ctx.waitUntil(limits.fail(meta.ipHash).catch((e) => console.error('limit write', e)));
    log(env, ctx, { event: 'unlock', result: 'wrong', target, ...meta.row });
    return json({ error: 'wrong' }, 401, head);
  }
  const session = randomId();
  const expires = Math.floor(Date.now() / 1000) + TOKEN_TTL_S;
  const token = await makeToken(env, { s: scope, e: expires, i: session, v: verifiers[scope].slice(0, 12) });
  log(env, ctx, { event: 'unlock', result: 'ok', scope, target, session, ...meta.row });
  return json({ token, scope, expires }, 200, head);
}

// ---------- sealed files ----------

async function serve(request, env, ctx, head, url) {
  const parts = url.pathname.slice(3).split('/');
  const bundle = parts.shift();
  const rest = parts.join('/');
  const conf = BUNDLES[bundle];
  if (!conf || !safePath(rest)) return json({ error: 'not found' }, 404, head);
  const auth = await readToken(request, env);
  if (!auth) return json({ error: 'locked' }, 401, head);
  if (!allowed(auth.s, bundle, rest, conf)) return json({ error: 'forbidden' }, 403, head);

  const res = await env.ASSETS.fetch(new Request(new URL(`/${bundle}/${rest}`, url.origin), { method: 'GET' }));
  if (!res.ok) return json({ error: 'not found' }, 404, head);

  // One "open" row per demo opened, and per museum visit (its data file is read once a visit).
  const opened = bundle === 'demos' ? rest.match(/^(demo-[a-z0-9-]+)\.json$/)?.[1] : bundle === 'museum' && rest === 'museum.sealed.json' ? 'museum' : '';
  if (opened) {
    const meta = await visitor(request, env);
    log(env, ctx, { event: 'open', scope: auth.s, target: opened, session: auth.i, ...meta.row });
  }

  const headers = {
    ...head,
    'Content-Type': res.headers.get('Content-Type') || 'application/octet-stream',
    'Cache-Control': 'private, no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Robots-Tag': 'noindex, nofollow',
  };
  if (bundle === 'demos' && rest === 'manifest.json' && auth.s !== 'admin') {
    // A demo's visitor gets only their own gate: no admin bundle, no other demo's
    // wrapped key to guess at.
    const m = await res.json();
    const mine = { v: m.v, iterations: m.iterations, gates: (m.gates || []).filter((g) => g.id === auth.s) };
    return new Response(JSON.stringify(mine), { headers: { ...headers, 'Content-Type': 'application/json' } });
  }
  return new Response(request.method === 'HEAD' ? null : res.body, { headers });
}

export function allowed(scope, bundle, rest, conf = BUNDLES[bundle]) {
  if (!conf) return false;
  if (scope === 'admin') return true;
  if (conf.scopes) return conf.scopes.includes(scope);
  if (!scope.startsWith('demo-')) return false;
  return rest === 'manifest.json' || rest === `${scope}.json` || rest.startsWith(`${scope}/`);
}

export function safePath(p) {
  if (!p || p.length > 300) return false;
  if (!/^[A-Za-z0-9._@~+/-]+$/.test(p)) return false;
  return !p.split('/').some((s) => s === '' || s === '.' || s === '..');
}

// ---------- the log ----------

async function readLog(request, env, head, url) {
  const auth = await readToken(request, env);
  if (!auth) return json({ error: 'locked' }, 401, head);
  if (auth.s !== 'admin') return json({ error: 'forbidden' }, 403, head);
  const limit = Math.min(Math.max(parseInt(url.searchParams.get('limit') || '100', 10) || 100, 1), 300);
  const store = firestore(env);
  if (!store) return json({ error: 'no log store', rows: [] }, 200, { ...head, 'Cache-Control': 'no-store' });
  const rows = await store.list('accessLog', limit);
  return json({ rows }, 200, { ...head, 'Cache-Control': 'no-store' });
}

function log(env, ctx, row) {
  const full = { at: new Date(), ...row };
  for (const k of Object.keys(full)) if (full[k] === '' || full[k] == null) delete full[k];
  const store = firestore(env);
  if (!store) {
    console.log('access', JSON.stringify(full));
    return;
  }
  ctx.waitUntil(
    store.add('accessLog', full).catch((e) => {
      console.error('log write failed', e && e.message);
      console.log('access', JSON.stringify(full));
    }),
  );
}

// Who's asking, as coarsely as is useful: Cloudflare's country/region/city guess,
// the network's name, the browser, and a salted hash of the address (so repeat
// visits group together without storing the address itself).
async function visitor(request, env) {
  const cf = request.cf || {};
  const ip = request.headers.get('CF-Connecting-IP') || '';
  const ipHash = ip ? (await hmacHex(`${secret(env)}\nip`, ip)).slice(0, 16) : 'unknown';
  const row = {
    ipHash,
    country: cf.country || '',
    region: cf.region || '',
    city: cf.city || '',
    network: cf.asOrganization || '',
    userAgent: (request.headers.get('User-Agent') || '').slice(0, 250),
    origin: (request.headers.get('Origin') || '').slice(0, 100),
  };
  if (env.LOG_RAW_IP === 'true' && ip) row.ip = ip;
  return { ipHash, row };
}

// ---------- wrong-password limits ----------

const memoryLimits = new Map(); // used only when no Firestore is set up

function limiter(env) {
  const store = firestore(env);
  const read = async (id) => (store ? await store.get('gateLimits', id).catch(() => null) : memoryLimits.get(id) || null);
  const write = async (id, v) => (store ? store.set('gateLimits', id, v) : memoryLimits.set(id, v));
  return {
    // Seconds to wait, or 0. A store that can't be read doesn't lock anyone out.
    async check(id) {
      const v = await read(id);
      if (!v) return 0;
      const start = new Date(v.windowStart).getTime();
      const left = start + WINDOW_MS - Date.now();
      return v.count >= MAX_WRONG && left > 0 ? Math.ceil(left / 1000) : 0;
    },
    async fail(id) {
      const v = await read(id);
      const now = Date.now();
      const fresh = !v || now - new Date(v.windowStart).getTime() >= WINDOW_MS;
      await write(id, fresh ? { count: 1, windowStart: new Date(now) } : { count: v.count + 1, windowStart: new Date(v.windowStart) });
    },
  };
}

// ---------- tokens ----------

function secret(env) {
  const s = env.GATE_SESSION_SECRET || '';
  if (s.length < 32) throw new Error('GATE_SESSION_SECRET is missing or shorter than 32 characters');
  return s;
}

function readVerifiers(env) {
  let v;
  try {
    v = JSON.parse(env.GATE_VERIFIERS || '{}');
  } catch {
    throw new Error('GATE_VERIFIERS is not valid JSON');
  }
  return Object.fromEntries(Object.entries(v).filter(([s, h]) => SCOPE.test(s) && /^[0-9a-f]{64}$/.test(h)));
}

export async function makeToken(env, payload) {
  const body = b64url(enc.encode(JSON.stringify(payload)));
  return `${body}.${b64url(await hmac(secret(env), body))}`;
}

async function readToken(request, env) {
  const m = /^Bearer ([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(request.headers.get('Authorization') || '');
  if (!m) return null;
  const good = b64url(await hmac(secret(env), m[1]));
  if (!safeEqual(good, m[2])) return null;
  let p;
  try {
    p = JSON.parse(new TextDecoder().decode(fromB64url(m[1])));
  } catch {
    return null;
  }
  if (!SCOPE.test(p.s) || typeof p.e !== 'number' || p.e < Date.now() / 1000) return null;
  // A changed password (new verifier) ends the sessions it opened.
  const v = readVerifiers(env)[p.s];
  if (!v || v.slice(0, 12) !== p.v) return null;
  return p;
}

// ---------- Firestore (REST, as a service account) ----------

let cachedToken = null; // { value, until, email }

function firestore(env) {
  if (!env.FIREBASE_LOG_SA) return null;
  const sa = JSON.parse(env.FIREBASE_LOG_SA);
  const project = env.FIREBASE_PROJECT_ID || sa.project_id;
  const base = `https://firestore.googleapis.com/v1/projects/${project}/databases/(default)/documents`;
  const call = async (path, init = {}) => {
    const res = await fetch(base + path, {
      ...init,
      headers: { Authorization: `Bearer ${await googleToken(sa)}`, 'Content-Type': 'application/json' },
    });
    if (res.status === 404 && (!init.method || init.method === 'GET')) return null;
    if (!res.ok) throw new Error(`Firestore ${res.status}: ${(await res.text()).slice(0, 200)}`);
    return res.json();
  };
  return {
    add: (col, data) => call(`/${col}`, { method: 'POST', body: JSON.stringify({ fields: toFields(data) }) }),
    set: (col, id, data) => call(`/${col}/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ fields: toFields(data) }) }),
    get: async (col, id) => {
      const d = await call(`/${col}/${encodeURIComponent(id)}`);
      return d ? fromFields(d.fields || {}) : null;
    },
    list: async (col, limit) => {
      const d = await call(`/${col}?pageSize=${limit}&orderBy=${encodeURIComponent('at desc')}`);
      return (d?.documents || []).map((doc) => ({ id: doc.name.split('/').pop(), ...fromFields(doc.fields || {}) }));
    },
  };
}

async function googleToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken && cachedToken.email === sa.client_email && cachedToken.until > now + 60) return cachedToken.value;
  const header = b64url(enc.encode(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
  const claims = b64url(
    enc.encode(
      JSON.stringify({
        iss: sa.client_email,
        scope: 'https://www.googleapis.com/auth/datastore',
        aud: 'https://oauth2.googleapis.com/token',
        iat: now,
        exp: now + 3600,
      }),
    ),
  );
  const der = fromB64(sa.private_key.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(`${header}.${claims}`));
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: `grant_type=${encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer')}&assertion=${header}.${claims}.${b64url(sig)}`,
  });
  if (!res.ok) throw new Error(`Google token ${res.status}`);
  const t = await res.json();
  cachedToken = { value: t.access_token, until: now + (t.expires_in || 3600), email: sa.client_email };
  return t.access_token;
}

export function toFields(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v instanceof Date) out[k] = { timestampValue: v.toISOString() };
    else if (typeof v === 'number') out[k] = Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
    else if (typeof v === 'boolean') out[k] = { booleanValue: v };
    else if (v != null) out[k] = { stringValue: String(v) };
  }
  return out;
}

export function fromFields(fields) {
  const out = {};
  for (const [k, v] of Object.entries(fields)) {
    if ('timestampValue' in v) out[k] = v.timestampValue;
    else if ('integerValue' in v) out[k] = Number(v.integerValue);
    else if ('doubleValue' in v) out[k] = v.doubleValue;
    else if ('booleanValue' in v) out[k] = v.booleanValue;
    else if ('stringValue' in v) out[k] = v.stringValue;
  }
  return out;
}

// ---------- small helpers ----------

function cors(request, env) {
  const allowedOrigins = (env.ALLOWED_ORIGINS || 'https://shippedbysimon.dev').split(',').map((s) => s.trim()).filter(Boolean);
  const o = request.headers.get('Origin');
  const h = { Vary: 'Origin' };
  if (o && allowedOrigins.includes(o)) {
    h['Access-Control-Allow-Origin'] = o;
    h['Access-Control-Allow-Headers'] = 'Authorization, Content-Type';
    h['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    h['Access-Control-Expose-Headers'] = 'Retry-After';
    h['Access-Control-Max-Age'] = '600';
  }
  return h;
}

function json(data, status, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { 'Cache-Control': 'no-store', ...headers, 'Content-Type': 'application/json' } });
}

async function hmac(key, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const hmacHex = async (key, msg) => hex(await hmac(key, msg));
export const sha256Hex = async (s) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s))));

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

function randomId() {
  return hex(crypto.getRandomValues(new Uint8Array(8)));
}
function b64url(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fromB64url(s) {
  return fromB64(s.replace(/-/g, '+').replace(/_/g, '/'));
}
function fromB64(s) {
  const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
