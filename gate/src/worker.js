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
//   POST /session         { idToken, terms, share? }  ->  { token, scope, demos, email, expires }
//   GET  /b/<bundle>/...  sealed files, with  Authorization: Bearer <token>
//   GET  /log?limit=100   the access log (admin token only)
//   POST /view            { as }  ->  a read-only session that opens what someone else can (admin only)
//   POST /unlock          { proof, target }   only with ALLOW_PASSWORD_UNLOCK = "true"
//
// Sign-in, not passwords: the browser signs in with Firebase (Google for the admin, an emailed
// link for invited people) and sends its ID token. The gate checks the token's signature with
// Google's published keys, then decides: GATE_ADMIN_EMAIL signed in with Google is the admin
// (everything); anyone else gets the demos listed for their verified address in the Firestore
// document grants/{email}. The decryption keys still come from Firestore in the browser
// (src/scripts/auth.js), under the Firestore rules; the gate only decides who gets the files.
//
// Client view (/view): the admin sees the site as someone else would. It takes the admin's own
// session, never the other person's sign-in, and reads that person's real grant or share link, so
// the session it returns opens exactly their demos and can't read the log, start another view or
// change anything. Every row it leaves in the log carries the admin's email and `viewingAs`.
//
// The old password route (/unlock) takes proof = base64(SHA-256("shippedbysimon-gate-v1\n" +
// password)); GATE_VERIFIERS holds hex(SHA-256(proof)) per scope. It's off unless turned on.
//
// Settings (wrangler.toml vars and secrets):
//   GATE_SESSION_SECRET  secret, signs session tokens and salts visitor hashes
//   GATE_ADMIN_EMAIL     secret, the admin's Google address
//   FIREBASE_LOG_SA      secret, the service account JSON that reads grants and writes the log
//   FIREBASE_PROJECT_ID  var, the Firebase project (default: the service account's project)
//   TERMS_VERSION        var, the Terms of Access version a session needs (src/data/terms.ts)
//   GATE_VERIFIERS       secret, JSON { scope: hex }, for the password route only
//   ALLOWED_ORIGINS      var, comma-separated (default https://shippedbysimon.dev)
//   LOG_RAW_IP           var, "true" to store visitors' IP addresses (default: hashed only)
//   ALLOW_PASSWORD_UNLOCK var, "true" to keep the old password route open

const enc = new TextEncoder();
const MAX_WRONG = 5; // wrong passwords per visitor ...
const WINDOW_MS = 15 * 60 * 1000; // ... per 15 minutes
const TOKEN_TTL_S = 7 * 24 * 3600; // password sessions
const SIGNIN_TTL_S = 12 * 3600; // sign-in sessions: an invite removed stops working within 12 hours
const VIEW_TTL_S = 3600; // a client view; the page asks again (and is logged again) after that
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const DEMO = /^demo-[a-z0-9]+(-[a-z0-9]+)*$/;
const SCOPE = /^(admin|museum|invited|none|demo-[a-z0-9]+(-[a-z0-9]+)*)$/;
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
  if (url.pathname === '/session' && request.method === 'POST') return signIn(request, env, ctx, head);
  if (url.pathname === '/view' && request.method === 'POST') return viewAs(request, env, ctx, head, url);
  if (url.pathname === '/unlock' && request.method === 'POST') {
    if (env.ALLOW_PASSWORD_UNLOCK !== 'true') return json({ error: 'sign in instead' }, 410, head);
    return unlock(request, env, ctx, head);
  }
  if (request.method !== 'GET' && request.method !== 'HEAD') return json({ error: 'method' }, 405, head);
  if (url.pathname === '/log') return readLog(request, env, head, url);
  if (url.pathname.startsWith('/b/')) return serve(request, env, ctx, head, url);
  return json({ error: 'not found' }, 404, head);
}

// ---------- sign-in sessions ----------

async function signIn(request, env, ctx, head) {
  const meta = await visitor(request, env);
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: 'bad request' }, 400, head);
  }
  const limits = limiter(env);
  const wait = await limits.check(meta.ipHash);
  if (wait > 0) {
    log(env, ctx, { event: 'signin', result: 'limited', ...meta.row });
    return json({ error: 'limited', retryAfter: wait }, 429, { ...head, 'Retry-After': String(wait) });
  }
  const refuse = (status, result, extra = {}) => {
    ctx.waitUntil(limits.fail(meta.ipHash).catch((e) => console.error('limit write', e)));
    log(env, ctx, { event: 'signin', result, ...extra, ...meta.row });
    return json({ error: result }, status, head);
  };

  const project = projectId(env);
  const claims = project && typeof body?.idToken === 'string' ? await verifyIdToken(body.idToken, project).catch(() => null) : null;
  if (!claims) return refuse(401, 'bad-sign-in');
  const email = String(claims.email || '').toLowerCase();
  const provider = claims.firebase?.sign_in_provider || '';
  const who = { email, provider };
  if (!email || claims.email_verified !== true) return refuse(403, 'unverified', who);

  const want = env.TERMS_VERSION || '';
  const terms = body?.terms && typeof body.terms.v === 'string' ? { v: body.terms.v.slice(0, 20), at: String(body.terms.at || '').slice(0, 40) } : null;
  if (want && terms?.v !== want) {
    log(env, ctx, { event: 'signin', result: 'no-terms', ...who, ...meta.row });
    return json({ error: 'terms', version: want }, 428, head);
  }

  const admin = (env.GATE_ADMIN_EMAIL || '').toLowerCase();
  let scope = '';
  let demos = [];
  if (admin && email === admin && provider === 'google.com') scope = 'admin';
  let via = '';
  if (!scope) {
    const store = firestore(env);
    // A share link (made by the admin on /account/): anyone signed in who holds it gets that one
    // demo, written into their own grant so it's listed, logged and removable like any invite.
    const share = typeof body?.share === 'string' ? /^([a-z0-9]{8,32})\.([A-Za-z0-9_-]{20,64})$/.exec(body.share) : null;
    if (share && store) {
      const link = await store.get('shareLinks', share[1]).catch(() => null);
      const good = linkWorks(link) && typeof link.secretHash === 'string' && safeEqual(await sha256Hex(share[2]), link.secretHash);
      if (!good) return refuse(403, 'bad-share-link', { ...who, shareLink: share[1] });
      const grant = (await store.get('grants', email).catch(() => null)) || {};
      const mine = { ...(grant.demos || {}) };
      if (!mine[link.demo]) {
        mine[link.demo] = { name: String(link.name || link.demo), password: String(link.password || ''), via: `share:${share[1]}` };
        await store.set('grants', email, { demos: mine, updated: new Date() });
      }
      via = `share:${share[1]}`;
    }
    const grant = store ? await store.get('grants', email).catch(() => null) : null;
    demos = grantedDemos(grant);
    if (demos.length) scope = 'invited';
  }
  if (!scope) return refuse(403, 'not-invited', who);

  const session = randomId();
  const expires = Math.floor(Date.now() / 1000) + SIGNIN_TTL_S;
  const token = await makeToken(env, { s: scope, d: demos, u: email, e: expires, i: session });
  log(env, ctx, { event: 'signin', result: 'ok', scope, demos: demos.join(','), via, session, termsVersion: terms?.v, termsAcceptedAt: terms?.at, ...who, ...meta.row });
  return json({ token, scope, demos, email, expires }, 200, head);
}

const grantedDemos = (grant) => Object.keys(grant?.demos || {}).filter((id) => DEMO.test(id)).sort();
const linkWorks = (link) => Boolean(link && link.active === true && DEMO.test(link.demo || '') && (!link.expires || link.expires > new Date().toISOString().slice(0, 10)));
const isAdminEmail = (env, email) => Boolean(env.GATE_ADMIN_EMAIL) && String(email || '').toLowerCase() === env.GATE_ADMIN_EMAIL.toLowerCase();

// ---------- client view (admin only) ----------

// `as` is who to view the site as:
//   signed-out | share-landing | no-access   kinds of visitor who can open nothing here
//   share:<link id>                          someone who signed in through that share link
//   demo:<demo id>                           the same, for a demo that has no link yet
//   an email address                         that person, with whatever is shared with them now
async function viewAs(request, env, ctx, head, url) {
  const auth = await readToken(request, env);
  if (!auth) return json({ error: 'locked' }, 401, head);
  const meta = await visitor(request, env);
  if (auth.s !== 'admin' || auth.as || !isAdminEmail(env, auth.u)) {
    log(env, ctx, { event: 'view-as', result: 'forbidden', scope: auth.s, session: auth.i, email: auth.u, viewingAs: auth.as, ...meta.row });
    return json({ error: 'forbidden' }, 403, head);
  }
  const body = await request.json().catch(() => null);
  const as = typeof body?.as === 'string' ? body.as.trim().toLowerCase() : '';
  const store = firestore(env);
  let demos = [];
  const m = /^(share|demo):([a-z0-9-]{1,40})$/.exec(as);
  try {
    if (m?.[1] === 'share') {
      const link = store && (await store.get('shareLinks', m[2]));
      if (!linkWorks(link)) return json({ error: 'bad-share-link' }, 404, head);
      demos = [link.demo];
    } else if (m) {
      const res = await env.ASSETS.fetch(new Request(new URL('/demos/manifest.json', url.origin)));
      const list = res.ok ? (await res.json()).gates || [] : [];
      if (!list.some((g) => g.id === m[2])) return json({ error: 'no such demo' }, 404, head);
      demos = [m[2]];
    } else if (/^[^@\s/]+@[^@\s/]+\.[^@\s/]+$/.test(as) && as.length <= 200) {
      if (isAdminEmail(env, as)) return json({ error: 'self' }, 400, head);
      // Unlike a sign-in, a failed read must not pass for "nothing is shared with them".
      if (!store) throw new Error('no store');
      demos = grantedDemos(await store.get('grants', as));
    } else if (!['signed-out', 'share-landing', 'no-access'].includes(as)) {
      return json({ error: 'bad request' }, 400, head);
    }
  } catch (e) {
    console.error('client view', e && e.message);
    return json({ error: 'down' }, 503, head);
  }
  const scope = demos.length ? 'invited' : 'none';
  const session = randomId();
  const expires = Math.min(Math.floor(Date.now() / 1000) + VIEW_TTL_S, auth.e);
  const token = await makeToken(env, { s: scope, d: demos, u: auth.u, e: expires, i: session, as });
  log(env, ctx, { event: 'view-as', result: 'ok', scope: 'admin', demos: demos.join(','), session, email: auth.u, viewingAs: as, ...meta.row });
  return json({ token, scope, demos, as, expires }, 200, head);
}

const projectId = (env) => {
  if (env.FIREBASE_PROJECT_ID) return env.FIREBASE_PROJECT_ID;
  try {
    return JSON.parse(env.FIREBASE_LOG_SA || '{}').project_id || '';
  } catch {
    return '';
  }
};

let jwks = null; // { keys: Map(kid -> CryptoKey), until }

async function googleKey(kid) {
  const now = Date.now();
  if (!jwks || jwks.until < now || !jwks.keys.has(kid)) {
    const res = await fetch(JWKS_URL);
    if (!res.ok) throw new Error(`Google keys ${res.status}`);
    const maxAge = Number(/max-age=(\d+)/.exec(res.headers.get('Cache-Control') || '')?.[1] || 3600);
    const keys = new Map();
    for (const k of (await res.json()).keys || []) {
      keys.set(k.kid, await crypto.subtle.importKey('jwk', { kty: k.kty, n: k.n, e: k.e, alg: 'RS256', ext: true }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']));
    }
    jwks = { keys, until: now + Math.min(maxAge, 6 * 3600) * 1000 };
  }
  return jwks.keys.get(kid) || null;
}

// Checks a Firebase ID token the way Firebase documents it: RS256 signed by one of Google's
// current keys, for this project, issued by its token service, not expired, with a subject.
export async function verifyIdToken(token, project) {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const header = JSON.parse(new TextDecoder().decode(fromB64url(parts[0])));
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') return null;
  const key = await googleKey(header.kid);
  if (!key) return null;
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, fromB64url(parts[2]), enc.encode(`${parts[0]}.${parts[1]}`));
  if (!ok) return null;
  const c = JSON.parse(new TextDecoder().decode(fromB64url(parts[1])));
  const now = Math.floor(Date.now() / 1000);
  if (c.aud !== project || c.iss !== `https://securetoken.google.com/${project}`) return null;
  if (typeof c.sub !== 'string' || !c.sub || c.exp <= now || c.iat > now + 300 || (c.auth_time && c.auth_time > now + 300)) return null;
  return c;
}

// ---------- unlock (password route, off by default) ----------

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
  if (!allowed(auth, bundle, rest, conf)) return json({ error: 'forbidden' }, 403, head);

  const res = await env.ASSETS.fetch(new Request(new URL(`/${bundle}/${rest}`, url.origin), { method: 'GET' }));
  if (!res.ok) return json({ error: 'not found' }, 404, head);

  // One "open" row per demo opened, and per museum visit (its data file is read once a visit).
  const opened = bundle === 'demos' ? rest.match(/^(demo-[a-z0-9-]+)\.json$/)?.[1] : bundle === 'museum' && rest === 'museum.sealed.json' ? 'museum' : '';
  if (opened) {
    const meta = await visitor(request, env);
    log(env, ctx, { event: 'open', scope: auth.as ? 'admin' : auth.s, target: opened, session: auth.i, email: auth.u, viewingAs: auth.as, ...meta.row });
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
    const ids = demoIds(auth);
    const mine = { v: m.v, iterations: m.iterations, gates: (m.gates || []).filter((g) => ids.includes(g.id)) };
    return new Response(JSON.stringify(mine), { headers: { ...headers, 'Content-Type': 'application/json' } });
  }
  return new Response(request.method === 'HEAD' ? null : res.body, { headers });
}

// The demos a session may open: an invited account's list, or a demo password's own demo.
const demoIds = (auth) => (auth.s === 'invited' ? auth.d || [] : DEMO.test(auth.s) ? [auth.s] : []);

export function allowed(auth, bundle, rest, conf = BUNDLES[bundle]) {
  if (typeof auth === 'string') auth = { s: auth };
  if (!conf) return false;
  if (auth.s === 'admin') return true;
  if (conf.scopes) return conf.scopes.includes(auth.s);
  const ids = demoIds(auth);
  if (!ids.length) return false;
  return rest === 'manifest.json' || ids.some((id) => rest === `${id}.json` || rest.startsWith(`${id}/`));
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
  if (p.as && !isAdminEmail(env, p.u)) return null; // a client view lasts only while its maker is the admin
  if (p.u) return Array.isArray(p.d) ? p : null; // a sign-in session
  // A password session: a changed password (new verifier) ends the sessions it opened.
  if (env.ALLOW_PASSWORD_UNLOCK !== 'true') return null;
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
    else if (v && typeof v === 'object' && !Array.isArray(v)) out[k] = { mapValue: { fields: toFields(v) } };
    else if (v != null) out[k] = { stringValue: String(v) };
  }
  return out;
}

function fromValue(v) {
  if ('timestampValue' in v) return v.timestampValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return v.doubleValue;
  if ('booleanValue' in v) return v.booleanValue;
  if ('stringValue' in v) return v.stringValue;
  if ('mapValue' in v) return fromFields(v.mapValue.fields || {});
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(fromValue);
  return null;
}

export function fromFields(fields) {
  const out = {};
  for (const [k, v] of Object.entries(fields)) out[k] = fromValue(v);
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
