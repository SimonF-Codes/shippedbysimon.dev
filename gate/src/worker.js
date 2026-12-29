// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// The gate: a Cloudflare Worker that holds the site's sealed (encrypted) private files, hands them
// only to a signed-in account that's allowed them, and logs it. It also takes demo requests and
// does everything the admin's dashboard changes.
//
//   POST /session          { idToken, terms, share? }  ->  { token, scope, demos, email, expires }
//   GET  /keys             what opens this session's sealed files (see "keys" below)
//   GET  /b/<bundle>/...   sealed files, with  Authorization: Bearer <token>
//   POST /requests/check   { idToken, terms, company, name }  ->  { match }
//   POST /requests/send    the same plus { kind, details, website }  ->  { ok }
//   POST /requests/mine    { idToken, terms }  ->  { requests }
//   GET  /log?limit=100    the access log (admin only)
//   GET  /admin            requests, people, blocked accounts (admin only)
//   POST /admin            { do, ... }  approve, decline, share, remove, block, ... (admin only)
//   POST /view             { as }  ->  a read-only session that opens what someone else can (admin only)
//
// There are no passwords. The browser signs in with Firebase (Google, or an emailed link) and
// sends its ID token. The gate checks the token's signature with Google's published keys, then
// decides: GATE_ADMIN_EMAIL signed in with Google is the admin (everything); anyone else gets the
// demos listed for their verified address in the Firestore document grants/{email}, unless their
// account is in blocked/{account}. That's looked at again while a session is in use, so removing
// or blocking someone ends their access within a minute.
//
// Keys: each deploy seals the private files with a new random key (SEAL_KEY). The admin's session
// gets that key; anyone else gets only the keys of their own demos, each derived from it
// (demo-keys.js). No one types, saves or knows any of them.
//
// Demo requests (/requests/*): anyone signed in may ask. A request opens nothing by itself: the
// admin approves it. Naming a company that has a demo gets `match: true`, which is all the gate
// ever says: it holds keyed hashes of the clients' names, not the names, and never repeats one.
// Checks are few per account and per network a day, counted atomically and logged.
//
// Client view (/view): the admin sees the site as someone else would. It takes the admin's own
// session, never the other person's sign-in, and reads that person's real grant or share link, so
// the session it returns opens exactly their demos and can't read the log, start another view or
// change anything. Every row it leaves in the log carries the admin's email and `viewingAs`.
//
// Settings (wrangler.toml vars and secrets):
//   GATE_SESSION_SECRET  secret, signs session tokens and salts visitor and company hashes
//   GATE_ADMIN_EMAIL     secret, the admin's Google address
//   SEAL_KEY             secret, made new by every deploy
//   DEMO_MATCH           secret, JSON { demo id: [keyed hash of a client's name, ...] }
//   FIREBASE_LOG_SA      secret, the service account JSON the gate reads and writes Firestore with
//   FIREBASE_PROJECT_ID  var, the Firebase project (default: the service account's project)
//   TERMS_VERSION        var, the Terms of Access version a session needs (src/data/terms.ts)
//   ALLOWED_ORIGINS      var, comma-separated (default https://shippedbysimon.dev)
//   LOG_RAW_IP           var, "true" to store visitors' IP addresses (default: hashed only)

import { companyMessage, reduceCompany } from './company.js';
import { demoKey } from './demo-keys.js';
import { notifyAdmin, pushEndpoint, pushKeys } from './push.js';

const enc = new TextEncoder();
const MAX_WRONG = 5; // failed sign-ins per visitor ...
const WINDOW_MS = 15 * 60 * 1000; // ... per 15 minutes
const SIGNIN_TTL_S = 12 * 3600;
const MAX_BODY = 12_000; // characters; an ID token is about 1,500
const RECHECK_MS = 60 * 1000; // how long a session is trusted before grants and blocks are read again
// Demo requests, per day (UTC).
const DAILY = { checkAccount: 3, checkNetwork: 6, sendAccount: 3, sendNetwork: 6, sendAll: 40 };
const VIEW_TTL_S = 3600; // a client view; the page asks again (and is logged again) after that
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const DEMO = /^demo-[a-z0-9]+(-[a-z0-9]+)*$/;
const SCOPE = /^(admin|invited|none)$/;
const BUNDLES = {
  // Demos: the admin opens all of them, anyone else only the ones shared with them.
  demos: { scopes: null },
  // The museum's sealed data and pictures: admin only.
  museum: { scopes: ['admin'] },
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
  const ask = /^\/requests\/(check|send|mine)$/.exec(url.pathname);
  if (ask && request.method === 'POST') return demoRequest(ask[1], request, env, ctx, head);
  if (url.pathname === '/admin' && request.method === 'POST') return adminChange(request, env, ctx, head, url);
  if (request.method !== 'GET' && request.method !== 'HEAD') return json({ error: 'method' }, 405, head);
  if (url.pathname === '/log') return readLog(request, env, head, url);
  if (url.pathname === '/keys') return keys(request, env, head);
  if (url.pathname === '/admin') return adminState(request, env, head);
  if (url.pathname.startsWith('/b/')) return serve(request, env, ctx, head, url);
  return json({ error: 'not found' }, 404, head);
}

// ---------- sign-in sessions ----------

// Who's asking, for everything that takes an ID token: { email, provider, terms, body, meta }, or
// { refused } with the answer to send back. `event` names it in the log.
async function identify(event, request, env, ctx, head) {
  const meta = await visitor(request, env);
  const answer = (error, status, extra = {}) => ({ refused: json({ error, ...extra }, status, head) });
  let body;
  try {
    const text = await request.text();
    if (text.length > MAX_BODY) return answer('too long', 413);
    body = JSON.parse(text);
  } catch {
    return answer('bad request', 400);
  }
  const limits = limiter(env);
  const wait = await limits.check(meta.ipHash);
  if (wait > 0) {
    log(env, ctx, { event, result: 'limited', ...meta.row });
    return { refused: json({ error: 'limited', retryAfter: wait }, 429, { ...head, 'Retry-After': String(wait) }) };
  }
  // `shown` is what the person is told, when it's less than what the log says.
  const refuse = (status, result, extra = {}, shown = result) => {
    ctx.waitUntil(limits.fail(meta.ipHash).catch((e) => console.error('limit write', e)));
    log(env, ctx, { event, result, ...extra, ...meta.row });
    return json({ error: shown }, status, head);
  };

  const project = projectId(env);
  const claims = project && typeof body?.idToken === 'string' ? await verifyIdToken(body.idToken, project).catch(() => null) : null;
  if (!claims) return { refused: refuse(401, 'bad-sign-in') };
  const email = String(claims.email || '').toLowerCase();
  const provider = claims.firebase?.sign_in_provider || '';
  const who = { email, provider };
  if (!email || claims.email_verified !== true) return { refused: refuse(403, 'unverified', who) };

  const want = env.TERMS_VERSION || '';
  const terms = body?.terms && typeof body.terms.v === 'string' ? { v: body.terms.v.slice(0, 20), at: String(body.terms.at || '').slice(0, 40) } : null;
  if (want && terms?.v !== want) {
    log(env, ctx, { event, result: 'no-terms', ...who, ...meta.row });
    return answer('terms', 428, { version: want });
  }
  return { email, provider, who, terms, body, meta, refuse };
}

async function signIn(request, env, ctx, head) {
  const asked = await identify('signin', request, env, ctx, head);
  if (asked.refused) return asked.refused;
  const { email, provider, who, terms, body, meta, refuse } = asked;
  let scope = isAdminEmail(env, email) && provider === 'google.com' ? 'admin' : '';
  let demos = [];
  let via = '';
  if (!scope) {
    const store = firestore(env);
    if (store) {
      // A blocked account is stopped before anything else, an old share link included. It's told
      // what any account with nothing shared is told. If the list can't be read, no one gets in.
      let blocked;
      try {
        blocked = await isBlocked(store, email);
      } catch (e) {
        console.error('blocked list', e && e.message);
        return json({ error: 'down' }, 503, head);
      }
      if (blocked) return refuse(403, 'blocked', who, 'not-invited');
    }
    // A share link (made by the admin on /dashboard/): anyone signed in who holds it gets that one
    // demo, written into their own grant so it's listed, logged and removable like any invite.
    const share = typeof body?.share === 'string' ? /^([a-z0-9]{8,32})\.([A-Za-z0-9_-]{20,64})$/.exec(body.share) : null;
    if (share && store) {
      const link = await store.get('shareLinks', share[1]).catch(() => null);
      const good = linkWorks(link) && typeof link.secretHash === 'string' && safeEqual(await sha256Hex(share[2]), link.secretHash);
      if (!good) return refuse(403, 'bad-share-link', { ...who, shareLink: share[1] });
      await addToGrant(store, email, [{ id: link.demo, name: link.name }], `share:${share[1]}`);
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

// Adds demos to what an address can open. What it already has stays as it is.
async function addToGrant(store, email, demos, via) {
  const grant = (await store.get('grants', email)) || {};
  const mine = Object.fromEntries(Object.entries(grant.demos || {}).map(([id, d]) => [id, { name: d.name, via: d.via }]));
  // A share link is always noted, so blocking someone can turn off the link they hold.
  for (const d of demos) if (!mine[d.id] || via.startsWith('share:')) mine[d.id] = { name: String(d.name || d.id).slice(0, 120), via };
  await store.set('grants', email, { demos: mine, updated: new Date() });
}

// One account, however its address is written: Gmail ignores dots, and most mail services
// deliver name+anything to name. Blocks go by this, so neither gets around one.
export function accountOf(email) {
  const [name, host = ''] = String(email || '').trim().toLowerCase().split('@');
  const domain = host === 'googlemail.com' ? 'gmail.com' : host;
  const plain = name.split('+')[0];
  return `${domain === 'gmail.com' ? plain.replace(/\./g, '') : plain}@${domain}`;
}
const isBlocked = async (store, email) => Boolean(await store.get('blocked', accountOf(email)));

// Is what this session was given still true? The admin's own is (readToken checks it's still the
// admin's address); a client view lasts an hour as it is. For anyone else the grant and the
// blocked list are read again at most once a minute. Throws if they can't be read.
const checked = new Map(); // email -> { until, demos }
async function demosNow(auth, env) {
  if (auth.s !== 'invited') return [];
  if (auth.as) return auth.d;
  const known = checked.get(auth.u);
  if (known && known.until > Date.now()) return auth.d.filter((id) => known.demos.includes(id));
  const store = firestore(env);
  const [grant, blocked] = await Promise.all([store.get('grants', auth.u), isBlocked(store, auth.u)]);
  const demos = blocked ? [] : grantedDemos(grant);
  if (checked.size > 500) checked.clear();
  checked.set(auth.u, { until: Date.now() + RECHECK_MS, demos });
  return auth.d.filter((id) => demos.includes(id));
}

// What opens this session's sealed files. The admin gets this deploy's key and the one that seals
// the GitHub token on each of the admin's devices (it stays the same between deploys); anyone else, and
// a client view, gets the keys of the demos they can open.
async function keys(request, env, head) {
  const auth = await readToken(request, env);
  if (!auth) return json({ error: 'locked' }, 401, head);
  if ((env.SEAL_KEY || '').length < 32) return json({ error: 'down' }, 503, head);
  if (isAdmin(env, auth)) return json({ admin: env.SEAL_KEY, vault: await hmacHex(secret(env), 'device-vault-v1') }, 200, head);
  let demos;
  try {
    demos = await demosNow(auth, env);
  } catch {
    return json({ error: 'down' }, 503, head);
  }
  return json({ demos: Object.fromEntries(await Promise.all(demos.map(async (id) => [id, await demoKey(env.SEAL_KEY, id)]))) }, 200, head);
}

const grantedDemos = (grant) => Object.keys(grant?.demos || {}).filter((id) => DEMO.test(id)).sort();
const linkWorks = (link) => Boolean(link && link.active === true && DEMO.test(link.demo || '') && (!link.expires || link.expires > new Date().toISOString().slice(0, 10)));
const isAdminEmail = (env, email) => Boolean(env.GATE_ADMIN_EMAIL) && String(email || '').toLowerCase() === env.GATE_ADMIN_EMAIL.toLowerCase();
// The admin's own session, not a client view started from it.
const isAdmin = (env, auth) => Boolean(auth) && auth.s === 'admin' && !auth.as && isAdminEmail(env, auth.u);

async function demosUp(env, url) {
  const res = await env.ASSETS.fetch(new Request(new URL('/demos/manifest.json', url.origin)));
  return res.ok ? ((await res.json()).gates || []).map((g) => g.id) : [];
}

// ---------- demo requests ----------

const clean = (v, max) => (typeof v === 'string' ? v.normalize('NFC').replace(/[\p{Cc}\p{Cf}]+/gu, ' ').replace(/ {2,}/g, ' ').trim().slice(0, max) : '');
const cleanText = (v, max) => (typeof v === 'string' ? v.split(/\r?\n/).map((l) => clean(l, max)).join('\n').replace(/\n{3,}/g, '\n\n').trim().slice(0, max) : '');

// The demo made for this company, if there is one. Every hash is compared, so timing says nothing.
async function demoFor(env, company) {
  let known;
  try {
    known = JSON.parse(env.DEMO_MATCH || '{}');
  } catch {
    known = {};
  }
  const mine = await hmacHex(secret(env), companyMessage(company));
  let found = '';
  for (const [id, hashes] of Object.entries(known)) for (const h of hashes) if (safeEqual(mine, h) && !found) found = id;
  return found;
}

// Counts one use against a daily limit and says whether it was within it. The count goes up before
// it's looked at, in one step on the database's side, so many tries at once can't slip past.
// Resolves to how far over the limit this use is: 0 or less is within it.
async function over(store, what, who, max) {
  const day = new Date().toISOString().slice(0, 10);
  return (await store.count('gateLimits', `${what}-${who}-${day}`)) - max;
}

async function demoRequest(step, request, env, ctx, head) {
  const event = { check: 'request-check', send: 'request', mine: 'request-mine' }[step];
  const asked = await identify(event, request, env, ctx, head);
  if (asked.refused) return asked.refused;
  const { email, who, terms, body, meta } = asked;
  const store = firestore(env);
  if (!store) return json({ error: 'down' }, 503, head);
  const note = (result, extra = {}) => log(env, ctx, { event, result, ...extra, ...who, ...meta.row });
  const account = (await hmacHex(`${secret(env)}\naccount`, accountOf(email))).slice(0, 24);
  try {
    if (await isBlocked(store, email)) {
      note('blocked');
      return json({ error: 'blocked' }, 403, head);
    }
    if (step === 'mine') {
      const rows = (await store.all('requests')).filter((r) => r.account === account);
      rows.sort((a, b) => String(b.at).localeCompare(String(a.at)));
      return json({ requests: rows.slice(0, 5).map(({ company, kind, status, at }) => ({ company, kind, status, at })) }, 200, head);
    }

    const company = clean(body.company, 80);
    const name = clean(body.name, 80);
    if (reduceCompany(company).length < 2 || name.length < 2) return json({ error: 'missing' }, 400, head);

    if (step === 'check') {
      const past = Math.max(...(await Promise.all([over(store, 'check', account, DAILY.checkAccount), over(store, 'check', meta.ipHash, DAILY.checkNetwork)])));
      if (past > 0) {
        if (past === 1) note('limited', { company }); // once, not for every try after it
        return json({ error: 'checks-used' }, 429, head);
      }
      const match = Boolean(await demoFor(env, company));
      note(match ? 'match' : 'no-match', { company });
      return json({ match }, 200, head);
    }

    // Send. The answer is the same whether or not the company has a demo.
    const kind = body.kind === 'existing' ? 'existing' : 'new';
    const details = cleanText(body.details, 1500);
    if (kind === 'new' && details.length < 10) return json({ error: 'missing' }, 400, head);
    const target = kind === 'existing' ? reduceCompany(company) : `new\n${reduceCompany(company)}`;
    const id = (await hmacHex(`${secret(env)}\nrequest`, `${account}\n${target}`)).slice(0, 24);
    const before = await store.get('requests', id);
    if (before?.status === 'open') return json({ ok: true, waiting: true }, 200, head); // already asked: nothing new to send
    let past = Math.max(...(await Promise.all([over(store, 'send', account, DAILY.sendAccount), over(store, 'send', meta.ipHash, DAILY.sendNetwork)])));
    if (past <= 0) past = await over(store, 'send', 'everyone', DAILY.sendAll); // only sends that count use this up
    if (past > 0) {
      if (past === 1) note('limited', { company });
      return json({ error: 'sends-used' }, 429, head);
    }
    await store.set('requests', id, {
      at: new Date(), status: 'open', kind, account, ...who, name, company, details, website: clean(body.website, 200),
      demo: await demoFor(env, company),
      ipHash: meta.row.ipHash, country: meta.row.country, region: meta.row.region, city: meta.row.city,
      termsVersion: terms?.v, termsAcceptedAt: terms?.at,
    });
    note('sent', { company, kind });
    ctx.waitUntil(notifyAdmin(store, siteOrigin(env)).catch((e) => console.error('notify', e && e.message)));
    return json({ ok: true }, 200, head);
  } catch (e) {
    console.error('demo request', e && e.message);
    return json({ error: 'down' }, 503, head);
  }
}

const siteOrigin = (env) => (env.ALLOWED_ORIGINS || 'https://shippedbysimon.dev').split(',')[0].trim();

// ---------- the dashboard (admin only) ----------

const ADDRESS = /^[^@\s/]+@[^@\s/]+\.[^@\s/]+$/;

async function adminState(request, env, head) {
  const auth = await readToken(request, env);
  if (!auth) return json({ error: 'locked' }, 401, head);
  if (!isAdmin(env, auth)) return json({ error: 'forbidden' }, 403, head);
  const store = firestore(env);
  if (!store) return json({ error: 'down' }, 503, head);
  const [requests, grants, blocked, rows, devices] = await Promise.all([store.all('requests'), store.all('grants'), store.all('blocked'), store.list('accessLog', 300), store.all('pushDevices')]);
  // Each account's latest visit, and the networks it came from, from the recent log.
  const seen = {};
  for (const r of rows) {
    if (!r.email || r.viewingAs || !['signin', 'open', 'request', 'request-check'].includes(r.event)) continue;
    const s = (seen[r.email] ??= { at: r.at, place: [r.city, r.country].filter(Boolean).join(', '), networks: [] });
    if (r.ipHash && !s.networks.includes(r.ipHash)) s.networks.push(r.ipHash);
  }
  return json({
    requests: requests.map(({ account, ...r }) => r).sort((a, b) => String(b.at).localeCompare(String(a.at))),
    people: grants.map((g) => ({ email: g.id, demos: Object.entries(g.demos || {}).map(([id, d]) => ({ id, name: d.name || id, via: d.via || '' })) })),
    blocked: blocked.map((b) => ({ account: b.id, email: b.email || b.id, at: b.at, networks: String(b.networks || '').split(',').filter(Boolean) })),
    seen,
    devices: devices.map((d) => ({ id: d.id, label: d.label || 'Device', at: d.at })),
  }, 200, head);
}

async function adminChange(request, env, ctx, head, url) {
  const auth = await readToken(request, env);
  if (!auth) return json({ error: 'locked' }, 401, head);
  const meta = await visitor(request, env);
  const body = await request.json().catch(() => null);
  const act = clean(body?.do, 30);
  const note = (result, extra = {}) => log(env, ctx, { event: 'admin', act, result, email: auth.u, session: auth.i, ...extra, ...meta.row });
  if (!isAdmin(env, auth)) {
    note('forbidden', { viewingAs: auth.as });
    return json({ error: 'forbidden' }, 403, head);
  }
  const store = firestore(env);
  if (!store) return json({ error: 'down' }, 503, head);
  const bad = (error = 'bad request', status = 400) => json({ error }, status, head);
  const done = (extra = {}, logged = {}) => {
    note('ok', logged);
    return json({ ok: true, ...extra }, 200, head);
  };
  const about = clean(body?.email, 200).toLowerCase();
  const target = () => ADDRESS.test(about) && !isAdminEmail(env, about);
  const picked = async () => {
    const up = await demosUp(env, url);
    const list = (Array.isArray(body.demos) ? body.demos : []).slice(0, 50).map((d) => ({ id: String(d?.id || ''), name: clean(d?.name, 120) }));
    return list.length && list.every((d) => up.includes(d.id)) ? list : null;
  };
  const row = /^[0-9a-f]{24}$/.test(body?.id || '') ? await store.get('requests', body.id) : null;
  const settle = (r, id, status, extra = {}) => store.set('requests', id, { ...r, at: new Date(r.at), status, decidedAt: new Date(), ...extra });

  switch (act) {
    case 'approve': { // a request: shares the picked demo with whoever asked
      const demos = await picked();
      if (!row || !demos) return bad();
      if (await isBlocked(store, row.email)) return bad('blocked', 409);
      await addToGrant(store, row.email, demos, `request:${body.id}`);
      checked.delete(row.email);
      await settle(row, body.id, 'approved', { given: demos.map((d) => d.id).join(',') });
      return done({ email: row.email }, { about: row.email, demos: demos.map((d) => d.id).join(',') });
    }
    case 'decline':
    case 'answered': {
      if (!row) return bad();
      await settle(row, body.id, act === 'decline' ? 'declined' : 'answered');
      return done({}, { about: row.email });
    }
    case 'forget': { // a request that's been dealt with: deletes what it held
      if (!row || row.status === 'open') return bad();
      await store.del('requests', body.id);
      return done({}, { about: row.email });
    }
    case 'share': {
      const demos = await picked();
      if (!target() || !demos) return bad();
      if (await isBlocked(store, about)) return bad('blocked', 409);
      await addToGrant(store, about, demos, 'invite');
      checked.delete(about);
      return done({}, { about, demos: demos.map((d) => d.id).join(',') });
    }
    case 'remove': {
      if (!target()) return bad();
      await store.del('grants', about);
      checked.delete(about);
      return done({}, { about });
    }
    case 'block': {
      if (!target() || accountOf(about) === accountOf(env.GATE_ADMIN_EMAIL)) return bad();
      const account = accountOf(about);
      // First the block itself, so nothing below can be undone by signing in meanwhile.
      const networks = (Array.isArray(body.networks) ? body.networks : []).map(String).filter((n) => /^[0-9a-f]{16}$/.test(n)).slice(0, 10);
      await store.set('blocked', account, { email: about, at: new Date(), networks: networks.join(',') });
      checked.clear();
      // Everything written under any spelling of that account, and the share links they hold.
      const [grants, requests] = await Promise.all([store.all('grants'), store.all('requests')]);
      const links = new Set();
      for (const g of grants.filter((x) => accountOf(x.id) === account)) {
        for (const d of Object.values(g.demos || {})) if (/^share:[a-z0-9]{8,32}$/.test(d.via || '')) links.add(d.via.slice(6));
        await store.del('grants', g.id);
      }
      let off = 0;
      for (const id of links) {
        const link = await store.get('shareLinks', id);
        if (!link?.active) continue;
        await store.patch('shareLinks', id, { active: false });
        off++;
      }
      for (const { id, ...r } of requests.filter((x) => x.status === 'open' && accountOf(x.email) === account)) await settle(r, id, 'declined');
      return done({ linksOff: off }, { about });
    }
    case 'unblock': { // takes the block off; nothing they had comes back
      if (!ADDRESS.test(about)) return bad();
      await store.del('blocked', accountOf(about));
      checked.clear();
      return done({}, { about });
    }
    case 'notify-key':
      return json({ key: (await pushKeys(store)).publicKey }, 200, head);
    case 'notify-on': {
      const endpoint = pushEndpoint(body.endpoint);
      if (!endpoint) return bad();
      await store.set('pushDevices', (await sha256Hex(endpoint)).slice(0, 24), { endpoint, label: clean(body.label, 60), at: new Date() });
      return done();
    }
    case 'notify-off': {
      const id = body.endpoint ? (await sha256Hex(String(body.endpoint))).slice(0, 24) : String(body.id || '');
      if (!/^[0-9a-f]{24}$/.test(id)) return bad();
      await store.del('pushDevices', id);
      return done();
    }
    case 'notify-test':
      return done({ sent: await notifyAdmin(store, siteOrigin(env)) });
    default:
      return bad();
  }
}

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
  if (!isAdmin(env, auth)) {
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
      if (!(await demosUp(env, url)).includes(m[2])) return json({ error: 'no such demo' }, 404, head);
      demos = [m[2]];
    } else if (/^[^@\s/]+@[^@\s/]+\.[^@\s/]+$/.test(as) && as.length <= 200) {
      if (isAdminEmail(env, as)) return json({ error: 'self' }, 400, head);
      // Unlike a sign-in, a failed read must not pass for "nothing is shared with them".
      if (!store) throw new Error('no store');
      demos = (await isBlocked(store, as)) ? [] : grantedDemos(await store.get('grants', as));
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
  if (auth.s === 'invited') {
    // Removed or blocked since signing in: the session is over.
    let now;
    try {
      now = await demosNow(auth, env);
    } catch (e) {
      console.error('recheck', e && e.message);
      return json({ error: 'down' }, 503, head);
    }
    auth.d = now;
    if (!allowed(auth, bundle, rest, conf)) return json({ error: 'locked' }, 401, head);
  }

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
    // A visitor gets only their own demos' part: no admin bundle and no other demo's id.
    const m = await res.json();
    const ids = demoIds(auth);
    const mine = { v: m.v, iterations: m.iterations, gates: (m.gates || []).filter((g) => ids.includes(g.id)) };
    return new Response(JSON.stringify(mine), { headers: { ...headers, 'Content-Type': 'application/json' } });
  }
  return new Response(request.method === 'HEAD' ? null : res.body, { headers });
}

// The demos a session may open.
const demoIds = (auth) => (auth.s === 'invited' ? auth.d || [] : []);

export function allowed(auth, bundle, rest, conf = BUNDLES[bundle]) {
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
  if (!isAdmin(env, auth)) return json({ error: 'forbidden' }, 403, head);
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

// ---------- failed sign-in limits ----------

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
  if (p.s === 'admin' && !isAdminEmail(env, p.u)) return null; // the admin's address changed
  return p.u && Array.isArray(p.d) ? p : null;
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
    // Changes only the named fields.
    patch: (col, id, data) => call(`/${col}/${encodeURIComponent(id)}?${Object.keys(data).map((k) => `updateMask.fieldPaths=${k}`).join('&')}`, { method: 'PATCH', body: JSON.stringify({ fields: toFields(data) }) }),
    del: (col, id) => call(`/${col}/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    // Adds one to a counter and returns what it came to, in one step.
    count: async (col, id) => {
      const document = `projects/${project}/databases/(default)/documents/${col}/${id}`;
      const res = await call(':commit', { method: 'POST', body: JSON.stringify({ writes: [{ transform: { document, fieldTransforms: [{ fieldPath: 'count', increment: { integerValue: '1' } }, { fieldPath: 'at', setToServerValue: 'REQUEST_TIME' }] } }] }) });
      return Number(res.writeResults[0].transformResults[0].integerValue);
    },
    // Everything in a small collection.
    all: async (col) => {
      const out = [];
      let page = '';
      do {
        const d = await call(`/${col}?pageSize=300${page ? `&pageToken=${encodeURIComponent(page)}` : ''}`);
        for (const doc of d?.documents || []) out.push({ ...fromFields(doc.fields || {}), id: doc.name.split('/').pop() });
        page = d?.nextPageToken || '';
      } while (page && out.length < 3000);
      return out;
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
