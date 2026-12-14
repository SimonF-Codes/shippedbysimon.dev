// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
// Encrypts the demos in blog-drafts/demos/ into public/_private/demos/.
//
// blog-drafts/ is a clone of the private SimonF-Codes/shippedbysimon-blog-drafts
// repo and is git-ignored here, so nothing about a demo reaches the public repo
// in plain text. The deploy workflow runs this with the passwords from GitHub
// Actions secrets; locally they come from 1Password (`npm run demos:encrypt:op`).
// The output is git-ignored and rebuilt on every deploy, with fresh salts and keys.
//
// Each demo is a folder named with a neutral ID (demo-01, demo-02, ...), because
// the ID is public: it appears in file names and in the secret's name.
//
//   blog-drafts/demos/demo-01/
//     demo.json     name, client, summary, details[], stack[], dataNote, order,
//                   expires ("YYYY-MM-DD": the demo comes down on that day),
//                   draft (true to leave it out), markers[] (extra leak-check strings)
//     app/          the demo itself: index.html plus any files it loads (images, data)
//
// Two kinds of password, each its own Actions secret and 1Password item:
//   DEMOS_ADMIN_KEY      opens the list of every demo
//   DEMO_01_PASSWORD     opens only demo-01 (the ID in capitals, "-" as "_")
//
// How it's sealed: every demo gets a random content key. Its details, its page
// and each of its files are encrypted with that key (AES-256-GCM). The demo's own
// password wraps the content key (PBKDF2-SHA256, 600,000 iterations, its own salt),
// and the admin bundle, under the admin key with another salt, lists every demo
// with its content key and its password (the sign-in page hands a demo's password
// to the people invited to it; content keys change every deploy, passwords don't).

import { mkdir, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { webcrypto as crypto } from 'node:crypto';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const SRC = path.join(ROOT, 'blog-drafts', 'demos');
const OUT = path.join(ROOT, 'public', '_private', 'demos');
const ITERATIONS = 600_000;
const ID = /^demo-[a-z0-9]+(-[a-z0-9]+)*$/;
const MAX_FILE = 20 * 1024 * 1024;

const fail = (msg) => {
  console.error(msg);
  process.exit(1);
};

const adminKey = process.env.DEMOS_ADMIN_KEY ?? '';
if (adminKey.length < 20) fail('DEMOS_ADMIN_KEY is missing or shorter than 20 characters. Run `npm run demos:encrypt:op` to read it from 1Password.');

const enc = new TextEncoder();
const b64 = (buf) => Buffer.from(buf instanceof ArrayBuffer ? new Uint8Array(buf) : buf).toString('base64');
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const hex = (n) => Buffer.from(rand(n)).toString('hex');

// Pad text to a multiple of `bucket` bytes so sizes say little. Trailing spaces are valid JSON.
function padText(json, bucket) {
  return json + ' '.repeat((bucket - (enc.encode(json).length % bucket)) % bucket);
}
function padBytes(bytes, bucket) {
  const out = new Uint8Array(Math.ceil(Math.max(bytes.length, 1) / bucket) * bucket);
  out.set(bytes);
  return out;
}

async function passwordKey(password, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
}
async function seal(key, bytes) {
  const iv = rand(12);
  return { iv: b64(iv), data: b64(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes)) };
}

// Drop metadata that can hold GPS coordinates, camera or author details.
function stripJpeg(buf) {
  if (buf[0] !== 0xff || buf[1] !== 0xd8) return buf;
  const parts = [buf.subarray(0, 2)];
  let i = 2;
  while (i + 4 <= buf.length && buf[i] === 0xff) {
    const marker = buf[i + 1];
    if (marker === 0xda) break; // start of scan: the rest is image data
    const len = buf.readUInt16BE(i + 2);
    const isMeta = marker === 0xe1 || marker === 0xed || marker === 0xfe; // EXIF/XMP, IPTC, comments
    if (!isMeta) parts.push(buf.subarray(i, i + 2 + len));
    i += 2 + len;
  }
  parts.push(buf.subarray(i));
  return Buffer.concat(parts);
}
function stripPng(buf) {
  const sig = buf.subarray(0, 8);
  if (sig.toString('hex') !== '89504e470d0a1a0a') return buf;
  const parts = [sig];
  let i = 8;
  while (i + 12 <= buf.length) {
    const len = buf.readUInt32BE(i);
    const type = buf.toString('latin1', i + 4, i + 8);
    const end = i + 12 + len;
    if (!['eXIf', 'tEXt', 'iTXt', 'zTXt', 'tIME'].includes(type)) parts.push(buf.subarray(i, end));
    i = end;
  }
  return Buffer.concat(parts);
}

const TYPES = {
  '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.gif': 'image/gif', '.webp': 'image/webp',
  '.avif': 'image/avif', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.mp4': 'video/mp4', '.webm': 'video/webm',
  '.json': 'application/json', '.geojson': 'application/geo+json', '.csv': 'text/csv', '.txt': 'text/plain',
  '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.html': 'text/html',
  '.woff2': 'font/woff2', '.woff': 'font/woff', '.ttf': 'font/ttf',
};

async function walk(dir, base = dir) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await walk(full, base)));
    else out.push(path.relative(base, full).split(path.sep).join('/'));
  }
  return out;
}

const today = new Date().toISOString().slice(0, 10); // UTC, like the scheduled deploy

// Fail rather than publish without demos when the drafts aren't there.
await stat(path.join(ROOT, 'blog-drafts')).catch(() =>
  fail('No blog-drafts/ folder. Clone it first: git clone https://github.com/SimonF-Codes/shippedbysimon-blog-drafts.git blog-drafts'),
);
const ids = (await readdir(SRC, { withFileTypes: true }).catch(() => []))
  .filter((e) => e.isDirectory() && !e.name.startsWith('.'))
  .map((e) => e.name)
  .sort();

await rm(OUT, { recursive: true, force: true });
await mkdir(OUT, { recursive: true });

const markers = [];
const adminList = [];
const gates = [];
const seen = new Map();

for (const id of ids) {
  if (!ID.test(id)) fail(`demos/${id}: name the folder demo-01, demo-02 and so on. The name is public, so keep the client out of it.`);
  const dir = path.join(SRC, id);
  const meta = JSON.parse(await readFile(path.join(dir, 'demo.json'), 'utf8').catch(() => fail(`demos/${id}/demo.json is missing.`)));
  if (meta.draft === true) {
    console.log(`${id}: draft, left out`);
    continue;
  }
  if (meta.expires && !/^\d{4}-\d{2}-\d{2}$/.test(meta.expires)) fail(`demos/${id}: expires must look like 2027-01-10.`);
  if (meta.expires && meta.expires <= today) {
    console.log(`${id}: came down on ${meta.expires}, left out`);
    continue;
  }

  const secret = `${id.toUpperCase().replace(/-/g, '_')}_PASSWORD`;
  const password = process.env[secret] ?? '';
  if (password.length < 12) fail(`${secret} is missing or shorter than 12 characters. Add it as an Actions secret, to the deploy workflow's env, and to .env.demos.1password.`);
  if (password === adminKey) fail(`${secret} must differ from the admin key.`);
  if (seen.has(password)) fail(`${secret} is the same as ${seen.get(password)}'s. Each demo needs its own password.`);
  seen.set(password, secret);

  const info = {
    id,
    name: String(meta.name || id),
    client: String(meta.client || ''),
    summary: String(meta.summary || ''),
    details: Array.isArray(meta.details) ? meta.details.map(String) : [],
    stack: Array.isArray(meta.stack) ? meta.stack.map(String) : [],
    dataNote: String(meta.dataNote || ''),
    expires: meta.expires || '',
    order: Number(meta.order ?? 99),
  };
  markers.push(info.name, info.client, ...(Array.isArray(meta.markers) ? meta.markers.map(String) : []));

  const contentKeyRaw = rand(32);
  const contentKey = await crypto.subtle.importKey('raw', contentKeyRaw, 'AES-GCM', false, ['encrypt']);

  // The demo's page and its files.
  const appDir = path.join(dir, 'app');
  const files = await walk(appDir).catch(() => []);
  let app = '';
  const assets = {};
  if (files.length) {
    if (!files.includes('index.html')) fail(`demos/${id}/app/ needs an index.html.`);
    app = await readFile(path.join(appDir, 'index.html'), 'utf8');
    await mkdir(path.join(OUT, id), { recursive: true });
    for (const rel of files) {
      if (rel === 'index.html') continue;
      let bytes = await readFile(path.join(appDir, rel));
      if (bytes.length > MAX_FILE) fail(`demos/${id}/app/${rel} is over 20 MB. Visitors download every file in full before it shows.`);
      const ext = path.extname(rel).toLowerCase();
      if (ext === '.jpg' || ext === '.jpeg') bytes = stripJpeg(bytes);
      if (ext === '.png') bytes = stripPng(bytes);
      const file = `${hex(8)}.bin`;
      const iv = rand(12);
      const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, contentKey, padBytes(bytes, 16 * 1024));
      await writeFile(path.join(OUT, id, file), new Uint8Array(sealed));
      assets[rel] = { f: file, iv: b64(iv), len: bytes.length, type: TYPES[ext] || 'application/octet-stream' };
    }
  }

  const payload = padText(JSON.stringify({ ...info, app, assets }), 64 * 1024);
  await writeFile(path.join(OUT, `${id}.json`), JSON.stringify({ v: 3, ...(await seal(contentKey, enc.encode(payload))) }) + '\n');

  const salt = rand(16);
  gates.push({ id, salt: b64(salt), ...(await seal(await passwordKey(password, salt), contentKeyRaw)) });
  adminList.push({ ...info, key: b64(contentKeyRaw), password, hasApp: Boolean(app) });
  console.log(`${id}: encrypted${app ? `, page and ${Object.keys(assets).length} file(s)` : ', no app yet'}`);
}

adminList.sort((a, b) => a.order - b.order || a.name.localeCompare(b.name));
const adminSalt = rand(16);
const admin = { salt: b64(adminSalt), ...(await seal(await passwordKey(adminKey, adminSalt), enc.encode(padText(JSON.stringify({ demos: adminList }), 16 * 1024)))) };

await writeFile(
  path.join(OUT, 'manifest.json'),
  JSON.stringify({ v: 3, kdf: 'PBKDF2-SHA256', iterations: ITERATIONS, admin, gates }, null, 2) + '\n',
);

// The deploy checks the built site for these strings before publishing.
const markerFile = process.env.DEMOS_MARKERS_FILE;
if (markerFile) {
  const list = [...new Set(markers.map((m) => m.trim()).filter((m) => m.length >= 4))];
  await writeFile(markerFile, list.join('\n') + (list.length ? '\n' : ''));
}

console.log(`Encrypted ${gates.length} demo(s) into ${path.relative(ROOT, OUT)}`);
