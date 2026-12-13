// Seals the private part of the Project page into public/_private/projects/manifest.json.
//
// The source is blog-drafts/projects/projects.json in the private drafts repo (git-ignored here,
// like the demos). It lists the private projects, and the board of every project, public ones
// included, since boards are private too:
//
//   { "projects": [
//       { "slug": "...", "name": "...", "private": true, "summary": "...", "status": "In progress",
//         "stack": ["..."], "url": "/projects/<slug>/", "board": "<site-data project folder>",
//         "prefix": "XX", "parts": ["..."], "museum": true, "markers": ["..."] } ] }
//
// Opened with DEMOS_ADMIN_KEY (the admin demo key, one key for everything private), with its
// own salt (PBKDF2-SHA256, 600,000 iterations) and AES-256-GCM. The output is git-ignored and
// rebuilt on every deploy. Board tickets themselves are never in the build: the unlocked board
// page reads them from the private site-data repo with the token kept on each device.

import { mkdir, readFile, rm, writeFile, appendFile } from 'node:fs/promises';
import { webcrypto as crypto } from 'node:crypto';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const SRC = path.join(ROOT, 'blog-drafts', 'projects', 'projects.json');
const OUT = path.join(ROOT, 'public', '_private', 'projects');
const ITERATIONS = 600_000;
const fail = (msg) => {
  console.error(msg);
  process.exit(1);
};

const adminKey = process.env.DEMOS_ADMIN_KEY ?? '';
if (adminKey.length < 20) fail('DEMOS_ADMIN_KEY is missing or shorter than 20 characters.');

const enc = new TextEncoder();
const b64 = (buf) => Buffer.from(buf instanceof ArrayBuffer ? new Uint8Array(buf) : buf).toString('base64');
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const pad = (json, bucket) => json + ' '.repeat((bucket - (enc.encode(json).length % bucket)) % bucket);

let src = { projects: [] };
try {
  src = JSON.parse(await readFile(SRC, 'utf8'));
} catch (e) {
  if (e.code !== 'ENOENT') fail(`blog-drafts/projects/projects.json: ${e.message}`);
  console.log('No blog-drafts/projects/projects.json yet: the private list is empty.');
}

const SLUG = /^[a-z0-9][a-z0-9-]{0,40}$/;
const PREFIX = /^[A-Z][A-Z0-9]{0,7}$/;
const markers = [];
const projects = (Array.isArray(src.projects) ? src.projects : []).map((p, i) => {
  const where = `projects.json entry ${i + 1}`;
  if (!SLUG.test(p.slug || '')) fail(`${where}: slug must be lower-case letters, digits and dashes.`);
  if (p.board && !SLUG.test(p.board)) fail(`${where}: board must be a site-data project folder name.`);
  if (p.prefix && !PREFIX.test(p.prefix)) fail(`${where}: prefix must be 1 to 8 capital letters or digits.`);
  if (p.url && !/^\/[a-z0-9/_-]*\/$/.test(p.url)) fail(`${where}: url must be a path on this site, like /projects/${p.slug}/.`);
  // A private project's name is a leak marker, unless it's just its slug in words: a project with
  // its own page (url) already shows its slug in that public address, and its page title.
  const words = String(p.name || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  if (p.private && !(p.url && words === p.slug)) markers.push(String(p.name || ''));
  if (p.private && Array.isArray(p.markers)) markers.push(...p.markers.map(String));
  return {
    slug: p.slug,
    name: String(p.name || p.slug),
    private: p.private === true,
    summary: String(p.summary || ''),
    status: String(p.status || ''),
    stack: Array.isArray(p.stack) ? p.stack.map(String) : [],
    url: p.url || '',
    repo: /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/.test(p.repo || '') ? p.repo : '',
    board: p.board || '',
    prefix: p.prefix || '',
    parts: Array.isArray(p.parts) ? p.parts.map(String) : [],
    // A sealed museum build at `url`: unlocking the Project page opens it too.
    museum: p.museum === true,
  };
});

const salt = rand(16);
const base = await crypto.subtle.importKey('raw', enc.encode(adminKey), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const iv = rand(12);
const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(pad(JSON.stringify({ projects }), 16 * 1024)));

await rm(OUT, { recursive: true, force: true });
await mkdir(OUT, { recursive: true });
await writeFile(path.join(OUT, 'manifest.json'), JSON.stringify({ v: 1, kdf: 'PBKDF2-SHA256', iterations: ITERATIONS, salt: b64(salt), iv: b64(iv), data: b64(data) }) + '\n');

const markerFile = process.env.DEMOS_MARKERS_FILE;
if (markerFile) {
  const list = [...new Set(markers.map((m) => m.trim()).filter((m) => m.length >= 4))];
  if (list.length) await appendFile(markerFile, list.join('\n') + '\n');
}
console.log(`Sealed ${projects.filter((p) => p.private).length} private project(s) and ${projects.filter((p) => p.board).length} board(s).`);
