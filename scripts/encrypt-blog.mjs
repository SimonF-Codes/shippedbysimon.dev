// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
// Encrypts the Markdown posts in blog-drafts/ into src/data/blog.enc.json.
//
// blog-drafts/ is a clone of the private SimonF-Codes/shippedbysimon-blog-drafts
// repo and is git-ignored here, so plain-text posts never reach the public repo.
// The deploy workflow runs this script with BLOG_PASSWORD from a GitHub secret,
// so neither the password nor the ciphertext is committed. The site decrypts the
// posts in the visitor's browser (AES-256-GCM, key from PBKDF2-SHA256).
//
// Locally the password comes from 1Password (`npm run blog:encrypt:op`), which
// fills in BLOG_PASSWORD from the reference in .env.1password. There is no .env.

import { readdir, readFile, writeFile } from 'node:fs/promises';
import { webcrypto as crypto } from 'node:crypto';
import path from 'node:path';
import { marked } from 'marked';

const ROOT = path.resolve(import.meta.dirname, '..');
const DRAFTS = path.join(ROOT, 'blog-drafts');
const OUT = path.join(ROOT, 'src/data/blog.enc.json');
const ITERATIONS = 600_000;

const password = process.env.BLOG_PASSWORD ?? '';
if (password.length < 12) {
  console.error('BLOG_PASSWORD is missing or shorter than 12 characters. Run `npm run blog:encrypt:op` to read it from 1Password.');
  process.exit(1);
}

function parse(file, raw) {
  const match = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  const meta = {};
  let body = raw;
  if (match) {
    body = match[2];
    for (const line of match[1].split(/\r?\n/)) {
      const m = line.match(/^(\w+):\s*(.*)$/);
      if (m) meta[m[1]] = m[2].replace(/^["']|["']$/g, '').trim();
    }
  }
  const slug = path.basename(file, '.md').toLowerCase().replace(/[^a-z0-9-]+/g, '-');
  if (meta.draft === 'true') return null;
  return {
    slug,
    title: meta.title || slug,
    date: meta.date || '',
    summary: meta.summary || '',
    html: marked.parse(body),
  };
}

// Fail rather than publish an empty blog when the drafts aren't there.
const files = (
  await readdir(DRAFTS).catch(() => {
    console.error('No blog-drafts/ folder. Clone it first: git clone https://github.com/SimonF-Codes/shippedbysimon-blog-drafts.git blog-drafts');
    process.exit(1);
  })
).filter((f) => f.endsWith('.md') && f.toLowerCase() !== 'readme.md');
const posts = [];
for (const f of files) {
  const post = parse(f, await readFile(path.join(DRAFTS, f), 'utf8'));
  if (post) posts.push(post);
}
posts.sort((a, b) => b.date.localeCompare(a.date));

const enc = new TextEncoder();
const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const baseKey = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey(
  { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
  baseKey,
  { name: 'AES-GCM', length: 256 },
  false,
  ['encrypt'],
);
// Pad to a multiple of 16 KB so the ciphertext size says little about how much
// was written. Trailing spaces are valid JSON whitespace.
const BUCKET = 16 * 1024;
const json = JSON.stringify({ posts });
const padded = json + ' '.repeat((BUCKET - (enc.encode(json).length % BUCKET)) % BUCKET);
const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(padded));

const b64 = (buf) => Buffer.from(buf).toString('base64');
await writeFile(
  OUT,
  JSON.stringify({ v: 1, kdf: 'PBKDF2-SHA256', iterations: ITERATIONS, salt: b64(salt), iv: b64(iv), data: b64(data) }, null, 2) + '\n',
);
console.log(`Encrypted ${posts.length} post(s) into ${path.relative(ROOT, OUT)}`);
