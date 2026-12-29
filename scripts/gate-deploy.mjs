// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Moves the sealed demos behind the gate (gate/src/worker.js) and deploys it.
// Run by the deploy workflow after `npm run demos:encrypt`, only when the
// Cloudflare secrets exist. On main it deploys; anywhere else, or with
// --dry-run, it only checks that the gate builds.
//
//  1. Reads public/_private/demos/manifest.json for the demo IDs.
//  2. Reads each demo's client name from the drafts (still checked out at this point) and turns
//     it into keyed hashes, so the gate can tell that a demo request names a client without
//     holding any client's name (gate/src/company.js).
//  3. Copies the sealed files into gate/sealed/ and deletes them from public/,
//     so GitHub Pages no longer serves them.
//  4. Writes the gate's secrets to a temporary file, deploys with it, and deletes it.
//
// With --museum <dir> (a sealed museum build, made with VITE_GATE_URL set) it also moves the
// museum's sealed data and pictures behind the gate and deletes them from <dir>, so only the
// museum's pages and code go to GitHub Pages.

import { cp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createHmac } from 'node:crypto';
import { companyMessage, reduceCompany } from '../gate/src/company.js';
import { sealKey } from './seal-key.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const DEMOS = path.join(ROOT, 'public', '_private', 'demos');
const GATE = path.join(ROOT, 'gate');
const SEALED = path.join(GATE, 'sealed');
const WRANGLER = 'wrangler@4.176.2';

const fail = (msg) => {
  console.error(msg);
  process.exit(1);
};

const arg = (name) => {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : '';
};
const museumDir = arg('--museum') ? path.resolve(arg('--museum')) : '';
const MUSEUM_SEALED = ['museum.sealed.json', 'admin.sealed.json', 'm'];
const dryRun = process.argv.includes('--dry-run') || (process.env.GITHUB_REF && process.env.GITHUB_REF !== 'refs/heads/main');

const manifest = JSON.parse(await readFile(path.join(DEMOS, 'manifest.json'), 'utf8').catch(() => fail('No sealed demos: run `npm run demos:encrypt` first.')));
if (!dryRun && !/^https:\/\/[a-z0-9.-]+$/.test(process.env.PUBLIC_GATE_URL ?? '')) {
  fail('Set the repository variable GATE_URL to the gate\'s address (https://..., no trailing slash) before the gate goes live.');
}

const session = process.env.GATE_SESSION_SECRET ?? '';
if (session.length < 32) fail('GATE_SESSION_SECRET is missing or shorter than 32 characters.');
const adminEmail = (process.env.GATE_ADMIN_EMAIL ?? '').trim();
if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(adminEmail)) fail('GATE_ADMIN_EMAIL is missing: the Google address that opens everything.');

const match = {};
for (const g of manifest.gates) {
  const meta = JSON.parse(await readFile(path.join(ROOT, 'blog-drafts', 'demos', g.id, 'demo.json'), 'utf8').catch(() => fail(`demos/${g.id}/demo.json is gone: run this before the drafts are removed.`)));
  const names = [meta.client, ...(Array.isArray(meta.aliases) ? meta.aliases : [])].filter((n) => reduceCompany(n).length >= 2);
  match[g.id] = [...new Set(names.map((n) => createHmac('sha256', session).update(companyMessage(n)).digest('hex')))];
}
// GATE_VERIFIERS held the old passwords' checks; it's overwritten so none stays on the gate.
const secrets = { SEAL_KEY: sealKey(), DEMO_MATCH: JSON.stringify(match), GATE_SESSION_SECRET: session, GATE_ADMIN_EMAIL: adminEmail, GATE_VERIFIERS: 'none' };
// The Terms of Access version a session needs, from the same file the lock screens use.
const termsVersion = /version:\s*['"]([^'"]+)['"]/.exec(await readFile(path.join(ROOT, 'src', 'data', 'terms.ts'), 'utf8').catch(() => ''))?.[1] ?? '';
if (!termsVersion) fail('Could not read the terms version from src/data/terms.ts.');
if (process.env.FIREBASE_LOG_SA) {
  try {
    const sa = JSON.parse(process.env.FIREBASE_LOG_SA);
    if (!sa.client_email || !sa.private_key || !sa.project_id) throw new Error();
  } catch {
    fail('FIREBASE_LOG_SA must be the whole service account JSON file from the Firebase console.');
  }
  secrets.FIREBASE_LOG_SA = process.env.FIREBASE_LOG_SA;
} else {
  console.log('FIREBASE_LOG_SA is not set: the gate logs to its Cloudflare console only.');
}

await rm(SEALED, { recursive: true, force: true });
await mkdir(SEALED, { recursive: true });
await cp(DEMOS, path.join(SEALED, 'demos'), { recursive: true });
const PROJECTS = path.join(ROOT, 'public', '_private', 'projects');
if (await readFile(path.join(PROJECTS, 'manifest.json')).then(() => true, () => false)) await cp(PROJECTS, path.join(SEALED, 'projects'), { recursive: true });
if (museumDir) {
  await readFile(path.join(museumDir, 'museum.sealed.json')).catch(() => fail(`${museumDir} has no museum.sealed.json: build and seal the museum first.`));
  for (const f of MUSEUM_SEALED) await cp(path.join(museumDir, f), path.join(SEALED, 'museum', f), { recursive: true });
}

const secretsFile = path.join(process.env.RUNNER_TEMP || tmpdir(), `gate-secrets-${process.pid}.json`);
await writeFile(secretsFile, JSON.stringify(secrets), { mode: 0o600 });
let run;
try {
  const args = ['--yes', WRANGLER, 'deploy', '--var', `TERMS_VERSION:${termsVersion}`, ...(dryRun ? ['--dry-run', '--outdir', path.join(tmpdir(), 'gate-dry')] : ['--secrets-file', secretsFile])];
  console.log(dryRun ? 'Checking the gate builds (dry run, nothing deployed)…' : 'Deploying the gate…');
  run = spawnSync('npx', args, { cwd: GATE, stdio: 'inherit', env: process.env });
} finally {
  await rm(secretsFile, { force: true });
}
if (run.status !== 0) fail('The gate deploy failed, so the demos stay where they were.');

// Only once the gate holds them: take the sealed demos off GitHub Pages.
if (!dryRun) {
  await rm(path.join(ROOT, 'public', '_private'), { recursive: true, force: true });
  if (museumDir) for (const f of MUSEUM_SEALED) await rm(path.join(museumDir, f), { recursive: true, force: true });
}
console.log(dryRun ? 'Gate checked.' : `Gate deployed with ${manifest.gates.length} demo(s); sealed files removed from the Pages build.`);
