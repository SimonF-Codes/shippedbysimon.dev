// Copies the sealed museum build into the built site, and refuses anything that isn't part of a
// sealed build: the three pages, the demo frame, the viewer's code and fonts, the two sealed data
// files and the sealed pictures. A plain data file anywhere stops the deploy.
//
//   node scripts/add-museum.mjs <museum dist> <site dist folder for it>

import { cp, readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';

const [from, to] = process.argv.slice(2);
if (!from || !to) {
  console.error('Usage: node scripts/add-museum.mjs <museum dist> <target folder>');
  process.exit(1);
}

const ALLOWED = [
  /^(index|static|studio|frame)\.html$/,
  /^(museum|admin)\.sealed\.json$/,
  /^m\/[a-f0-9]{16}\.bin$/,
  /^assets\/[\w.-]+\.(js|css|woff2?|jpg|png|webp|svg)$/,
  /^textures\/[\w./-]+\.(jpg|png|webp|ktx2)$/,
];

async function* files(dir, base = dir) {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) yield* files(full, base);
    else yield path.relative(base, full).split(path.sep).join('/');
  }
}

let bad = 0;
let n = 0;
for await (const rel of files(from)) {
  n++;
  if (!ALLOWED.some((re) => re.test(rel))) {
    console.error(`Not part of a sealed museum build: ${rel}`);
    bad++;
  }
  if (/(^|\/)(museum|admin|media)\.json$/.test(rel)) {
    console.error(`Plain museum data: ${rel}`);
    bad++;
  }
}
for (const page of ['index.html', 'static.html', 'studio.html']) {
  const html = await readFile(path.join(from, page), 'utf8').catch(() => '');
  if (!html.includes('http-equiv="Content-Security-Policy"') || !/noindex/.test(html)) {
    console.error(`${page} is missing its page policy or noindex.`);
    bad++;
  }
}
if (bad) {
  console.error(`${bad} problem(s). The museum was not added.`);
  process.exit(1);
}
await stat(to).then(
  () => {
    console.error(`${to} already exists.`);
    process.exit(1);
  },
  () => {},
);
await cp(from, to, { recursive: true });
console.log(`Added the sealed museum (${n} files) at ${to}.`);
