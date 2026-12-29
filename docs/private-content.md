# Private content on a public site

shippedbysimon.dev is a static site on GitHub Pages, built from a **public** repo. There is no server that can check a password, so private content is encrypted before it's published. The blog's ciphertext is on the site and opens with a password. Everything else is behind the gate (below), which checks a sign-in before it hands over any file or key.

The blog was the first thing built this way, and `/demos/` is the second. This doc describes how it works and the rules any new password-gated section must follow.

## How the blog works

```
private repo: SimonF-Codes/shippedbysimon-blog-drafts   (plain-text Markdown)
        │  read-only deploy key (secret DRAFTS_DEPLOY_KEY)
        ▼
GitHub Actions deploy (.github/workflows/deploy.yml)
  1. check out the drafts into blog-drafts/
  2. scripts/encrypt-blog.mjs  ── BLOG_PASSWORD secret ──►  src/data/blog.enc.json
  3. rm -rf blog-drafts
  4. astro build  →  GitHub Pages
        │
        ▼
browser: /blog/ shows a lock screen → password → decrypt in the page
```

- **Encryption:** AES-256-GCM. The key comes from the password via PBKDF2-SHA256 with 600,000 iterations, a random 16-byte salt and a 12-byte IV per build. Plain text is padded to 16 KB chunks, so the ciphertext size says little about how much was written.
- **Never committed:** the plain text (it lives in the private repo), the password (it lives in 1Password and the Actions secret) and `src/data/blog.enc.json` (it's generated on every deploy and git-ignored).
- **Fail-safe:** a CI build without `blog.enc.json` fails, so a broken deploy can't publish an empty blog. Locally, the page builds without it and says the blog isn't built here.
- **In the browser:** the unlocked key is a *non-extractable* `CryptoKey`. It's stored in IndexedDB (database `blog-keys`, keyed by the ciphertext's salt) so a reload stays unlocked, and **Lock** clears it. Decrypted HTML is inserted with `innerHTML`. Under the site's security policy, scripts inside it never run.
- **Where the password lives:** a 1Password item, read through `.env.1password` and `npm run blog:encrypt:op`, and the `BLOG_PASSWORD` Actions secret. There is no local `.env`.

## How the demos work

The demos follow the same path as the blog, with `scripts/encrypt-demos.mjs` and these differences:

- **Source:** `blog-drafts/demos/demo-NN/` in the drafts repo: `demo.json` plus an `app/` folder. Folder names (`demo-01`) are public; client names stay inside the encryption.
- **Keys:** the workflow makes one random key per deploy (`SEAL_KEY`, scripts/seal-key.mjs). Each demo gets a random content key, wrapped with the demo's own key, which is derived from `SEAL_KEY` (gate/src/demo-keys.js). An admin bundle under `SEAL_KEY` itself lists every demo. No one types or keeps any of these: the gate gives `SEAL_KEY` to the admin's own Google sign-in and a demo's key to the people it's shared with.
- **Output:** `public/_private/demos/` (git-ignored, wiped on every run): `manifest.json` with the admin bundle and one gate per demo, `demo-NN.json` with the encrypted page, and `demo-NN/*.bin` with each image or file encrypted on its own and padded to 16 KB. Images have their EXIF (JPEG APP1/APP13/comments, PNG text and time chunks) removed first.
- **Take-down:** a demo whose `expires` date has arrived is left out. A daily scheduled run of the deploy workflow rebuilds only when a demo is due, so it disappears on that day.
- **Leak check:** the encrypt step writes the client names, demo names and each demo's `markers` to a temp file, and `scripts/check-leaks.mjs` fails the deploy if any appear in `dist/`.
- **Fail-safe:** a CI build without `public/_private/demos/manifest.json` fails.
- **No passwords:** there's nothing to keep in 1Password or Actions for a demo. Another demo is just another folder in the drafts repo.

### The demos' exception to rule 3

Demos are software, so their code is private too. On `/demos/` only, the decrypted demo runs inside a frame built from a `blob:` URL, its scripts turned into `blob:` scripts, with its images and files served as `blob:` URLs. The security policy for that one page adds `blob:` and the outside map services listed in `src/data/demoHosts.ts` (map library, map tiles, place search and fonts). Every other page keeps the strict policy, and the site's own code stays readable. Keep `demoHosts.ts` narrow: add a host only when a demo needs it, never `*`.

## The gate (sign-in check and access log)

`gate/` is a Cloudflare Worker that takes the sealed files off GitHub Pages and hands them only to a signed-in account that's allowed them. It's on once the `CLOUDFLARE_API_TOKEN` secret exists; without it the sealed files stay on Pages and sign-in works through Firestore alone.

```
deploy (main): encrypt demos + project list, build museum → scripts/gate-deploy.mjs
               → gate/sealed/ + wrangler deploy → public/_private/ deleted → astro build → Pages
browser:  /account/ (terms box, Google or emailed link) → Firebase ID token
          → POST gate/session { idToken, terms, share? } → session token
          → GET gate/b/<demos|projects|museum>/... → decrypt here with keys from Firestore
          → POST gate/view { as } (admin only) → a read-only session with someone else's access
```

- **No passwords:** /demos/, /projects/, the boards, /dashboard/ and the museum all send you to /account/. Google opens everything for GATE_ADMIN_EMAIL; anyone else sees only what `grants/{email}` lists. The gate hands out both the sealed files and what opens them (`GET /keys`).
- **What the gate checks:** the Firebase ID token's signature (Google's published keys), project, issuer and expiry; a verified address; the Terms of Access version (`TERMS_VERSION`, from src/data/terms.ts, or 428). The admin must have signed in with Google itself, not an emailed link.
- **Share links:** made on /dashboard/ for one demo (`shareLinks/{id}` keeps a hash of the secret, never the secret). Anyone who opens `/demos/#share=<id>.<secret>` and signs in gets that demo added to their own grant, so they show under People and can be removed or blocked one by one. Turn a link off on /dashboard/; it also stops on the demo's take-down date. The secret lives only in the link: it isn't in this repo, the built site, Firestore or the log.
- **Sessions:** signed with GATE_SESSION_SECRET, 12 hours, kept in IndexedDB `site-gate` (read by the site and the museum) and cleared by Lock and Sign out. While a visitor's session is in use, the gate reads their grant and the blocked list again at most a minute apart, so removing or blocking someone works within a minute. If they can't be read, it opens nothing.
- **Wrong tries:** 5 failed sign-ins per visitor per 15 minutes, then 429 (counted in Firestore `gateLimits`).
- **The log:** every sign-in (allowed or turned away, and why), every opened demo and every museum visit is a row in Firestore `accessLog`: time, the account's email and sign-in method, which demos, the share link's id if one was used, the terms version and acceptance time, Cloudflare's city/region/country guess, network, browser, and a salted hash of the IP address (the address itself only with `LOG_RAW_IP = "true"`). The admin reads it at /demos/ → Access log, or in the Firebase console.
- **The museum:** built with `VITE_GATE_URL`, it has no password box and reads its sealed files from `gate/b/museum/` with the site's session (design-museum `viewer/src/gate.js`). It's admin-only for now; sections (workshop, printer settings) can get their own grants later once the museum seals them separately.
- **Address:** the gate runs at its `*.workers.dev` address (repository variable `GATE_URL`); the session travels in a header, so no DNS change is needed.
- **Secrets:** CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, GATE_SESSION_SECRET (random, 32+ characters), GATE_ADMIN_EMAIL and FIREBASE_LOG_SA (a service account that may read and write Firestore), each in 1Password and Actions. `SEAL_KEY` and `DEMO_MATCH` are made by each deploy. CI sends the gate's secrets with each deploy (`wrangler deploy --secrets-file`, a temp file deleted right after).
- **Old copies:** the sealed files that were on Pages before Dec 27, 2026 still open with the keys of that time (DEMOS_ADMIN_KEY, DEMO_01_PASSWORD) for anyone who saved them. Changing those keys can't alter a saved copy, and nothing made since uses them.

## Demo requests (/demos/request/)

Someone without access signs in, types their company and name, and the gate says whether that company has a demo. If it has, a pop-up asks them to confirm; if not, they fill in a form for a new one. Either way it lands on /dashboard/ and opens nothing until the admin approves it.

- **Client names stay private.** The page and everything it loads hold none. At deploy, scripts/gate-deploy.mjs turns each demo's `client` (and optional `aliases` in demo.json) into keyed hashes (`DEMO_MATCH`), so not even the gate holds a name. The gate answers `match: true` or `false`, and the pop-up repeats only what the person typed.
- **What's left:** someone who already suspects a company is a client, and signs in, can have that confirmed. So a check needs a verified address and the terms, each account gets 3 a day and each network 6 (counted atomically in `gateLimits`), and every checked name is in the access log with the account that typed it. After that the form still works and the admin sees the match himself.
- **Matching is exact** apart from case, punctuation, "The", "Inc."-style endings and a web address (gate/src/company.js). A near miss gets the new-demo form, and the dashboard points out the likely client to the admin.
- **Sending:** 3 requests a day per account, 6 per network, 40 in all. The answer never says whether a company matched.
- **Kept** in Firestore `requests/{id}`: name, company, what they wrote, website, address, time, rough place, hashed network and the terms version. The page says so. The admin can delete a request once it's dealt with.

## The dashboard (/dashboard/)

Requests, everyone who can open something, blocked accounts, invites, share links and alerts. The page is empty by itself: the gate gives it its data and makes every change (`GET` and `POST /admin`), only for a session of GATE_ADMIN_EMAIL signed in with Google, never from a client view. Every change is a row in the access log.

- **Blocking** goes by account, not spelling (`a.b+c@gmail.com` is `ab@gmail.com`), in `blocked/{account}`. It deletes their grant, closes their open requests, turns off the share link they came through, and ends open sessions within a minute. They're told only what anyone with nothing shared is told. A different address is a different account to the gate, so the dashboard flags one that comes from a blocked person's network.
- **Alerts** use the browser's own web push (gate/src/push.js, public/notify-sw.js). The push is empty, so nothing about a request passes through the browser makers' servers. The gate's key pair is made once and kept in `gateState/push`; devices are in `pushDevices`.
- **No rule changes:** `requests`, `blocked`, `pushDevices` and `gateState` are closed to browsers by the rules' last line; only the gate's service account uses them.

## Client view (the admin sees the site as someone else)

On /account/, the admin picks a kind of visitor (not signed in, signed in with nothing shared, just opened a share link, signed in through a share link) or a person with access, and the tab shows the real pages as they would see them. A bar on every page says whose view it is and leads back.

- **No one else's sign-in is used.** The browser sends the admin's own gate session to `POST gate/view { as }`. The gate checks it's the admin's (`GATE_ADMIN_EMAIL`), reads that person's `grants/{email}` or the share link fresh, and returns a one-hour session that opens only their demos. That session can't open the museum, the project list or the log, and can't start another view.
- **The same keys they'd have:** the view's session gets its demos' keys from the gate, exactly as that person's own session would. No database rule is needed for it.
- **Read-only:** the gate has nothing to write to with a view session. In the pages, whatever writes throws while a view is on (`notWhileViewing()` in src/scripts/client-view.js), and buttons marked `data-changes` are switched off with a note. Put both on any new button that changes something.
- **This tab only** (`sessionStorage`), and the admin's own keys, session, sign-in and terms record are left alone. The museum looks for the same entry and shows its sign-in screen in a view tab (design-museum `viewer/src/client-view.js`).
- **The log:** a view's rows carry the admin's email and `viewingAs`, never the person's email as the visitor: one `view-as` row when it starts (and each hour it's renewed), and an `open` row per demo opened.
- **A new private page** has to ask `view()` before it uses anything kept on the device.

## What protects what

| Threat | Protected? |
|---|---|
| Someone reading the public repo or its history | Yes: there's no plain text and no password in it |
| Someone viewing the page source or the built files | Yes: ciphertext only |
| Search engines | Gated pages are `noindex` and left out of the sitemap |
| Someone guessing the key offline | The key is 256 random bits, new every deploy, and the sealed files are only handed to signed-in, allowed accounts |
| A viewer passing on the decrypted content | **No.** Anyone who can open something can copy what they see |
| Revoking one viewer's access | Yes, within a minute (remove or block on /dashboard/). Not what they already saw or saved |
| Knowing who viewed it | With the gate: each sign-in and each opened demo or museum visit, with the account's email, time, rough place and browser. Without it, no |
| Proving a viewer agreed to the terms | With the gate: each sign-in records the account, the terms version and when it was accepted. Without it, only the visitor's browser keeps that |

The blog is the exception: it still opens with one shared password, encrypted into the page.

## Rules for any new gated section

1. **The source lives in a private repo,** never in this one, not even briefly on a branch. Anything committed here is public, permanently.
2. **Encrypt in the deploy workflow,** with that deploy's `SEAL_KEY`. Never commit ciphertext or a generated file.
3. **Only content can be private, never code** (except on `/demos/`, see above). Every JavaScript file the page loads is public. Put the gated *data and copy* in the encrypted payload; interactive code must be fine to read publicly. Scripts inside decrypted HTML will not run.
4. **No new passwords.** Seal with `SEAL_KEY` and its own salt, serve the files from the gate, and give each kept key its own IndexedDB entry.
5. **Images and media must be encrypted too.** Encrypt them as separate blobs, fetch them after unlocking, decrypt them and show them through `URL.createObjectURL`. That needs `blob:` added to `img-src` (and to `media-src` for video) in the security policy in `src/layouts/Base.astro`. Leave out the EXIF data, which can hold GPS coordinates. Large videos mean big downloads before anything plays.
6. **Check the security policy** in `src/layouts/Base.astro` before adding anything third-party: embeds, iframes, fonts or analytics are all blocked by default. Loosen it deliberately and narrowly, never with `*`.
7. **Keep the public shell neutral.** The page title, description, share image, URL and headings are public. If it's sensitive that a demo *exists* for someone, don't put their name in any of those.
8. **Mark gated pages `noindex`** (`<Base noindex>`) and leave them out of `src/pages/sitemap.xml.ts`.
9. **Check for leaks before pushing.** Put a unique marker string in the private source and confirm it doesn't appear anywhere in `dist/`. The deploy should also fail if any marker shows up in plain text.
10. **Every gated section and demo carries Simon's license notice.** The demo's own source (in the private drafts repo) starts with the copyright header and shows a visible "© <year> Simon Fridlyand. All rights reserved." line, and the page around it shows the same notice outside the encryption, with no client name in it. See LICENSE and CLAUDE.md for the wording.

11. **Every gated section asks for agreement first.** Put `<TermsAgree />` (src/components/TermsAgree.astro) inside the lock form and call `agreed(form, '<page>', errorEl)` from src/scripts/terms.ts at the top of the submit handler, before any password is tried. Reopen a saved unlock by itself only when `accepted()` returns a record for the current terms version. The design museum does the same with its own copy (viewer/src/terms.js in the design-museum repo).

## Terms of Access (click-to-agree)

Visitors accept the Terms of Access (/terms/, text in `src/data/terms.ts`) before anything behind a password opens: an unticked, required box next to the password field, with a link to the full terms. The password isn't tried until the box is ticked.

- **Record in the browser:** each acceptance is kept in localStorage under `site-terms` as `{ v, at, page }` (terms version, ISO time, which lock screen). The museum uses the same key, so one record covers the whole site. This is the visitor's own copy, not proof on Simon's side.
- **Record on Simon's side:** only once the gate is live. Each unlock then sends `terms: forGate()` (`{ v, at }`) with the proof, and the gate refuses an unlock without the current version and writes `termsVersion` and `termsAcceptedAt` on the accessLog row. Passwords are never logged.
- **Changing the terms:** edit `src/data/terms.ts`, bump `version` and `effective`, set the same `TERMS_VERSION` in the museum's viewer/src/terms.js and in the gate, and deploy. Saved unlocks stop reopening by themselves until the visitor agrees again.
- **Limits:** the box is enforced in the page, so someone attacking the public ciphertext offline never sees it. The agreement binds people who use the site normally; the gate is what makes it unskippable. The terms are a plain-language draft and should be reviewed by a lawyer.

## Signing in (Google and email invites)

`/account/` is the one place to sign in, linked from the header, the Projects page, the boards and `/demos/`. It runs on Firebase (Auth and Firestore), set up from `src/data/firebase.ts` with the public `PUBLIC_FIREBASE_CONFIG` Actions variable. Without it the site builds as before.

- **Admin:** signs in with Google. There's no admin key to save: the gate checks the sign-in and gives the device what opens this deploy, plus a key that stays the same between deploys and seals the GitHub token kept on that device (store/vault.js).
- **Invited people:** the admin enters an address and picks demos on /dashboard/, or approves a request; Firestore keeps `grants/{email}` with those demos' names, readable only by that verified address and the admin, and Firebase emails a sign-in link (any address, 5 a day on the free plan).
- The rules and setup notes live in the private site-data repo (`firebase/`), because they name the admin's address. Nothing in this repo decides who the admin is.
- Only `/account/` may load Google's sign-in helper and frame; the other gated pages may only reach Google's sign-in and database APIs. Pages that aren't gated stay self-only.

## Day-to-day

- **Publish a post:** commit it in `blog-drafts/`, then run `npm run blog:publish`.
- **Preview the blog locally:** clone the drafts into `blog-drafts/`, run `npm run blog:encrypt:op` (1Password approves it), then `npm run dev`.
- **Change the blog password:** update the 1Password item, then run `op read 'op://Private/shippedbysimon.dev blog/password' | gh secret set BLOG_PASSWORD -R SimonF-Codes/shippedbysimon.dev` and redeploy.
- **Repo settings this depends on:** Actions secrets `BLOG_PASSWORD` and `DRAFTS_DEPLOY_KEY`, and a read-only deploy key on the drafts repo.
- **Check the demos seal locally:** with the drafts in `blog-drafts/`, run `npm run demos:encrypt`. It uses a throwaway key, so they can't be opened on a computer: use a check run of the workflow, or the live site.
- **Sign-in config:** Actions variable `PUBLIC_FIREBASE_CONFIG` and the 1Password note named in `.env.firebase.1password`; build locally with `npm run build:op`.
