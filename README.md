# shippedbysimon.dev

My personal site: about, projects, résumé, a password-protected blog and password-protected software demos. Built with [Astro](https://astro.build) and deployed to GitHub Pages on every push to `main`.

## Run it locally

```bash
nvm use        # Node 22.23.4 or newer
npm install
npm run dev    # http://localhost:4321
```

## Editing content

Almost everything lives in [`src/data/site.ts`](src/data/site.ts): the intro, links, projects and résumé. Lines marked `TODO` are placeholders.

## The private blog

The full design, its limits and the rules for adding other password-gated sections are in [docs/private-content.md](docs/private-content.md).

The site repo is public, so blog posts never go into it in plain text:

- Posts are Markdown files in the **private** repo [SimonF-Codes/shippedbysimon-blog-drafts](https://github.com/SimonF-Codes/shippedbysimon-blog-drafts). Clone it into `blog-drafts/` (git-ignored here). Each post needs `title` and `date` front matter; `summary` is optional and `draft: true` skips a post.
- **Deploys encrypt the blog themselves.** The workflow checks out the drafts with a read-only deploy key (`DRAFTS_DEPLOY_KEY` secret), encrypts them with the `BLOG_PASSWORD` secret, deletes the plain text, then builds. Neither the password nor the encrypted file is committed.
- **To publish a post:** commit it in `blog-drafts/`, then run `npm run blog:publish`. That pushes the drafts and starts a deploy. Pushing to the site repo deploys too.
- **Any machine can build** with plain `npm run build`. Without the drafts and password, the blog page just says it isn't built here.

### Previewing the blog locally

You need the drafts and the password, which comes from 1Password:

1. Install the 1Password CLI (`brew install 1password-cli`) and turn on *Settings → Developer → Integrate with 1Password CLI* in the 1Password app.
2. Keep the password in an item named `shippedbysimon.dev blog` in your Private vault (the reference is in `.env.1password`).
3. Run `npm run blog:encrypt:op`, then `npm run dev`.

Visitors see a lock screen. The browser decrypts the posts only after the right password is entered (AES-256-GCM, key derived with PBKDF2-SHA256 at 600,000 iterations), so use a long password.

There is no local `.env`: the password lives only in 1Password and in the repo's `BLOG_PASSWORD` secret.

**Changing the password:** update the 1Password item and the `BLOG_PASSWORD` secret (`op read 'op://Private/shippedbysimon.dev blog/password' | gh secret set BLOG_PASSWORD -R SimonF-Codes/shippedbysimon.dev`), then redeploy. Encrypted versions committed before December 2026 are still in the public git history and still open with the old password, so a new password protects future posts, not those.

## Private demos

`/demos/` shows working demos of client software, behind passwords. It uses the same encrypt-at-deploy setup as the blog (see [docs/private-content.md](docs/private-content.md)):

- Each demo is a folder in the drafts repo: `blog-drafts/demos/demo-01/`, `demo-02/` and so on. Folder names are public, so keep client names out of them. Each has a `demo.json` (name, client, summary, details, stack, `expires`, `markers`) and an `app/` folder with `index.html` and its images and files.
- **Two kinds of password.** The admin key (`DEMOS_ADMIN_KEY`) opens a list of every demo. Each demo also has its own password (`DEMO_01_PASSWORD` and so on) that opens only that demo. Give a client or viewer only their demo's password.
- **Take-down dates.** A demo with `expires: "YYYY-MM-DD"` is left out of every build from that day on, and a daily scheduled run rebuilds the site on that day, so it comes down without a push.
- **Adding a demo:** add the folder, a 1Password item, a line in `.env.demos.1password`, an Actions secret (`gh secret set DEMO_02_PASSWORD -R SimonF-Codes/shippedbysimon.dev`) and a line in the deploy workflow's "Encrypt the demos" step.
- **Previewing locally:** with the drafts cloned into `blog-drafts/`, run `npm run demos:encrypt:op`, then `npm run dev`.
- Deploys fail if the `DEMOS_ADMIN_KEY` or any demo password secret is missing, or if any client name or marker shows up anywhere in the built site.
