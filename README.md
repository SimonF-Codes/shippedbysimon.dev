# shippedbysimon.dev

My personal site: about, projects, résumé and a password-protected blog. Built with [Astro](https://astro.build) and deployed to GitHub Pages on every push to `main`.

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
