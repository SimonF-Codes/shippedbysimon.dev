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

The repo is public, so blog posts are encrypted before they're committed:

- Write posts as Markdown in `blog-drafts/` (git-ignored, never pushed). Each needs `title` and `date` at the top; `summary` is optional and `draft: true` skips a post.
- Put the password in `.env` as `BLOG_PASSWORD=...` (see `.env.example`). `.env` is git-ignored too.
- Run `npm run blog:encrypt`, then commit `src/data/blog.enc.json`.

Visitors see a lock screen. The browser decrypts the posts only after the right password is entered (AES-256-GCM, key derived with PBKDF2-SHA256 at 600,000 iterations), so use a long password. Changing the password means editing `.env` and re-running `npm run blog:encrypt`. Old encrypted versions stay in the public git history, though, and still open with the old password: a new password protects future posts, not past ones. Use a long, random password that you don't use anywhere else.

Back up `blog-drafts/` somewhere private: it's the only plain-text copy of your posts.
