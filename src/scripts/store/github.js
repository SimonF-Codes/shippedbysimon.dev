// Read and write files in a private GitHub repo from the browser (or Node), with a fine-grained
// token that has Contents read/write on that repo only. No dependencies: plain fetch.
//
//   const s = githubStore({ owner, repo, token, prefixes: ["workshop/"] });
//   await s.read("workshop/w1-site/boards/home.md")   -> { text, sha } or null
//   await s.list("workshop/w1-site/boards")           -> [{ name, path, type, sha }]
//   await s.commit([{ path, text }, { path, bytes }, { path, delete: true }], "Save board")
//
// Every path is checked before any request: no "..", no leading slash, no backslash, and it
// must sit under one of `prefixes`. Saves go in as one commit through the Git Data API and
// retry when the branch moved underneath them.

export class StoreError extends Error {
  constructor(message, { status = 0, code = "error" } = {}) {
    super(message);
    this.name = "StoreError";
    this.status = status;
    this.code = code; // "auth" | "notfound" | "conflict" | "network" | "path" | "error"
  }
}

const SEG = /^[A-Za-z0-9._-]+$/;

export function checkPath(path, prefixes = []) {
  const p = String(path ?? "");
  if (!p || p.length > 300) return null;
  if (p.startsWith("/") || p.includes("\\") || p.includes("//")) return null;
  const segs = p.replace(/\/$/, "").split("/");
  for (const s of segs) {
    if (!SEG.test(s) || s === "." || s === ".." || s.startsWith(".git")) return null;
  }
  const clean = segs.join("/");
  if (prefixes.length && !prefixes.some((pre) => clean === pre.replace(/\/$/, "") || clean.startsWith(pre.endsWith("/") ? pre : `${pre}/`))) return null;
  return clean;
}

// ---------- base64 for text and bytes ----------
export function bytesToB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
export function b64ToBytes(b64) {
  const s = atob(String(b64).replace(/\s+/g, ""));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
const enc = new TextEncoder();
const dec = new TextDecoder();

export function githubStore({
  owner,
  repo,
  token,
  branch = "main",
  prefixes = [],
  fetch: f = globalThis.fetch,
  api = "https://api.github.com",
  retries = 3,
} = {}) {
  if (!owner || !repo) throw new StoreError("owner and repo are required.");
  if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo)) throw new StoreError("Bad repo name.");
  const base = `${api}/repos/${owner}/${repo}`;
  const getToken = typeof token === "function" ? token : () => token;

  async function call(method, url, body) {
    const t = await getToken();
    if (!t) throw new StoreError("No token on this device yet.", { code: "auth" });
    let r;
    try {
      r = await f(`${base}${url}`, {
        method,
        cache: "no-store",
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${t}`,
          "X-GitHub-Api-Version": "2022-11-28",
          ...(body ? { "Content-Type": "application/json" } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch (e) {
      throw new StoreError("Couldn't reach GitHub.", { code: "network" });
    }
    if (r.status === 404) return null;
    let out = null;
    try {
      out = r.status === 204 ? {} : await r.json();
    } catch {}
    if (!r.ok) {
      const msg = out?.message || `GitHub answered ${r.status}.`;
      const code = r.status === 401 || r.status === 403 ? "auth" : r.status === 409 || r.status === 422 ? "conflict" : "error";
      throw new StoreError(msg, { status: r.status, code });
    }
    return out;
  }

  const need = (path) => {
    const p = checkPath(path, prefixes);
    if (!p) throw new StoreError(`Refused path: ${path}`, { code: "path" });
    return p;
  };
  const enc_ = (p) => p.split("/").map(encodeURIComponent).join("/");
  const ref = `?ref=${encodeURIComponent(branch)}`;

  async function readRaw(path) {
    const p = need(path);
    const out = await call("GET", `/contents/${enc_(p)}${ref}`);
    if (!out) return null;
    if (Array.isArray(out) || out.type !== "file") throw new StoreError("Not a file.", { code: "path" });
    // Files over 1 MB come back without content; fetch the blob instead.
    const b64 = out.content || (await call("GET", `/git/blobs/${out.sha}`))?.content || "";
    return { bytes: b64ToBytes(b64), sha: out.sha };
  }

  async function headSha() {
    const r = await call("GET", `/git/ref/heads/${encodeURIComponent(branch)}`);
    if (!r) throw new StoreError(`No branch ${branch}.`, { code: "notfound" });
    return r.object.sha;
  }

  return {
    owner,
    repo,
    branch,
    checkPath: (p) => checkPath(p, prefixes),

    async read(path) {
      const r = await readRaw(path);
      return r && { text: dec.decode(r.bytes), sha: r.sha };
    },
    async readBytes(path) {
      return readRaw(path);
    },
    async list(dir) {
      const p = need(dir);
      const out = await call("GET", `/contents/${enc_(p)}${ref}`);
      if (!out) return [];
      if (!Array.isArray(out)) throw new StoreError("Not a folder.", { code: "path" });
      return out.map(({ name, path, type, sha, size }) => ({ name, path, type, sha, size }));
    },

    // One commit for many changes. Each change: { path, text } | { path, bytes } | { path, delete: true }.
    async commit(changes, message) {
      if (!changes?.length) return null;
      const items = changes.map((c) => ({ ...c, path: need(c.path) }));
      const blobs = new Map();
      for (const c of items) {
        if (c.delete) continue;
        const bytes = c.bytes instanceof Uint8Array ? c.bytes : enc.encode(String(c.text ?? ""));
        const b = await call("POST", "/git/blobs", { content: bytesToB64(bytes), encoding: "base64" });
        blobs.set(c.path, b.sha);
      }
      for (let attempt = 0; ; attempt++) {
        const parent = await headSha();
        const commit = await call("GET", `/git/commits/${parent}`);
        const tree = await call("POST", "/git/trees", {
          base_tree: commit.tree.sha,
          tree: items.map((c) => ({ path: c.path, mode: "100644", type: "blob", sha: c.delete ? null : blobs.get(c.path) })),
        });
        const made = await call("POST", "/git/commits", { message: message || "Update from the site", tree: tree.sha, parents: [parent] });
        try {
          await call("PATCH", `/git/refs/heads/${encodeURIComponent(branch)}`, { sha: made.sha, force: false });
          return made.sha;
        } catch (e) {
          // The branch moved since we read it (another device saved). Rebuild on the new head.
          if (e.code !== "conflict" || attempt >= retries) throw e;
        }
      }
    },
  };
}
