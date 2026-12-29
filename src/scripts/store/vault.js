// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Keeps the GitHub token on this device, sealed under a key only the admin's Google sign-in gets
// from the gate (auth.js adminKeys().vault, the same on every device and after every deploy).
//
// That key is stretched with PBKDF2 (600k rounds, its own salt) into an AES-GCM key that cannot be
// exported. The stretched key and the sealed token sit in IndexedDB; the token itself is never
// written anywhere in plain text. lock() forgets the key, so the token can't be opened again
// until the admin signs in.
//
//   const v = tokenVault(idbKV("site-vault"));
//   await v.unlock(vaultKey);       // true if the key opens what's stored (or nothing is stored yet)
//   await v.setToken("github_pat_…");
//   await v.token();                // the token, or null when locked or unset

const ROUNDS = 600_000;
const enc = new TextEncoder();
const dec = new TextDecoder();

async function derive(secret, salt, subtle) {
  const base = await subtle.importKey("raw", enc.encode(secret), "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: ROUNDS }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export function tokenVault(kv, { crypto: c = globalThis.crypto } = {}) {
  const subtle = c.subtle;
  return {
    async unlock(secret) {
      if (!secret) return false;
      let salt = await kv.get("salt");
      if (!salt) {
        salt = c.getRandomValues(new Uint8Array(16));
        await kv.set("salt", salt);
      }
      const key = await derive(secret, salt, subtle);
      const sealed = await kv.get("token");
      if (sealed) {
        try {
          await subtle.decrypt({ name: "AES-GCM", iv: sealed.iv }, key, sealed.data);
        } catch {
          return false; // sealed under another key
        }
      }
      await kv.set("key", key);
      return true;
    },
    // Seals the stored token under another key. False if this device can't open it now.
    async move(secret) {
      const token = await this.token();
      if (!token) return false;
      const key = await derive(secret, await kv.get("salt"), subtle);
      const iv = c.getRandomValues(new Uint8Array(12));
      const data = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(token)));
      await kv.set("token", { iv, data });
      await kv.set("key", key);
      return true;
    },
    async lock() {
      await kv.del("key");
    },
    async unlocked() {
      return !!(await kv.get("key"));
    },
    async setToken(token) {
      const key = await kv.get("key");
      if (!key) throw new Error("Sign in as the admin first.");
      const t = String(token || "").trim();
      if (!/^(github_pat_|ghp_)[A-Za-z0-9_]{20,}$/.test(t)) throw new Error("That doesn't look like a GitHub token.");
      const iv = c.getRandomValues(new Uint8Array(12));
      const data = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(t)));
      await kv.set("token", { iv, data });
    },
    async clearToken() {
      await kv.del("token");
    },
    async hasToken() {
      return !!(await kv.get("token"));
    },
    async token() {
      const key = await kv.get("key");
      const sealed = await kv.get("token");
      if (!key || !sealed) return null;
      try {
        return dec.decode(await subtle.decrypt({ name: "AES-GCM", iv: sealed.iv }, key, sealed.data));
      } catch {
        return null;
      }
    },
  };
}

export function memoryKV() {
  const m = new Map();
  return { get: async (k) => m.get(k), set: async (k, v) => void m.set(k, v), del: async (k) => void m.delete(k) };
}

// IndexedDB key-value store (CryptoKeys are stored as is, still non-extractable). Browser only.
export function idbKV(db = "dm-vault") {
  const open = () =>
    new Promise((res, rej) => {
      const r = indexedDB.open(db, 1);
      r.onupgradeneeded = () => r.result.createObjectStore("kv");
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
  const run = async (mode, fn) => {
    const d = await open();
    return new Promise((res, rej) => {
      const t = d.transaction("kv", mode);
      const req = fn(t.objectStore("kv"));
      t.oncomplete = () => res(req?.result);
      t.onerror = () => rej(t.error);
    });
  };
  return {
    get: (k) => run("readonly", (s) => s.get(k)),
    set: (k, v) => run("readwrite", (s) => s.put(v, k)),
    del: (k) => run("readwrite", (s) => s.delete(k)),
  };
}
