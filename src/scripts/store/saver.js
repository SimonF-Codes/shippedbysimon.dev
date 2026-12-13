// Debounced saving with an offline outbox. Edits to the same file collapse into the newest one;
// after `delay` ms of quiet they go to the store as one commit. If GitHub can't be reached the
// pending files wait in the outbox (IndexedDB in the browser) and go out on the next flush.
//
//   const saver = createSaver({ store, outbox: idbOutbox("dm-outbox"), onState });
//   saver.put("workshop/w1-site/boards/home.md", text);
//   await saver.flush();
//
// States passed to onState: "saved" | "dirty" | "saving" | "offline" | "error".

export function memoryOutbox() {
  let data = [];
  return {
    async load() {
      return data.map((x) => ({ ...x }));
    },
    async save(entries) {
      data = entries.map((x) => ({ ...x }));
    },
  };
}

export function createSaver({ store, outbox = memoryOutbox(), delay = 1500, message = (paths) => `Save ${paths.join(", ")}`, onState = () => {}, timers = globalThis } = {}) {
  const pending = new Map(); // path -> change
  let timer = null;
  let running = null;
  let state = "saved";
  let lastError = null;
  const ready = outbox.load().then((saved) => {
    for (const c of saved || []) if (!pending.has(c.path)) pending.set(c.path, c);
    if (pending.size) set("offline");
  });

  function set(s, err = null) {
    state = s;
    lastError = err;
    onState(s, err);
  }
  const persist = () => outbox.save([...pending.values()]);

  function schedule() {
    if (timer) timers.clearTimeout(timer);
    timer = timers.setTimeout(() => {
      timer = null;
      flush().catch(() => {});
    }, delay);
  }

  function put(path, content) {
    const change = content instanceof Uint8Array ? { path, bytes: content } : { path, text: String(content) };
    pending.set(path, change);
    set("dirty");
    persist().catch(() => {});
    schedule();
  }
  function remove(path) {
    pending.set(path, { path, delete: true });
    set("dirty");
    persist().catch(() => {});
    schedule();
  }

  // Forget an edit that hasn't gone out yet.
  function discard(path) {
    if (pending.delete(path)) persist().catch(() => {});
    if (!pending.size && state === "dirty") set("saved");
  }

  async function flush() {
    await ready;
    if (running) {
      await running.catch(() => {});
      if (!pending.size) return state;
    }
    if (!pending.size) return state;
    if (timer) {
      timers.clearTimeout(timer);
      timer = null;
    }
    const batch = [...pending.values()];
    set("saving");
    running = (async () => {
      try {
        await store.commit(batch, message(batch.map((c) => c.path)));
        // Drop only what we sent and nothing newer has replaced since.
        for (const c of batch) if (pending.get(c.path) === c) pending.delete(c.path);
        await persist();
        set(pending.size ? "dirty" : "saved");
        if (pending.size) schedule();
      } catch (e) {
        await persist().catch(() => {});
        set(e?.code === "network" ? "offline" : "error", e);
        throw e;
      } finally {
        running = null;
      }
    })();
    await running;
    return state;
  }

  return {
    put,
    remove,
    discard,
    flush,
    get state() {
      return state;
    },
    get error() {
      return lastError;
    },
    pending: () => [...pending.keys()],
    // What a reader should see for a path while it waits to save (newest local edit), or undefined.
    peek: (path) => pending.get(path),
  };
}

// IndexedDB outbox, one record per name. Browser only.
export function idbOutbox(name = "dm-outbox", db = "dm-store") {
  const open = () =>
    new Promise((res, rej) => {
      const r = indexedDB.open(db, 1);
      r.onupgradeneeded = () => r.result.createObjectStore("kv");
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
  const tx = async (mode, fn) => {
    const d = await open();
    return new Promise((res, rej) => {
      const t = d.transaction("kv", mode);
      const out = fn(t.objectStore("kv"));
      t.oncomplete = () => res(out?.result);
      t.onerror = () => rej(t.error);
    });
  };
  return {
    load: () => tx("readonly", (s) => s.get(name)).then((v) => v || []),
    save: (entries) => tx("readwrite", (s) => s.put(entries, name)),
  };
}
