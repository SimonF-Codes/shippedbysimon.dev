// Feature board tickets: one Markdown file each, YAML front matter then a description.
// Format: site-data/formats/ticket.md. No dependencies, so the site's board page can use it too.

export const COLUMNS = [
  { id: "triage", name: "Triage", category: "todo" },
  { id: "backlog", name: "Backlog", category: "todo" },
  { id: "design", name: "Design", category: "doing" },
  { id: "implementation", name: "Implementation", category: "doing", wip: 2 },
  { id: "review", name: "Review", category: "doing", wip: 2 },
  { id: "testing", name: "Testing", category: "doing", wip: 2 },
  { id: "deployment", name: "Deployment", category: "doing", approval: true },
  { id: "done", name: "Done", category: "done" },
  { id: "canceled", name: "Canceled", category: "done" },
];
const COL = new Map(COLUMNS.map((c) => [c.id, c]));
export const TYPES = ["feature", "bug", "chore"];
export const PRIORITIES = ["highest", "high", "medium", "low", "lowest"];
export const SIZES = ["S", "M", "L"];
export const SEVERITIES = ["critical", "major", "minor", "trivial"];
const LISTS = new Set(["labels", "acceptance", "steps", "history"]);
const ORDER = ["id", "type", "title", "column", "priority", "size", "labels", "part", "epic", "due", "acceptance", "branch", "pr", "deploy", "severity", "steps", "expected", "actual", "environment", "screenshot", "cancel_reason", "history"];

// ---------- a small YAML subset: scalars, quoted strings, [inline, lists], block lists ----------
function unquote(v) {
  v = v.trim();
  if (!v || v === "~" || v === "null") return "";
  if (v.startsWith('"') && v.endsWith('"') && v.length >= 2) {
    try {
      return JSON.parse(v);
    } catch {
      return v.slice(1, -1);
    }
  }
  if (v.startsWith("'") && v.endsWith("'") && v.length >= 2) return v.slice(1, -1).replace(/''/g, "'");
  return v.replace(/\s+#.*$/, "");
}
function inlineList(v) {
  const inner = v.trim().slice(1, -1).trim();
  if (!inner) return [];
  const out = [];
  let cur = "";
  let q = null;
  for (const ch of inner) {
    if (q) {
      cur += ch;
      if (ch === q) q = null;
    } else if (ch === '"' || ch === "'") {
      q = ch;
      cur += ch;
    } else if (ch === ",") {
      out.push(unquote(cur));
      cur = "";
    } else cur += ch;
  }
  out.push(unquote(cur));
  return out.filter((x) => x !== "");
}

export function parseFrontMatter(md) {
  const text = String(md ?? "").replace(/\r\n/g, "\n");
  const m = text.match(/^---\n([\s\S]*?)\n---\n?([\s\S]*)$/);
  if (!m) return { data: {}, body: text.trim() };
  const data = {};
  let listKey = null; // the last key that had no value: a block list may follow
  for (const raw of m[1].split("\n")) {
    if (!raw.trim() || raw.trim().startsWith("#")) continue;
    const item = raw.match(/^\s+-\s?(.*)$/);
    if (item && listKey) {
      if (!Array.isArray(data[listKey])) data[listKey] = [];
      data[listKey].push(unquote(item[1]));
      continue;
    }
    const kv = raw.match(/^([A-Za-z_][\w-]*):\s*(.*)$/);
    if (!kv) continue;
    const [, k, v] = kv;
    if (v.trim().startsWith("[")) {
      data[k] = inlineList(v);
      listKey = null;
    } else {
      data[k] = unquote(v);
      listKey = data[k] === "" ? k : null;
      if (listKey && LISTS.has(k)) data[k] = [];
    }
  }
  return { data, body: m[2].trim() };
}

function scalar(v) {
  const s = String(v ?? "");
  if (!s) return "";
  if (/^[\w./@:+-][\w ./@:+()-]*$/.test(s) && !/^(true|false|null|yes|no|~)$/i.test(s) && !/:\s/.test(s) && !s.endsWith(" ")) return s;
  return JSON.stringify(s);
}

export function serializeTicket(t) {
  const n = normalizeTicket(t);
  const keys = [...ORDER, ...Object.keys(n).filter((k) => !ORDER.includes(k) && k !== "body")];
  const lines = ["---"];
  for (const k of keys) {
    const v = n[k];
    if (v === undefined || v === "") continue;
    if (Array.isArray(v)) {
      if (!v.length) {
        if (k === "labels") lines.push("labels: []");
      } else if (k === "labels") lines.push(`labels: [${v.map(scalar).join(", ")}]`);
      else lines.push(`${k}:`, ...v.map((x) => `  - ${scalar(x)}`));
    } else lines.push(`${k}: ${scalar(v)}`);
  }
  lines.push("---", "", (n.body || "").trim(), "");
  return lines.join("\n");
}

export function parseTicket(md) {
  const { data, body } = parseFrontMatter(md);
  return normalizeTicket({ ...data, body });
}

export function normalizeTicket(t = {}) {
  const pick = (v, list, dflt) => (list.includes(v) ? v : dflt);
  const arr = (v) => (Array.isArray(v) ? v.map(String).filter(Boolean) : v ? [String(v)] : []);
  const out = {
    ...t,
    id: String(t.id || "").trim(),
    type: pick(t.type, TYPES, "feature"),
    title: String(t.title || "").trim() || "Untitled",
    column: COL.has(t.column) ? t.column : "triage",
    priority: pick(t.priority, PRIORITIES, "medium"),
    size: pick(String(t.size || "").toUpperCase(), SIZES, ""),
    labels: arr(t.labels),
    acceptance: arr(t.acceptance),
    history: arr(t.history),
    body: String(t.body || ""),
  };
  if (out.type === "bug") {
    out.severity = pick(t.severity, SEVERITIES, "major");
    out.steps = arr(t.steps);
  } else {
    delete out.severity;
    if (!arr(t.steps).length) delete out.steps;
  }
  for (const k of Object.keys(out)) if (out[k] === undefined || out[k] === null) delete out[k];
  return out;
}

// ---------- ids ----------
export function checkPrefix(p) {
  return /^[A-Z][A-Z0-9]{0,7}$/.test(String(p || ""));
}
export function nextId(prefix, existing = []) {
  if (!checkPrefix(prefix)) throw new Error("A ticket prefix is 1 to 8 capital letters or digits, starting with a letter.");
  const re = new RegExp(`^${prefix}-(\\d+)$`);
  const max = existing.reduce((m, id) => Math.max(m, Number(String(id).match(re)?.[1] || 0)), 0);
  return `${prefix}-${max + 1}`;
}
export const ticketPath = (project, id) => {
  if (!/^[a-z0-9][a-z0-9-]{0,40}$/.test(project) || !/^[A-Z][A-Z0-9]{0,7}-\d{1,6}$/.test(id)) throw new Error("Bad project or ticket id.");
  return `projects/${project}/tickets/${id}.md`;
};

// ---------- moves ----------
// Returns { ok, ticket } or { ok: false, reason }. `tickets` is the whole board, for WIP limits.
// Nothing enters Deployment without `approved` (Simon's yes); Canceled needs a reason.
export function moveTicket(ticket, to, { tickets = [], approved = false, reason = "", today = new Date().toISOString().slice(0, 10), wip = {} } = {}) {
  const col = COL.get(to);
  if (!col) return { ok: false, reason: "No such column." };
  if (ticket.column === to) return { ok: true, ticket };
  if (col.approval && !approved) return { ok: false, reason: "Deployment needs Simon's yes." };
  if (to === "canceled" && !String(reason).trim()) return { ok: false, reason: "Say why it's canceled." };
  const limit = wip[to] ?? col.wip;
  if (limit) {
    const n = tickets.filter((t) => t.column === to && t.id !== ticket.id).length;
    if (n >= limit) return { ok: false, reason: `${col.name} already has ${n} (limit ${limit}).` };
  }
  const next = { ...ticket, column: to, history: [...(ticket.history || []), `${today} ${to}${col.approval ? " (approved)" : ""}`] };
  if (to === "canceled") next.cancel_reason = String(reason).trim();
  return { ok: true, ticket: next };
}

// A bug report from the Report a bug button, ready to save into Triage.
export function bugTicket({ id, title, note = "", severity = "major", page = "", place = "", commit = "", device = "", screenshot = "", today = new Date().toISOString().slice(0, 10) }) {
  return normalizeTicket({
    id,
    type: "bug",
    title,
    column: "triage",
    severity,
    environment: [device, commit && `commit ${commit}`].filter(Boolean).join(", "),
    screenshot,
    steps: place ? [`Open ${page}`, `Go to ${place}`] : page ? [`Open ${page}`] : [],
    history: [`${today} triage`],
    body: note,
  });
}
