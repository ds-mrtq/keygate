// Approval card model (internal/approve/card.go). Pure functions, no DOM, so node can test them.

/** Same rule as policy.IsProd: a name segment "prod"/"prd". */
export const isProdName = (n) => n.toLowerCase().split(/[^a-z0-9]+/).some((s) => s === "prod" || s === "prd");

// ---------- quoted data ----------

// Pictographs: emoji and their parts, check marks, warning signs, private-use glyphs. Same set as
// approve.isMark. KeyGate itself draws none on a card.
const MARK = /(?![°©®™℃])[\p{So}\p{Co}\u2600-\u27bf\u{1f000}-\u{1faff}\u20e3\ufe0e\ufe0f\u203c\u2049\u221a]/gu;

/** Quoted data with its pictographs spelled out (\u{2705}), so a file or secret name cannot imitate an icon. */
export const spellMarks = (s) => s.replace(MARK, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);

/** A path split into its folder and its last name; the folder is null when there is none. */
export function splitPath(path) {
  const i = Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\")) + 1;
  return i && i < path.length ? [path.slice(0, i), path.slice(i)] : ["", path];
}

// ---------- card from the broker ----------

const isStr = (x) => typeof x === "string";
const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const hasStrings = (o, ...keys) => isObj(o) && keys.every((k) => isStr(o[k]));

const hasBools = (o, ...keys) => keys.every((k) => typeof o[k] === "boolean");

/** Go marshals a nil slice as null; anything else that is not an array of valid elements fails. */
function list(x, ok) {
  if (x === null) return [];
  if (!Array.isArray(x) || !x.every(ok)) throw new Error("bad card");
  return x;
}

/** The card carried by a pending request, or null when it is absent, malformed or of another version. */
export function parseCard(p) {
  try {
    const c = JSON.parse(p.card);
    if (!hasStrings(c, "who", "session", "deny") || c.v !== 1 || typeof c.self !== "boolean" || !Number.isInteger(c.warnings)) return null;
    if (!hasStrings(c.claim, "agent", "dir", "reason") || !Number.isInteger(c.claim.reason_len)) return null;
    c.ask = list(c.ask, (s) => hasStrings(s, "text") && hasBools(s, "quoted", "prod"));
    if (!c.ask.length) return null;
    c.items = list(c.items, (i) => hasStrings(i, "noun", "name", "env") && hasBools(i, "prod", "glob", "asked"));
    for (const i of c.items) i.lines = list(i.lines, (l) => hasStrings(l, "level", "label", "text", "prog", "path", "args", "kind") && hasBools(l, "asked"));
    c.more = list(c.more, isStr);
    c.allow = list(c.allow, (a) => hasStrings(a, "kind", "text"));
    c.tech = list(c.tech, (t) => hasStrings(t, "label", "value"));
    return c;
  } catch {
    return null;
  }
}

// ---------- card for a broker without cards ----------

// op: [headline before the secrets, headline after them, level of its lines, what Cho phép leads to, what Từ chối leads to]
const LEGACY = {
  grant: ["Cho lệnh dưới đây dùng ", "?", "widen", "Lần sau có thể không hỏi lại.", ""],
  unlock: ["Mở khóa vault?", null, "widen", "", ""],
  session: ["Mở phiên làm việc?", null, "danger", "", ""],
  "set-file": ["Lưu giá trị trong file vào ", "?", "change", "", ""],
  import: ["Nhập ", " từ file?", "change", "", ""],
  compare: ["So file với ", " trong vault?", "change", "", ""],
  delete: ["Xóa ", "?", "danger", "", ""],
  "resolve-conflict": ["Giữ một bản của ", ", bỏ các bản khác?", "change", "", "Từ chối thì secret này vẫn bị chặn."],
  policy: ["Đổi quyền dùng secret?", null, "change", "", "Từ chối thì mọi lệnh cần secret vẫn dừng tới khi trả policy.yaml về bản cũ hoặc xin lại."],
};
const LEGACY_OTHER = ["Làm việc dưới đây?", null, "change", "", ""];
const LEGACY_SESSION = "Mọi chương trình trong policy lấy được secret của mình, kể cả PROD, không hỏi nữa tới khi kết thúc phiên.";
const UNREADABLE = "Không diễn giải được, xem Chi tiết";

const span = (text, quoted = false, prod = false) => ({ text, quoted, prod });
const line = (level, label, text, args = "", asked = false) => ({ level, label, text, prog: "", path: "", args, asked, kind: "" });
const unknownLine = (args) => line("unknown", UNREADABLE, "", args);
const item = (name, prod, lines, asked = false) => ({ noun: "", name, env: prod ? "PROD" : "", prod, glob: false, asked, lines });

// Shells and hosts that say nothing about who is asking.
const SHELLS = new Set(["kg", "kgw", "bash", "sh", "zsh", "dash", "ksh", "pwsh", "powershell", "cmd", "conhost", "node", "python", "python3", "windowsterminal", "wt"]);

/** Program name out of "pid=N exe=PATH cha=a.exe(1)<b.exe(2)"; other forms are quoted as sent. */
function legacyWho(peer) {
  if (!peer) return "chương trình không rõ tên";
  const m = /\bexe=(.+?)(?: cha=(.*))?$/.exec(peer);
  if (!m) return peer;
  const names = [m[1], ...(m[2] ?? "").split("<")]
    .map((s) => s.replace(/\(\d+\)$/, "").split(/[\\/]/).pop().replace(/\.exe$/i, ""))
    .filter(Boolean);
  return names.find((n) => !SHELLS.has(n.toLowerCase())) ?? names.at(-1) ?? peer;
}

// Setting names that policy.Change.Text prints on the indented lines of a change.
const SETTING = /^(thêm lệnh|bỏ lệnh|cấp dạng|duyệt|hết hạn|chạy tối đa|cho đổi dạng \(--as\)|allow_commands|ưu tiên wildcard|quyền áp dụng|thiết lập|java|pki_jar|tns_admin|lệnh được nhận secret( \(từ .*\))?):|^• /;
// Unindented lines of the old review text that are not a change.
const PREAMBLE = /^(Việc cần duyệt:|Policy quyết định |THAY ĐỔI|CẢNH BÁO |Không đổi so với )/;
const CHANGES = [
  [/^\+ THÊM quyền dùng secret (.+)$/, "widen", "Thêm quyền", ""],
  [/^~ SỬA quyền dùng secret (.+)$/, "change", "Sửa quyền", ""],
  [/^- BỎ quyền dùng secret (.+?) \(rơi về grant wildcard .*\)$/, "change", "Bỏ quyền", "Nay theo mục chung."],
  [/^- BỎ quyền dùng secret (.+?) \(lệnh sẽ phải xin duyệt lại hoặc bị chặn\)$/, "narrow", "Bỏ quyền", "Lệnh sẽ phải xin duyệt lại hoặc bị chặn."],
  [/^~ SỬA (công cụ Oracle) \(chương trình được cầm mật khẩu DB\)$/, "change", "Đổi công cụ cầm mật khẩu DB", ""],
];

/** One item per change of the old broker's policy review text; indented lines are quoted as sent. */
function policyItems(detail) {
  const items = [], stray = [], more = [];
  let cur = null, subs = [], warnings = 0, unchanged = false;
  const close = () => {
    if (cur) cur.lines[0].args = subs.join("\n");
    cur = null;
    subs = [];
  };
  for (const raw of detail.split("\n")) {
    const s = raw.trim();
    if (!s) {
      close();
      continue;
    }
    if (raw.startsWith(" ")) {
      if (!cur) {
        stray.push(s);
        continue;
      }
      subs.push(s);
      if (s.startsWith("thêm lệnh:") && cur.lines[0].level === "change") cur.lines[0].level = "widen";
      if (!SETTING.test(s) && cur.lines.length === 1) cur.lines.push(unknownLine(s));
      continue;
    }
    close();
    let hit = null;
    for (const [re, level, label, text] of CHANGES) {
      const m = re.exec(raw);
      if (!m) continue;
      hit = item(m[1], isProdName(m[1]), [line(level, label, text)]);
      break;
    }
    if (hit) {
      cur = hit;
      items.push(cur);
    } else if (!PREAMBLE.test(raw)) {
      stray.push(s);
    } else if (/^CẢNH BÁO (?!của thay đổi này)/.test(raw)) {
      warnings++;
    } else if (raw.startsWith("THAY ĐỔI: không có (")) {
      unchanged = true;
    } else if (raw.startsWith("THAY ĐỔI: không có bản đã duyệt")) {
      more.push("Không có bản đã duyệt để so sánh: đây là duyệt lại toàn bộ policy.");
    }
  }
  close();
  if (unchanged) items.push(item("policy.yaml", false, [line("change", "Chỉ đổi ghi chú hoặc định dạng", "")]));
  if (stray.length || !items.length) items.push(item("policy.yaml", false, [unknownLine(stray.join("\n"))]));
  return { items, more, warnings };
}

/** The same card shape built from what a broker without cards sends. It states nothing that broker did not. */
export function legacyCard(p) {
  const [before, after, level, allow, deny] = LEGACY[p.op] ?? LEGACY_OTHER;
  const names = p.secrets ?? [];
  const ask = [span(before)];
  if (after !== null) {
    if (names.length === 1) ask.push(span(names[0], true, p.prod === true || isProdName(names[0])));
    else ask.push(span(names.length ? `${names.length} secret` : "secret", false, p.prod === true));
    ask.push(span(after));
  }
  let items, more = [], warnings = 0;
  if (p.op === "policy") {
    ({ items, more, warnings } = policyItems(p.detail ?? ""));
  } else {
    // The command is the only description an old broker gives, so it stays on the face.
    // Opening the vault or a session runs none.
    const lines = p.op === "unlock" ? [] : p.op === "session" ? [line("danger", LEGACY_SESSION, "")] : [line(level, "Lệnh", "", p.command ?? "", true)];
    items = [item("", false, lines, true)];
    if (names.length !== 1 || after === null) items.push(...names.map((n) => item(n, isProdName(n), [])));
  }
  return {
    v: 1,
    ask,
    who: !p.peer && p.op === "unlock" ? "KeyGate trên laptop" : legacyWho(p.peer),
    self: false,
    items,
    more,
    warnings,
    allow: allow ? [{ kind: "leads", text: allow }] : [],
    session: p.choices?.includes("session") ? LEGACY_SESSION : "",
    deny,
    claim: { agent: p.agent && p.agent !== "cli" ? p.agent : "", dir: "", reason: "", reason_len: 0 },
    tech: p.peer ? [{ label: "Tiến trình", value: p.peer }] : [],
    legacy: true,
  };
}

// ---------- from a card to what the screen shows ----------

const LEVELS = new Set(["danger", "unknown", "widen", "change", "narrow", "info"]);
const FACT_ICONS = { lock: "lock", now: "bolt", keep: "clock", leads: "leads" };
const isRed = (l) => !l.asked && (l.level === "danger" || l.level === "unknown" || !LEVELS.has(l.level));

/**
 * The headline taken apart: each name in it becomes a node carrying KeyGate's words before it, and every
 * line of the card becomes a fact under the node it is about. Nothing on the card is dropped: a line that
 * fits nowhere hangs on the last node.
 *   node: { kind: "prog"|"key"|"other"|"unlock"|"tail", word, title, name, prod, sub, path, facts }
 *   fact: { icon, red, label, strong, text, args, path, change }; change: text/args read "old → new"
 */
export function layout(card, p) {
  const ask = card.ask.map((s) => ({ ...s }));
  // The broker says in one place that a request touches PROD; the face must show it whatever the card holds.
  if (p.prod && !ask.some((s) => s.prod) && !card.items.some((i) => i.prod && !i.asked)) (ask.findLast((s) => s.quoted || s.text.includes("secret")) ?? ask.at(-1)).prod = true;
  const node = (o) => ({ kind: "other", word: "", title: "", name: "", prod: false, sub: false, path: "", facts: [], ...o });
  const lines = card.items.flatMap((i) => i.lines);

  const nodes = [];
  let word = "", prodWord = false; // prodWord: a count such as "3 secret" is PROD
  for (const s of ask) {
    if (!s.quoted) {
      word += s.text;
      prodWord ||= s.prod;
      continue;
    }
    const prog = !nodes.some((n) => n.kind === "prog") && lines.some((l) => l.asked && l.prog === s.text);
    const secret = card.legacy || p.op === "copy" || card.items.some((i) => i.name === s.text && i.noun !== "");
    nodes.push(node({ kind: prog ? "prog" : secret ? "key" : "other", word: word.trim(), name: s.text, prod: s.prod }));
    word = "";
  }
  const titled = nodes.length === 0;
  if (titled) {
    nodes.push(node({ kind: p.op === "unlock" || p.op === "session" ? "unlock" : "key", title: ask.map((s) => s.text).join(""), prod: ask.some((s) => s.prod) }));
  } else {
    word = word.replace(/\?\s*$/, "").replace(/^[,\s]+/, "");
    if (word) nodes.push(node({ kind: "tail", word, prod: prodWord }));
  }
  const named = nodes.filter((n) => n.kind !== "tail");
  const host = named.findLast((n) => n.kind === "key") ?? named.at(-1);
  const inAsk = named.find((n) => n.kind === "prog");

  const said = new Set(); // consequences are stated once, however many lines share them
  const fact = (l, more) => {
    const red = isRed(l);
    const text = l.text && said.has(l.text) ? "" : l.text;
    if (text) said.add(text);
    return { icon: red ? "warn" : FACT_ICONS[l.kind] ?? (l.label ? "dot" : l.args ? "term" : more?.path ? "file" : "dot"), red, label: l.label, strong: red || !["info", "narrow"].includes(l.level),
      text, args: l.args, path: "", change: !l.asked, ...more };
  };
  const put = (to, f) => {
    if (f.label || f.text || f.args || f.path) to.facts.push(f);
  };
  // A path already standing under its program's name is not repeated.
  const setPath = (n, l) => {
    const [dir, base] = splitPath(l.path);
    n.full = l.path;
    n.path = l.prog.endsWith(base) ? dir : l.path;
  };

  for (const it of card.items) {
    let at = named.find((n) => n.kind !== "prog" && it.name && n.name === it.name);
    if (!at && it.name && !it.asked) nodes.push(at = node({ kind: it.noun || card.legacy && it.name !== "policy.yaml" ? "key" : "other", sub: true, word: it.glob ? "mọi secret khớp" : "", name: it.name, prod: it.prod }));
    at ??= host;
    const subs = new Map(); // path or program -> node
    const count = (l) => it.lines.filter((x) => !x.asked && (x.path || x.prog) === (l.path || l.prog)).length;
    for (const l of it.lines) {
      const ref = l.path || l.prog;
      if (l.asked) {
        // The headline says the label; what is left are the program's folder, its arguments, a note.
        const to = inAsk && l.prog === inAsk.name ? inAsk : at;
        if (to === inAsk && l.path && !to.full) setPath(to, l);
        const known = l.path === "" || to.full === l.path;
        const f = { ...l, label: "", asked: true };
        const key = `${l.path}\n${l.args}`;
        if (!said.has(key)) {
          said.add(key);
          put(to, fact({ ...f, text: "", kind: "" }, { path: known ? "" : l.path }));
        }
        if (l.text) put(to, fact({ ...f, args: "" }));
      } else if (inAsk && ref && ref === (inAsk.full || inAsk.name)) {
        put(inAsk, fact(l));
      } else if (!ref) {
        put(at, fact(l));
      } else if (at.sub && count(l) === 1) {
        put(at, fact(l, { path: ref }));
      } else {
        if (!subs.has(ref)) {
          const n = node({ kind: "prog", sub: true, name: l.prog || splitPath(l.path)[1] });
          if (l.path) setPath(n, { ...l, prog: n.name });
          subs.set(ref, n);
        }
        put(subs.get(ref), fact(l));
      }
    }
    nodes.splice(nodes.indexOf(at) + 1, 0, ...subs.values());
  }
  for (const a of card.allow) put(host, { icon: FACT_ICONS[a.kind] ?? "leads", red: false, label: "", strong: false, text: a.text, args: "", path: "", change: false });
  return { nodes, question: ask.map((s) => s.text + (s.prod ? " PROD" : "")).join(""), red: lines.some(isRed) };
}

// ---------- policy banner ----------

/** Warning text while policy.yaml differs from the applied version; "" otherwise. onRequests: the pending
 * card itself is on screen and already says what stays stopped. */
export function bannerText(view, livePending, onRequests = false) {
  if (view?.policy_ok !== false) return "";
  return livePending.some((p) => p.op === "policy")
    ? onRequests ? "" : "Lệnh cần secret đang dừng, chờ duyệt yêu cầu đổi policy."
    : "policy.yaml đã bị sửa mà chưa ai xin duyệt: mọi lệnh cần secret đang bị chặn. Không biết ai sửa thì kiểm tra laptop.";
}
