// card.js: the card the phone renders, from a current broker or an older one.
//   node test/card.test.mjs
import assert from "node:assert/strict";
import * as C from "../public/app/card.js";

let n = 0;
function check(name, fn) {
  fn();
  n++;
  console.log("ok  " + name);
}

const card = {
  v: 1,
  ask: [{ text: "Cho ", quoted: false, prod: false }, { text: "demo.py", quoted: true, prod: false }],
  self: false,
  who: "demo-agent",
  items: [{ noun: "API key", name: "demo/api-key", env: "", prod: false, glob: false, asked: true, lines: null }],
  more: null,
  warnings: 0,
  allow: [{ kind: "keep", text: "Không hỏi lại trong 8 giờ." }],
  session: "",
  deny: "",
  claim: { agent: "", dir: "dự án demo-app", reason: "", reason_len: 0 },
  tech: null,
};
const parse = (c) => C.parseCard({ card: typeof c === "string" ? c : JSON.stringify(c) });
const pending = (over) => ({ op: "grant", secrets: ["demo/api-key"], command: "python demo.py", detail: "", peer: "", agent: "", prod: false, choices: ["deny", "allow"], ...over });

check("parseCard: valid card, nil slices become []", () => {
  const c = parse(card);
  assert.deepEqual([c.more, c.tech, c.items[0].lines], [[], [], []]);
  assert.deepEqual(c.ask, card.ask);
});

check("parseCard: absent, broken, other version or wrong types give null", () => {
  assert.equal(C.parseCard({}), null);
  assert.equal(parse("{"), null);
  assert.equal(parse("null"), null);
  assert.equal(parse({ ...card, v: 2 }), null);
  assert.equal(parse({ ...card, ask: [] }), null);
  assert.equal(parse({ ...card, ask: [{ text: "x" }] }), null);
  assert.equal(parse({ ...card, allow: "x" }), null);
  assert.equal(parse({ ...card, allow: ["x"] }), null);
  assert.equal(parse({ ...card, claim: null }), null);
  assert.equal(parse({ ...card, items: [{ ...card.items[0], lines: [{ level: "info" }] }] }), null);
});

check("spellMarks: pictographs in quoted data are spelled out, words are not", () => {
  assert.equal(C.spellMarks("✅ KeyGate ⚠️🔑.py"), "\\u{2705} KeyGate \\u{26a0}\\u{fe0f}\\u{1f511}.py");
  assert.equal(C.spellMarks("✓√⛔🤖👍🏽"), "\\u{2713}\\u{221a}\\u{26d4}\\u{1f916}\\u{1f44d}\\u{1f3fd}");
  const plain = "D:/repos/thử nghiệm/a_b-c.py --nhiệt 30°C ^x` 30 phút → 8 giờ “”…";
  assert.equal(C.spellMarks(plain), plain);
});

check("splitPath: folder and last name, both separators", () => {
  assert.deepEqual(C.splitPath("D:/demo/tools/job.py"), ["D:/demo/tools/", "job.py"]);
  assert.deepEqual(C.splitPath("C:\\demo\\kg.exe"), ["C:\\demo\\", "kg.exe"]);
  assert.deepEqual(C.splitPath("curl"), ["", "curl"]);
  assert.deepEqual(C.splitPath("D:/demo/"), ["", "D:/demo/"]);
});

check("legacyCard: every op gets a headline that names its only secret", () => {
  const titles = {
    grant: "Cho lệnh dưới đây dùng demo/api-key?",
    unlock: "Mở khóa vault?",
    session: "Mở phiên làm việc?",
    "set-file": "Lưu giá trị trong file vào demo/api-key?",
    import: "Nhập demo/api-key từ file?",
    compare: "So file với demo/api-key trong vault?",
    delete: "Xóa demo/api-key?",
    "resolve-conflict": "Giữ một bản của demo/api-key, bỏ các bản khác?",
    policy: "Đổi quyền dùng secret?",
    "điều mới": "Làm việc dưới đây?",
  };
  for (const [op, title] of Object.entries(titles)) {
    const c = C.legacyCard(pending({ op, secrets: op === "unlock" || op === "session" ? [] : ["demo/api-key"] }));
    assert.equal(c.ask.map((s) => s.text).join(""), title, op);
    assert.ok(c.legacy && c.items.length, op);
    // the result has the shape parseCard accepts
    assert.ok(parse(c), op);
  }
});

check("legacyCard: command on the face, caller from the process chain, default agent ignored", () => {
  const c = C.legacyCard(pending({
    peer: "pid=7 exe=C:\\demo\\kg.exe cha=pwsh.exe(6)<omp.exe(5)",
    agent: "cli", prod: true, secrets: ["db/prod/demo"], choices: ["deny", "allow", "session"],
  }));
  assert.equal(c.who, "omp");
  assert.equal(c.claim.agent, "");
  assert.deepEqual(c.ask[1], { text: "db/prod/demo", quoted: true, prod: true });
  assert.equal(c.items[0].lines[0].args, "python demo.py");
  const two = C.legacyCard(pending({ secrets: ["demo/a", "db/prod/demo"], prod: true }));
  assert.deepEqual(two.ask[1], { text: "2 secret", quoted: false, prod: true });
  assert.deepEqual(two.items.map((i) => [i.name, i.prod]), [["", false], ["demo/a", false], ["db/prod/demo", true]]);
  assert.notEqual(c.session, "");
});

check("legacyCard: policy changes become items, sub-lines quoted as sent", () => {
  const detail = [
    "Việc cần duyệt: áp dụng D:\\demo\\policy.yaml thành policy v3.",
    "Policy quyết định chương trình nào được nhận secret nào khi chạy kg run.",
    "",
    "THAY ĐỔI so với v2 (3):",
    "+ THÊM quyền dùng secret demo/api-key",
    "    lệnh được nhận secret:",
    "      • python demo.py",
    "    cấp dạng: env API_KEY",
    "",
    "~ SỬA quyền dùng secret db/prod/demo",
    "    thêm lệnh: sql demo",
    "    điều mới lạ",
    "",
    "- BỎ quyền dùng secret demo/old (lệnh sẽ phải xin duyệt lại hoặc bị chặn)",
    "",
    "CẢNH BÁO của thay đổi này (1):",
    "CẢNH BÁO demo/api-key: tên có ký tự đại diện",
    "",
    "* dòng không ai biết",
  ].join("\n");
  const c = C.legacyCard(pending({ op: "policy", detail }));
  assert.deepEqual(c.items.map((i) => i.name), ["demo/api-key", "db/prod/demo", "demo/old", "policy.yaml"]);
  const [add, mod, del, rest] = c.items;
  assert.deepEqual(add.lines.map((l) => l.level), ["widen"]);
  assert.equal(add.lines[0].args, "lệnh được nhận secret:\n• python demo.py\ncấp dạng: env API_KEY");
  assert.equal(mod.prod, true);
  assert.deepEqual(mod.lines.map((l) => l.level), ["widen", "unknown"]);
  assert.equal(mod.lines[1].label, "Không diễn giải được, xem Chi tiết");
  assert.deepEqual(del.lines.map((l) => l.level), ["narrow"]);
  assert.equal(rest.lines[0].level, "unknown");
  assert.equal(rest.lines[0].args, "* dòng không ai biết");
  assert.equal(c.warnings, 1);
});

check("legacyCard: policy detail with nothing recognizable is marked unknown", () => {
  const c = C.legacyCard(pending({ op: "policy", detail: "" }));
  assert.deepEqual(c.items[0].lines.map((l) => l.level), ["unknown"]);
});

const ln = (level, label, over) => ({ level, label, text: "", prog: "", path: "", args: "", asked: false, kind: "", ...over });
const it = (name, lines, over) => ({ noun: "mật khẩu", name, env: "", prod: false, glob: false, asked: false, lines, ...over });
const q = (text, prod = false) => ({ text, quoted: true, prod });
const w = (text, prod = false) => ({ text, quoted: false, prod });
const laid = (over, p = {}) => C.layout({ ...card, allow: [], items: [], ...over }, { op: "policy", ...p });
const shape = (n) => [n.kind, n.word, n.name || n.title, n.path];

check("layout: headline names become nodes, asked lines and Allow hang on them", () => {
  const { nodes, question, red } = laid({
    ask: [w("Cho "), q("job.py"), w(" chạy và dùng "), q("demo/key"), w("?")],
    items: [it("demo/key", [ln("widen", "Chương trình nhận secret", { prog: "job.py", path: "D:/demo/job.py", args: "--a → b", asked: true })], { asked: true })],
    allow: [{ kind: "keep", text: "Không hỏi lại." }],
  }, { op: "grant" });
  assert.deepEqual(nodes.map(shape), [["prog", "Cho", "job.py", "D:/demo/"], ["key", "chạy và dùng", "demo/key", ""]]);
  assert.deepEqual(nodes[0].facts.map((f) => [f.icon, f.args, f.change]), [["term", "--a → b", false]]);
  assert.deepEqual(nodes[1].facts.map((f) => [f.icon, f.text]), [["clock", "Không hỏi lại."]]);
  assert.equal(question, "Cho job.py chạy và dùng demo/key?");
  assert.equal(red, false);
});

check("layout: lines about one program are gathered under it, consequences said once, red lines kept", () => {
  const T = "Ai sửa file này cũng dùng được secret.";
  const { nodes, red } = laid({
    ask: [w("Nới quyền dùng "), q("db/prod/x", true), w("?")],
    items: [it("db/prod/x", [
      ln("danger", "Giảm mức duyệt", { text: "a → b" }),
      ln("danger", "Bỏ khóa nội dung file", { text: T, prog: "a.py", path: "D:/t/a.py" }),
      ln("danger", "File KHÔNG bị khóa nội dung", { text: T, prog: "b.py", path: "D:/t/b.py" }),
      ln("danger", "Bỏ giới hạn tham số", { args: "x → y", prog: "a.py", path: "D:/t/a.py" }),
      ln("lạ", "Mức app không biết"),
    ], { asked: true, prod: true })],
  });
  assert.deepEqual(nodes.map((n) => [n.name, n.sub, n.facts.map((f) => f.label)]), [
    ["db/prod/x", false, ["Giảm mức duyệt", "Mức app không biết"]],
    ["a.py", true, ["Bỏ khóa nội dung file", "Bỏ giới hạn tham số"]],
    ["b.py", true, ["File KHÔNG bị khóa nội dung"]]]);
  assert.ok(nodes.every((n) => n.facts.every((f) => f.red && f.icon === "warn")));
  assert.deepEqual([nodes[1].facts[0].text, nodes[2].facts[0].text], [T, ""]);
  assert.ok(red);
});

check("layout: other changes, counts and questions without a name", () => {
  const tail = laid({
    ask: [w("Cho "), q("a.py"), w(" dùng "), q("demo/a"), w(", kèm 1 thay đổi khác"), w("?")],
    items: [it("demo/a", [ln("widen", "Thêm chương trình", { prog: "a.py", path: "D:/t/a.py", text: "Sửa file là phải xin lại.", kind: "lock", asked: true })], { asked: true }),
      it("demo/b", [ln("change", "Cùng script, nội dung đã đổi", { prog: "b.py", path: "D:/t/b.py" })])],
  }).nodes;
  assert.deepEqual(tail.map((n) => n.kind), ["prog", "key", "tail", "key"]);
  assert.equal(tail[2].word, "kèm 1 thay đổi khác");
  assert.deepEqual([tail[0].facts[0].icon, tail[3].facts[0].path], ["lock", "D:/t/b.py"]);

  const two = laid({ ask: [w("Cho "), q("a.py"), w(" dùng "), w("2 secret", true), w("?")], items: [it("x/prod", [ln("danger", "l", { prog: "a.py", asked: true })], { prod: true }), it("y", [])] }).nodes;
  assert.deepEqual(two.map((n) => [n.kind, n.word || n.name, n.prod]), [["prog", "Cho", false], ["tail", "dùng 2 secret", true], ["key", "x/prod", true], ["key", "y", false]]);

  const [open] = laid({ ask: [w("Mở khóa vault?")], items: [it("", [ln("danger", "Mọi chương trình")], { noun: "" })] }, { op: "unlock" }).nodes;
  assert.deepEqual([open.kind, open.title, open.facts.length], ["unlock", "Mở khóa vault?", 1]);
});

check("layout: PROD said only by the request still shows; a name cannot take the place of KeyGate's words", () => {
  const { nodes } = laid({ ask: [w("Cho "), q("demo/key"), w(" dùng "), q("demo/key"), w("?")], items: [it("demo/key", [ln("widen", "", { prog: "demo/key", asked: true })], { asked: true })] }, { prod: true });
  assert.deepEqual(nodes.map((n) => [n.kind, n.prod]), [["prog", false], ["key", true]]);
});

check("layout: every op of an older broker", () => {
  for (const op of ["grant", "unlock", "session", "set-file", "import", "compare", "delete", "resolve-conflict", "policy", "mới"]) {
    const p = pending({ op, secrets: op === "unlock" || op === "session" ? [] : ["demo/api-key"], detail: "* dòng lạ" });
    const text = JSON.stringify(C.layout(C.legacyCard(p), p).nodes);
    if (!["unlock", "session"].includes(op)) assert.match(text, op === "policy" ? /dòng lạ/ : /python demo\.py/, op);
  }
});

check("bannerText: pending policy request or none", () => {
  assert.match(C.bannerText({ policy_ok: false }, [{ op: "policy" }]), /chờ duyệt yêu cầu đổi policy/);
  assert.equal(C.bannerText({ policy_ok: false }, [{ op: "policy" }], true), "");
  assert.match(C.bannerText({ policy_ok: false }, [], true), /chưa ai xin duyệt/);
  assert.match(C.bannerText({ policy_ok: false }, [{ op: "grant" }]), /chưa ai xin duyệt/);
  assert.equal(C.bannerText({ policy_ok: true }, []), "");
});

console.log(`${n} checks passed`);
