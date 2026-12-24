// Tests for Model.js, run with: node test-model.js
// Model.js is a QML JavaScript library; its `.pragma library` line is dropped
// so plain node can evaluate it.
const fs = require("fs")
const path = require("path")
const assert = require("assert")

const source = fs.readFileSync(path.join(__dirname, "Model.js"), "utf8").replace(/^\.pragma library\s*$/m, "")
const M = new Function(source + "\nreturn { emptySelection, fromLists, toLists, isSelected, withSelected, withAll, rows, countSelected, needsLook, sectionItems, tabStats, totals, onlyHereText, human, chips, exportRequest, passwordProblem, parsePorcelain, fileUrl, fileName, shellQuote, matchesFilter }")()

let failed = 0
function test(name, fn) {
  try { fn(); console.log("ok   " + name) } catch (e) { failed++; console.log("FAIL " + name + "\n     " + e.message) }
}

const items = [
  { id: "a", tab: "apps", section: "Packages", label: "cowsay", detail: "talking cow", default: true, selectable: true, size: 10, kind: "package", tags: [] },
  { id: "b", tab: "apps", section: "Packages", label: "ripgrep", detail: "", default: true, selectable: true, size: 10, kind: "package", tags: ["platform"] },
  { id: "c", tab: "apps", section: "Removed", label: "obsidian", detail: "", default: false, selectable: true, size: 0, kind: "remove-package", tags: [] },
  { id: "d", tab: "apps", section: "Not portable", label: "tool", detail: "", default: false, selectable: false, size: 0, kind: "info", tags: ["not-portable"] },
  { id: "e", tab: "omarchy", section: "Themes", label: "mytheme", detail: "6 backgrounds", default: true, selectable: true, size: 2048, kind: "files", tags: [], secrets: [{ file: "x", line: 3, kind: "GitHub token" }] },
]

test("defaults apply without a saved selection", () => {
  const sel = M.emptySelection()
  assert.strictEqual(M.isSelected(items[0], sel), true)
  assert.strictEqual(M.isSelected(items[2], sel), false)
  assert.strictEqual(M.isSelected(items[3], sel), false)
})

test("a toggle stores only the difference from the default", () => {
  let sel = M.withSelected(M.emptySelection(), items[0], false)
  assert.deepStrictEqual(M.toLists(sel), { on: [], off: ["a"] })
  sel = M.withSelected(sel, items[0], true)
  assert.deepStrictEqual(M.toLists(sel), { on: [], off: [] })
  sel = M.withSelected(sel, items[2], true)
  assert.deepStrictEqual(M.toLists(sel), { on: ["c"], off: [] })
})

test("all/none skips items that cannot be selected", () => {
  const sel = M.withAll(M.emptySelection(), items.filter(i => i.tab === "apps"), true)
  assert.deepStrictEqual(M.toLists(sel), { on: ["c"], off: [] })
  const none = M.withAll(sel, items.filter(i => i.tab === "apps"), false)
  assert.deepStrictEqual(M.toLists(none), { on: [], off: ["a", "b"] })
})

test("rows put a header before each section with counts", () => {
  const rows = M.rows(items, "apps", "")
  assert.deepStrictEqual(rows.map(r => r.type), ["header", "item", "item", "header", "item", "header", "item"])
  assert.deepStrictEqual(rows[0].items.map(i => i.id), ["a", "b"])
  assert.strictEqual(rows[5].items.length, 0)
  assert.strictEqual(M.countSelected(rows[0].items, M.emptySelection()), 2)
  assert.strictEqual(M.countSelected(rows[0].items, M.fromLists({ off: ["a"] })), 1)
})

test("what was never looked through, and leftovers, need another look", () => {
  const off = { id: "s", tab: "settings", kind: "files", default: false, selectable: true, checked: false, files: 3 }
  const seen = { ...off, id: "t", checked: true }
  const web = { ...off, id: "w", files: 0 }
  const leftover = { id: "cleanup:x", kind: "cleanup", default: true, selectable: true, checked: false, files: 0 }
  const none = M.emptySelection()
  assert.strictEqual(M.needsLook([off, seen, web], none), false)
  assert.strictEqual(M.needsLook([off], M.withSelected(none, off, true)), true)
  assert.strictEqual(M.needsLook([seen], M.withSelected(none, seen, true)), false)
  assert.strictEqual(M.needsLook([web], M.withSelected(none, web, true)), false)
  assert.strictEqual(M.needsLook([leftover], M.withSelected(none, leftover, false)), true)
})

test("filter matches label, detail and tags, all words", () => {
  assert.strictEqual(M.rows(items, "apps", "cow").length, 2)
  assert.strictEqual(M.rows(items, "apps", "talking cow").length, 2)
  assert.strictEqual(M.rows(items, "apps", "platform").length, 2)
  assert.strictEqual(M.rows(items, "apps", "zzz").length, 0)
})

test("tab stats and totals count only what is ticked", () => {
  const sel = M.fromLists({ off: ["b"] })
  const stats = M.tabStats(items, [{ id: "apps" }, { id: "omarchy" }], sel)
  assert.deepStrictEqual(stats.apps, { total: 3, selected: 1, secrets: 0 })
  assert.deepStrictEqual(stats.omarchy, { total: 1, selected: 1, secrets: 1 })
  const t = M.totals(items, sel)
  assert.strictEqual(t.count, 2)
  assert.strictEqual(t.size, 2048)
  assert.strictEqual(t.secrets.length, 1)
  assert.strictEqual(t.notPortable, 1)
  assert.strictEqual(t.reinstall, 0)
})

test("apps installed by hand are counted while ticked", () => {
  const hand = { id: "h", tab: "apps", section: "Apps you installed yourself", label: "Slacky", detail: "", default: true, selectable: true, size: 300, kind: "handapp", tags: ["reinstall"] }
  assert.strictEqual(M.totals([hand], M.emptySelection()).reinstall, 1)
  assert.strictEqual(M.totals([hand], M.fromLists({ off: ["h"] })).reinstall, 0)
  assert.deepStrictEqual(M.chips(hand), [{ text: "offered again", tone: "dim" }])
})

test("work that may exist only here is named while it is not ticked", () => {
  const project = (id, on, ...tags) => ({ id, tab: "projects", label: id, default: on, selectable: true, size: 1, kind: "project", tags })
  const all = [project("large", false, "local-commits"), project("fetched", false, "upstream"), project("app", true, "no-remote"),
               project("bare", false, "stash", "upstream"), { ...project("fixed", false, "no-git"), selectable: false }]
  const names = (sel) => M.totals(all, sel).onlyHere.map((it) => it.label)
  assert.deepStrictEqual(names(M.emptySelection()), ["large", "bare"])
  assert.deepStrictEqual(names(M.fromLists({ on: ["large"], off: ["app"] })), ["app", "bare"])
  assert.strictEqual(M.onlyHereText([{ label: "a" }]), "A folder with work that may exist only here is not ticked: a. Tick it, or keep a copy.")
  assert.strictEqual(M.onlyHereText([..."abcdef"].map((label) => ({ label }))),
    "6 folders with work that may exist only here are not ticked: a, b, c, d and 2 more. Tick them, or keep a copy.")
})

test("an unticked secret no longer blocks", () => {
  const sel = M.withSelected(M.emptySelection(), items[4], false)
  assert.strictEqual(M.totals(items, sel).secrets.length, 0)
})

test("chips put a secret first", () => {
  assert.deepStrictEqual(M.chips(items[4])[0], { text: "secret found", tone: "urgent" })
  assert.deepStrictEqual(M.chips(items[1]), [{ text: "hardware-specific", tone: "dim" }])
})

test("porcelain lines", () => {
  assert.deepStrictEqual(M.parsePorcelain("progress\t3\t10\tThemes"), { type: "progress", done: 3, total: 10, text: "Themes" })
  assert.deepStrictEqual(M.parsePorcelain("result\t/h/x.run\t123\tabc\t/h/r.txt"),
    { type: "result", path: "/h/x.run", size: 123, sha256: "abc", report: "/h/r.txt" })
  assert.strictEqual(M.parsePorcelain("noise"), null)
})

test("the request names what is ticked and what was on the list", () => {
  const sel = M.fromLists({ on: ["c"], off: ["a"] })
  assert.deepStrictEqual(JSON.parse(M.exportRequest(sel, items, "")),
    { selection: { on: ["c"], off: ["a"] }, known: ["a", "b", "c", "d", "e"] })
  assert.strictEqual(JSON.parse(M.exportRequest(sel, items, "pass \" word\\")).password, "pass \" word\\")
  assert.strictEqual(M.exportRequest(sel, items, "two\nlines").indexOf("\n"), -1)
})

test("passwords follow the rules of the engine", () => {
  assert.strictEqual(M.passwordProblem("short", "short"), "At least 8 characters")
  assert.strictEqual(M.passwordProblem("tab\there!", "tab\there!"), "No control characters")
  assert.strictEqual(M.passwordProblem("long enough", "long enougH"), "The two passwords differ")
  assert.strictEqual(M.passwordProblem("long enough", "long enough"), "")
})

test("a path with special characters stays one file", () => {
  assert.strictEqual(M.fileUrl("/home/a/50% #1?/x y.png"), "file:///home/a/50%25%20%231%3F/x%20y.png")
  assert.strictEqual(M.fileUrl(""), "")
  assert.strictEqual(M.fileName("/home/a/x.run"), "x.run")
})

test("human sizes and shell quoting", () => {
  assert.strictEqual(M.human(512), "512 B")
  assert.strictEqual(M.human(1536), "1.5 KB")
  assert.strictEqual(M.human(150 * 1024 * 1024), "150 MB")
  assert.strictEqual(M.shellQuote("/home/a/x.run"), "/home/a/x.run")
  assert.strictEqual(M.shellQuote("/home/a/it's here.run"), "'/home/a/it'\\''s here.run'")
})

if (failed) { console.log(failed + " failed"); process.exit(1) }
console.log("all passed")
