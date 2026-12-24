.pragma library

// What the panel shows and what is ticked. The engine sends every item with
// its default; the saved selection keeps only what differs from the default
// (`on` = ticked although off by default, `off` = unticked although on), so
// items that appear later get their default automatically.

function emptySelection() {
  return { on: {}, off: {} }
}

function fromLists(lists) {
  var sel = emptySelection()
  var on = (lists && lists.on) || []
  var off = (lists && lists.off) || []
  for (var i = 0; i < on.length; i++) sel.on[on[i]] = true
  for (var j = 0; j < off.length; j++) sel.off[off[j]] = true
  return sel
}

function toLists(sel) {
  return { on: Object.keys(sel.on).sort(), off: Object.keys(sel.off).sort() }
}

function isSelected(item, sel) {
  if (!item || !item.selectable) return false
  if (sel.on[item.id]) return true
  if (sel.off[item.id]) return false
  return !!item["default"]
}

function withSelected(sel, item, value) {
  var next = { on: Object.assign({}, sel.on), off: Object.assign({}, sel.off) }
  delete next.on[item.id]
  delete next.off[item.id]
  if (!!value !== !!item["default"]) {
    if (value) next.on[item.id] = true
    else next.off[item.id] = true
  }
  return next
}

function withAll(sel, items, value) {
  var next = sel
  for (var i = 0; i < items.length; i++)
    if (items[i].selectable) next = withSelected(next, items[i], value)
  return next
}

function matchesFilter(item, filter) {
  var f = String(filter || "").trim().toLowerCase()
  if (f === "") return true
  var hay = [item.label, item.detail, item.section, (item.tags || []).join(" ")].join(" ").toLowerCase()
  var words = f.split(/\s+/)
  for (var i = 0; i < words.length; i++) if (hay.indexOf(words[i]) < 0) return false
  return true
}

function itemsOf(items, tab, filter) {
  var out = []
  for (var i = 0; i < (items || []).length; i++)
    if (items[i].tab === tab && matchesFilter(items[i], filter)) out.push(items[i])
  return out
}

// Flat list for the view: a header row before each section, then its items.
// It does not depend on what is ticked: a list that is rebuilt on every tick
// scrolls back to its top each time.
function rows(items, tab, filter) {
  var list = itemsOf(items, tab, filter)
  var out = []
  var header = null
  for (var i = 0; i < list.length; i++) {
    var item = list[i]
    if (!header || header.section !== item.section) {
      header = { type: "header", section: item.section, items: [] }
      out.push(header)
    }
    if (item.selectable) header.items.push(item)
    out.push({ type: "item", item: item })
  }
  return out
}

function countSelected(items, sel) {
  var n = 0
  for (var i = 0; i < items.length; i++) if (isSelected(items[i], sel)) n++
  return n
}

// Whether the list has to be read again after items were ticked or unticked:
// leaving out a leftover changes what other files contain, and an item that
// was off so far has not been looked through for passwords and keys yet.
function needsLook(items, sel) {
  for (var i = 0; i < items.length; i++) {
    var it = items[i]
    if (it.kind === "cleanup" || (isSelected(it, sel) && it.checked === false && it.files > 0)) return true
  }
  return false
}

function sectionItems(items, tab, section, filter) {
  return itemsOf(items, tab, filter).filter(function(it) { return it.section === section })
}

function tabStats(items, tabs, sel) {
  var stats = {}
  for (var t = 0; t < tabs.length; t++) stats[tabs[t].id] = { total: 0, selected: 0, secrets: 0 }
  for (var i = 0; i < (items || []).length; i++) {
    var it = items[i]
    var s = stats[it.tab]
    if (!s) continue
    if (it.selectable) s.total++
    if (isSelected(it, sel)) {
      s.selected++
      if (it.secrets && it.secrets.length) s.secrets++
    }
  }
  return stats
}

// Tags of a folder with work in it that this machine may have the only copy of.
var ONLY_HERE = ["no-remote", "local-commits", "uncommitted", "stash", "no-git"]

function totals(items, sel) {
  var out = { count: 0, size: 0, secrets: [], machine: 0, notPortable: 0, reinstall: 0, onlyHere: [] }
  for (var i = 0; i < (items || []).length; i++) {
    var it = items[i]
    if (!it.selectable) {
      if ((it.tags || []).indexOf("not-portable") >= 0) out.notPortable++
      continue
    }
    if (!isSelected(it, sel)) {
      if ((it.tags || []).some(function(t) { return ONLY_HERE.indexOf(t) >= 0 })) out.onlyHere.push({ label: it.label, tab: it.tab })
      continue
    }
    out.count++
    if (it.kind === "handapp") out.reinstall++
    if (it.kind !== "package" && it.kind !== "aur") out.size += Number(it.size) || 0
    if ((it.tags || []).indexOf("machine-local") >= 0 || (it.tags || []).indexOf("hardware-adjusted") >= 0) out.machine++
    var hits = it.secrets || []
    for (var h = 0; h < hits.length; h++)
      out.secrets.push({ id: it.id, label: it.label, tab: it.tab, file: hits[h].file, line: hits[h].line, kind: hits[h].kind })
  }
  return out
}

function onlyHereText(list) {
  var names = list.map(function(it) { return it.label })
  var one = names.length === 1
  return (one ? "A folder" : names.length + " folders") + " with work that may exist only here " + (one ? "is" : "are") + " not ticked: "
         + names.slice(0, 4).join(", ") + (names.length > 4 ? " and " + (names.length - 4) + " more" : "")
         + ". Tick " + (one ? "it" : "them") + ", or keep a copy."
}

function human(n) {
  var size = Number(n) || 0
  var units = ["B", "KB", "MB", "GB"]
  var u = 0
  while (size >= 1024 && u < units.length - 1) { size /= 1024; u++ }
  return u === 0 ? Math.round(size) + " B" : size.toFixed(size < 10 ? 1 : 0) + " " + units[u]
}

// Short chips for the tags the engine sets.
var TAG_LABELS = {
  "machine-local": "this model only",
  "partly-machine-local": "partly this model only",
  "hardware-adjusted": "adapted per machine",
  "platform": "hardware-specific",
  "aur": "AUR",
  "local-commits": "local commits",
  "no-remote": "only copy",
  "upstream": "matches remote",
  "uncommitted": "uncommitted",
  "stash": "stash",
  "no-git": "no git",
  "redacted": "passwords removed",
  "cleaned": "cleaned",
  "not-portable": "not portable",
  "reinstall": "offered again",
  "to-do": "to-do",
  "git": "from git",
  "apple-silicon": "Apple Silicon",
  "link": "link",
  "too-large": "too large",
  "needs-folder": "needs a folder"
}

function chips(item) {
  var out = []
  var tags = item.tags || []
  for (var i = 0; i < tags.length; i++) {
    var label = TAG_LABELS[tags[i]]
    if (label) out.push({ text: label, tone: tags[i] === "no-remote" || tags[i] === "local-commits" ? "accent" : "dim" })
  }
  if (item.secrets && item.secrets.length) out.unshift({ text: "secret found", tone: "urgent" })
  return out
}

// One line of JSON for `export --request-stdin`: what is ticked now, and what
// the list showed. Something newer than the list never travels unseen.
function exportRequest(sel, items, password) {
  var request = { selection: toLists(sel), known: (items || []).map(function(it) { return it.id }) }
  if (password) request.password = password
  return JSON.stringify(request)
}

// The rules of the engine for a password; "" when it is fine.
function passwordProblem(password, repeat) {
  if (password.length < 8) return "At least 8 characters"
  if (/[\x00-\x1f\x7f-\x9f]/.test(password)) return "No control characters"
  return password === repeat ? "" : "The two passwords differ"
}

// Parses one porcelain line of `omarchy-move export --porcelain`.
function parsePorcelain(line) {
  var f = String(line || "").split("\t")
  switch (f[0]) {
  case "phase": return { type: "phase", text: f[1] || "" }
  case "progress": return { type: "progress", done: Number(f[1]) || 0, total: Number(f[2]) || 0, text: f[3] || "" }
  case "info": return { type: "info", text: f[1] || "" }
  case "warn": return { type: "warn", text: f[1] || "" }
  case "error": return { type: "error", text: f[1] || "" }
  case "result": return { type: "result", path: f[1] || "", size: Number(f[2]) || 0, sha256: f[3] || "", report: f[4] || "" }
  default: return null
  }
}

// A path as a URL: "#", "?" and "%" are ordinary characters in a file name.
function fileUrl(path) {
  return path ? "file://" + String(path).split("/").map(encodeURIComponent).join("/") : ""
}

function fileName(path) {
  return String(path || "").split("/").pop()
}

// A shell word, for the one command line handed to a terminal.
function shellQuote(s) {
  var t = String(s)
  if (/^[A-Za-z0-9_@%+=:,.\/-]+$/.test(t)) return t
  return "'" + t.replace(/'/g, "'\\''") + "'"
}
