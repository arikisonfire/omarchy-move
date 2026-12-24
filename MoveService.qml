import QtQuick
import Quickshell
import Quickshell.Io
import "Model.js" as Model

// Runs the engine (engine/move.py): the inventory for the lists, saving the
// selection, and the export with its progress lines.
Item {
  id: svc

  required property string pluginDir
  required property string home

  // By its full path: a python3 that comes first in PATH (mise, pyenv) may be
  // another one. -B: a __pycache__ in this folder would reload all plugins.
  function engine(args) {
    return ["/usr/bin/python3", "-I", "-B", pluginDir + "engine/move.py"].concat(args)
  }

  // Reading waits for saving: the engine reads the saved selection, so a list
  // read in between would show the ticks of a moment ago.
  property bool scanWanted: false
  function next() { if (scanWanted) scan() }

  // ------------------------------------------------------------------ inventory
  property var inventory: null
  property bool scanning: false
  property string scanError: ""
  property string scanStep: ""
  property double scannedAt: 0

  signal scanned()

  function scan() {
    if (scanning || exporting || saving) { scanWanted = true; return }
    scanWanted = false
    scanning = true
    scanError = ""
    scanStep = ""
    scanProc.running = true
  }

  Process {
    id: scanProc
    // progress lines arrive on stderr ("progress<TAB>3<TAB>18<TAB>packages"), the JSON on stdout
    command: svc.engine(["inventory", "--json", "--porcelain"])
    property string lastError: ""
    stdout: StdioCollector { id: scanOut; waitForEnd: true }
    stderr: SplitParser {
      onRead: function(line) {
        var p = Model.parsePorcelain(line)
        if (p && p.type === "progress") svc.scanStep = p.text
        else if (p && p.type === "error") scanProc.lastError = p.text
        else if (!p && String(line).trim() !== "") scanProc.lastError = String(line).trim()
      }
    }
    onStarted: lastError = ""
    // a program that cannot be started ends without onExited
    onRunningChanged: if (!running) {
      if (svc.scanning) { svc.scanning = false; svc.scanError = "Could not start " + command[0] }
      Qt.callLater(svc.next)
    }
    onExited: function(code) {
      svc.scanning = false
      svc.scanStep = ""
      if (code !== 0) {
        svc.scanError = scanProc.lastError || ("The engine stopped with code " + code)
        return
      }
      try {
        svc.inventory = JSON.parse(scanOut.text)
      } catch (e) {
        svc.scanError = "Could not read the list: " + e
        return
      }
      svc.scannedAt = Date.now()
      svc.scanned()
    }
  }

  // ------------------------------------------------------------------ selection
  // Written through the engine (atomic, 0600) with the lists on stdin, one at a
  // time: of several quick changes the newest is the last one written.
  property bool saving: false
  property var unsaved: null
  property string saveError: ""

  function saveSelection(lists) {
    unsaved = lists
    if (!saving) saveNow()
  }

  function saveNow() {
    saving = true
    saveProc.payload = JSON.stringify(unsaved) + "\n"
    unsaved = null
    saveProc.running = true
  }

  function saveDone() {
    if (unsaved !== null) { saveNow(); return }
    saving = false
    next()
  }

  Process {
    id: saveProc
    property string payload: ""
    property string lastError: ""
    command: svc.engine(["save-selection"])
    stdinEnabled: true
    stderr: SplitParser { onRead: function(line) { if (String(line).trim() !== "") saveProc.lastError = String(line).trim() } }
    onStarted: { lastError = ""; write(payload); payload = ""; stdinEnabled = false }
    onRunningChanged: if (!running) Qt.callLater(svc.saveDone)
    onExited: function(code) {
      stdinEnabled = true
      svc.saveError = code === 0 ? "" : "Your ticks could not be saved: " + (saveProc.lastError || "code " + code)
    }
  }

  // ------------------------------------------------------------------ export
  property bool exporting: false
  property bool stopping: false
  property string phase: ""
  property int progressDone: 0
  property int progressTotal: 0
  property string progressLabel: ""
  property var log: []
  property var result: null
  property string exportError: ""

  // `request` is one line of JSON (Model.exportRequest). It goes through stdin:
  // every program of yours can read the arguments of a process.
  function startExport(outDir, encrypted, request) {
    if (exporting) return
    exporting = true
    stopping = false
    phase = "Starting"
    progressDone = 0
    progressTotal = 0
    progressLabel = ""
    log = []
    result = null
    exportError = ""
    var args = ["export", "--porcelain", "--request-stdin"]
    if (outDir) args.push("--out=" + outDir)
    if (encrypted) args.push("--encrypt")
    exportProc.command = engine(args)
    exportProc.request = request + "\n"
    exportProc.running = true
  }

  // The engine clears its work folder on the way out; no file is left behind.
  function stopExport() {
    if (!exporting) return
    stopping = true
    exportProc.running = false
  }

  function addLog(kind, text) {
    var entries = svc.log.slice(-200)
    entries.push({ kind: kind, text: text })
    svc.log = entries
  }

  function handleLine(line) {
    var p = Model.parsePorcelain(line)
    if (!p) return
    if (p.type === "phase") { svc.phase = p.text; svc.progressDone = 0; svc.progressTotal = 0; svc.progressLabel = "" }
    else if (p.type === "progress") { svc.progressDone = p.done; svc.progressTotal = p.total; svc.progressLabel = p.text }
    else if (p.type === "result") svc.result = p
    else svc.addLog(p.type, p.text)
  }

  Process {
    id: exportProc
    property string request: ""
    // a folder typed without a leading / or ~ is one in the home folder
    workingDirectory: svc.home
    stdinEnabled: true
    onStarted: { write(request); request = ""; stdinEnabled = false }
    stdout: SplitParser { onRead: function(line) { svc.handleLine(line) } }
    stderr: SplitParser { onRead: function(line) { if (String(line).trim() !== "") svc.addLog("error", String(line).trim()) } }
    onRunningChanged: if (!running) {
      if (svc.exporting) { svc.exporting = false; svc.exportError = "Could not start " + command[0] }
      request = ""
      Qt.callLater(svc.next)
    }
    onExited: function(code) {
      stdinEnabled = true
      svc.exporting = false
      svc.phase = ""
      if (svc.result) svc.notify()      // the engine names the file only once it is complete
      else if (svc.stopping) svc.exportError = "Stopped. No file was written."
      else svc.exportError = code === 2 ? "Untick what holds a secret, then create the file" : "No file was written"
      if (code === 2) svc.scanWanted = true      // it knows of a secret the list does not show
      svc.stopping = false
    }
  }

  function notify() {
    Quickshell.execDetached(["notify-send", "-a", "Move", "Transfer file ready",
                             Model.fileName(svc.result.path) + " · " + Model.human(svc.result.size)])
  }

  // ------------------------------------------------------------------ helpers
  function openFolder(path) {
    Quickshell.execDetached(["xdg-open", String(path).replace(/\/[^\/]*$/, "") || "/"])
  }

  Component {
    id: copyProcess
    Process {
      property string payload: ""
      command: ["wl-copy"]
      stdinEnabled: true
      onStarted: { write(payload); stdinEnabled = false }
      onExited: destroy()
    }
  }

  function copyText(text) {
    copyProcess.createObject(svc, { payload: String(text) }).running = true
  }

  // Shows on this machine what the file would change, without changing it.
  function testRun(path) {
    Quickshell.execDetached(["omarchy-launch-floating-terminal-with-presentation",
                             "bash " + Model.shellQuote(path) + " --dry-run"])
  }
}
