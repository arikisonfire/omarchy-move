import QtQuick
import QtTest
import Quickshell
import Quickshell.Io

// The real Panel.qml with stand-ins (stubs/) for Omarchy's and Quickshell's
// types: no engine runs, every start of it lands in ProcLog.
//
// Run: QT_QPA_PLATFORM=offscreen qmltestrunner -import tests/qml/stubs -input tests/qml/tst_panel.qml
Item {
  id: root
  width: 800
  height: 800
  property var panel: null

  function item(i, more) {
    return Object.assign({ id: "i" + i, tab: "apps", section: i < 40 ? "One" : "Two", label: "Item " + i, detail: "", kind: "files",
                           "default": true, selectable: true, checked: true, size: 10, files: 1, tags: [], warnings: [], secrets: [] }, more || {})
  }
  function inventory(items, on, off) {
    return JSON.stringify({ source: { model: "Demo", arch: "x86_64", omarchy_version: "1" }, items: items, notes: [], identical: 0,
                            tabs: [{ id: "overview", label: "Overview" }, { id: "apps", label: "Apps" }, { id: "excluded", label: "Excluded" }],
                            selection: { on: on || [], off: off || [] } })
  }
  function shows(text) {       // the overview has a visible line that starts like this
    function below(from) {
      for (var i = 0; i < from.children.length; i++) {
        var c = from.children[i]
        if (c.visible && (c.text !== undefined && String(c.text).indexOf(text) === 0 || below(c))) return true
      }
      return false
    }
    return below(panel)
  }
  function many() { var out = []; for (var i = 0; i < 80; i++) out.push(item(i)); return out }

  // the first item below `from` that has all these properties or functions
  function find(from, names) {
    for (var i = 0; i < from.children.length; i++) {
      var c = from.children[i]
      if (names.every(function(n) { return c[n] !== undefined })) return c
      var deeper = find(c, names)
      if (deeper) return deeper
    }
    return null
  }

  TestCase {
    id: test
    name: "Panel"
    when: windowShown
    property var svc: null
    property var list: null
    property var overview: null

    function init() {
      ProcLog.started = []
      ProcLog.missing = ""
      Quickshell.detached = []
      var c = Qt.createComponent(Qt.resolvedUrl("../../Panel.qml"))
      compare(c.errorString(), "")
      root.panel = c.createObject(root, { width: 800, height: 800 })
      svc = root.panel.svc
      list = root.find(root.panel, ["moveCursor", "shown"])
      overview = root.find(root.panel, ["forgetPassword"])
      verify(list && overview)
    }
    function cleanup() { root.panel.destroy(); root.panel = null; wait(0) }

    function running(word) {
      var p = ProcLog.all(word)
      verify(p.length > 0, "nothing started with " + word)
      return p[p.length - 1].proc
    }
    function count(word) { return ProcLog.all(word).length }
    function finishScan(items, on, off) {
      var p = running("inventory")
      p.stdout.text = root.inventory(items, on, off)
      p.finish(0)
      wait(0)
    }
    function open(items, on, off) {
      root.panel.open()
      finishScan(items, on, off)
    }
    function off() { return JSON.stringify(Object.keys(root.panel.selection.off)) }

    function test_ticking_keeps_the_place() {
      open(root.many())
      root.panel.setTab("apps")
      wait(50)
      compare(list.contentY, list.originY)
      list.positionViewAtIndex(60, ListView.Center)
      var y = list.contentY
      verify(y > 500)
      mouseClick(list, 200, 200)
      compare(Object.keys(root.panel.selection.off).length, 1)
      wait(50)
      compare(list.contentY, y)
      // the same after the list was read again and something is gone
      list.positionViewAtIndex(30, ListView.Center)
      y = list.contentY
      root.panel.readAgain()
      running("save-selection").finish(0)
      wait(0)
      var fewer = root.many()
      fewer.pop()
      finishScan(fewer)
      wait(50)
      fuzzyCompare(list.contentY, y, 40)
      // another tab or another filter starts at the top
      root.panel.filter = "item"
      wait(50)
      compare(list.contentY, list.originY)
    }

    function test_ticks_during_a_scan_stay() {
      open([root.item(1), root.item(2)], [], ["i2"])
      compare(off(), '["i2"]')
      root.panel.readAgain()
      root.panel.toggleItem(root.item(1))
      finishScan([root.item(1), root.item(2)], [], ["i2"])
      compare(off(), '["i2","i1"]')
      tryVerify(function() { return count("save-selection") === 1 })
      compare(JSON.parse(running("save-selection").input), { on: [], off: ["i1", "i2"] })
    }

    function test_reading_waits_for_saving() {
      open([root.item(1, { checked: false, "default": false })])
      root.panel.setTab("apps")
      root.panel.setSection("One", true)      // never looked through so far: the list is read again
      tryVerify(function() { return count("save-selection") === 1 })
      root.panel.readAgain()
      root.panel.readAgain()
      compare(count("inventory"), 1)
      running("save-selection").finish(0)
      tryVerify(function() { return count("inventory") === 2 })
      wait(30)
      compare(count("inventory"), 2)
    }

    function test_the_newest_ticks_are_saved_last() {
      open(root.many())
      svc.saveSelection({ on: [], off: ["a"] })
      svc.saveSelection({ on: [], off: ["b"] })
      svc.saveSelection({ on: [], off: ["c"] })
      compare(count("save-selection"), 1)
      compare(JSON.parse(running("save-selection").input).off, ["a"])
      running("save-selection").finish(0)
      tryVerify(function() { return count("save-selection") === 2 })
      compare(JSON.parse(running("save-selection").input).off, ["c"])
      running("save-selection").complain("No space left")
      running("save-selection").finish(1)
      wait(0)
      verify(svc.saveError.indexOf("No space left") > 0)
      verify(!svc.saving)
    }

    function test_ticks_from_another_monitor() {
      open([root.item(1), root.item(2)])
      root.panel.close()
      var file = root.find(root.panel, ["printErrors"]) || root.panel.data.filter(function(o) { return o.printErrors !== undefined })[0]
      compare(file.path, "/home/demo/.config/omarchy-move/selection.json")
      file.content = '{"on": [], "off": ["i2"]}'
      root.panel.open()
      compare(off(), '["i2"]')
      root.panel.toggleItem(root.item(1))     // newer than the file: it stays
      file.reload()
      compare(off(), '["i2","i1"]')
      file.content = "{ damaged"
      file.reload()
      compare(off(), '["i2","i1"]')
    }

    function test_the_password_goes_through_stdin_only() {
      open([root.item(1), root.item(2)], [], ["i2"])
      overview.encrypt = true
      overview.password = "correct horse"
      verify(!overview.canCreate)
      overview.repeat = "correct horse"
      verify(overview.canCreate)
      overview.outDir = "-odd folder"
      root.panel.createFile()
      compare(overview.password + overview.repeat, "")
      var p = running("export")
      var argv = ProcLog.all("export")[0].command
      compare(argv.slice(0, 3), ["/usr/bin/python3", "-I", "-B"])
      verify(argv.join(" ").indexOf("horse") < 0)
      verify(argv.indexOf("--out=-odd folder") > 0)
      verify(argv.indexOf("--encrypt") > 0)
      compare(p.input.split("\n").length, 2)
      compare(JSON.parse(p.input), { selection: { on: [], off: ["i2"] }, known: ["i1", "i2"], password: "correct horse" })
      compare(p.request, "")
      p.finish(1)
      // what was typed and not used is gone when the panel closes
      overview.password = "left here"
      root.panel.close()
      compare(overview.password, "")
    }

    function test_a_file_or_none() {
      open([root.item(1)])
      root.panel.createFile()
      var p = running("export")
      p.say("phase\tPacking")
      p.say("progress\t1\t4\tThings")
      compare(root.panel.statusLine, "PACKING · 25%")
      svc.stopExport()
      verify(p.stopped)
      verify(svc.exporting)
      p.finish(143)
      verify(!svc.exporting && !svc.result)
      compare(svc.exportError, "Stopped. No file was written.")

      root.panel.createFile()
      p = running("export")
      p.say("warn\tLeft out a thing")
      p.say("result\t/home/demo/omarchy-move/x y.run\t2048\tabc\t")
      svc.stopExport()                        // too late: the file is there
      p.finish(143)
      compare(svc.exportError, "")
      compare(svc.result.path, "/home/demo/omarchy-move/x y.run")
      compare(Quickshell.detached[0].slice(0, 4), ["notify-send", "-a", "Move", "Transfer file ready"])
      svc.testRun(svc.result.path)
      compare(Quickshell.detached[1][1], "bash '/home/demo/omarchy-move/x y.run' --dry-run")

      root.panel.createFile()
      p = running("export")
      p.say("error\tNotes: a password in a.txt")
      p.finish(2)
      verify(!svc.result)
      while (svc.saving) { running("save-selection").finish(0); wait(0) }
      verify(svc.scanning)                    // so that the list shows the secret, too
    }

    function test_nothing_hangs_without_python() {
      ProcLog.missing = "/usr/bin/python3"
      root.panel.open()
      tryVerify(function() { return !svc.scanning })
      compare(svc.scanError, "Could not start /usr/bin/python3")
      ProcLog.missing = ""
      root.panel.readAgain()
      finishScan([root.item(1)])
      compare(svc.scanError, "")
      ProcLog.missing = "/usr/bin/python3"
      root.panel.createFile()
      tryVerify(function() { return !svc.exporting && !svc.saving })
      compare(svc.exportError, "Could not start /usr/bin/python3")
    }

    function test_the_engine_says_why() {
      root.panel.open()
      var p = running("inventory")
      p.complain("progress\t3\t18\tpackages")
      compare(root.panel.statusLine, "LOOKING AT PACKAGES…")
      p.complain("error\tThe home folder /x is not there")
      p.finish(1)
      compare(svc.scanError, "The home folder /x is not there")
    }

    function test_keys() {
      open(root.many())
      var keys = root.find(root.panel, ["editing", "focus"])
      keys.forceActiveFocus()
      keyClick("2")
      compare(root.panel.tab, "apps")
      wait(50)
      keyClick("j")
      compare(list.currentIndex, 1)           // the first item, below its header
      keyClick("k")
      compare(list.currentIndex, 1)
      keyClick(Qt.Key_Space)
      compare(off(), '["i0"]')
      compare(list.currentIndex, 1)
      for (var i = 0; i < 45; i++) keyClick(Qt.Key_Down)
      compare(list.shown[list.currentIndex].item.id, "i45")
      list.toTop()
      keyClick("9")                           // no such tab here
      compare(root.panel.tab, "apps")
      keyClick("/")
      keyClick("7")
      keyClick("9")
      compare(root.panel.filter, "79")
      wait(50)
      compare(list.shown.length, 2)
      keyClick(Qt.Key_Escape)
      keyClick("j")
      keyClick(Qt.Key_Return)
      compare(off(), '["i0","i79"]')
    }

    function test_a_resting_pointer_leaves_the_cursor_alone() {
      open(root.many())
      root.panel.setTab("apps")
      wait(50)
      mouseMove(list, 200, 300)
      mouseMove(list, 201, 305)
      var pointed = list.currentIndex
      verify(pointed > 3)
      for (var i = 0; i < 30; i++) list.moveCursor(1)
      wait(50)
      compare(list.shown[list.currentIndex].item.id, "i" + (parseInt(list.shown[pointed].item.id.slice(1)) + 30))
    }

    function test_what_stays_behind_is_named() {
      open([root.item(1, { tab: "projects", label: "big", "default": false, tags: ["local-commits"] }), root.item(2, { tags: ["upstream"] })])
      verify(root.shows("A folder with work that may exist only here is not ticked: big."))
      root.panel.toggleItem(root.panel.items[0])
      verify(!root.shows("A folder with work"))
      root.panel.toggleItem(root.panel.items[1])
      verify(!root.shows("A folder with work"))
    }

    function test_no_note_is_kept_quiet() {
      root.panel.open()
      var p = running("inventory")
      var data = JSON.parse(root.inventory([root.item(1)]))
      data.notes = ["n1", "n2", "n3", "n4", "n5", "n6", "n7"]
      p.stdout.text = JSON.stringify(data)
      p.finish(0)
      wait(0)
      verify(root.shows("n5") && !root.shows("n6"))
      verify(root.shows("SHOW 2 MORE"))
      overview.allNotes = true
      verify(root.shows("n7") && !root.shows("SHOW 2 MORE"))
    }

    function test_an_empty_list_says_so() {
      open([])
      root.panel.setTab("apps")
      wait(50)
      var text = root.find(list, ["elide", "wrapMode"])
      for (var i = 0; i < list.children.length; i++) if (list.children[i].text === "Nothing here") text = list.children[i]
      compare(text.text, "Nothing here")
      verify(text.visible)
      fuzzyCompare(text.mapToItem(list, 0, text.height / 2).y, list.height / 2, 2)
    }
  }
}
