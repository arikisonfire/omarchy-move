import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Move: everything that makes this Omarchy machine yours, with a tick box
// each, packed into one file that sets up a fresh install the same way.
Panel {
  id: root
  moduleName: "io.github.arikisonfire.move"
  ipcTarget: "io.github.arikisonfire.move"
  manageIpc: false

  readonly property string appName: "Move"

  // ------------------------------------------------------------------ look
  readonly property color fg: bar ? bar.foreground : Commons.Color.foreground
  readonly property string ff: bar ? bar.fontFamily : Style.font.family
  readonly property color accent: Commons.Color.accent
  readonly property color urgent: bar ? bar.urgent : Commons.Color.urgent
  readonly property color dim: Qt.rgba(fg.r, fg.g, fg.b, 0.62)
  readonly property string home: Quickshell.env("HOME") || ""
  readonly property string pluginDir: decodeURIComponent(String(Qt.resolvedUrl(".")).replace(/^file:\/\//, ""))
  readonly property string truck: String.fromCodePoint(0xF053D)

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  // ------------------------------------------------------------------ data
  MoveService {
    id: moveService
    pluginDir: root.pluginDir
    home: root.home
    onScanningChanged: if (scanning) root.touched = saveTimer.running
    onScanned: root.adopt(inventory.selection)
  }
  readonly property var svc: moveService

  // What is ticked. `touched`: ticked or unticked here since the saved
  // selection was last read, so what comes from the file is older.
  property var selection: Model.emptySelection()
  property bool touched: false
  readonly property var items: svc.inventory ? svc.inventory.items : []
  readonly property var tabList: svc.inventory ? svc.inventory.tabs : [
    { id: "overview", label: "Overview" }, { id: "omarchy", label: "Omarchy" }, { id: "hyprland", label: "Hyprland" },
    { id: "plugins", label: "Plugins" }, { id: "projects", label: "Projects" }, { id: "apps", label: "Apps" },
    { id: "settings", label: "Settings" }, { id: "system", label: "System" }, { id: "excluded", label: "Excluded" }]
  readonly property var stats: Model.tabStats(items, tabList, selection)
  readonly property var totals: Model.totals(items, selection)

  property string tab: "overview"
  property string filter: ""
  property string outDir: home + "/omarchy-move"
  readonly property var rows: tab === "overview" ? [] : Model.rows(items, tab, filter)
  onTabChanged: Qt.callLater(list.toTop)
  onFilterChanged: Qt.callLater(list.toTop)

  function setTab(t) {
    for (var i = 0; i < tabList.length; i++) if (tabList[i].id === t) { tab = t; return }
  }

  function toggleItem(item) {
    setItems([item], !Model.isSelected(item, selection))
  }

  function setSection(section, value) {
    setItems(Model.sectionItems(items, tab, section, filter), value)
  }

  // Saved shortly after the last click, and read again where that matters.
  function setItems(changed, value) {
    selection = Model.withAll(selection, changed, value)
    touched = true
    saveTimer.rescan = saveTimer.rescan || Model.needsLook(changed, selection)
    saveTimer.restart()
  }

  Timer {
    id: saveTimer
    property bool rescan: false
    interval: 600
    onTriggered: root.saveNow()
  }

  function saveNow() {
    saveTimer.stop()
    svc.saveSelection(Model.toLists(selection))
    if (saveTimer.rescan) { saveTimer.rescan = false; svc.scan() }
  }

  function readAgain() {
    if (saveTimer.running) saveNow()
    svc.scan()
  }

  function adopt(lists) {
    if (!touched && !svc.saving) selection = Model.fromLists(lists)
  }

  // Every monitor has a bar, and every bar its own copy of this panel: what was
  // ticked in another one is read when this one opens.
  FileView {
    id: savedSelection
    path: root.home + "/.config/omarchy-move/selection.json"
    printErrors: false
    onLoaded: {
      try { root.adopt(JSON.parse(savedSelection.text())) } catch (e) { }      // the engine ignores a damaged file, too
    }
  }

  function createFile() {
    saveNow()
    svc.startExport(String(overview.outDir || "").trim(), overview.encrypt,
                    Model.exportRequest(selection, items, overview.encrypt ? overview.password : ""))
    overview.forgetPassword()
    keys.forceActiveFocus()      // or the next keys would end up in an empty password field
  }

  onOpenedChanged: {
    if (!opened) { overview.forgetPassword(); return }
    list.pointerAt = null
    if (!saveTimer.running && !svc.saving) touched = false
    savedSelection.reload()
    // A list older than ten minutes may be out of date: read it again.
    if (!svc.inventory || Date.now() - svc.scannedAt > 600000) readAgain()
  }

  readonly property string statusLine: {
    if (svc.exporting) {
      var pct = svc.progressTotal > 0 ? " · " + Math.round(100 * svc.progressDone / svc.progressTotal) + "%" : ""
      return (svc.phase || "Packing").toUpperCase() + pct
    }
    if (svc.scanning) return "LOOKING AT " + (svc.scanStep ? svc.scanStep.toUpperCase() : "THIS MACHINE") + "…"
    if (svc.scanError) return "COULD NOT READ THIS MACHINE"
    if (!svc.inventory) return "MOVE THIS SETUP TO ANOTHER MACHINE"
    var t = totals.count + " TICKED · " + Model.human(totals.size).toUpperCase()
    if (totals.secrets.length) t += " · " + totals.secrets.length + " SECRET" + (totals.secrets.length > 1 ? "S" : "")
    return t
  }

  readonly property string tooltip: svc.exporting ? appName + " · " + statusLine.toLowerCase()
    : svc.result ? appName + " · ready: " + Model.fileName(svc.result.path)
    : appName + " · move this setup to another machine"

  // ------------------------------------------------------------------ bar
  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    labelVisible: false
    hasVisualContent: true
    fixedWidth: vertical ? -1 : mark.implicitWidth + Style.space(12)
    fixedHeight: vertical ? mark.implicitHeight + Style.space(12) : -1
    tooltipText: root.tooltip
    onPressed: function(b) {
      if (b === Qt.MiddleButton) { root.readAgain(); return }
      root.toggle()
    }

    Text {
      id: mark
      anchors.centerIn: parent
      textFormat: Text.PlainText
      text: root.truck
      color: root.svc.exporting ? root.accent : button.foreground
      font.family: button.fontFamily
      font.pixelSize: Style.bar.iconCanvas

      SequentialAnimation on opacity {
        running: root.svc.exporting
        loops: Animation.Infinite
        alwaysRunToEnd: true
        NumberAnimation { to: 0.45; duration: 700; easing.type: Easing.InOutSine }
        NumberAnimation { to: 1; duration: 700; easing.type: Easing.InOutSine }
      }
    }
  }

  // ------------------------------------------------------------------ popup
  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: keys
    contentWidth: panel.fittedContentWidth(Style.space(760))
    contentHeight: panel.fittedContentHeight(Style.space(780), Style.space(800))

    Item {
      id: keys
      anchors.fill: parent
      focus: true

      readonly property bool editing: search.activeFocus || overview.editing

      Keys.onPressed: function(event) {
        if (event.key === Qt.Key_Escape) {
          if (keys.editing) keys.forceActiveFocus()
          else root.close()
          event.accepted = true
          return
        }
        if (keys.editing) return
        var n = "123456789".indexOf(event.text)
        if (n >= 0 && event.text !== "" && n < root.tabList.length) { root.setTab(root.tabList[n].id); event.accepted = true; return }
        if (event.text === "r") { root.readAgain(); event.accepted = true; return }
        if (root.tab === "overview") return
        if (event.text === "/") { search.forceActiveFocus(); event.accepted = true }
        else if (event.key === Qt.Key_Down || event.text === "j") { list.moveCursor(1); event.accepted = true }
        else if (event.key === Qt.Key_Up || event.text === "k") { list.moveCursor(-1); event.accepted = true }
        else if (event.key === Qt.Key_Space || event.key === Qt.Key_Return || event.key === Qt.Key_Enter) { list.activate(); event.accepted = true }
      }

      // clicking empty panel space hands the keys back from a text field
      MouseArea {
        anchors.fill: parent
        onPressed: function(mouse) { keys.forceActiveFocus(); mouse.accepted = false }
      }

      // ---- hero
      Item {
        id: hero
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        implicitHeight: Math.max(heroMark.implicitHeight, heroText.implicitHeight)
        height: implicitHeight

        Text {
          id: heroMark
          anchors.left: parent.left
          anchors.verticalCenter: parent.verticalCenter
          textFormat: Text.PlainText
          text: root.truck
          color: root.svc.exporting ? root.accent : root.fg
          font.family: root.ff
          font.pixelSize: Math.round(Style.font.display * 1.25)
        }

        Column {
          id: heroText
          anchors.left: heroMark.right
          anchors.leftMargin: Style.space(14)
          anchors.right: rescanLink.left
          anchors.rightMargin: Style.space(12)
          anchors.verticalCenter: parent.verticalCenter
          spacing: Style.space(2)

          Text {
            textFormat: Text.PlainText
            text: root.appName
            color: root.fg
            font.family: root.ff
            font.pixelSize: Style.font.title
            font.bold: true
          }
          Text {
            width: parent.width
            elide: Text.ElideRight
            textFormat: Text.PlainText
            text: root.statusLine
            color: root.totals.secrets.length || root.svc.scanError ? root.urgent : root.svc.exporting ? root.accent : root.dim
            font.family: root.ff
            font.pixelSize: Style.font.caption
            font.bold: true
            font.letterSpacing: 1.2
          }
        }

        Text {
          id: rescanLink
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          textFormat: Text.PlainText
          text: root.svc.scanning ? "READING…" : "READ AGAIN"
          color: rescanMouse.containsMouse ? root.accent : root.dim
          font.family: root.ff
          font.pixelSize: Style.font.caption
          font.bold: true
          font.letterSpacing: 1.2
          MouseArea {
            id: rescanMouse
            anchors.fill: parent
            anchors.margins: -Style.space(4)
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: root.readAgain()
          }
        }
      }

      // ---- tabs
      Tabs {
        id: tabs
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: hero.bottom
        anchors.topMargin: Style.space(16)
        value: root.tab
        foreground: root.fg
        accent: root.accent
        urgent: root.urgent
        fontFamily: root.ff
        tabs: root.tabList.map(function(t) {
          var st = root.stats[t.id] || { total: 0, selected: 0, secrets: 0 }
          return { value: t.id, label: t.label, badge: st.secrets ? "!" : "", alert: st.secrets > 0 }
        })
        onChanged: function(v) { root.setTab(v) }
      }

      // ---- search (list tabs)
      TextField {
        id: search
        visible: root.tab !== "overview"
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: tabs.bottom
        anchors.topMargin: Style.space(12)
        height: visible ? implicitHeight : 0
        placeholderText: "Filter  ( / )"
        text: root.filter
        onTextEdited: root.filter = text
        foreground: root.fg
        accent: root.accent
        font.family: root.ff
        font.pixelSize: Style.font.body
      }

      // ---- content
      OverviewTab {
        id: overview
        visible: root.tab === "overview"
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: tabs.bottom
        anchors.topMargin: Style.space(16)
        anchors.bottom: parent.bottom
        panel: root
        svc: root.svc
        inventory: root.svc.inventory
        stats: root.stats
        totals: root.totals
        tabs: root.tabList
        outDir: root.outDir
        foreground: root.fg
        accent: root.accent
        urgent: root.urgent
        fontFamily: root.ff
        onJump: function(t) { root.setTab(t) }
        onCreate: root.createFile()
      }

      ItemList {
        id: list
        visible: root.tab !== "overview"
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: search.bottom
        anchors.topMargin: Style.space(10)
        anchors.bottom: parent.bottom
        rows: root.rows
        selection: root.selection
        foreground: root.fg
        accent: root.accent
        urgent: root.urgent
        fontFamily: root.ff
        emptyText: root.svc.scanning ? "Looking at this machine…" : root.filter ? "Nothing matches the filter" : "Nothing here"
        onToggleItem: function(item) { root.toggleItem(item) }
        onSetSection: function(section, value) { root.setSection(section, value) }
      }
    }
  }

  // ------------------------------------------------------------------ IPC
  // The listed items as JSON, for checks from a terminal. `tab` may be "all".
  function itemsJson(tab, filter) {
    var out = []
    for (var i = 0; i < items.length; i++) {
      var it = items[i]
      if (tab && tab !== "all" && it.tab !== tab) continue
      if (!Model.matchesFilter(it, filter)) continue
      out.push({ id: it.id, tab: it.tab, section: it.section, label: it.label, detail: it.detail, tags: it.tags,
                 selectable: it.selectable, selected: Model.isSelected(it, selection), size: it.size, files: it.files,
                 warnings: it.warnings || [] })
    }
    return JSON.stringify(out)
  }

  IpcHandler {
    target: root.ipcTarget
    function items(tab: string): string { return root.itemsJson(tab, "") }
    function find(text: string): string { return root.itemsJson("all", text) }
    function open(): void { root.open() }
    function close(): void { root.close() }
    function show(tab: string): void { if (tab) root.setTab(tab); root.open() }
    function search(text: string): void { root.filter = text }
    function hide(): void { root.close() }
    function toggle(): void { root.toggle() }
    function rescan(): string { root.readAgain(); return "ok" }
    function status(): string {
      return JSON.stringify({ scanned: !!root.svc.inventory, scanning: root.svc.scanning, step: root.svc.scanStep, error: root.svc.scanError,
                              exporting: root.svc.exporting, ticked: root.totals.count, secrets: root.totals.secrets.length,
                              result: root.svc.result ? root.svc.result.path : "" })
    }
  }
}
