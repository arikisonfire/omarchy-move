pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Where it comes from, what goes in, what needs attention, and the button that
// writes the transfer file.
Flickable {
  id: root

  property var panel: null
  property var svc: null
  property var inventory: null
  property var stats: ({})
  property var totals: ({ count: 0, size: 0, secrets: [], machine: 0, notPortable: 0, reinstall: 0, onlyHere: [] })
  property var tabs: []
  property color foreground: Commons.Color.foreground
  property color accent: Commons.Color.accent
  property color urgent: Commons.Color.urgent
  property string fontFamily: Style.font.family

  // export form
  property string outDir: ""
  property bool encrypt: false
  property string password: ""
  property string repeat: ""
  readonly property bool editing: outField.activeFocus || passField.activeFocus || repeatField.activeFocus

  readonly property color dim: Qt.rgba(foreground.r, foreground.g, foreground.b, 0.6)
  readonly property var src: inventory ? inventory.source : ({})
  readonly property string passwordProblem: encrypt ? Model.passwordProblem(password, repeat) : ""
  readonly property bool passwordOk: passwordProblem === ""
  readonly property var notes: inventory && inventory.notes ? inventory.notes : []
  property bool allNotes: false
  readonly property var result: svc.result || ({ path: "", size: 0, sha256: "", report: "" })
  readonly property var complaints: svc.log.filter(function(l) { return l.kind === "error" || l.kind === "warn" })
  readonly property bool canCreate: !!inventory && !svc.exporting && !svc.scanning && totals.count > 0
                                    && totals.secrets.length === 0 && passwordOk

  signal jump(string tab)
  signal create()

  // A password stays here no longer than it is needed.
  function forgetPassword() {
    password = ""
    repeat = ""
  }

  contentWidth: width
  contentHeight: column.implicitHeight + Style.space(12)
  clip: true
  boundsBehavior: Flickable.StopAtBounds

  component Heading: Text {
    textFormat: Text.PlainText
    color: root.dim
    font.family: root.fontFamily
    font.pixelSize: Style.font.caption
    font.bold: true
    font.letterSpacing: 1.3
  }

  component Line: Text {
    width: column.width
    textFormat: Text.PlainText
    color: root.foreground
    font.family: root.fontFamily
    font.pixelSize: Style.font.body
    wrapMode: Text.Wrap
  }

  component LinkButton: Text {
    id: link
    signal activated()
    textFormat: Text.PlainText
    color: linkMouse.containsMouse ? root.accent : root.foreground
    font.family: root.fontFamily
    font.pixelSize: Style.font.caption
    font.bold: true
    font.letterSpacing: 1.2
    MouseArea {
      id: linkMouse
      anchors.fill: parent
      anchors.margins: -Style.space(4)
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onClicked: link.activated()
    }
  }

  Column {
    id: column
    width: root.width
    spacing: Style.space(10)

    // ---- source
    Heading { text: "FROM THIS MACHINE" }
    Line {
      text: root.inventory
        ? (root.src.model || "Unknown model") + " · " + (root.src.arch || "") + " · Omarchy " + (root.src.omarchy_version || "?")
        : (root.svc.scanning ? "Looking at this machine…" : root.svc.scanError || "Not scanned yet")
    }
    Line {
      visible: !!(root.inventory && (root.src.theme || root.src.font))
      color: root.dim
      font.pixelSize: Style.font.caption
      text: [root.src.theme ? "Theme " + root.src.theme : "", root.src.font ? "Font " + root.src.font : ""]
            .filter(function(x) { return x !== "" }).join(" · ")
    }

    // ---- what goes in
    Heading { text: "WHAT GOES IN"; topPadding: Style.space(6) }
    Grid {
      width: column.width
      columns: 2
      columnSpacing: Style.space(24)
      rowSpacing: Style.space(6)
      Repeater {
        model: root.tabs.filter(function(t) { return t.id !== "overview" && t.id !== "excluded" })
        Item {
          id: cell
          required property var modelData
          readonly property var st: root.stats[modelData.id] || { total: 0, selected: 0, secrets: 0 }
          width: (column.width - Style.space(24)) / 2
          implicitHeight: cellText.implicitHeight + Style.space(6)
          Text {
            id: cellText
            anchors.left: parent.left
            anchors.verticalCenter: parent.verticalCenter
            textFormat: Text.PlainText
            text: cell.modelData.label
            color: cellMouse.containsMouse ? root.accent : root.foreground
            font.family: root.fontFamily
            font.pixelSize: Style.font.body
          }
          Text {
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            textFormat: Text.PlainText
            text: cell.st.selected + " / " + cell.st.total
            color: cell.st.secrets ? root.urgent : root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.body
          }
          MouseArea {
            id: cellMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: root.jump(cell.modelData.id)
          }
        }
      }
    }
    Line {
      visible: !!root.inventory
      color: root.dim
      font.pixelSize: Style.font.caption
      text: root.totals.count + (root.totals.count === 1 ? " thing" : " things") + " ticked · about "
            + Model.human(root.totals.size) + " before compression"
            + (root.inventory && root.inventory.identical ? " · " + root.inventory.identical + " files left out because they match Omarchy's defaults" : "")
    }

    // ---- attention
    Heading {
      visible: root.totals.secrets.length > 0 || root.totals.machine > 0 || root.totals.notPortable > 0
               || root.totals.reinstall > 0 || root.totals.onlyHere.length > 0 || root.notes.length > 0
      text: "WORTH KNOWING"
      topPadding: Style.space(6)
    }
    Repeater {
      model: root.totals.secrets
      Line {
        required property var modelData
        color: root.urgent
        text: "Secret? " + modelData.kind + " in " + modelData.file + (modelData.line ? ":" + modelData.line : "")
              + ". Untick “" + modelData.label + "” to create the file."
        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.jump(parent.modelData.tab) }
      }
    }
    Line {
      visible: root.totals.onlyHere.length > 0
      color: root.accent
      text: Model.onlyHereText(root.totals.onlyHere)
      MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.jump(root.totals.onlyHere[0].tab) }
    }
    Line {
      visible: root.totals.machine > 0
      text: "Some settings fit only this model (display layout, bar size). A machine of another model keeps its own and gets the rest."
    }
    Line {
      visible: root.totals.reinstall > 0
      text: root.totals.reinstall + (root.totals.reinstall === 1 ? " app" : " apps")
            + " you installed yourself (AppImages, downloads) cannot travel as files. The new machine offers them in the build for its processor, or lists them as a to-do. See Apps."
    }
    Line {
      visible: root.totals.notPortable > 0
      text: root.totals.notPortable + (root.totals.notPortable === 1 ? " thing" : " things")
            + " cannot travel at all (for example apps installed from the browser). The new machine lists them as a to-do."
    }
    Repeater {
      model: root.allNotes ? root.notes : root.notes.slice(0, 5)
      Line {
        required property var modelData
        color: root.dim
        font.pixelSize: Style.font.caption
        text: String(modelData)
      }
    }
    LinkButton {
      visible: root.notes.length > 5 && !root.allNotes
      text: "SHOW " + (root.notes.length - 5) + " MORE"
      onActivated: root.allNotes = true
    }

    // ---- create
    Heading { text: "CREATE THE FILE"; topPadding: Style.space(6) }
    Text {
      textFormat: Text.PlainText
      text: "Folder"
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
    }
    TextField {
      id: outField
      width: column.width
      text: root.outDir
      // what is typed is kept as typed; the engine expands ~ itself
      onTextEdited: root.outDir = text
      foreground: root.foreground
      accent: root.accent
      font.family: root.fontFamily
      font.pixelSize: Style.font.body
      enabled: !root.svc.exporting
    }
    Row {
      spacing: Style.space(10)
      ToggleSwitch {
        id: encryptSwitch
        anchors.verticalCenter: parent.verticalCenter
        checked: root.encrypt
        foreground: root.foreground
        accent: root.accent
        onToggled: if (!root.svc.exporting) root.encrypt = !root.encrypt
      }
      Text {
        anchors.verticalCenter: parent.verticalCenter
        textFormat: Text.PlainText
        text: "Protect with a password"
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.body
        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: if (!root.svc.exporting) root.encrypt = !root.encrypt }
      }
    }
    Line {
      color: root.dim
      font.pixelSize: Style.font.caption
      text: root.encrypt
        ? "Nobody gets into the file without the password, not even you. Keep it somewhere you can reach without this machine."
        : "Without a password, anyone who gets the file can read everything in it. Use one for cloud storage."
    }
    Row {
      visible: root.encrypt
      spacing: Style.space(10)
      TextField {
        id: passField
        width: (column.width - Style.space(10)) / 2
        password: true
        placeholderText: "Password (8 or more characters)"
        text: root.password
        onTextEdited: root.password = text
        foreground: root.foreground
        accent: root.accent
        font.family: root.fontFamily
        font.pixelSize: Style.font.body
      }
      TextField {
        id: repeatField
        width: (column.width - Style.space(10)) / 2
        password: true
        placeholderText: "Repeat it"
        text: root.repeat
        onTextEdited: root.repeat = text
        foreground: root.foreground
        accent: root.accent
        font.family: root.fontFamily
        font.pixelSize: Style.font.body
      }
    }
    Line {
      visible: root.encrypt && root.password !== "" && !root.passwordOk
      color: root.urgent
      font.pixelSize: Style.font.caption
      text: root.passwordProblem
    }

    Row {
      spacing: Style.space(14)
      PrimaryButton {
        text: root.svc.exporting ? "Packing…" : "Create transfer file"
        iconText: String.fromCodePoint(0xF053D)
        enabled: root.canCreate
        accent: root.accent
        foreground: root.foreground
        fontFamily: root.fontFamily
        onClicked: root.create()
      }
      Text {
        anchors.verticalCenter: parent.verticalCenter
        visible: !root.canCreate && !root.svc.exporting && !!root.inventory
        textFormat: Text.PlainText
        text: root.totals.secrets.length ? "Untick the items with a secret first"
              : root.totals.count === 0 ? "Nothing is ticked"
              : !root.passwordOk ? "Enter the password twice" : root.svc.scanning ? "Looking at this machine…" : ""
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }
    }

    // ---- progress
    Column {
      visible: root.svc.exporting
      width: column.width
      spacing: Style.space(4)
      Text {
        textFormat: Text.PlainText
        text: (root.svc.phase || "Working") + (root.svc.progressLabel ? " · " + root.svc.progressLabel : "")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        elide: Text.ElideRight
        width: parent.width
      }
      Rectangle {
        width: parent.width
        height: Math.max(3, Style.space(4))
        radius: height / 2
        color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.15)
        Rectangle {
          height: parent.height
          radius: parent.radius
          color: root.accent
          width: parent.width * (root.svc.progressTotal > 0 ? Math.min(1, root.svc.progressDone / root.svc.progressTotal) : 0.15)
        }
      }
      LinkButton {
        topPadding: Style.space(4)
        text: root.svc.stopping ? "STOPPING…" : "STOP"
        onActivated: root.svc.stopExport()
      }
    }

    Line {
      visible: root.svc.exportError !== "" || root.svc.saveError !== ""
      color: root.urgent
      text: root.svc.exportError || root.svc.saveError
    }

    // ---- result
    Column {
      visible: !!root.svc.result && !root.svc.exporting
      width: column.width
      spacing: Style.space(6)
      Line {
        text: "Ready: " + root.result.path + " (" + Model.human(root.result.size) + ")"
        font.bold: true
        wrapMode: Text.WrapAnywhere
      }
      Line {
        color: root.dim
        font.pixelSize: Style.font.caption
        text: "sha256 " + root.result.sha256
        wrapMode: Text.WrapAnywhere
      }
      Flow {
        width: column.width
        spacing: Style.space(18)
        LinkButton { text: "SHOW IN FILES"; onActivated: root.svc.openFolder(root.result.path) }
        LinkButton { text: "COPY PATH"; onActivated: root.svc.copyText(root.result.path) }
        LinkButton { text: "COPY SHA256"; onActivated: root.svc.copyText(root.result.sha256) }
        LinkButton { text: "TEST ON THIS MACHINE"; onActivated: root.svc.testRun(root.result.path) }
      }
      Line {
        color: root.dim
        font.pixelSize: Style.font.caption
        readonly property string run: "bash " + Model.fileName(root.result.path)
        text: "On the new machine, after logging in once and running “omarchy update”:\n"
              + run + " --dry-run   shows what would change, changes nothing\n"
              + run + "             moves in"
              + (root.result.report ? "" : "\n" + run + " --list      shows what the file holds")
      }
    }

    Line {
      visible: !root.svc.exporting && root.complaints.length > 6
      color: root.dim
      font.pixelSize: Style.font.caption
      text: (root.complaints.length - 6) + " more before these" + (root.svc.result ? ", all of them are in the report" : "")
    }
    Repeater {
      model: root.svc.exporting ? [] : root.complaints.slice(-6)
      Line {
        required property var modelData
        color: modelData.kind === "error" ? root.urgent : root.dim
        font.pixelSize: Style.font.caption
        text: modelData.text
      }
    }
  }
}
