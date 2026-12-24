pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons
import qs.Commons as Commons
import "Model.js" as Model

// The items of one tab, grouped under section headers. Each header can tick
// or untick its whole section. Keys: ↑/↓ or j/k move, Space or Enter toggles.
ListView {
  id: root

  property var rows: []
  property var selection: Model.emptySelection()
  property color foreground: Commons.Color.foreground
  property color accent: Commons.Color.accent
  property color urgent: Commons.Color.urgent
  property string fontFamily: Style.font.family
  property string emptyText: "Nothing here"

  signal toggleItem(var item)
  signal setSection(string section, bool value)

  readonly property color dim: Qt.rgba(foreground.r, foreground.g, foreground.b, 0.6)

  clip: true
  spacing: Style.space(2)
  boundsBehavior: Flickable.StopAtBounds
  highlightFollowsCurrentItem: false      // moveCursor() scrolls, pointing does not

  // The model is only the number of rows: an array in its place would be a new
  // list whenever something in it changes, and a new list starts at its top.
  property var shown: []
  model: 0
  currentIndex: -1
  onRowsChanged: {
    var y = contentY, at = currentIndex
    shown = rows
    if (model !== rows.length) {
      model = rows.length
      currentIndex = at < rows.length ? at : -1
      forceLayout()
      contentY = Math.max(originY, Math.min(y, originY + contentHeight - height))
    }
  }

  function toTop() {
    currentIndex = -1
    pointerAt = null
    positionViewAtBeginning()
  }

  function moveCursor(step) {
    for (var i = currentIndex + step; i >= 0 && i < shown.length; i += step) {
      if (shown[i].type !== "item") continue
      currentIndex = i
      break
    }
    if (currentIndex <= 1) positionViewAtBeginning()      // with the header above the first item
    else positionViewAtIndex(currentIndex, ListView.Contain)
  }

  function activate() {
    var row = shown[currentIndex]
    if (row && row.type === "item" && row.item.selectable) toggleItem(row.item)
  }

  // Rows that turn up or slide under a resting pointer do not take the cursor
  // from the keys: it has to move first.
  property var pointerAt: null
  function pointedAt(index, x, y) {
    var before = pointerAt
    if (before && Math.abs(x - before.x) < 1 && Math.abs(y - before.y) < 1) return
    pointerAt = Qt.point(x, y)
    if (before) currentIndex = index
  }

  Text {
    parent: root                         // not in the content, which has no height while the list is empty
    visible: root.shown.length === 0
    anchors.centerIn: parent
    textFormat: Text.PlainText
    text: root.emptyText
    color: root.dim
    font.family: root.fontFamily
    font.pixelSize: Style.font.body
  }

  delegate: Item {
    id: row
    required property int index
    readonly property var entry: root.shown[index] || ({ type: "", items: [] })
    readonly property bool isHeader: entry.type === "header"
    readonly property bool isItem: entry.type === "item"
    width: ListView.view.width
    implicitHeight: isHeader ? header.implicitHeight : itemRow.implicitHeight
    height: implicitHeight

    Item {
      id: header
      visible: row.isHeader
      anchors.left: parent.left
      anchors.right: parent.right
      implicitHeight: visible ? title.implicitHeight + Style.space(row.index === 0 ? 6 : 16) : 0

      Text {
        id: title
        anchors.left: parent.left
        anchors.leftMargin: Style.space(6)
        anchors.bottom: parent.bottom
        anchors.bottomMargin: Style.space(2)
        textFormat: Text.PlainText
        text: !row.isHeader ? "" : String(row.entry.section || "").toUpperCase()
          + (row.entry.items.length ? "   " + Model.countSelected(row.entry.items, root.selection) + " / " + row.entry.items.length : "")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        font.bold: true
        font.letterSpacing: 1.3
      }

      Row {
        visible: row.isHeader && row.entry.items.length > 1
        anchors.right: parent.right
        anchors.rightMargin: Style.space(8)
        anchors.verticalCenter: title.verticalCenter
        spacing: Style.space(10)

        Repeater {
          model: [{ label: "ALL", value: true }, { label: "NONE", value: false }]
          Text {
            id: action
            required property var modelData
            textFormat: Text.PlainText
            text: modelData.label
            color: actionMouse.containsMouse ? root.accent : root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            font.bold: true
            font.letterSpacing: 1.2
            MouseArea {
              id: actionMouse
              anchors.fill: parent
              anchors.margins: -Style.space(4)
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              onClicked: root.setSection(row.entry.section, action.modelData.value)
            }
          }
        }
      }
    }

    ItemRow {
      id: itemRow
      visible: row.isItem
      anchors.left: parent.left
      anchors.right: parent.right
      item: row.isItem ? row.entry.item : ({})
      selected: row.isItem && Model.isSelected(row.entry.item, root.selection)
      current: row.index === root.currentIndex
      foreground: root.foreground
      accent: root.accent
      urgent: root.urgent
      fontFamily: root.fontFamily
      onToggled: root.toggleItem(row.entry.item)
      onPointed: function(x, y) {
        var p = itemRow.mapToItem(root, x, y)
        root.pointedAt(row.index, p.x, p.y)
      }
    }
  }
}
