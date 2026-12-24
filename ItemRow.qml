pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons
import qs.Commons as Commons
import "Model.js" as Model

// One thing that can go into the transfer file: a tick box, the name, what it
// is, chips for what is special about it, and its size. Items that cannot be
// carried show an info mark instead of a box.
Item {
  id: root

  property var item: ({})
  property bool selected: false
  property bool current: false
  property color foreground: Commons.Color.foreground
  property color accent: Commons.Color.accent
  property color urgent: Commons.Color.urgent
  property string fontFamily: Style.font.family

  signal toggled()
  signal pointed(real x, real y)

  readonly property color dim: Qt.rgba(foreground.r, foreground.g, foreground.b, 0.6)
  readonly property bool selectable: !!item.selectable
  readonly property var chipList: Model.chips(item)
  readonly property bool hot: mouse.containsMouse || current

  implicitHeight: Math.max(box.implicitHeight, body.implicitHeight, preview.visible ? preview.height : 0) + Style.space(10)

  Rectangle {
    anchors.fill: parent
    radius: Style.cornerRadius
    color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, root.current ? 0.08 : (mouse.containsMouse ? 0.05 : 0))
  }

  Text {
    id: box
    anchors.left: parent.left
    anchors.leftMargin: Style.space(6)
    anchors.top: parent.top
    anchors.topMargin: Style.space(5)
    width: Style.font.body * 1.6
    textFormat: Text.PlainText
    // checkbox-marked, checkbox-blank-outline, information-outline
    text: !root.selectable ? String.fromCodePoint(0xF02FD) : root.selected ? String.fromCodePoint(0xF0132) : String.fromCodePoint(0xF0131)
    color: !root.selectable ? root.dim : root.selected ? root.accent : root.dim
    font.family: root.fontFamily
    font.pixelSize: Math.round(Style.font.body * 1.25)
  }

  Image {
    id: preview
    visible: !!root.item.preview && status !== Image.Error
    anchors.left: box.right
    anchors.leftMargin: Style.space(4)
    anchors.top: parent.top
    anchors.topMargin: Style.space(5)
    width: visible ? Style.space(72) : 0
    height: visible ? Style.space(40) : 0
    source: Model.fileUrl(root.item.preview)
    sourceSize.width: Style.space(144)
    fillMode: Image.PreserveAspectCrop
    asynchronous: true
    cache: false
  }

  Column {
    id: body
    anchors.left: preview.visible ? preview.right : box.right
    anchors.leftMargin: Style.space(preview.visible ? 10 : 4)
    anchors.right: size.left
    anchors.rightMargin: Style.space(10)
    anchors.top: parent.top
    anchors.topMargin: Style.space(5)
    spacing: Style.space(3)

    Text {
      width: parent.width
      textFormat: Text.PlainText
      text: String(root.item.label || "")
      color: root.selectable ? root.foreground : root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.body
      font.bold: root.selectable
      elide: Text.ElideMiddle
    }

    Text {
      visible: text !== ""
      width: parent.width
      textFormat: Text.PlainText
      text: String(root.item.detail || "")
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.Wrap
      maximumLineCount: 2
      elide: Text.ElideRight
    }

    Flow {
      visible: root.chipList.length > 0
      width: parent.width
      spacing: Style.space(4)
      Repeater {
        model: root.chipList
        Chip {
          required property var modelData
          text: modelData.text
          tone: modelData.tone === "urgent" ? root.urgent : modelData.tone === "accent" ? root.accent : root.foreground
          strong: modelData.tone !== "dim"
          foreground: root.foreground
          fontFamily: root.fontFamily
        }
      }
    }

    Repeater {
      model: (root.item.secrets || []).slice(0, 4)
      Text {
        required property var modelData
        width: body.width
        textFormat: Text.PlainText
        text: modelData.kind + " in " + modelData.file + ":" + modelData.line + " (untick to export)"
        color: root.urgent
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        wrapMode: Text.WrapAnywhere
      }
    }

    Repeater {
      model: (root.item.warnings || []).slice(0, 4)
      Text {
        required property var modelData
        width: body.width
        textFormat: Text.PlainText
        text: String(modelData)
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        font.italic: true
        wrapMode: Text.WrapAnywhere
      }
    }
  }

  Text {
    id: size
    anchors.right: parent.right
    anchors.rightMargin: Style.space(8)
    anchors.top: parent.top
    anchors.topMargin: Style.space(6)
    textFormat: Text.PlainText
    text: root.item.size ? Model.human(root.item.size) : ""
    color: root.dim
    font.family: root.fontFamily
    font.pixelSize: Style.font.caption
  }

  MouseArea {
    id: mouse
    anchors.fill: parent
    hoverEnabled: true
    cursorShape: root.selectable ? Qt.PointingHandCursor : Qt.ArrowCursor
    onPositionChanged: function(mouse) { root.pointed(mouse.x, mouse.y) }
    onClicked: if (root.selectable) root.toggled()
  }
}
