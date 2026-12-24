import QtQuick

Item {
  property QtObject bar: null
  property bool labelVisible: true
  property bool hasVisualContent: false
  property bool vertical: false
  property int fixedWidth: -1
  property int fixedHeight: -1
  property string tooltipText: ""
  property color foreground: "#cccccc"
  property string fontFamily: "monospace"
  signal pressed(int button)
}
