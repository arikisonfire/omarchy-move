import QtQuick

Item {
  property bool checked: false
  property bool interactive: true
  property color foreground
  property color accent
  signal toggled()
  implicitWidth: 40
  implicitHeight: 22
}
