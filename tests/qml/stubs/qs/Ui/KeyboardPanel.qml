import QtQuick

Item {
  property Item anchorItem: null
  property var owner: null
  property QtObject bar: null
  property bool open: false
  property Item focusTarget: null
  property int contentWidth: 0
  property int contentHeight: 0
  function fittedContentWidth(w) { return w }
  function fittedContentHeight(h, max) { return h }
  width: contentWidth
  height: contentHeight
}
