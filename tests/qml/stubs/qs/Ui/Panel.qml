import QtQuick

// Stand-in for Omarchy's Panel: open and close, nothing on the screen.
Item {
  property QtObject bar: null
  property string moduleName: ""
  property string ipcTarget: ""
  property bool manageIpc: true
  property var settings: ({})
  property bool opened: false
  function open() { opened = true }
  function close() { opened = false }
  function toggle() { opened = !opened }
}
