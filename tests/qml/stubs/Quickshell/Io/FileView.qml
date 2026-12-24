import QtQuick

// Stand-in for FileView: text() is what the test puts in `content`.
QtObject {
  property string path: ""
  property bool printErrors: true
  property string content: ""
  signal loaded()
  signal loadFailed(int error)
  function text() { return content }
  function reload() { if (content !== "") loaded(); else loadFailed(1) }
}
