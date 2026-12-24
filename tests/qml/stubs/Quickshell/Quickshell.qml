pragma Singleton
import QtQuick

// Stand-in for Quickshell: execDetached() only records what would have run.
QtObject {
  property var detached: []
  function env(name) { return name === "HOME" ? "/home/demo" : null }
  function execDetached(argv) { detached = detached.concat([Array.prototype.slice.call(argv)]) }
}
