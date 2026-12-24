pragma Singleton
import QtQuick

// Every stand-in for a process that was started, in order.
QtObject {
  property var started: []
  property string missing: ""      // a program that cannot be started
  function all(word) { return started.filter(function(p) { return p.command.indexOf(word) >= 0 }) }
}
