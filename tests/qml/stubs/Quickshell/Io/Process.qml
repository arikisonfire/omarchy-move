import QtQuick

// Stand-in for a process: it only notes its command and what it was given on
// stdin. The test sends its output (say) and ends it (finish). Like the real
// one it stays "running" until it has ended, also after running = false.
Item {
  id: proc
  property var command: []
  property bool running: false
  property string workingDirectory: ""
  property bool stdinEnabled: false
  property QtObject stdout: null
  property QtObject stderr: null
  signal started()
  signal exited(int exitCode, int exitStatus)

  // for the tests
  property bool alive: false
  property bool stopped: false      // asked to stop
  property string input: ""
  function write(text) { input += text }
  function say(line) { stdout.read(line) }
  function complain(line) { stderr.read(line) }
  function finish(code) {
    alive = false
    exited(code, 0)
    running = false
  }

  onRunningChanged: {
    if (!running) {
      if (alive) { stopped = true; running = true }
      return
    }
    if (alive) return
    if (ProcLog.missing === command[0]) { Qt.callLater(function() { proc.running = false }); return }
    alive = true
    stopped = false
    input = ""
    ProcLog.started = ProcLog.started.concat([{ proc: proc, command: Array.prototype.slice.call(command) }])
    started()
  }
}
