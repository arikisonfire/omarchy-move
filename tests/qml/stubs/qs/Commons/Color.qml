pragma Singleton
import QtQuick

// Stand-in for Omarchy's Color: only what the plugin uses.
QtObject {
  readonly property color foreground: "#cccccc"
  readonly property color background: "#111111"
  readonly property color accent: "#88aaff"
  readonly property color urgent: "#ff5555"
}
