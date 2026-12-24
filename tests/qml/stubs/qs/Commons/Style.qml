pragma Singleton
import QtQuick

// Stand-in for Omarchy's Style: only what the plugin uses.
QtObject {
  readonly property QtObject font: QtObject {
    readonly property string family: "monospace"
    readonly property int caption: 11
    readonly property int body: 13
    readonly property int title: 16
    readonly property int display: 28
  }
  readonly property QtObject bar: QtObject { readonly property int iconCanvas: 16 }
  readonly property int cornerRadius: 0
  function space(n) { return n }
}
