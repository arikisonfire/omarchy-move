import QtQuick
import QtQuick.Controls.Basic as Basic

Basic.TextField {
  property color foreground
  property color accent
  property bool password: false
  echoMode: password ? TextInput.Password : TextInput.Normal
}
