import QtQuick
import Quickshell

// Where Foil and the file it writes its status to are. `foil --integrate`
// writes this one file anew when it installs the widget, with the full paths
// of the Foil that installed it; as it stands here it names the usual places.
QtObject {
  readonly property string foil: Quickshell.env("HOME") + "/.local/bin/foil"
  readonly property string status: (Quickshell.env("XDG_STATE_HOME") || (Quickshell.env("HOME") + "/.local/state")) + "/foil/status.json"
}
