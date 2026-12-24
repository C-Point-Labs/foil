import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// The menu a right-click on Foil's mark opens: what Foil can do from here,
// a row each. It decides nothing: a click says which row it was (`chosen`,
// with the words Foil is started with) and the widget does it.
//
// The rows are the menu's own: Omarchy has a menu row too, but not in every
// version that has plugins.
PopupCard {
  id: menu

  // The background watch as the widget read it: "on", "paused", "stopped"
  // or "off"; empty when Foil has not said.
  property string watch: ""

  signal chosen(var words)

  // The one row for the watch: it pauses and resumes, or starts a watch that
  // does not run.
  readonly property var watchRow: ({
    on: { label: "Pause Checks", words: ["--watch", "pause"] },
    paused: { label: "Resume Checks", words: ["--watch", "resume"] },
    stopped: { label: "Start the Background Watch", words: ["--watch", "on"] },
    off: { label: "Turn On the Background Watch", words: ["--watch", "on"] }
  })[watch] || null

  padding: Style.space(8)
  contentWidth: fittedContentWidth(rows.widest + horizontalInset)
  contentHeight: fittedContentHeight(rows.implicitHeight)

  readonly property real horizontalInset: padding * 2 + Border.left(borderSpec) + Border.right(borderSpec)

  component MenuRow: Rectangle {
    id: row
    property string label: ""
    property var words: []
    readonly property real wanted: text.implicitWidth + Style.spacing.controlPaddingX * 2

    width: parent ? parent.width : 0
    height: Style.spacing.popupRowHeight
    radius: Style.cornerRadius
    color: pointer.containsMouse ? Style.hoverFill : "transparent"

    Text {
      id: text
      anchors.verticalCenter: parent.verticalCenter
      anchors.left: parent.left
      anchors.leftMargin: Style.spacing.controlPaddingX
      textFormat: Text.PlainText
      text: row.label
      color: Commons.Color.popups.text
      font.family: Style.font.family
      font.pixelSize: Style.font.body
    }

    MouseArea {
      id: pointer
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onClicked: menu.chosen(row.words)
    }
  }

  component Divider: Item {
    width: parent ? parent.width : 0
    height: Style.space(9)
    Rectangle {
      anchors.centerIn: parent
      width: parent.width
      height: 1
      color: Commons.Color.popups.text
      opacity: 0.15
    }
  }

  Column {
    id: rows
    anchors.fill: parent

    // As wide as the widest row asks for.
    readonly property real widest: {
      var most = 0
      for (var i = 0; i < children.length; i++) {
        var child = children[i]
        if (child.visible && child.wanted > most) most = child.wanted
      }
      return Math.ceil(most)
    }

    MenuRow { label: "Open Foil"; words: ["--show"] }
    MenuRow { label: "What Foil Did"; words: ["--show", "activity"] }
    MenuRow { label: "Scan My Folders Now"; words: ["--scan-list"] }
    Divider { visible: menu.watchRow !== null }
    MenuRow {
      visible: menu.watchRow !== null
      label: menu.watchRow ? menu.watchRow.label : ""
      words: menu.watchRow ? menu.watchRow.words : []
    }
  }
}
