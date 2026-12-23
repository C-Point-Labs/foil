import QtQuick
import QtQuick.Shapes

// Foil's mark for the bar: its three sheets above each other, the network on
// top, the running programs in the middle, the files at the bottom. A sheet
// that needs a look stays at full strength while the others fade, and is in
// the urgent color when it needs more than a look. When all three need a
// look there is none to single out, and a dot beside the stack says so.
// Drawn, not a font's glyph, so each sheet can say something of its own.
Item {
  id: root

  // The side of the square the mark is drawn in.
  property real size: 12
  property color color: "white"
  property color urgent: "red"
  // "ok", "warn" or "bad", from the top sheet down.
  property var levels: ["ok", "ok", "ok"]

  implicitWidth: size
  implicitHeight: size

  // Drawn on a grid of twelve.
  readonly property real unit: size / 12
  readonly property bool calm: levels.every(level => level !== "warn" && level !== "bad")

  // Every sheet needs a look.
  Rectangle {
    visible: root.levels.every(level => level === "warn" || level === "bad")
    x: 9.9 * root.unit
    y: 0
    width: 2.1 * root.unit
    height: width
    radius: width / 2
    color: root.levels.indexOf("bad") >= 0 ? root.urgent : root.color
  }

  Repeater {
    model: 3

    Shape {
      id: sheet
      required property int index
      readonly property string level: root.levels[index] === "bad" || root.levels[index] === "warn" ? root.levels[index] : "ok"
      readonly property color ink: level === "bad" ? root.urgent : root.color
      readonly property real mid: (2.9 + 3.1 * index) * root.unit
      readonly property bool whole: index === 0

      x: root.unit
      width: 10 * root.unit
      height: root.size
      opacity: root.calm || level !== "ok" ? 1 : 0.38
      preferredRendererType: Shape.CurveRenderer

      // The top sheet is whole; of the two under it, the edge that shows.
      ShapePath {
        strokeColor: sheet.whole ? "transparent" : sheet.ink
        strokeWidth: sheet.whole ? 0 : 1.3 * root.unit
        fillColor: sheet.whole ? sheet.ink : "transparent"
        capStyle: ShapePath.RoundCap
        joinStyle: ShapePath.RoundJoin
        startX: (sheet.whole ? 0 : 0.65) * root.unit
        startY: sheet.mid
        PathLine { x: 5 * root.unit; y: sheet.mid + 2.5 * root.unit }
        PathLine { x: (sheet.whole ? 10 : 9.35) * root.unit; y: sheet.mid }
        PathLine { x: sheet.whole ? 5 * root.unit : 9.35 * root.unit; y: sheet.whole ? sheet.mid - 2.5 * root.unit : sheet.mid }
      }
    }
  }
}
