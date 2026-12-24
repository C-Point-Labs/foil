import QtQuick
import qs.Commons
import qs.Ui
import "omakit"

// Foil's mark in the bar: its three sheets, the network on top, the running
// programs in the middle, the files at the bottom. It shows the verdict
// Foil's window gives, and on which sheet, read from the one small file Foil
// writes it to. The file is followed, never polled: no timer and no program
// runs while the mark sits there. A click opens Foil; a right-click opens a
// menu (Menu.qml): what Foil did, a scan, and a pause for the background watch.
//
// It uses nothing of the shell beyond the bar's own button and popup card, so
// it runs on every Omarchy that has plugins, and its words are English, as Foil's are.
BarWidget {
  id: root
  moduleName: "com.cpointlabs.foil"
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  // Foil's status: the file's text as Foil wrote it (or, set from outside to
  // look at a state, the same as an object), and what it says, each field
  // checked (see read()).
  property var report: file.text
  readonly property var seen: read(report)
  // Why the last click came to nothing, as a line; empty otherwise.
  property string problem: ""
  property bool menuOpen: false

  // The bar closes the menu by this name when another popup opens.
  function close() { menuOpen = false }

  // While Foil checks something the mark is the font's sheets under a
  // magnifier; a threat is never hidden behind it.
  readonly property bool searching: seen.known && seen.busy !== "" && seen.level !== "bad"
  readonly property string glyph: "\u{F1206}"
  // Faded as a whole: Foil has not looked, is not watching, or what needs a
  // look is the watch itself and no sheet.
  readonly property bool faded: {
    if (!seen.known) return true
    if (seen.busy !== "") return false
    if (seen.level === "ok") return seen.watch !== "on"
    return seen.sheets.every(level => level === "ok")
  }

  // The verdict, then what needs attention, then what Foil is doing or the
  // latest thing it did: a line each, since the bar's tooltip does not wrap.
  readonly property string tip: {
    if (problem !== "") return problem
    if (!seen.known) return "Foil has not looked at this computer yet"
    var lines = ["Foil: " + seen.headline]
    if (seen.watch === "paused") lines.push("Checks paused since " + seen.paused)
    lines = lines.concat(seen.attention)
    if (seen.more > 0) lines.push("and " + seen.more + " more")
    if (seen.busy !== "") lines.push("Now: " + seen.busy)
    else if (seen.latest !== "") lines.push(seen.latest)
    return lines.join("\n")
  }

  // The longest line the tooltip shows: the bar's tooltip does not wrap, and
  // a line this long is about a third of a small screen.
  readonly property int lineLength: 60

  // One line of the tooltip: text on a single line, of at most `max`
  // characters. Anything that is not text is no line. A "<" is shown as "‹":
  // a file can be called anything, the tooltip is the bar's and not this
  // widget's, and a name must stay a name on a bar that reads markup too.
  function line(value, max) {
    var text = typeof value === "string" ? value.replace(/\s+/g, " ").replace(/</g, "‹").trim() : ""
    return text.length > max ? text.slice(0, max - 1) + "…" : text
  }

  // The status file's fields. The file is Foil's own, but nothing here counts
  // on that: a field of the wrong kind is left out, text is cut to what a
  // tooltip holds, and a file that is not Foil's status reads as no status.
  function read(report) {
    var s = parsed(report)
    if (!isStatus(s)) return { known: false, level: "", headline: "", attention: [], sheets: ["ok", "ok", "ok"], more: 0, watch: "off", paused: "", busy: "", latest: "" }
    var items = Array.isArray(s.attention) ? s.attention : []
    var shown = firstLines(items)
    return {
      known: true,
      level: s.level,
      headline: line(s.headline, 40),
      attention: shown,
      sheets: sheetLevels(s.sheets),
      more: Math.max(0, items.length - shown.length),
      watch: ["on", "paused", "stopped", "off"].indexOf(s.watch) < 0 ? "off" : s.watch,
      paused: line(s.paused, 20),
      busy: line(s.busy, lineLength - 5),
      latest: latestLine(s.latest)
    }
  }

  // The file's text as an object (or the object itself, when a state was set
  // from outside); null when the text is not JSON.
  function parsed(report) {
    if (typeof report !== "string") return report
    try { return JSON.parse(report) } catch (error) { return null }
  }

  // A status as this widget reads it: version 1, with one of Foil's levels.
  function isStatus(s) {
    if (!s || typeof s !== "object") return false
    return s.v === 1 && ["ok", "warn", "bad"].indexOf(s.level) >= 0
  }

  // How the three sheets stand, from the top one down. A file without them
  // (an older Foil's) or with anything else in their place reads as all right.
  function sheetLevels(sheets) {
    var of = sheets && typeof sheets === "object" ? sheets : {}
    return [of.network, of.programs, of.files].map(level => level === "warn" || level === "bad" ? level : "ok")
  }

  // The first three things that need attention, a line each.
  function firstLines(items) {
    var shown = []
    for (var i = 0; i < items.length && shown.length < 3; i++) {
      var item = line(items[i], lineLength)
      if (item !== "") shown.push(item)
    }
    return shown
  }

  // The latest thing Foil did, as "14:02: Scanned your folders…": one line
  // with its time in front when the file has one; empty without one.
  function latestLine(latest) {
    if (!latest || typeof latest !== "object") return ""
    var did = line(latest.text, lineLength)
    var when = line(latest.when, 20)
    return line(did === "" || when === "" ? did : when + ": " + did, lineLength)
  }

  // A click that could not open Foil says so in the tooltip.
  function opened(result) {
    problem = result.state === "ok" ? "" : "Foil did not open (" + result.state + ")"
  }

  // A row of the menu was clicked. The words are the menu's own, never text
  // from a file. The tooltip says it when Foil could not do it, with the
  // sentence Foil gave.
  function chosen(words) {
    menuOpen = false
    doer.command = [paths.foil].concat(words)
    doer.start()
  }

  function did(result) {
    if (result.state === "cancelled") return
    var why = line(result.stderr, lineLength)
    problem = result.state === "ok" ? "" : why !== "" ? why : "Foil did not answer (" + result.state + ")"
  }

  Paths { id: paths }
  StatusFile { id: file; path: paths.status }

  // Foil opens its window as a program of the session and this returns at
  // once; the deadline is for a Foil that does not answer.
  Run {
    id: opener
    command: [paths.foil, "--show"]
    deadlineMs: 10000
    onFinished: result => root.opened(result)
  }

  // What was chosen in the menu. All of it returns at once, but for starting
  // the background watch, which waits a few seconds until it runs.
  Run {
    id: doer
    deadlineMs: 20000
    onFinished: result => root.did(result)
  }

  Menu {
    anchorItem: button
    bar: root.bar
    owner: root
    open: root.menuOpen
    watch: root.seen.known ? root.seen.watch : ""
    onChosen: words => root.chosen(words)
  }

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    // The text is what makes the button a button; it is painted only while
    // Foil checks something, and the mark is drawn in its slot otherwise.
    text: root.glyph
    labelVisible: root.searching
    fixedWidth: root.bar && root.bar.vertical ? -1 : Style.bar.iconSlot
    fixedHeight: root.bar && root.bar.vertical ? Style.bar.iconSlot : -1
    active: root.problem !== ""
    dimmed: root.faded
    tooltipText: root.tip
    onPressed: function(mouseButton) {
      if (mouseButton === Qt.RightButton) root.menuOpen = !root.menuOpen
      else if (mouseButton !== Qt.MiddleButton) {
        root.close()
        opener.start()
      }
    }

    Mark {
      anchors.centerIn: parent
      visible: !root.searching
      size: Style.bar.iconSize
      scale: button.pressScale
      color: root.problem !== "" ? button.activeColor : button.foreground
      urgent: button.activeColor
      levels: root.seen.sheets
    }
  }
}
