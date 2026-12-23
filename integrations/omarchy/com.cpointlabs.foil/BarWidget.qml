import QtQuick
import qs.Commons
import qs.Ui
import "omakit"

// Foil's shield in the bar. It shows the verdict Foil's window gives, read
// from the one small file Foil writes it to. The file is followed, never
// polled: no timer and no program runs while the shield sits there. A click
// opens Foil; a right-click opens the list of what Foil did.
//
// It uses nothing of the shell beyond the bar's own button, so it runs on
// every Omarchy that has plugins, and its words are English, as Foil's are.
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
  // The state word of a click that could not open Foil; empty otherwise.
  property string problem: ""

  // A check mark when nothing needs attention, an exclamation mark when
  // something does, a magnifier while Foil checks something, and an empty
  // shield when Foil is not watching or has not looked yet.
  readonly property string glyph: {
    if (!seen.known) return "\u{F0499}"
    if (seen.level === "bad") return "\u{F0ECC}"
    if (seen.busy !== "") return "\u{F0D9A}"
    if (seen.level === "warn") return "\u{F0ECC}"
    return seen.watch === "on" ? "\u{F0565}" : "\u{F0499}"
  }

  // The verdict, then what needs attention, then what Foil is doing or the
  // latest thing it did: a line each, since the bar's tooltip does not wrap.
  readonly property string tip: {
    if (problem !== "") return "Foil did not open (" + problem + ")"
    if (!seen.known) return "Foil has not looked at this computer yet"
    var lines = ["Foil: " + seen.headline].concat(seen.attention)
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
    if (!isStatus(s)) return { known: false, level: "", headline: "", attention: [], more: 0, watch: "off", busy: "", latest: "" }
    var items = Array.isArray(s.attention) ? s.attention : []
    var shown = firstLines(items)
    return {
      known: true,
      level: s.level,
      headline: line(s.headline, 40),
      attention: shown,
      more: Math.max(0, items.length - shown.length),
      watch: ["on", "stopped", "off"].indexOf(s.watch) < 0 ? "off" : s.watch,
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
    problem = result.state === "ok" ? "" : result.state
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

  // The same, on the list of what Foil did.
  Run {
    id: recordOpener
    command: [paths.foil, "--show", "activity"]
    deadlineMs: 10000
    onFinished: result => root.opened(result)
  }

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.glyph
    active: root.seen.level === "bad" || root.problem !== ""
    dimmed: !root.seen.known || (root.seen.level === "ok" && root.seen.watch !== "on" && root.seen.busy === "")
    tooltipText: root.tip
    onPressed: function(mouseButton) {
      if (mouseButton === Qt.RightButton) recordOpener.start()
      else if (mouseButton !== Qt.MiddleButton) opener.start()
    }
  }
}
