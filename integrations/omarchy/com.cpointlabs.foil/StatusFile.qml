import QtQuick
import Quickshell.Io

// The text of one small file: read when it is first asked for, and again
// whenever the file changes or another is moved into its place; empty while
// there is no file. Nothing is polled.
//
// Two views of the file, as Omarchy's own WatchedFile has them (older shells
// do not have that one, so the widget brings its own): a view that follows a
// file keeps the file it started with after another is moved into its place,
// which is how Foil writes, so one view follows and the other reads.
QtObject {
  id: root

  property string path: ""
  readonly property string text: reader.text()

  // Follow first, then read: a change that lands between the two is seen.
  function reread() {
    watcher.reload()
    reader.reload()
  }

  onPathChanged: Qt.callLater(function() { root.reader.reload() })

  readonly property FileView reader: FileView {
    path: root.path
    printErrors: false
    preload: false
    blockAllReads: true
  }

  readonly property FileView watcher: FileView {
    path: root.path
    watchChanges: true
    printErrors: false
    preload: false
    onFileChanged: root.reread()
  }
}
