# Foil's mark in Omarchy's bar

This widget belongs to Foil, the security window for your desktop. It shows in the bar what Foil's window says about this computer:

- three bright sheets: everything checks out, and Foil's background watch runs;
- one sheet bright, the others faded: that sheet needs a look (the network on top, the running programs in the middle, the files at the bottom); it is in the bar's urgent colour when action is needed;
- three bright sheets and a dot beside them: all three need a look;
- sheets under a magnifier: Foil is checking something right now;
- the whole mark dim: the background watch is paused, off or stopped, or Foil has not looked at this computer yet.

The tooltip names what needs attention and the latest thing Foil did. A click opens Foil. A right click opens a menu: open Foil, the list of what Foil did, scan your folders now, and pause or resume the background watch's checks (or start the watch when it does not run).

## What it does on your computer

- It reads one file, `~/.local/state/foil/status.json`, which Foil keeps up to date. It follows that file: there is no timer, and nothing runs while the mark sits in the bar.
- A click starts Foil's window (`foil --show`), and a row of the menu one other fixed command (`--show activity`, `--scan-list`, `--watch pause`, `resume` or `on`), by the full path in `Paths.qml`, through the Run block in `omakit/`: a fixed list of words, no shell, a closed environment and a deadline.
- It uses no network and writes nothing. Text from the status file is shown as plain text, cut to what a tooltip holds.

## Installing

Foil puts this folder in `~/.config/omarchy/plugins/com.cpointlabs.foil/` and the mark on the bar when Foil is installed (`bin/install` in Foil's repository, or `foil --integrate`). `Paths.qml` is written then, with the paths of this computer. The widget needs Foil: by itself the mark stays a dim outline.

Where the mark sits is yours. Move it with `omarchy bar move com.cpointlabs.foil --section left` (or `center`, `right`); Foil leaves it where you put it.

## Removing

`foil --integrate remove` takes the mark off the bar and deletes this folder; uninstalling Foil (`bin/install --uninstall`) does the same. To take it off the bar and keep the rest of Foil as it is, run `omarchy plugin disable com.cpointlabs.foil`; installing Foil again does not put it back.
