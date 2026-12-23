# Foil in the desktop

Foil sets these up itself when it is installed (`foil --integrate`, which `bin/install` runs), in your own folders and without a password. `foil --integrate remove` takes them away; so does `bin/install --uninstall`.

**Scan With Foil** in the file manager's right-click menu scans whatever is selected, files or folders, anywhere on the computer. A scan that takes more than a moment says so in a notification, and the answer takes its place: what was checked and what was left out, or the threat, in which case Foil opens on the folder it is in. Without a virus scanner (or its signatures) nothing is scanned and Foil opens on the row that installs it. The result is added to what Foil knows, so the window, the timeline and **What Foil did** show it too.

- **Folio** (Omarchy's file manager): a plugin in `~/.local/share/folio/plugins/foil/`. Besides the menu entry it marks folders that hold a threat, and its line in a file's details says whether Foil checked the file as it is now. An open Folio window shows it after F5.
- **Files** (Nautilus): with its Python extensions installed (`nautilus-python`, as on Omarchy), `~/.local/share/nautilus-python/extensions/foil.py` adds the entry to the menu itself; without them, `~/.local/share/nautilus/scripts/Scan With Foil` adds it under **Scripts**. It appears in windows opened after installing. A file of that name that is not Foil's is left as it is.
- Any other file manager that can run a program on what is selected can run `foil --menu PATH…`.

A file manager that comes to the computer later (an Omarchy update that brings Folio, say) gets the entry by itself the next time Foil's window opens or the background watch starts, and Foil says so once. One whose entry you took away is left alone.

**The background watch** is Foil while its window is closed: a service of your own (`~/.config/systemd/user/foil-watch.service`, running `foil --watch`), started at login. It never asks for a password and does nothing the window cannot do.

- A file that arrives or changes in one of the folders of your list is checked about two seconds after it comes to rest; many at once are checked as their folders.
- A game is checked when Steam has installed or updated it (Foil reads Steam's own files and never talks to Steam). The games that were there when the watch first saw a library are taken as they are.
- The folder list is scanned once a day, not in the first five minutes after login, and on battery only when there has been no scan for six days (or none at all).
- Once a minute it reads the network, so the 24-hour record has no gaps, and it tells you when a port newly opens to your network.
- At the same look it reads the running programs for the signs of malware ([Running programs](programs.md)). A program that looks suspicious shows on the middle sheet of the mark in the bar and in its tooltip; there is no notification for it.
- At the same look, a program that is connected to the internet and that Foil never saw connect before is written in **What Foil did**, with the address it reached, the port, and the place when the city database is installed. It is told once per program, in a quiet notification that opens **What Foil did** (several at one look share one notification); **Settings → Tell me about first connections** switches the notification off, the entry stays. The very first look only takes note of what is connected then. Where it stops: a program is known by its name, so two programs of one name count as one; programs of the system and of other users count as one ("a system service"); a connection that opens and closes between two looks is not seen; and only connections count (TCP), as on the map.
- A threat is told at once in an urgent notification, with **Move to quarantine** on it; a click opens Foil on the folder it is in (several threats at once: Foil opens to go through them). **Settings → Quarantine threats on arrival** moves them at once instead; you can put them back, and a file you put back is left where you put it.
- What it leaves alone, on purpose: folders a program marks as its cache, the inside of version control folders and `node_modules`, Foil's own folders, and everything past 20,000 folders; the daily scan covers those. After each check it pauses four times as long as the check took (ten minutes at most), and it runs at low priority.
- Without a virus scanner it tries nothing and writes no failures; a scanner that Foil has just installed gets three minutes to start before the watch uses it.

**Settings → Keep watch in the background** switches it off and on; `foil --watch status` says what it covers. When it is switched on but not running, the overview says so with **Start**.

**Foil's mark in Omarchy's bar** (`~/.config/omarchy/plugins/com.cpointlabs.foil/`) shows the same verdict as the window, and where: three sheets above each other, the network on top, the running programs in the middle, the files at the bottom, like the window. When nothing needs you all three are bright. A sheet that needs a look stays bright while the other two fade, and it is in the bar's urgent colour when action is needed; when all three need a look, a dot beside them says so. While Foil is checking something the mark is sheets under a magnifier, and the whole mark is dim when the background watch is off or stopped, or Foil has not looked yet. Its tooltip names what needs attention and the latest thing Foil did. A click opens Foil; a right click opens **What Foil did**. It reads one small file that Foil keeps up to date (`~/.local/state/foil/status.json`) and starts nothing until it is clicked. Foil puts it on the bar once; where you move it afterwards, or whether you take it off, stays as you left it.

**What Foil did** and **What Foil checks** are at the bottom of the overview. The first is the record: every scan with what set it off (you, the file manager, a file that arrived, a game, the daily scan), what it covered, what it left out and what it found, and every file that went into quarantine or came back, newest first. The second says in plain words what is checked and when, what is not, what Foil never does, and what leaves this computer. `foil --activity` and `foil --status` print the same in a terminal.

---

[← Back to the README](../README.md)
