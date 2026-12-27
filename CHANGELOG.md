# Changelog

What is new in Foil, for the people who use it. The newest version is at the top.

## 0.7.1 (2026-12-28)

- The names of the open ports stand beside their lines under **Last 24 hours** from the start. In a wide window they could be missing until the window changed size.
- Foil is much lighter on the computer. Looking up which program holds which connection takes a fraction of the work, and the background watch and the window give memory back when a check is done.
- The lights in the three sheets hold still while you work in another window, and go on from there when Foil is in front again. On a computer without a graphics card they hold still after a second: there they kept half a processor core busy.
- The bar's mark tells of a check only when it takes longer than a second.

## 0.7.0 (2026-12-27)

- The three sheets turn. Drag them to look from any side, from low down or from high up, and scroll or pinch to zoom in on what is under the pointer. Everything can still be clicked from there. In a narrow window, where a scroll moves the page, zooming is Ctrl and scroll.
- With the keyboard: Ctrl and the arrows turn them, `+` and `-` zoom.
- **reset view** in the corner, `0`, or a double click beside the sheets puts them back.

## 0.6.3 (2026-12-27)

- **No threat** on a flagged file: Foil leaves it where it is and stops flagging it, also in later scans. It counts for that one file as it is now: when it changes, or turns up at another place, Foil flags it again. **Undo** takes it back at once, and **Flag again** under **All facts** of the files laid flat does so later.
- A program file you moved to quarantine yourself and put back is no threat any more. Foil showed it as one, flagged as "moved by you", and no scan ever took that away. Where it did, it is gone after this update.
- A long second opinion no longer covers the card with what you can do. It stands under the card, and scrolls when it does not fit.
- A second opinion's verdict no longer goes on with a stray comma.
- A card stays where it is when it unfolds. It looked for a new place every time it became larger, and could jump across the window. Where it has no room to grow it moves aside, no further than it has to.
- The card behind Foil's icon opens right under that icon, in every window. It shows what Foil did and what it checks at once, with nothing to unfold.

## 0.6.2 (2026-12-26)

- You can ask for a second opinion on the files a scan left out, on the page of the last scan. The agent gets the path, size, date, owner, permissions and package of each and why it was left out, never what is in it. It can say what a file probably is, not that it holds no virus.

## 0.6.1 (2026-12-25)

- A city is one place on the map. The parts of it stood there as places of their own: **San Francisco (Financial District)** beside **San Francisco (South Beach)**, and Toronto twice.
- On the network laid flat, no name covers a point any more, and this computer's own mark is always on top. A name that finds no room beside its point stands a step further out, with a line to it.

## 0.6.0 (2026-12-25)

- Files over 100 MB are scanned too, up to 2 GB. They were skipped, so a virus only had to be made large enough to be left out. They are checked one at a time after the other files: the first scan takes longer, and after that only new and changed ones, and a part of the others each day, are checked again.
- **Scan files up to**, under **Files** in the settings, sets how large: 100 MB, 500 MB, 1 GB or 2 GB. It needs no password. Games from Steam keep to 100 MB.
- The end of a scan counts only the files it looked at. **Nothing found in 26,180 files** counted the ones that were too large or unreadable as well, with a green check in front. The check is there now only when every file was scanned, and so is **clean** beside **Files**: otherwise it says how many were not scanned.
- The page of the last scan names the files that were too large.

## 0.5.3 (2026-12-25)

- **Update**, beside **Signatures**, works. In 0.5.2 it always ended in "Downloading the virus signatures did not work": ClamAV was not allowed to write its log in the place Foil gave it. ClamAV's own updates were not affected.
- When the signatures cannot be downloaded for a reason Foil does not know, it shows what ClamAV said.

## 0.5.2 (2026-12-25)

- Updating the virus signatures is one press: **Update**, beside **Signatures** in the settings. After the password it shows there how far it is, and then **Up to date**. No question with four paragraphs before it.
- That update works now while ClamAV's own updater runs, which is nearly always. Before, it stopped at once and said that the system's update was "running right now", also when it was not.

## 0.5.1 (2026-12-25)

- A card beside the sheets no longer covers half a caption, such as **Network** in a wide window: it stands clear of it, or over all of it. The line to what the card is about keeps clear of the words where it can.
- The settings stay in one place, under the gear. They no longer jump across the window when you go from **Foil** to **Network**, **Files** or **Timeline**.

## 0.5.0 (2026-12-25)

### Updating and removing Foil

- **Remove…** is one small dialog instead of a page of text and a terminal. Icons show what goes, a switch beside your settings, history, quarantine and city map says whether each stays, and the same icons show how far it is. The password is asked in the desktop's own prompt. It ends with **Foil is gone**, and names what is still installed with the command that removes it.
- **Check for updates** shows an update as icons on a line: get, build, install, restart. When something goes wrong it says why right there, with **Try again**.
- The foot of the settings no longer cuts off its own date, and every button there has an icon.
- `foil --uninstall --delete=history,map` deletes only what it names and keeps the rest.

### The window

- The end of a scan is a few words instead of a paragraph that did not fit: **Nothing found in 26,180 files**, with **26,137 unchanged**, **38 too large** and **1 unreadable** beside it. What each means is a hover away, and **Details** opens the scan.
- No name on the sheets stands on another any more, at any size of the window. What needs attention keeps its place: a program with an open port is moved to a free spot, with a line to its block, and the less important names give way.
- A clean scan of one folder no longer shows as a warning because of a threat somewhere else.

## 0.4.1 (2026-12-25)

### Files

- A scan shows from the click that asks for it, and for about a second at the least. A folder of a few files, or one whose files are all unchanged since they were found clean, is scanned within a moment: the window used to flicker then, or not move at all and never say how it went.
- A folder scanned on its own says so in its card, **Scanning ~/Downloads…**, and then how it went, with why it was quick when nothing had changed: those files were not scanned again. Scanned a second time, it says so a second time.

### The window

- What just happened stands in the card when there is one, with its Undo: at the thing it was done to, and not on the line under the sheets, which the card can stand over.
- In a narrow window what just happened is said whole, on as many lines as it takes, and no longer cut off after one.

## 0.4.0 (2026-12-25)

### The window

- The side panel is gone. The drawings have the whole window, and what there is to know or do about a thing stands at that thing: a click on a place, a program, a folder or a moment puts a card there, with a small drawing of it, what it has to do with and at most three things to do. The card stands on the bare ground beside the sheets where the window has it, and a click anywhere beside the card, or Esc, puts it away.
- The three sheets stand as a compact stack, deeper and less wide, with the folders' names under them and not out to the window's edge. In a low, wide window they lie flatter, to stay large enough to read.
- The timeline takes only the height of the ports that have a lane; the sheets get the rest.
- A window lower than 840 pixels scrolls, as a narrow one does: the sheets get the height of the window and the timeline stands under them, where the two used to be pressed into each other.
- The line under the stage says the rest in a sentence and a few facts, each copied with a click. `i` shows every fact.
- What needs attention is named on the stage itself: an open port stands beside its program, a threat beside its file. **Review** walks through them one at a time, each where it is, and a decision can be taken back from the line.
- A click on a sheet's name lays that sheet flat as a plan: every folder with its subfolders and the quarantine, every place with what is open to your network, every program that does something. Keys 1, 2 and 3 do the same; the same click stands it up again.
- A sheet lying flat has **all sheets** in its corner: one click, or Esc, stands the three sheets up again, also from a place, program or folder picked on it.
- In a window that is not wide, a sheet lying flat has its name over the plan and not in a column beside it, so the plan keeps the width. Words no longer run out of their box or over what stands beside them: the box beside the plan is as wide as its title, a long place name stays on the map, and what is set for a sheet is written out.
- In a narrow window the line under the sheets is two lines, what it says and what there is to do, and the things to do on a card stand under each other when they do not fit whole side by side.
- A question before a change and an agent's second opinion stand in a band over the timeline, in columns that go on on a next row where the window is not wide enough for them. The first things an answer names get a number, and the same number stands at that thing on the stage.
- What Foil did is a lane of its own on the timeline: a mark for each scan, check and first connection, with a card that says what happened.
- The settings hang where they belong: Foil's own at the gear, and from there those of the network, the files and the timeline, each at its part of the window.
- A running scan turns the name of the files into its card: a bar with a part for each folder, how many files are done and how long it still takes.
- In a light theme the window lets less of the desktop through, so the stage no longer turns grey over a dark wallpaper, and names beside the sheets no longer stand in a pale smear.
- **add a folder** stands after the folders' names under the files, and each program's colour over the timeline. The small arrow beside **Scan now** holds **Scan everything again**.
- While a scan runs, the sheets no longer shift with the name of the folder being scanned.
- The list of running programs can no longer be sorted by memory, name or age; search (`/`) finds a program by name.

## 0.3.0 (2026-12-24)

### Files

- A scan after new virus signatures no longer starts over. Programs, scripts, archives, documents and files changed in the last 30 days are checked again at once; the other unchanged files take turns over 3 days. ClamAV gets new signatures every day, so before this nearly every daily scan read every file.
- **Virus scanner** in the settings shows which ClamAV Foil uses, how old its signatures are, whether they update by themselves and how many files are still to be checked again. From there you can update the signatures, switch automatic updates on, or have every file scanned again.

### Installing

- A first install no longer starts with a warning and a long explanation from git about the release it fetched.

## 0.2.0 (2026-12-24)

### The window

- The three sheets look as they do on Foil's page on the web: seen in perspective, with an arc straight from a program to each place it talks to.
- Light runs along the threads and arcs that are in use. It rests while the computer saves power, and you can switch it off under **Motion** in the settings.
- The window takes much less of the processor while something in it moves.

### Updating

- A Foil whose source came from a fork or a copy of your own takes its updates from there, and no longer stops at a release the copy does not have.
- After an install or an update while the window was open, updating from the window, removing Foil and switching the background watch on stopped with "Foil could not find its own program file" until the window was opened again. They now work at once.

## 0.1.0 (2026-12-24)

The first release.

### The window

- Three sheets above each other: the network, the running programs and your files. Threads tie a program to its file and to the places it talks to. Pick one thing and what belongs to it lights up.
- One sentence at the top says whether this computer is all right. What needs you is listed beside it, each with what Foil can do about it.
- The last 24 hours along the bottom.
- Everything works from the keyboard, and `/` searches places, ports, programs, folders and files.
- Foil follows your Omarchy theme. There is a more vivid set of colours, and you can make the window see-through.

### Files

- Scans your folders with ClamAV, several files at once, and skips files that did not change since they were found clean.
- Says afterwards what was left out and which files could not be read.
- Quarantine: a flagged file is moved to where it cannot be started. When you do this in the window, Foil also stops what runs from it. You can put it back or delete it for good.

### Programs

- Shows every running program with its processor use and memory, and flags the ones that behave as malware does, with the reason in plain words.
- Pause a program, stop it, quarantine its file or uninstall the package it came from.
- Mark a program as expected and Foil stops counting it.

### Network and firewall

- A map of the places this computer talks to, and which program talks to each. Places are looked up on this computer, not by a web service.
- Shows which open ports other computers can reach, with the firewall taken into account.
- Block an address or close a port, until the next restart or until you remove the block.
- The firewall is changed by a small helper that asks for your password every time.

### While the window is closed

- A background watch checks new files as they arrive and games when Steam installs or updates them, and scans your folders once a day.
- Tells you when a port opens to your network and when a program connects to the internet for the first time.
- Pause the checks when you want the whole computer for something else. What came in meanwhile is checked when you resume.
- **What Foil did** lists every scan, and what Foil or you did about it.

### In Omarchy

- A mark in the bar that shows which of the three sheets needs a look, with a menu on a right click.
- **Scan With Foil** in the right-click menu of Folio and Files.

### Second opinion

- Ask an AI agent of your choice to explain what you see: Claude, a model on your own computer, Codex or OpenCode. Foil sends names, paths and addresses, never what is in your files; an agent that opens in a terminal can read your files itself. The agent only advises.

### Installing and updating

- One line installs Foil, and it sets up its place in the desktop itself.
- Foil can install the virus scanner, its signatures and the firewall for you, from its window.
- **Check for updates** in the settings builds the newest Foil in the background. **Remove…** takes Foil away again and asks what to keep.
- `foil` does the same from a terminal: scan, status, block, update and remove.
