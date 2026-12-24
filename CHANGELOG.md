# Changelog

What is new in Foil, for the people who use it. The newest version is at the top.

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
