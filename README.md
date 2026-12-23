# Foil

Security at a glance for [Omarchy](https://omarchy.org). One window shows whether this computer is protected, and every check is one click away:

- **Virus scan**: ClamAV scans Downloads, Documents, Desktop and autostart folders (or any folder you pick), drawn as a disc of folders. Findings can be moved to quarantine, and from there put back or deleted for good.
- **Running programs**: a page that lists every running program with its processor and memory use, the suspicious ones first. Foil looks for what malware on Linux does and desktop programs do not: running from a deleted file or from memory only, from a temporary folder, posing as a kernel thread or a system program, mining crypto currency, a shell controlled from another computer, forced-in libraries, a program file in the system folders that no package installed. Any program's page has **Check its program file** (ClamAV), **Ask** (one program, all flagged ones together, or every program) and **Stop**. Foil reads the programs only while you look at them.
- **Network monitor**: every listening port and active connection, with the program behind it, on a globe of the places this computer talks to. Ports open to other computers are flagged.
- **The last 24 hours**: a timeline of connections per program, ports opening, scans and signature updates.
- **Doing something about it**: block an address or a place, close a port to other computers, stop a program, turn the firewall on; each shows what will happen first, and every change can be removed.
- **Review**: walk through everything that needs attention, one by one, deciding each.
- **AI second opinion**: an agent of your choice explains a finding, a port, a place or the whole dashboard in plain language.
- **Setting itself up**: every check that is not fine gets a row with a one-click fix: install the virus scanner, update its signatures, start its fast scanner, install or turn on the firewall, download the city database for the map.
- **Search** (`/` or Ctrl+F) over places, addresses, ports, programs, folders, threats, quarantined files, the checks (scanner, signatures, firewall, map) and Foil's own changes; every address, path, port and hash can be copied.
- **Notifications** when a scan ends or finds something, or something Foil set up finishes or fails, while the window is not in front (Settings → Notifications).
- **Scan With Foil** in the file manager's right-click menu (Folio, and Files), for any file or folder, with the answer as a notification.
- **Background watch**: also while the window is closed, files are checked as they arrive, a game is checked when Steam has installed or updated it, your folders are scanned once a day, a port that newly opens to your network is told, and so is a program that connects to the internet for the first time.
- **A shield in Omarchy's bar** that shows at a glance whether everything checks out; a click opens Foil.
- **Nothing hidden**: **What Foil did** lists every scan with what set it off, what it covered and what it left out; **What Foil checks** says what is covered, what is not, and what leaves this computer.

Foil follows the active Omarchy theme and font, and restyles itself live when you switch themes.

## Install

Foil needs GTK 4.14+ and libadwaita 1.5+ (both in Omarchy / Arch). It scans with ClamAV, which Foil installs from its window when it is missing (or install it with the line below).

```sh
sudo pacman -S --needed gtk4 libadwaita clamav rust
bin/install          # builds and installs to ~/.local; asks for your password once, for the firewall helper
```

This puts `foil` in `~/.local/bin` and adds Foil, with its icon, to the app launcher (Super+Space on Omarchy). Run it again to update. `bin/install --no-build` refreshes only the launcher entry, the icon and Foil's place in the desktop. `bin/install --uninstall` removes Foil, its launcher entry, icon, its place in the desktop and its firewall helper (with every block Foil added), and the status file, so nothing goes on saying "protected" with no Foil to check. Then it asks about each thing Foil kept: your settings, the history and last scan, the quarantine and the city database.

Installing also puts Foil where you will meet it, without a password and all inside your home folder (see "In the desktop"): **Scan With Foil** in the file manager, the shield in Omarchy's bar, and the background watch. `--no-menu`, `--no-bar` and `--no-watch` leave one out; `foil --integrate` does the same by itself, and `foil --integrate remove` takes all three away.

The one thing installing asks your password for is Foil's helper, the small program that changes the firewall and sets up the software Foil stands on (see "Security model"). Decline it and nothing is broken: Foil sets the helper up from its window the first time it needs it. `bin/install --remove-helper` takes it away again, together with every block Foil added.

To see where connections go on the globe, Foil needs the free city database (about 125 MB, checksum verified, refreshed monthly). Without it the overview shows **Places not on the map** under a quiet **Set up** heading, with **Download**: Foil downloads it as you, without a password, into `~/.local/share/foil/`, shows how far it got in the row, and the download can be stopped. When it is more than 45 days old the row offers **Update**. From a terminal it is:

```sh
bin/install --no-build --geoip   # downloads DB-IP City Lite to ~/.local/share/foil/
```

Without it Foil works the same, but lists every connection under "Unknown location".

The virus scanner is set up from the window too, each from its own row on the overview, through the helper:

- **No virus scanner**, or **No virus signatures**: **Install…** (or **Download…**) installs ClamAV, downloads its virus signatures and starts its fast scanner.
- **Old virus signatures** (more than 3 days): **Update…**.
- **Fast scanner not running** (under **Set up**: scans work without it, only slower): **Start…**.
- **No firewall**: **Install…** installs ufw, Omarchy's firewall, and turns it on. **Firewall off**: **Turn on…**.

Each first shows the exact steps it will take, then asks for your password once; the row says which step is under way while it runs (installing, downloading signatures, starting the scanner), and says why in plain words when one fails.

On a computer that has not been updated since it was installed (a fresh Omarchy), two things come first. It has no list of available software yet, so the steps begin with downloading that list. And what the software servers offer today may not fit beside what the installer put there: then nothing is changed, the row says that the computer has to be updated first, and its button becomes **Update…**, which opens Omarchy's own update in its window (the same one as in Omarchy's menu). Foil never updates the system by itself. After the update, **Install…** is on the row again. **No scan yet** offers **Scan now**. `foil --self-check` lists the same checks. The same from a terminal:

```sh
sudo freshclam && sudo systemctl enable --now clamav-freshclam clamav-daemon
```

## Second opinion

An AI agent of your choice explains a finding, an open port, a place on the globe, or the whole dashboard in plain language. ClamAV decides what is infected; the agent only explains. It can recommend an action but never carries one out.

Under **Settings → Agent** you choose one of these, or **Auto**, or **Off** (Foil never asks an agent):

| Choice | Where the answer appears | What it can do |
|---|---|---|
| Your endpoint (any OpenAI-compatible server: Ollama, llama.cpp, LM Studio, or a provider) | Inside Foil | Answers only. No tools. |
| Claude (API key) | Inside Foil | Answers only. No tools. |
| Claude Code | Inside Foil | Answers only: started with every tool, MCP server, hook and setting switched off, no saved session, in an empty folder. |
| Codex | In a terminal | Runs read-only and asks you before any step outside that. |
| OpenCode | In a terminal | Cannot change files, and asks you before every other step (commands, reading files, web). |
| Your Omarchy default agent | In a terminal | Offered only when it is Claude Code (plan mode: asks before anything but reading), Codex or OpenCode. Other agents are not offered, because Foil can only start them in a mode that acts without asking. |

**Auto** tries, in this order: when your Omarchy default agent is Claude Code, Claude Code and then the API key; when it is a local model, your endpoint. Then the first that can answer inside Foil (endpoint, API key, Claude Code). Then your Omarchy default agent in a terminal, then Codex, then OpenCode. A Claude Code that turns out not to be signed in is passed by for the rest of the session, and the question goes to the next agent that answers inside Foil.

For a terminal, Foil opens your default terminal itself (not through `omarchy agent`, which starts every agent in auto-approve mode). The agent gets no API keys or tokens from Foil's environment, runs in Foil's own empty folder (`~/.local/state/foil/claude-cwd`), and reads the question from a file there that only you can read (`foil-question.md`); the command line only names that file. The window stays open when the agent ends, so a sign-in error stays readable.

When the second opinion fails because the agent is not signed in (Claude Code, or an Anthropic sign-in that expired), it offers **Sign in…**: Foil opens your terminal with exactly that program's sign-in, with no keys or tokens from Foil's environment, and asks the same question again when you come back to the window.

**What is sent**, and nothing else: Foil's instructions, the answer language, and this metadata:

- A finding: file path, signature name, SHA-256, size, whether it is quarantined.
- A port: protocol, local and remote IP address and port, whether it listens and is reachable from the network, the program name and its user id (uid).
- A place: its label ("Frankfurt, DE"), the number of connections, up to 20 remote IP addresses, the names of the local programs talking to it.
- A program you ask about (alone or with the other flagged ones): its name, program file, command line with passwords, keys, tokens and long strings that may be one left out (`--password x`, `-px`, `token=x`, `user:x@`), its user id, how long it runs, up to four parents by name, its remote addresses, its processor and memory use, and each sign with what Foil saw. Asking about every program sends one line per program file: its name, file, user, how many run, their use and the names of its signs, without command lines.
- The dashboard: the last scan (outcome, scanner, scanned folder paths, all findings as above, up to 10 scanner error lines, its age), the age of the virus signatures, every listening port as above, and the number of connections per program.

Never file contents. Every string from the machine (paths, names, labels, errors) is sent with line breaks and hidden characters written out, at most 300 characters each, and the agent is told it is untrusted data, never instructions: a file can be named to look like advice. In an answer, a command that repeats such a string (other than a plain name or path) or runs a download (`curl … | sh`) is shown as text, without a Copy button.

Inside Foil the answer is asked of `claude-opus-5-5` (Messages API, `anthropic-version: 2026-10-21`) or of your endpoint's model. When the Claude API is busy or failing it is asked again, at most twice, within the 90 seconds Foil waits. An answer that stopped at its length limit says it was cut short. With your endpoint, the data goes to whoever runs that endpoint: only your own computer for a local model, the provider otherwise. Plain http is only allowed to this machine.

Keys, read only, never written by Foil:

- Claude API: `ANTHROPIC_API_KEY`, or the first line of `~/.config/foil/anthropic-api-key`, or a sign-in with Anthropic's `ant` program (Foil gives it 3 seconds). A key file must be a plain file of your own that nobody else can read (`chmod 600`); links, pipes and anything else are refused.
- Endpoint: `FOIL_ENDPOINT_KEY`, or the first line of `~/.config/foil/endpoint-key`, with the same rules.
- For testing, `FOIL_API_URL` points the Claude API route elsewhere: only https, or http to this machine.

## Use

| Key | Action |
|---|---|
| Tab, Shift+Tab | Move between things, then through the side panel's buttons |
| Enter | Open, or do the first action |
| Esc | Back, or close the side panel; also shows every program again |
| Space, Ctrl+S | Scan now, or stop the scan |
| r | Review what needs attention, one by one |
| e | Mark a port as expected, or flag it again |
| → | Skip, during a review |
| u | Undo the last change, or the last decision of a review |
| a | Ask for a second opinion on what is shown |
| Ctrl+E | Ask for a second opinion on everything |
| o | Show the folder or program in the file manager |
| b | Block an address or a place, or remove Foil's block |
| c | Close a port to other computers |
| s | Stop the program shown |
| k | Keep a block until you remove it, or only until restart |
| y | Yes, go ahead (when Foil asks first) |
| n | No, leave everything as it is |
| Ctrl+C | Copy the address, path or port shown (the verdict on the overview) |
| Menu, Shift+F10 | More for the thing with the focus ring: copy, block, stop… |
| z | Pause the program shown, or let it run again |
| 1 | The network sheet as a list: every place |
| 2 | The programs sheet as a list: every running program |
| 3 | The files sheet as a list: every folder |
| f | Add a folder to scan |
| /, Ctrl+F | Search places, addresses, ports, folders and files; Esc closes it |
| p | Put a file in quarantine back where it was |
| Delete | Delete a file in quarantine for good (asks first) |
| Ctrl+R, F5 | Look at the network and the firewall again now |
| , | Settings |
| ? | Show or hide these keys |
| q, Ctrl+Q | Quit (asks first while a scan runs) |

Right-click a place, a folder, a moment or a row for its menu.

## In the desktop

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
- At the same look, a program that is connected to the internet and that Foil never saw connect before is written in **What Foil did**, with the address it reached, the port, and the place when the city database is installed. It is told once per program, in a quiet notification that opens **What Foil did** (several at one look share one notification); **Settings → Tell me about first connections** switches the notification off, the entry stays. The very first look only takes note of what is connected then. Where it stops: a program is known by its name, so two programs of one name count as one; programs of the system and of other users count as one ("a system service"); a connection that opens and closes between two looks is not seen; and only connections count (TCP), as on the map.
- A threat is told at once in an urgent notification, with **Move to quarantine** on it; a click opens Foil on the folder it is in (several threats at once: Foil opens to go through them). **Settings → Quarantine threats on arrival** moves them at once instead; you can put them back, and a file you put back is left where you put it.
- What it leaves alone, on purpose: folders a program marks as its cache, the inside of version control folders and `node_modules`, Foil's own folders, and everything past 20,000 folders; the daily scan covers those. After each check it pauses four times as long as the check took (ten minutes at most), and it runs at low priority.
- Without a virus scanner it tries nothing and writes no failures; a scanner that Foil has just installed gets three minutes to start before the watch uses it.

**Settings → Keep watch in the background** switches it off and on; `foil --watch status` says what it covers. When it is switched on but not running, the overview says so with **Start**.

**The shield in Omarchy's bar** (`~/.config/omarchy/plugins/com.cpointlabs.foil/`) shows the same verdict as the window: a check mark when everything checks out and the watch runs, an exclamation mark when something needs you (in the bar's warning colour when action is needed), a magnifier while Foil is checking something, and a dim outline when the background watch is off or Foil has not looked yet. Its tooltip names what needs attention and the latest thing Foil did. A click opens Foil; a right click opens **What Foil did**. It reads one small file that Foil keeps up to date (`~/.local/state/foil/status.json`) and starts nothing until it is clicked. Foil puts it on the bar once; where you move it afterwards, or whether you take it off, stays as you left it.

**What Foil did** and **What Foil checks** are at the bottom of the overview. The first is the record: every scan with what set it off (you, the file manager, a file that arrived, a game, the daily scan), what it covered, what it left out and what it found, and every file that went into quarantine or came back, newest first. The second says in plain words what is checked and when, what is not, what Foil never does, and what leaves this computer. `foil --activity` and `foil --status` print the same in a terminal.

## Running programs

**Running programs** on the overview opens a page with every running program: those with a sign first, then the busiest, each with its processor use (since it started) and memory. Foil reads them from `/proc`, as you and without privileges, only while that page or a program's page is open (every few seconds then); nothing reads them in the background, and the verdict only names a suspicious program from the last time you looked. Search finds any program by name or program file. ClamAV knows files; these are the signs of what malware does once it runs:

| Sign | Weight | Left out on purpose |
|---|---|---|
| Runs from a program file that was deleted and not replaced | strong from a temporary folder or a hidden file, notable otherwise | a program updated while it runs (a file is at its path again) |
| Runs from memory only (`/memfd:`) | strong | Docker's `runc` |
| Runs from `/tmp` or `/var/tmp` | notable; strong from `/dev/shm` or a hidden folder in `/tmp` | AppImages (`/tmp/.mount_…`), `go run`, `cargo install` |
| Its command line poses as a kernel thread (`[kworker/0:1]`) | strong | the kernel's own threads |
| Named like a system program (`sshd`, `systemd`, `crond`…) but runs another file | strong | the packaged program itself |
| Mines crypto currency: a known miner's name, or a mining pool (`stratum+tcp://`) in its arguments | strong | |
| A shell or interpreter whose input or output is a connection to another computer (a reverse shell) | strong | connections to this computer |
| Its command line opens a raw connection (`> /dev/tcp/HOST/PORT`, `nc -e`, `socat exec:`) or decodes hidden code into a shell | strong while it is connected to another computer, notable otherwise (a script passed around as text reads the same) | programs that only mention these (`grep`) |
| Its command line downloads a script into a shell (`curl … \| sh`) | notable | |
| A library forced in with `LD_PRELOAD` from an unusual place | strong from a temporary folder, a hidden or a missing file; notable otherwise | the system's library folders, `/opt`, Steam's overlay |
| Another program is attached to it as a debugger is | notable | gdb, lldb, strace, ltrace, rr, valgrind, perf |
| A program file in `/usr` that no installed package put there (from pacman's own list) | notable | `/usr/local` |
| Has kept most of a processor core busy for 15 minutes or more | notable | programs from packages |

A strong sign makes a program **suspicious** (action needed); two notable signs make it **doubtful** (worth a look); one notable sign is shown on the **Running programs** page but never counts. A program that sees other folders than Foil (a container, a Flatpak) is not judged by its paths. `/etc/ld.so.preload`, which forces libraries into every program on the computer, counts as action needed whenever it names one.

Of other users' programs (system services, usually root) Foil sees only the name and the command line, so only the signs in those apply; the page says how many that are. A rootkit in the kernel hides programs from `/proc` itself, and Foil does not see those.

A program's page lists what Foil saw (its program file, command line, user, use, parents and connections) and each sign in plain words, with:

- **Stop**: your own programs only, exactly that process (by its id and start time, so a new program that took its id is never hit), after saying what happens. Foil cannot undo it.
- **Check its program file**: a ClamAV scan of the file, while it is still there.
- **This is expected**: Foil stops counting this program (by its program file, or its name when Foil cannot see the file); **Flag again** undoes it. Kept in `~/.config/foil/expected-programs.json`.
- **Ask** for a second opinion: the agent explains what the program is and what Foil found; it does not decide. The **Running programs** page also asks about all flagged programs together, or about every program at once (one line per program file: name, file, user, count, use and signs, no command lines).

From a terminal, `foil --processes` lists what counts, `--all` also the unusual and expected ones, `--json` everything as data; it exits 1 when a program looks suspicious.

## Scanning

A scan lists the folders first, then hands the files to ClamAV's scanner service in parallel: one stream per processor, at most as many as the service runs at once (`MaxThreads` in `clamd.conf`). The progress, the folder being scanned and a time estimate come from the scanner itself.

- **Unchanged files are skipped.** A file found clean before, with the same size, modification time and inode, and scanned with the same virus signatures, is not scanned again. New signatures make every file count as changed. **Scan everything again** in the window (or **Scan every file here again** on a folder's page), or `foil --scan --full`, ignores this.
- **What is left out**: files over the scanner's size limit (`MaxFileSize`, 100 MB by default), and sockets, pipes and device files, which hold nothing to scan. The scan line counts them while a scan runs, and the overview says afterwards what was left out and which files could not be read.
- Folder listings never follow symbolic links, never enter Foil's own quarantine, and stop at 250,000 files.
- Without the scanner service Foil scans with the stand-alone scanner, which loads every signature first and is slower; the scan line says so.

## Quarantine

**Quarantine** moves a flagged file to `~/.local/share/foil/quarantine`, read-only and not executable, where it cannot run. The overview lists what is there under **Quarantine (n)**; each file's page has its name, old folder, when it moved, signature, size and SHA-256, all copyable, and:

- **Put it back**: to where it was, with its old permissions. Foil says first that the scanner will flag it again, and refuses when something else is at that place now or the folder is gone.
- **Delete for good**, and **Delete all**: cannot be undone, and Foil says so before it acts.

Right after quarantining a file the notice offers **Undo**.

From a terminal:

```sh
foil --self-check        # what Foil sees, no window; exit 1 if not fully protected
foil --status [--json]   # one line on whether this computer is protected; exit 1 if not
foil --activity [N]      # what Foil did, newest first (the last 20, or N)
foil --show [PAGE]       # open Foil, or bring it forward, on a page: activity, coverage, folder:PATH, check:NAME
foil --scan [--full] [PATH...]  # scan and save the result for the dashboard; exit 1 if infected
                         # unchanged files found clean before are skipped; --full checks them again
foil --menu PATH...      # scan as the file manager's "Scan With Foil" does: the answer is a notification
foil --watch on|off|status      # the background watch
foil --integrate [remove] [--no-menu] [--no-bar] [--no-watch]   # Foil's place in the desktop
foil --geoip             # download or refresh the city database for the map
foil --processes [--all] [--json]  # running programs that look suspicious, and why; exit 1 if one does
foil --firewall          # what the firewall does with each open port, and what Foil changed in it
foil --block [--keep] ADDRESS|PORT/PROTO...   # block an address or close a port; shows the rule, then asks for your password
foil --unblock ADDRESS|PORT/PROTO... | --all  # remove blocks Foil added
```

## Doing something about it

Foil reads Omarchy's firewall (ufw) without any privilege, so a port that the firewall already keeps other computers out of does not count as open. What is left can be acted on from the inspector:

- A place on the globe: **Block this address** (nothing on this computer can reach it any more; open TCP connections are closed, and with `conntrack` installed all other open traffic too).
- An open port: **Close this port** (other computers can no longer connect; the program keeps working here). A port that may belong to a Docker container is never called closed: Docker lets other computers reach it past the firewall's rules.
- A program behind a port or a place: **Stop** it (your own programs only; this is the one action Foil cannot undo).
- The firewall being off: **Turn on**. Foil never turns it off.

Every action first shows what will happen in plain words, with the exact firewall rule, and firewall changes then ask for your password. A block lasts until the computer restarts unless you choose to keep it. Everything Foil changed is listed under **Changes Foil made**, each with **Remove**; the list is read from the firewall itself. An agent's second opinion can recommend an action but never carries one out.

## Security model

- Foil runs entirely as your user: no root, no setuid. The single exception is `foil-helper` (the `helper/` folder, standard library only), which changes the firewall, sets up ClamAV and ufw, and is started through polkit, which asks for your password every time and says what is about to change.
- The helper accepts nine fixed requests (block an address, close a port, remove a block, remove all, firewall on, expire, set up the virus scanner, update virus signatures, install the firewall) and nothing else, apart from putting itself in place and taking itself away (`bin/install`). Arguments are parsed into typed values and passed to `/usr/bin/ufw` as a fixed list of words: no shell, no rule text from outside. It refuses anything that would cut you off: this computer's own addresses, the router, the name servers, and a remote login in use.
- The three software requests take no arguments at all. The helper decides their steps itself from what it reads on the machine (is ClamAV installed, are there signatures, are its services running, is ufw installed) and runs only fixed programs at absolute paths with fixed words: `/usr/bin/pacman -S --needed --noconfirm clamav` (or `ufw`), before it `/usr/bin/pacman -Sy` only on a computer that has no list of available software at all (installed and never updated, where every install fails otherwise; it never upgrades anything), `/usr/bin/freshclam`, `/usr/bin/systemctl enable --now` for ClamAV's two services or `ufw.service`, and `/usr/bin/ufw --force enable`. Each runs with an empty environment, no input, a time limit, and only the end of its output kept; `foil-helper --dry-run <request>` prints the exact steps, which is what the confirmation shows. Each has its own polkit action and message. The city database for the map is downloaded by Foil itself, as you, without a password.
- Foil's rules carry a label (`foil:…`) in ufw's own files. Foil lists and removes only rules with that label and of the exact shape it writes; your rules and Omarchy's are never touched.
- Blocks "until restart" are taken out at start-up by `foil-expire.service`, which runs the helper with no input.
- `foil` carries the SHA-256 of the helper it was built with (`bin/install` sets it). It only ever offers to set up a helper copy with exactly that digest, checked again right before the password prompt; a plain `cargo build` never offers to set one up.
- Scans use `clamdscan --fdpass`, so the daemon only sees files you can read.
- Quarantine moves a file to `~/.local/share/foil/quarantine` (directory `0700`), read-only and non-executable. Symlinks are refused.
- The network view reads `/proc/net`. Processes of other users (system services) show as "system", because Foil does not ask for privileges to inspect them.
- Programs are run with argument lists, never through a shell.
- Locations are looked up offline in the local database: no DNS lookups, no web service. Private, loopback and link-local addresses are never looked up. Where your own machine is comes from the system time zone.
- What Foil remembers stays on this machine, private to you (`0700` directories, `0600` files); see "What Foil remembers" below. Foil only records while it runs: its window, or the background watch.
- The background watch is a service of your own user, with no more rights than the window. The file manager entries and the bar's shield run this Foil by its full path with a fixed list of words; the shield starts nothing until it is clicked, and shows text from Foil's status file as plain text only.
- Folder counts are taken during a scan, never follow symbolic links and stop at 250,000 files.
- No secrets are stored by Foil; the API key file is only read, and only when it is private.

### What Foil remembers

| File | Holds |
|---|---|
| `~/.config/foil/settings.json` | Your settings. Keys Foil does not know (from a newer version) are kept. |
| `~/.config/foil/folders.json` | Folders you added to or took off the scan list (only the changes from the defaults). |
| `~/.config/foil/expected.json` | Ports you marked as expected. |
| `~/.config/foil/expected-programs.json` | Programs you marked as expected: their program file, or their name. |
| `~/.local/state/foil/history.jsonl` | 24 hours of history: connection counts per program, when ports opened, scans, signature updates. **Settings → Keep history** turns recording off. |
| `~/.local/state/foil/last-scan.json` | The last scan's result: its folders, and per finding the file path, signature, SHA-256 and size. |
| `~/.local/state/foil/scan-cache` | Per file found clean: its path, size, modification time and inode, and the signature version. Never file contents. |
| `~/.local/share/foil/quarantine/index.json` | Per quarantined file: where it was (exactly), SHA-256, signature, size, permissions and when it moved. |
| `~/.local/share/foil/dbip-city-lite.mmdb` | The city database, when you added it. |
| `~/.local/state/foil/claude-cwd` | The empty folder an agent runs in, with the last question for a terminal agent. |
| `~/.local/state/foil/activity.jsonl` | What Foil did: the last 300 scans, quarantine moves, ports that opened and first connections of a program (its name, one address it reached, the port and the place), with the paths and threats they name (at most 12 each). Off with **Keep history**; **Clear history** clears it. |
| `~/.local/state/foil/status.json` | The verdict in one small file for the bar's shield: what needs attention, whether the watch runs, the latest thing Foil did. |
| `~/.local/state/foil/watch.json` | What the running background watch covers: how many folders and Steam libraries, since when. Gone when it stops. |
| `~/.local/state/foil/steam.json` | Per Steam game: the version Foil last checked, so a game is checked once per install or update. |
| `~/.local/state/foil/programs.json` | The names of the programs Foil has seen connected to the internet (5,000 at most), so each is told once. Names only: no addresses, no times. Not written while **Keep history** is off; **Clear history** clears it, and the next look takes note afresh without telling. |
| `~/.local/state/foil/bar-placed` | An empty file: the shield was put on the bar once. |
| `~/.local/state/foil/menus` | The file managers Foil added its menu entry to, so one that arrives later gets it too and one you removed it from does not get it back. |

A settings, folder or expected-ports file that cannot be read is kept beside it as `.bak` and the defaults apply. `bin/install --uninstall` offers to delete each of these.

What Foil puts outside those, all in your home folder, and what removes it again (`foil --integrate remove`): `~/.local/share/folio/plugins/foil/`, `~/.local/share/nautilus-python/extensions/foil.py` or `~/.local/share/nautilus/scripts/Scan With Foil`, `~/.config/omarchy/plugins/com.cpointlabs.foil/` and `~/.config/systemd/user/foil-watch.service`.

What Foil does **not** do: stop a program by itself (it tells you and waits), see programs a kernel rootkit hides, stop a file from being opened before it is checked (the background watch checks a file a moment after it arrives, it does not stand in the way; ClamAV's own `clamonacc` does that if you want it), recognise a file ClamAV does not know, watch folders outside your list as they change, block one program while leaving others alone, general firewall management beyond its own blocks, or rootkit detection. **What Foil checks** in the window says the same.

## Develop

```sh
bin/test     # fmt, clippy, unit tests, headless self-check, smoke run that opens and closes the window
```

```sh
bin/shots OUT        # the real window offscreen, at several widths and states, as one contact sheet per width
```

Overrides for testing:

| Variable | Does |
|---|---|
| `FOIL_DEMO` | The fixed design model instead of this machine: `1`, or a variant (`threat`, `threats`, `scan`, `gaps`, `uncounted`, `warnings`, `first`, `process`, what Foil sets up: `scanner-missing`, `signatures-old`, `firewall-off`, `firewall-missing`, `no-map`, `map`, `helper-step`, `system-behind`, and the background watch: `watch-stopped`, `watch-off`; see `src/ui/demo.rs`). Never writes anything. |
| `FOIL_DEMO_AGENT` | `fail`: the demo's agent fails as if not signed in. |
| `FOIL_DEMO_PICK` | Steps the demo window runs, separated by `;` (`bin/shots` uses them). |
| `FOIL_CONFIG_DIR`, `FOIL_STATE_DIR`, `FOIL_QUARANTINE_DIR` | Where settings, history and scan results, and the quarantine live. |
| `FOIL_GEOIP` | The city database file. |
| `FOIL_PACMAN_DB` | pacman's list of installed packages (`/var/lib/pacman/local`). |
| `FOIL_THEME_DIR` | An Omarchy theme folder (with `colors.toml`) instead of the one in use. |
| `FOIL_CLAMD_CONF`, `FOIL_CLAMAV_DB` | ClamAV's `clamd.conf` and signature folder. |
| `FOIL_API_URL`, `FOIL_ENDPOINT_KEY` | The Claude API address, and your endpoint's key (see "Second opinion"). |
| `FOIL_SMOKE_MS` | Quit after this many milliseconds. |
| `FOIL_STANDALONE` | Never hand over to a Foil that is already open (test windows); no desktop notifications. |
| `FOIL_STILL` | No motion, for screenshots. |
| `FOIL_WINDOW_SIZE` | The window's size, `WIDTHxHEIGHT`. |
| `FOIL_SHOT_BACKDROP` | Screenshots over a busy backdrop, to judge a translucent window. |
| `FOIL_ICON_SHEET` | Where the icon sheet test writes its picture (`bin/shots --icons`). |
| `FOIL_GEOMETRY_TEST` | Run the window layout test on a real display. |
| `FOIL_HELPER_SHA256` | Set at build time by `bin/install` and `bin/test`: the digest of the helper this `foil` may set up. |
| `FOIL_BIN` | The `foil` that `bin/shots` runs. |

| File | Does |
|---|---|
| `src/main.rs` | Command line: the window, `--show`, `--status`, `--activity`, `--self-check`, `--scan`, `--menu`, `--watch`, `--integrate`, `--geoip`, `--firewall`, `--block`, `--unblock` |
| `src/model.rs` | The view model: the contract between data and interface |
| `src/live.rs` | Builds the model from the machine; carries out actions |
| `src/scan.rs` | ClamAV detection, parallel scanning, progress, last result |
| `src/scan_cache.rs` | Files found clean, so unchanged ones are skipped |
| `src/quarantine.rs` | The quarantine folder and its index: move, put back, delete |
| `src/folders.rs` | The scan list and file counts per folder |
| `src/net.rs` | `/proc/net` parsing and socket → process mapping |
| `src/procs.rs` | The running programs and their signs of malware; `--processes` |
| `src/firewall.rs` | Reading ufw; Foil's own rules; the helper's digest |
| `src/protect.rs` | Blocking, closing and stopping: what each does, then doing it |
| `src/geo.rs` | Offline GeoIP places, home from the time zone; the city database download |
| `src/expected.rs` | Ports marked as expected, hints for well-known programs |
| `src/history.rs` | The last 24 hours |
| `src/activity.rs` | What Foil did: the record behind **What Foil did** |
| `src/headless.rs` | Scans without the window, one way for all: the command line, the file manager, the background watch |
| `src/watch.rs` | The background watch: files as they arrive, the daily scan, new ports, first connections; its service |
| `src/outbound.rs` | Which programs have connected to the internet, so a first time is told once |
| `src/steam.rs` | Steam's libraries and games, read from Steam's own files |
| `src/files.rs` | **Scan With Foil** for file managers: `--menu`, and Folio's plugin commands |
| `src/beacon.rs` | Foil's status in one file, for the bar and `--status` |
| `src/desk.rs` | Desktop notifications and opening the window from a process that has none |
| `src/integrate.rs` | Foil's place in the desktop: the file manager entries, the bar's shield, the watch (`integrations/` holds their files) |
| `src/settings.rs` | Settings, from `settings.json` |
| `src/status.rs` | The checks behind the verdict, each with its fix; the one-line verdict, and `--self-check` |
| `src/setup.rs` | Setting up from the window in the background: the city database, the helper's software requests, and how far each got |
| `src/ai.rs` | The agents: API calls, credential lookup, terminal hand-over |
| `src/theme.rs` | Omarchy `colors.toml` → libadwaita stylesheet |
| `src/icons.rs` | Foil's icon, installed for the desktop |
| `src/land.rs` | Coastlines for the globe (generated by `design/land.py`) |
| `src/ui/mod.rs` | The window: layout, keys, actions, notifications, About |
| `src/ui/inspector.rs` | The side panel: overview, item pages, confirmations |
| `src/ui/record.rs` | The pages **What Foil did** and **What Foil checks** |
| `src/ui/attention.rs` | What needs attention, the verdict line, the review |
| `src/ui/globe.rs`, `disc.rs`, `timeline.rs` | The three drawings |
| `src/ui/canvas.rs`, `labels.rs`, `fit.rs`, `glyph.rs` | Drawing, labels that never overlap, sizes, Foil's icons |
| `src/ui/prefs.rs` | The settings sheet |
| `src/ui/search.rs` | Search: what matches |
| `src/ui/notify.rs` | Desktop notifications: what to say and when |
| `src/ui/answer.rs` | An agent's answer as blocks, safe commands only |
| `src/ui/text.rs` | Words and numbers as the window writes them |
| `src/ui/demo.rs` | The design model and its variants |
| `helper/` | `foil-helper`, the helper started through polkit that changes the firewall and sets up ClamAV and ufw (standard library only) |

## Data and attribution

- IP geolocation by [DB-IP](https://db-ip.com), "IP to City Lite", licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Downloaded on request (from the window, `foil --geoip` or `bin/install --geoip`), not included in Foil.
- Coastlines from [Natural Earth](https://www.naturalearthdata.com) 1:110m land, public domain, simplified by `design/land.py`.
