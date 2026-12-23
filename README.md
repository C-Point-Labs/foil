<div align="center">

<img src="data/com.cpointlabs.Foil.svg" width="88" alt="">

# Foil

**See what your computer is doing. Then do something about it.**

Security at a glance for [Omarchy](https://omarchy.org): your files, your running programs<br>
and your network, as three sheets in one window.

[![CI](https://github.com/C-Point-Labs/foil/actions/workflows/ci.yml/badge.svg)](https://github.com/C-Point-Labs/foil/actions/workflows/ci.yml)

[Install](#install) · [Made for Omarchy](#made-for-omarchy) · [What you see](#three-sheets-one-window) · [Acting on it](#do-something-about-it) · [Keys](#keys) · [Security model](docs/security.md)

<img src="docs/img/overview.webp" alt="Foil's window: a map of the places this computer talks to, above a sheet of running programs, above a sheet of scanned files, with the last 24 hours below and what needs attention on the right">

</div>

```sh
curl -fsSL https://raw.githubusercontent.com/C-Point-Labs/foil/main/bin/get | bash
```

> [!NOTE]
> **Foil is made for [Omarchy](https://omarchy.org)** (Arch Linux with Hyprland), and that is where it is tested and supported. It does not run on macOS or Windows. [Other Linux systems](#made-for-omarchy): partly, and by hand.

Foil is a native app (Rust, GTK 4, libadwaita) that answers one question, *is this computer all right?*, and lets you act on the answer without opening a terminal. It scans your files with ClamAV, watches every running program for what malware does, shows every connection and open port with the program behind it, and keeps doing so in the background. Nothing leaves your computer unless you ask an AI agent for a second opinion, and Foil itself never runs as root.

## Three sheets, one window

The drawing is the dashboard. Three sheets stand above each other, and threads tie them together: from a program file up to the program that runs from it, and from the program up to the places it talks to. Whatever you pick lights up with everything it is tied to; the rest steps back.

| | Sheet | What is on it |
|---|---|---|
| `1` | **Network** | A map of the places this computer talks to, with an arc per program. It frames itself on the places in use: Europe when that is all there is, the world when a connection goes to Asia. Ports open to other computers are flagged. |
| `2` | **Programs** | Every running program: a block per program, a pillar as tall as its processor use. Foil looks for what malware on Linux does and desktop programs do not: running from a deleted file or from memory only, posing as a kernel thread, mining, a shell steered from another computer, and [more](docs/programs.md). |
| `3` | **Files** | Your scanned folders, a strip per folder. A scan sweeps across it, a threat lights up where it was found, and the tray beside it is the quarantine. |

Below the sheets runs **the last 24 hours**: connections per program, ports opening, scans and signature updates. On the right is the one list that matters: **what needs your attention**, most urgent first.

<table>
<tr>
<td width="50%"><img src="docs/img/scan.webp" alt="A scan sweeping across the files sheet, with the folder being scanned and the time left"></td>
<td width="50%"><img src="docs/img/process-page.webp" alt="A suspicious program picked: its pillar in red, the thread to its program file, and its page with what Foil found and what you can do"></td>
</tr>
<tr>
<td align="center"><sub>A scan sweeps across your folders, with the time it has left.</sub></td>
<td align="center"><sub>A suspicious program: what Foil found, and what you can do about it.</sub></td>
</tr>
<tr>
<td><img src="docs/img/selected.webp" alt="A place picked on the map: only the programs that talk to it stay lit, and its page lists the addresses"></td>
<td><img src="docs/img/confirm.webp" alt="The page that asks before Foil changes anything: what happens in plain words, and the exact firewall rule"></td>
</tr>
<tr>
<td align="center"><sub>Pick a place: only the programs that talk to it stay lit.</sub></td>
<td align="center"><sub>Before Foil changes anything: what happens, and the exact rule.</sub></td>
</tr>
</table>

## Do something about it

Finding a problem is half the work. Every action is one key or one click away, says first what it will do in plain words, shows the exact rule or command, and tells you whether it can be undone.

| You see | You can | Undo |
|---|---|---|
| A place or an address you do not trust | **Block** it: nothing on this computer reaches it any more | **Remove**, or by itself at restart |
| A port open to other computers | **Close** it: the program keeps working here | **Remove**, or by itself at restart |
| A program you are not sure about | **Pause** it: it stands still and loses nothing | **Resume** |
| A program that has to go | **Stop** it | no |
| A program file of your own that should not run | **Quarantine** it: moved where it cannot run | **Put it back** |
| A program you no longer want | **Uninstall** the package it came from, in a terminal with the package manager's own command | install it again |
| A file the scanner flagged | **Move to quarantine**, then **put it back** or **delete it for good** | **Put it back** (not after deleting) |
| The firewall is off, the scanner is missing | **Turn on**, **Install**: Foil sets itself up from its window | |

Everything Foil changed is listed under **Changes Foil made**, each with **Remove**. More in [Doing something about it](docs/acting.md).

## And further

- **Review** (`r`): walk through everything that needs attention, one by one, deciding each.
- **Background watch**: while the window is closed, files are checked as they arrive, a game when Steam installed or updated it, your folders once a day; a port that newly opens and a program that connects to the internet for the first time are told. [More](docs/desktop.md)
- **In the desktop**: a shield in Omarchy's bar with the verdict at a glance, and **Scan With Foil** in the file manager's right-click menu (Folio, and Files). [More](docs/desktop.md)
- **A second opinion** (`a`): an AI agent of your choice (a local model, Claude, Claude Code, Codex, OpenCode) explains a finding, a port, a place, a program or the whole dashboard in plain language. It explains; it never acts. Off is a choice too. [More](docs/second-opinion.md)
- **Search** (`/`): places, addresses, ports, programs, folders, threats, quarantined files and Foil's own changes.
- **Sets itself up**: every check that is not fine has a row with a one-click fix: install the virus scanner, update its signatures, install or turn on the firewall, download the city database for the map.
- **Nothing hidden**: **What Foil did** lists every scan with what set it off, what it covered and what it left out. **What Foil checks** says what is covered, what is not, and what leaves this computer.
- **At home in Omarchy**: Foil follows the active theme and font and restyles itself live when you switch. Everything works from the keyboard.

## Install

On Omarchy:

```sh
curl -fsSL https://raw.githubusercontent.com/C-Point-Labs/foil/main/bin/get | bash
```

That gets what building needs (only what is missing, with pacman), puts the source in `~/.local/src/foil`, builds Foil and installs it into your home folder. Foil is then in the app launcher (Super+Space), its shield is in the bar, and the background watch runs. [Read the script first](bin/get) if you like; it is short.

Or by hand:

```sh
sudo pacman -S --needed git gtk4 libadwaita rust
```

```sh
git clone https://github.com/C-Point-Labs/foil.git && cd foil && bin/install
```

| | |
|---|---|
| **Update** | In the window: the gear, then **Check for updates** at the foot of the panel. When there is a newer Foil the button becomes **Update**: Foil gets and builds it in the background, says each step there, and **Restart Foil** opens the new one in place of the old. When there is none it says so, and there is no button. Or `foil --update` yourself. It gets the newest source, builds it and puts it in place; when you already have the newest, it says so and builds nothing. A build that fails leaves the Foil you have untouched. (The install line again does the same.) |
| **Remove** | In the window: the gear, then **Remove…** at the foot of the panel (it says what goes, then opens a terminal). Or `foil --uninstall` yourself. It takes away Foil, its place in the desktop, its firewall helper with every block Foil added, and the source it was built from, and asks about each thing Foil kept: your settings, the history, the quarantine, the city database. `--purge` deletes those without asking, `--keep-data` keeps them. It ends by saying whether Foil is really gone. |
| **Password** | Asked once, for the small helper that changes the firewall: the only part that runs as root. Decline it and Foil sets the helper up from its window the first time you block something. |
| **Virus scanner** | Foil scans with ClamAV, and installs it from its window when it is missing. |
| **Map** | The city database for the map (DB-IP, about 125 MB) is downloaded when you install (`--no-map` leaves it out; the window then offers it with one click). Lookups stay offline. |

Options, the first run and what each step does: [Installing, updating and removing](docs/install.md).

## Made for Omarchy

Foil is built on what Omarchy brings, and sets itself up with it:

| Foil uses | For | Without it |
|---|---|---|
| `pacman` | Installing the virus scanner and the firewall from the window, uninstalling a program's package, knowing which program files no package installed | You install ClamAV and ufw yourself; those rows and that sign are absent |
| `ufw` | Reading the firewall, blocking an address, closing a port | No firewall check and no blocking |
| systemd (user services) and polkit | The background watch; the password prompt for the firewall helper | No background watch; no firewall changes |
| `/proc` | Connections, open ports and running programs | Nothing: this is why Foil is Linux only |
| Omarchy's theme, bar and Folio | Foil in your theme's colours, the shield in the bar, **Scan With Foil** in the file manager | Foil looks like a plain libadwaita app; Files (Nautilus) still gets the menu entry |

So, where does it run?

| System | |
|---|---|
| **Omarchy** | Yes. Everything on this page, and the only system Foil is tested on by hand. |
| **Arch Linux and its relatives** (EndeavourOS, CachyOS, Manjaro) | Should work: the same package manager and the same paths. Without Omarchy there is no shield in the bar and no theme to follow. Not tested. |
| **Other Linux** (Fedora, Debian, Ubuntu) | Partly, and by hand. Foil builds and passes its tests on Ubuntu 24.04 on every push, and scanning, the network and the running programs need nothing of Arch. But the one-line install refuses without `pacman`, and nothing that installs or uninstalls software works. Install GTK 4.14+, libadwaita 1.5+, Rust 1.89+ and ClamAV yourself, then `bin/install`. Not supported. |
| **macOS, Windows, BSD** | No. Foil reads Linux's `/proc`, changes `ufw` and runs as a systemd service. |

## Keys

Foil is made to be driven from the keyboard. `?` shows these in the window.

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

## From a terminal

```sh
foil --status            # one line on whether this computer is protected; exit 1 if not
foil --self-check        # every check Foil does, no window
foil --scan [PATH...]    # scan, and save the result for the dashboard; exit 1 if infected
foil --processes         # running programs that look suspicious, and why
foil --activity          # what Foil did, newest first
foil --update            # the newest Foil from GitHub; builds nothing when you have it
foil --uninstall         # remove Foil; asks about your settings, history and quarantine
```

All of them, with the firewall commands: [Command line](docs/command-line.md).

## Privacy and security

- **Foil runs as you.** No root, no setuid. The one exception is `foil-helper`, a small program (standard library only) that changes the firewall and sets up ClamAV and ufw. It is started through polkit, which asks for your password every time, and accepts nine fixed requests and nothing else.
- **Nothing leaves this computer** unless you ask for a second opinion, and then only the metadata of what you asked about, never file contents. Foil asks GitHub for a newer version only when you press **Check for updates**: one anonymous question. Locations are looked up in a local database: no DNS lookups, no web service.
- **Foil asks first.** Every change says what it will do and shows the exact rule or command. Foil never stops, blocks or removes anything by itself, and an agent can recommend an action but never carries one out.
- **Your rules stay yours.** Foil's firewall rules carry its own label; it lists and removes only those.
- **What Foil remembers** stays on this machine, private to you, and is listed file by file.

The whole of it, with what Foil does *not* do: [Security model](docs/security.md).

## What Foil is not

Foil shows and acts; it does not stand in the way. It does not stop a file from being opened before it is checked (ClamAV's own `clamonacc` does that), does not recognise a file ClamAV does not know, does not see programs a kernel rootkit hides, and is not a general firewall manager. **What Foil checks** in the window says the same, in the same words.

## More

| | |
|---|---|
| [Installing, updating and removing](docs/install.md) | Options, the first run, the city database, the virus scanner |
| [Running programs](docs/programs.md) | Every sign Foil looks for, its weight, and what is left out on purpose |
| [Scanning and quarantine](docs/scanning.md) | What is scanned, what is skipped, where quarantined files go |
| [Doing something about it](docs/acting.md) | Every action, what it does and how it is undone |
| [Foil in the desktop](docs/desktop.md) | The file manager, the background watch, the bar's shield |
| [Second opinion](docs/second-opinion.md) | The agents, what each can do, exactly what is sent |
| [Security model](docs/security.md) | The helper, what Foil remembers, what it does not do |
| [Command line](docs/command-line.md) | Everything the window knows, from a terminal |
| [Developing Foil](docs/develop.md) | Tests, screenshots, the demo model, a map of the source |

## Develop

```sh
bin/test          # fmt, clippy, unit tests, the helper's tests, a headless self-check and a smoke run
```

```sh
bin/shots OUT     # the real window offscreen, at several widths and states, as contact sheets
```

`FOIL_DEMO=1 cargo run` opens the window on a fixed design model instead of this machine, and never writes anything. The pictures on this page are that model, taken by `bin/shots`. More in [Developing Foil](docs/develop.md); the design sources are in [`design/`](design/).

## Data and attribution

- IP geolocation by [DB-IP](https://db-ip.com), "IP to City Lite", licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Downloaded when Foil is installed (or from the window, or with `foil --geoip`), not included in Foil.
- Coastlines from [Natural Earth](https://www.naturalearthdata.com) 1:110m land, public domain, simplified by `design/land.py`.
- Virus scanning by [ClamAV](https://www.clamav.net).

## License

[MIT](LICENSE) © 2026 C-Point Labs.
