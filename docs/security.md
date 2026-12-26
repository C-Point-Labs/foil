# Security model

- Foil runs entirely as your user: no root, no setuid. The single exception is `foil-helper` (the `helper/` folder, standard library only), which changes the firewall, sets up ClamAV and ufw, and is started through polkit, which asks for your password every time and says what is about to change.
- The helper accepts nine fixed requests (block an address, close a port, remove a block, remove all, firewall on, expire, set up the virus scanner, update virus signatures, install the firewall) and nothing else, apart from putting itself in place and taking itself away (`bin/install`). Arguments are parsed into typed values and passed to `/usr/bin/ufw` as a fixed list of words: no shell, no rule text from outside. It refuses anything that would cut you off: this computer's own addresses, the router, the name servers, and a remote login in use.
- The three software requests take no arguments at all. The helper decides their steps itself from what it reads on the machine (is ClamAV installed, are there signatures, are its services running, is ufw installed) and runs only fixed programs at absolute paths with fixed words: `/usr/bin/pacman -S --needed --noconfirm clamav` (or `ufw`), `/usr/bin/freshclam --log=/var/log/clamav/foil-freshclam.log`, `/usr/bin/systemctl enable --now` for ClamAV's two services or `ufw.service`, and `/usr/bin/ufw --force enable`. Each runs with an empty environment, no input, a time limit, and only the end of its output kept; `foil-helper --dry-run <request>` prints the exact steps, which is what the confirmation shows (updating the signatures has none: the password prompt says what it is for). On a computer that has no list of available software yet (installed and never updated) the helper installs nothing and says that the system has to be updated first: fetching only that list would leave a half-updated system. Each has its own polkit action and message. The city database for the map is downloaded by Foil itself, as you, without a password.
- Foil's rules carry a label (`foil:…`) in ufw's own files. Foil lists and removes only rules with that label and of the exact shape it writes; your rules and Omarchy's are never touched.
- Blocks "until restart" are taken out at start-up by `foil-expire.service`, which runs the helper with no input.
- `foil` carries the SHA-256 of the helper it was built with (`bin/install` sets it). It only ever offers to set up a helper copy with exactly that digest, checked again right before the password prompt; a plain `cargo build` never offers to set one up. This guards against a stale or mismatched copy. It does not guard against a program that runs as you: such a program can write both the copy and the `foil` that carries the digest, so it could replace the two together.
- Installing and updating trust the GitHub repository; see "What an update trusts" below.
- Scans use `clamdscan --fdpass`, so the daemon only sees files you can read.
- Quarantine moves a file to `~/.local/share/foil/quarantine` (directory `0700`), read-only and non-executable. Symlinks are refused.
- The network view reads `/proc/net`. Processes of other users (system services) show as "system", because Foil does not ask for privileges to inspect them.
- Programs are run with argument lists, not through a shell, with two exceptions, both fixed text that Foil carries itself: `foil --update` and `foil --uninstall` run Foil's own install scripts (`bin/get` and `bin/install`) with `bash -c`, and **Restart** after an update uses a one-line `/bin/sh` script that waits for the old Foil to close. Nothing Foil reads from this computer, such as a file name, becomes part of a script.
- Pausing, resuming and stopping a program are signals sent as you, to exactly one process of your own, checked by its id and start time right before; never to Foil itself or to what the desktop stands on.
- Removing Foil from its window runs that same `foil --uninstall`, with `pkexec` in place of `sudo` for the one step that needs root: the installed helper taking away its blocks and itself. It has a polkit action and message of its own, and the password is asked every time. When the password is not given, nothing is removed.
- Uninstalling a program goes through no helper of Foil's: Foil asks pacman which package owns a file, accepts only a plain package name as the answer, and opens your terminal with `sudo pacman -Rns -- <package>`. What is removed is decided there, between you and the package manager.
- A file goes to quarantine by your own choice only when it is a regular file that you own, never a link; the system's files and other users' are refused.
- Locations are looked up offline in the local database: no DNS lookups, no web service. Private, loopback and link-local addresses are never looked up. Where your own machine is comes from the system time zone.
- What Foil remembers stays on this machine, private to you (`0700` directories, `0600` files); see "What Foil remembers" below. Foil only records while it runs: its window, or the background watch.
- The background watch is a service of your own user, with no more rights than the window. The file manager entries and the bar's mark run this Foil by its full path with a fixed list of words; the mark starts nothing until it is clicked, and shows text from Foil's status file as plain text only.
- Folder counts are taken during a scan, never follow symbolic links and stop at 250,000 files.
- No secrets are stored by Foil; the API key file is only read, and only when it is private.

## What an update trusts

`foil --update` and the button in the window ask `github.com/C-Point-Labs/foil` for its newest release tag, fetch the source of that tag with git over HTTPS, and build it on this computer. The Rust packages it needs come from crates.io. While there is no release yet, the source is the `main` branch. An update only happens when you ask for it.

- **Checked:** the connection to GitHub (HTTPS), that the source is complete (git's own checksums), and that every Rust package is exactly the one named in `Cargo.lock`.
- **Not checked:** who made the release. Tags are not signed with a key that Foil knows, so whoever can push a tag to the repository decides what your next update builds. The first install trusts GitHub in the same way, and the script in that one line comes from `main`.
- **What that means for root:** the firewall helper is built from the same source. When it changed, the new one becomes root's at the next password prompt you accept, during an update in a terminal or the first time the window needs it.

To read a release before you take it, look at its tag on GitHub, or run `bin/install` from a copy of the source that you have read.

## What Foil remembers

| File | Holds |
|---|---|
| `~/.config/foil/settings.json` | Your settings. Keys Foil does not know (from a newer version) are kept. |
| `~/.config/foil/folders.json` | Folders you added to or took off the scan list (only the changes from the defaults). |
| `~/.config/foil/expected.json` | Ports you marked as expected. |
| `~/.config/foil/no-threat.json` | Flagged files you marked as no threat: path, signature, SHA-256, size and when. |
| `~/.config/foil/expected-programs.json` | Programs you marked as expected: their program file, or their name. |
| `~/.local/state/foil/history.jsonl` | 24 hours of history: connection counts per program, when ports opened, scans, signature updates. **Settings → Keep history** turns recording off. |
| `~/.local/state/foil/last-scan.json` | The last scan's result: its folders, and per finding the file path, signature, SHA-256 and size. |
| `~/.local/state/foil/scan-cache` | Per file found clean: its path, size, modification time, change time and inode, the day of that scan and the signature version. Never file contents. |
| `~/.local/share/foil/quarantine/index.json` | Per quarantined file: where it was (exactly), SHA-256, signature, size, permissions and when it moved. |
| `~/.local/share/foil/dbip-city-lite.mmdb` | The city database, once it is downloaded. |
| `~/.local/state/foil/claude-cwd` | The empty folder an agent runs in, with the last question for a terminal agent. |
| `~/.local/state/foil/activity.jsonl` | What Foil did: the last 300 scans, quarantine moves, ports that opened and first connections of a program (its name, one address it reached, the port and the place), with the paths and threats they name (at most 12 each). Off with **Keep history**; **Clear history** clears it. |
| `~/.local/state/foil/status.json` | The verdict in one small file for the bar's mark: what needs attention, whether the watch runs, the latest thing Foil did. |
| `~/.local/state/foil/watch.json` | What the running background watch covers: how many folders and Steam libraries, since when. Gone when it stops. |
| `~/.local/state/foil/pause.json` | Since when you paused the background watch. Gone when you resume it. |
| `~/.local/state/foil/steam.json` | Per Steam game: the version Foil last checked, so a game is checked once per install or update. |
| `~/.local/state/foil/programs.json` | The names of the programs Foil has seen connected to the internet (5,000 at most), so each is told once. Names only: no addresses, no times. Not written while **Keep history** is off; **Clear history** clears it, and the next look takes note afresh without telling. |
| `~/.local/state/foil/bar-placed` | An empty file: the mark was put on the bar once. |
| `~/.local/state/foil/menus` | The file managers Foil added its menu entry to, so one that arrives later gets it too and one you removed it from does not get it back. |

A settings, folder or expected-ports file that cannot be read is kept beside it as `.bak` and the defaults apply. `bin/install --uninstall` offers to delete each of these.

What Foil puts outside those, all in your home folder, and what removes it again (`foil --integrate remove`): `~/.local/share/folio/plugins/foil/`, `~/.local/share/nautilus-python/extensions/foil.py` or `~/.local/share/nautilus/scripts/Scan With Foil`, `~/.config/omarchy/plugins/com.cpointlabs.foil/` and `~/.config/systemd/user/foil-watch.service`.

## What goes over the network

| What | With | When |
|---|---|---|
| The details of what you ask about | The agent you chose | Only when you ask for a second opinion. [Exactly what is sent](second-opinion.md). |
| The city database for the map | db-ip.com | When Foil is installed or updated and the database is not there (`--no-map` leaves it out), and when you press **Download** or **Update**. |
| Virus signatures | clamav.net | Regularly and by themselves: ClamAV's own updater (`clamav-freshclam`) does this, and setting up the scanner from Foil switches it on. Also when you press **Update** in Foil. |
| ClamAV and ufw | Your system's package servers | When you let Foil install them. |
| Which Foil is the newest, its source, and the Rust libraries it is built from | GitHub and crates.io | When you install Foil, press **Check for updates** or **Update**, or run `foil --update`. |
| Whether you are signed in with Anthropic | Up to Anthropic's `ant` program | Only when you have `ant` and no Claude API key: Foil then asks that program now and then while its window is open. |

Only the first of these holds anything about your files, programs or connections. A server you download from does see your internet address, as with any download.

## What Foil does not do

What Foil does **not** do: stop, pause or remove a program by itself (it tells you and waits; only **Quarantine threats on arrival**, off until you switch it on, moves a flagged file without asking), see programs a kernel rootkit hides, stop a file from being opened before it is checked (the background watch checks a file a moment after it arrives, it does not stand in the way; ClamAV's own `clamonacc` does that if you want it), recognise a file ClamAV does not know, watch folders outside your list as they change, block one program while leaving others alone, general firewall management beyond its own blocks, or rootkit detection. **What Foil checks** in the window says the same.

---

[← Back to the README](../README.md)
