# Foil

Security at a glance for [Omarchy](https://omarchy.org). One window shows whether this computer is protected, and every check is one click away:

- **Virus scan**: ClamAV scans Downloads, Documents, Desktop and autostart folders (or any folder you pick). Findings can be quarantined.
- **Network monitor**: every listening port and active connection, with the process behind it. Ports open on all interfaces are flagged.
- **AI second opinion**: Claude explains a finding, a port, or the whole dashboard in plain language.

Foil follows the active Omarchy theme and font, and restyles itself live when you switch themes.

## Install

Foil needs GTK 4.14+, libadwaita 1.5+ and ClamAV (all in Omarchy / Arch).

```sh
sudo pacman -S --needed gtk4 libadwaita clamav rust
bin/install          # builds and installs to ~/.local; asks for your password once, for the firewall helper
```

This puts `foil` in `~/.local/bin` and adds Foil, with its icon, to the app launcher (Super+Space on Omarchy). Run it again to update. `bin/install --no-build` refreshes only the launcher entry and icon.

The one thing that needs your password is Foil's firewall helper, the small program that lets you block things from Foil (see "Security model"). Decline it and nothing is broken: Foil sets the helper up from its window the first time you block something. `bin/install --remove-helper` takes it away again, together with every block Foil added.

To see where connections go on the globe, add the free city database (about 125 MB, checksum verified; run it again monthly to refresh):

```sh
bin/install --no-build --geoip   # downloads DB-IP City Lite to ~/.local/share/foil/
```

Without it Foil works the same, but lists every connection under "Unknown location".

For fast scans, run the ClamAV daemon and keep signatures fresh (Foil falls back to the slower `clamscan` without it):

```sh
sudo freshclam && sudo systemctl enable --now clamav-freshclam clamav-daemon
```

## Claude

Foil picks the first of these that works:

1. `ANTHROPIC_API_KEY` in the environment, or a key in `~/.config/foil/anthropic-api-key` (must be `chmod 600`; Foil refuses it otherwise), or a login via `ant auth login`. Answers then appear inside Foil (model `claude-opus-5-5`).
2. Otherwise, if `omarchy` is installed, the question opens in your own coding agent via `omarchy agent prompt`.

Only metadata is ever sent: file paths, signature names, hashes, sizes, ports, process names. Never file contents.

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
| 0 | Globe back to its home view |
| f | Add a folder to scan |
| Ctrl+R, F5 | Look at the network and the firewall again now |
| , | Settings |
| ? | Show or hide these keys |
| q, Ctrl+Q | Quit (asks first while a scan runs) |

Right-click a place, a folder, a moment or a row for its menu.

From a terminal:

```sh
foil --self-check        # what Foil sees, no window; exit 1 if not fully protected
foil --scan [PATH...]    # scan and save the result for the dashboard; exit 1 if infected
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

- Foil runs entirely as your user: no root, no setuid. The single exception is `foil-helper` (the `helper/` folder, standard library only), which changes the firewall and is started through polkit, which asks for your password every time and says what is about to change.
- The helper accepts six fixed requests (block an address, close a port, remove a block, remove all, firewall on, expire) and nothing else. Arguments are parsed into typed values and passed to `/usr/bin/ufw` as a fixed list of words: no shell, no rule text from outside. It refuses anything that would cut you off: this computer's own addresses, the router, the name servers, and a remote login in use.
- Foil's rules carry a label (`foil:…`) in ufw's own files. Foil lists and removes only rules with that label and of the exact shape it writes; your rules and Omarchy's are never touched.
- Blocks "until restart" are taken out at start-up by `foil-expire.service`, which runs the helper with no input.
- `foil` carries the SHA-256 of the helper it was built with (`bin/install` sets it). It only ever offers to set up a helper copy with exactly that digest, checked again right before the password prompt; a plain `cargo build` never offers to set one up.
- Scans use `clamdscan --fdpass`, so the daemon only sees files you can read.
- Quarantine moves a file to `~/.local/share/foil/quarantine` (directory `0700`), read-only and non-executable. Symlinks are refused.
- The network view reads `/proc/net`. Processes of other users (system services) show as "system", because Foil does not ask for privileges to inspect them.
- Programs are run with argument lists, never through a shell.
- Locations are looked up offline in the local database: no DNS lookups, no web service. Private, loopback and link-local addresses are never looked up. Where your own machine is comes from the system time zone.
- What Foil remembers stays on this machine, private to you (`0700` directories, `0600` files): ports you marked as expected in `~/.config/foil/expected.json`, and 24 hours of history (connection counts, when ports opened, scans, signature updates) in `~/.local/state/foil/history.jsonl`. Foil only records while it runs.
- Folder counts are taken during a scan, never follow symbolic links and stop at 250,000 files.
- No secrets are stored by Foil; the API key file is only read, and only when it is private.

What Foil does **not** do: real-time (on-access) scanning, blocking one program while leaving others alone, general firewall management beyond its own blocks, or rootkit detection. ClamAV's own `clamonacc` covers on-access scanning if you want it.

## Develop

```sh
bin/test     # fmt, clippy, unit tests, headless self-check, smoke run that opens and closes the window
```

Overrides for testing: `FOIL_DEMO=1` (the fixed design model), `FOIL_GEOIP`, `FOIL_CONFIG_DIR`, `FOIL_THEME_DIR`, `FOIL_STATE_DIR`, `FOIL_QUARANTINE_DIR`, `FOIL_CLAMD_CONF`, `FOIL_CLAMAV_DB`, `FOIL_SMOKE_MS` (quit after N ms).

| File | Does |
|---|---|
| `src/theme.rs` | Omarchy `colors.toml` → libadwaita stylesheet |
| `src/scan.rs` | ClamAV detection, scanning, quarantine, last result |
| `src/net.rs` | `/proc/net` parsing and socket → process mapping |
| `src/ai.rs` | Claude API call, credential lookup, agent hand-over |
| `src/status.rs` | The one-line verdict |
| `src/model.rs` | The view model: the contract between data and interface |
| `src/live.rs` | Builds the model from the machine; carries out actions |
| `src/geo.rs` | Offline GeoIP places, home from the time zone |
| `src/expected.rs` | Ports marked as expected, hints for well-known programs |
| `src/history.rs` | The last 24 hours |
| `src/folders.rs` | File counts per scanned folder |
| `src/land.rs` | Coastlines for the globe (generated by `design/land.py`) |
| `src/ui.rs` | The dashboard |

## Data and attribution

- IP geolocation by [DB-IP](https://db-ip.com), "IP to City Lite", licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Downloaded on request by `bin/install --geoip`, not included in Foil.
- Coastlines from [Natural Earth](https://www.naturalearthdata.com) 1:110m land, public domain, simplified by `design/land.py`.
