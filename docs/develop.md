# Developing Foil

```sh
bin/test     # fmt, clippy, unit tests, headless self-check, smoke run that opens and closes the window
```

```sh
bin/shots OUT        # the real window offscreen, at several widths and states, as one contact sheet per width
```

## Making a release

People get a change when it is in a release, not when it is on `main`. A release is a tag named `vX.Y.Z`, and every Foil takes the one with the highest number at its next update.

1. Write what is new under `## X.Y.Z` at the top of `CHANGELOG.md` and commit it.
2. Run `bin/release X.Y.Z`. It puts the number in every file that carries it, checks that they agree, and prints the commands for the next step. It commits and pushes nothing itself.
3. Run what it printed: commit, tag, push `main`, wait until CI is green, push the tag.

Pushing the tag is the moment of release. GitHub then runs the checks again on the tag and makes a release page from the changelog. That page comes after the fact: a Foil that updates in the meantime already takes the tag. So wait for CI on `main` first.

- **A trial**: `bin/release 0.2.0-rc.1`. Nobody is offered it. `FOIL_REF=v0.2.0-rc.1 foil --update` installs it.
- **A fix for the last release**, without what is on `main`: `git switch -c fix v0.1.0`, commit the fix, then `bin/release 0.1.1`. CI runs on `main` and on pull requests, so open a pull request to have the fix checked before you push the tag. It also brings the fix to `main`.
- **A bad release**: never move or reuse a tag. Make the next one. A Foil that already has the bad one is only offered a higher number.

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
| `FOIL_API_URL`, `FOIL_ENDPOINT_KEY` | The Claude API address, and your endpoint's key (see [Second opinion](second-opinion.md)). |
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
| `src/main.rs` | Command line: the window, `--show`, `--status`, `--activity`, `--self-check`, `--scan`, `--scan-list`, `--menu`, `--folio` (for Folio's plugin), `--watch`, `--integrate`, `--geoip`, `--processes`, `--firewall`, `--block`, `--unblock`, `--update`, `--uninstall`, `--version`, `--help`; for testing an update without the window, `--update-check` and `--update-steps` |
| `src/model.rs` | The view model: the contract between data and interface |
| `src/live.rs` | Builds the model from the machine; carries out actions |
| `src/scan.rs` | ClamAV detection, parallel scanning, progress, last result |
| `src/scan_cache.rs` | Files found clean, so unchanged ones are skipped |
| `src/no_threat.rs` | Flagged files the user marked as no threat |
| `src/quarantine.rs` | The quarantine folder and its index: move, put back, delete |
| `src/folders.rs` | The scan list and file counts per folder |
| `src/net.rs` | `/proc/net` parsing and socket → process mapping |
| `src/sockets.rs` | Which process holds which socket: remembered between looks and checked again, instead of read from every open file each time |
| `src/procs.rs` | The running programs and their signs of malware; `--processes` |
| `src/firewall.rs` | Reading ufw; Foil's own rules; the helper's digest |
| `src/unit.rs` | The systemd service a program runs in |
| `src/protect.rs` | Blocking, closing, pausing and stopping: what each does, then doing it |
| `src/uninstall.rs` | The package a program came from, and the terminal that removes it; Foil removing itself, step by step, for the window |
| `src/geo.rs` | Offline GeoIP places, home from the time zone; the city database download |
| `src/expected.rs` | Ports marked as expected, hints for well-known programs |
| `src/history.rs` | The last 24 hours |
| `src/activity.rs` | What Foil did: the record behind **What Foil did** |
| `src/headless.rs` | Scans without the window, one way for all: the command line, the file manager, the background watch |
| `src/watch.rs` | The background watch: files as they arrive, the daily scan, new ports, first connections; its service |
| `src/pause.rs` | The pause of the watch's checks: a switch, and since when |
| `src/outbound.rs` | Which programs have connected to the internet, so a first time is told once |
| `src/steam.rs` | Steam's libraries and games, read from Steam's own files |
| `src/files.rs` | **Scan With Foil** for file managers: `--menu`, and Folio's plugin commands |
| `src/beacon.rs` | Foil's status in one file, for the bar and `--status` |
| `src/desk.rs` | Desktop notifications and opening the window from a process that has none |
| `src/integrate.rs` | Foil's place in the desktop: the file manager entries, the bar's mark, the watch (`integrations/` holds their files) |
| `src/settings.rs` | Settings, from `settings.json` |
| `src/memory.rs` | Giving memory back to the system after a scan |
| `src/status.rs` | The checks behind the verdict, each with its fix; the one-line verdict, and `--self-check` |
| `src/setup.rs` | Setting up from the window in the background: the city database, the helper's software requests, and how far each got |
| `src/update.rs` | Updating from the window: asking GitHub for the newest, `foil --update` in the background step by step, opening the new Foil |
| `src/ai.rs` | The agents: API calls, credential lookup, terminal hand-over |
| `src/theme.rs` | Omarchy `colors.toml` → libadwaita stylesheet |
| `src/icons.rs` | Foil's icon, installed for the desktop |
| `src/land.rs` | Coastlines for the map (generated by `design/land.py`) |
| `src/ui/mod.rs` | The window: layout, keys, actions, notifications, About |
| `src/ui/inspector.rs` | What there is to say about each thing: its facts, what it has to do with, its actions, the questions before a change |
| `src/ui/card.rs` | Where that is shown: the card at a thing, the line under the stage, the band for questions and answers |
| `src/ui/strata/flat.rs` | A sheet laid flat as a plan |
| `src/ui/record.rs` | The pages **What Foil did** and **What Foil checks** |
| `src/ui/attention.rs` | What needs attention, the verdict line, the review |
| `src/ui/strata.rs` | The stage: files, programs and network as three sheets |
| `src/ui/timeline.rs` | The last 24 hours |
| `src/ui/canvas.rs`, `fit.rs`, `glyph.rs` | Drawing (kept as a texture until something changes; what moves is laid over it, and holds still while another window is in front or the processor does the drawing), sizes, Foil's icons |
| `src/ui/prefs.rs` | The settings sheet |
| `src/ui/foot.rs` | The foot of Foil's own settings: updating, and the way to About and to removing it |
| `src/ui/remove.rs` | The dialog that removes Foil |
| `src/ui/steps.rs` | Parts of one thing as icons on a line, for both of those |
| `src/ui/search.rs` | Search: what matches |
| `src/ui/notify.rs` | Desktop notifications: what to say and when |
| `src/ui/answer.rs` | An agent's answer as blocks, safe commands only |
| `src/ui/text.rs` | Words and numbers as the window writes them |
| `src/ui/demo.rs` | The design model and its variants |
| `bin/get` | Installing from GitHub in one line: what building needs, the source of the newest release, then `bin/install` |
| `bin/test-get` | Checks which Foil `bin/get` picks, on a repository of its own |
| `bin/release` | Gets a release ready, and checks that the version is the same everywhere |
| `design/` | The design sources: the Strata mock-up (`design/strata/`) and the coastline script |
| `helper/` | `foil-helper`, the helper started through polkit that changes the firewall and sets up ClamAV and ufw (standard library only) |

---

[← Back to the README](../README.md)
