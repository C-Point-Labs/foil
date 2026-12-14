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
bin/install          # builds and installs to ~/.local, no root needed
```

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
| Ctrl+S | Scan now |
| Ctrl+E | Ask Claude about the dashboard |
| Ctrl+R | Refresh |
| Ctrl+Q | Quit |

From a terminal:

```sh
foil --self-check        # what Foil sees, no window; exit 1 if not fully protected
foil --scan [PATH...]    # scan and save the result for the dashboard; exit 1 if infected
```

## Security model

- Runs entirely as your user. Nothing needs root, nothing is installed system-wide, no setuid, no polkit.
- Scans use `clamdscan --fdpass`, so the daemon only sees files you can read.
- Quarantine moves a file to `~/.local/share/foil/quarantine` (directory `0700`), read-only and non-executable. Symlinks are refused.
- The network view reads `/proc/net`. Processes of other users (system services) show as "system", because Foil does not ask for privileges to inspect them.
- Programs are run with argument lists, never through a shell.
- No secrets are stored by Foil; the API key file is only read, and only when it is private.

What Foil does **not** do: real-time (on-access) scanning, firewall management, or rootkit detection. ClamAV's own `clamonacc` covers on-access scanning if you want it.

## Develop

```sh
bin/test     # fmt, clippy, unit tests, headless self-check, smoke run that opens and closes the window
```

Overrides for testing: `FOIL_THEME_DIR`, `FOIL_STATE_DIR`, `FOIL_QUARANTINE_DIR`, `FOIL_CLAMD_CONF`, `FOIL_CLAMAV_DB`, `FOIL_SMOKE_MS` (quit after N ms).

| File | Does |
|---|---|
| `src/theme.rs` | Omarchy `colors.toml` → libadwaita stylesheet |
| `src/scan.rs` | ClamAV detection, scanning, quarantine, last result |
| `src/net.rs` | `/proc/net` parsing and socket → process mapping |
| `src/ai.rs` | Claude API call, credential lookup, agent hand-over |
| `src/status.rs` | The one-line verdict |
| `src/ui.rs` | The dashboard |
