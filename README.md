<div align="center">

<img src="data/com.cpointlabs.Foil.svg" width="88" alt="">

# Foil

**See what your computer is doing. Then do something about it.**

Security at a glance for [Omarchy](https://omarchy.org): your network, your running programs<br>
and your files, as three sheets in one window.

[![CI](https://github.com/C-Point-Labs/foil/actions/workflows/ci.yml/badge.svg)](https://github.com/C-Point-Labs/foil/actions/workflows/ci.yml)

<img src="docs/img/overview.webp" alt="Foil's window: a map of the places this computer talks to, above a sheet of running programs, above a sheet of scanned files, with the last 24 hours below">

</div>

## Install

On [Omarchy](https://omarchy.org), in a terminal:

```sh
curl -fsSL https://raw.githubusercontent.com/C-Point-Labs/foil/main/bin/get | bash
```

That is all. It builds Foil from source (a few minutes the first time, and it shows what it is doing). Then Foil is in the app launcher (Super+Space), its mark is in the bar and the background watch runs.

- **Password**: asked for the packages that building needs, when some are missing, and for Foil's helper: the small program that changes the firewall and installs the virus scanner and the firewall when you ask for them. Decline the helper and Foil asks again the first time it needs it.
- **Update**: in Foil, the gear, then **Check for updates**. Foil builds the new version in the background and shows how far it is; one click restarts it. Or `foil --update`.
- **Remove**: in Foil, the gear, then **Remove…**. One dialog shows what goes and lets you choose what to keep. Or `foil --uninstall`.

Foil is made for Omarchy (Arch Linux with Hyprland). It does not run on macOS or Windows; on other Linux systems it runs partly, and by hand: [where Foil runs](docs/omarchy.md). Prefer to read first? [The script](bin/get) is short, and [installing by hand](docs/install.md) is two commands.

## What you see

Three sheets stand above each other, and threads tie them together: from a program file up to the program that runs from it, and from the program up to the places it talks to. Pick anything and what it is tied to lights up.

| Key | Sheet | |
|---|---|---|
| `1` | **Network** | The places this computer talks to, an arc per program. Open ports are flagged. |
| `2` | **Programs** | Every running program: a pillar as tall as its processor use, red when it shows signs of malware. |
| `3` | **Files** | Your folders, scanned with ClamAV. A scan sweeps across the sheet; a threat stands out in red. |

Above them, one sentence says whether this computer is all right. Below, the last 24 hours. A click on a thing puts a card at that thing: what it is, and what Foil can do about it. Drag the sheets to turn them, scroll to zoom.

<table>
<tr>
<td width="50%"><img src="docs/img/scan.webp" alt="A scan sweeping across the files sheet, with the folder being scanned and how far it is"></td>
<td width="50%"><img src="docs/img/process-page.webp" alt="A suspicious program picked: its pillar in red, the thread to its program file, and its card with what Foil found"></td>
</tr>
<tr>
<td align="center">A scan in progress</td>
<td align="center">A suspicious program, and why</td>
</tr>
<tr>
<td><img src="docs/img/selected.webp" alt="A place picked on the map: only the programs that talk to it stay lit, and its card shows who talks to it"></td>
<td><img src="docs/img/confirm.webp" alt="The band that asks before Foil changes anything: what happens in plain words, and the exact firewall rule"></td>
</tr>
<tr>
<td align="center">A place, and who talks to it</td>
<td align="center">Foil asks first, and shows the exact rule</td>
</tr>
</table>

## What you can do

| About | You can |
|---|---|
| A **place or address** | Block it in the firewall, and remove the block again |
| An **open port** | Close it to other computers, or mark it as expected |
| A **running program** | Pause it, stop it, scan its file, quarantine its file, uninstall its package |
| A **file** | Quarantine it, put it back, delete it for good, or say it is no threat |
| **Anything** | Ask an AI agent for a second opinion. Foil sends the details of what you ask about, never file contents; an agent that opens in a terminal can read your files itself |

Foil asks before every change, says what will happen in plain words, and shows the exact command. Most changes can be undone with `u`. Everything works from the keyboard: `?` shows [the keys](docs/keys.md).

## Privacy

- **Foil runs as you.** The one exception is a small helper that changes the firewall and sets up ClamAV and ufw. It asks for your password every time and accepts nine fixed requests.
- **Nothing about your files, programs or connections leaves this computer** unless you ask for a second opinion. Locations are looked up in a local database.
- **Some things are downloaded.** The city database comes from db-ip.com when Foil is installed (`--no-map` leaves it out). Once ClamAV is set up, its own updater fetches virus signatures from clamav.net by itself. ClamAV and ufw come from your system's package servers when you let Foil install them, and a newer Foil from GitHub when you ask for it. [The whole list](docs/security.md#what-goes-over-the-network).
- **Foil changes nothing by itself.** It does not stop, block or remove anything without your yes. One setting, off until you switch it on, moves files without asking each time: **Quarantine threats on arrival**. You can put them back.

What Foil does not do: it does not stop a file from being opened before it is checked, does not know malware ClamAV does not know, and does not see what a kernel rootkit hides. The whole of it: [Security model](docs/security.md).

## More

| | |
|---|---|
| [Installing, updating and removing](docs/install.md) | By hand, the options, what each step does |
| [Where Foil runs](docs/omarchy.md) | What Foil uses from Omarchy, and other systems |
| [Keys](docs/keys.md) | Every key |
| [Running programs](docs/programs.md) | The signs Foil looks for |
| [Scanning and quarantine](docs/scanning.md) | What is scanned, where quarantined files go |
| [Doing something about it](docs/acting.md) | Every action, and how it is undone |
| [Foil in the desktop](docs/desktop.md) | The file manager, the background watch, the bar's mark |
| [Second opinion](docs/second-opinion.md) | The agents, and exactly what is sent |
| [Command line](docs/command-line.md) | `foil --status`, `foil --scan` and the rest |
| [Troubleshooting](docs/troubleshooting.md) | When the build fails, the mark is missing or the scanner is not there |
| [Developing Foil](docs/develop.md) | Tests, screenshots, a map of the source |

## Help

Problems and questions go to [GitHub Issues](https://github.com/C-Point-Labs/foil/issues). Found a security problem in Foil itself? Report it as [SECURITY.md](SECURITY.md) says.

## Credits and licence

IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0), downloaded when Foil is installed. Coastlines from [Natural Earth](https://www.naturalearthdata.com) (public domain). Virus scanning by [ClamAV](https://www.clamav.net).

[MIT](LICENSE) © 2026 C-Point Labs.
