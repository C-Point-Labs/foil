# Installing, updating and removing

Foil needs GTK 4.14+ and libadwaita 1.5+ (both in Omarchy / Arch) and Rust 1.89+ to build. It scans with ClamAV, which Foil installs from its window when it is missing.

## From GitHub, in one line

```sh
curl -fsSL https://raw.githubusercontent.com/C-Point-Labs/foil/main/bin/get | bash
```

[`bin/get`](../bin/get) installs what building needs and is missing (git, gtk4, libadwaita, and rust only when there is no `cargo` yet, so a toolchain of your own is left alone), puts Foil's source in `~/.local/src/foil` and runs `bin/install` there. Run it again to update: it only ever moves the source forward, and stops when that folder holds changes of your own.

What follows `bash -s --` goes to `bin/install`:

```sh
curl -fsSL https://raw.githubusercontent.com/C-Point-Labs/foil/main/bin/get | bash -s -- --geoip
```

```sh
curl -fsSL https://raw.githubusercontent.com/C-Point-Labs/foil/main/bin/get | bash -s -- --uninstall
```

`FOIL_SRC` puts the source somewhere else, and `FOIL_REF` installs another branch or a tag.

## By hand

```sh
sudo pacman -S --needed git gtk4 libadwaita rust
```

```sh
git clone https://github.com/C-Point-Labs/foil.git && cd foil && bin/install
```

`bin/install` builds and installs to `~/.local`, and asks for your password once, for the firewall helper.

## What installing does

This puts `foil` in `~/.local/bin` and adds Foil, with its icon, to the app launcher (Super+Space on Omarchy). Run it again to update. `bin/install --no-build` refreshes only the launcher entry, the icon and Foil's place in the desktop. `bin/install --uninstall` removes Foil, its launcher entry, icon, its place in the desktop and its firewall helper (with every block Foil added), and the status file, so nothing goes on saying "protected" with no Foil to check. Then it asks about each thing Foil kept: your settings, the history and last scan, the quarantine and the city database.

Installing also puts Foil where you will meet it, without a password and all inside your home folder (see [Foil in the desktop](desktop.md)): **Scan With Foil** in the file manager, the shield in Omarchy's bar, and the background watch. `--no-menu`, `--no-bar` and `--no-watch` leave one out; `foil --integrate` does the same by itself, and `foil --integrate remove` takes all three away.

The one thing installing asks your password for is Foil's helper, the small program that changes the firewall and sets up the software Foil stands on (see [Security model](security.md)). Decline it and nothing is broken: Foil sets the helper up from its window the first time it needs it. `bin/install --remove-helper` takes it away again, together with every block Foil added.

To see where connections go on the map, Foil needs the free city database (about 125 MB, checksum verified, refreshed monthly). Without it the overview shows **Places not on the map** under a quiet **Set up** heading, with **Download**: Foil downloads it as you, without a password, into `~/.local/share/foil/`, shows how far it got in the row, and the download can be stopped. When it is more than 45 days old the row offers **Update**. From a terminal it is:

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

---

[← Back to the README](../README.md)
