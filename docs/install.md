# Installing, updating and removing

Foil needs GTK 4.14+ and libadwaita 1.5+ (both in Omarchy / Arch) and Rust 1.89+ to build. It scans with ClamAV, which Foil installs from its window when it is missing.

## From GitHub, in one line

```sh
curl -fsSL https://raw.githubusercontent.com/C-Point-Labs/foil/main/bin/get | bash
```

[`bin/get`](../bin/get) installs what building needs and is missing (git, gcc, pkgconf, gtk4, libadwaita, and rust only when there is no `cargo` yet, so a toolchain of your own is left alone), puts Foil's source in `~/.local/src/foil` and runs `bin/install` there. Run it again to update: it brings the source to the newest, and stops when that folder holds changes of your own.

What follows `bash -s --` goes to `bin/install`:

```sh
curl -fsSL https://raw.githubusercontent.com/C-Point-Labs/foil/main/bin/get | bash -s -- --geoip
```

```sh
curl -fsSL https://raw.githubusercontent.com/C-Point-Labs/foil/main/bin/get | bash -s -- --uninstall
```

| Option | Does |
|---|---|
| `--no-helper` | Leaves out Foil's helper, so installing does not ask your password for it. Foil sets it up from its window the first time it needs it. |
| `--no-map`, `--geoip` | Leaves out the city database, or downloads it afresh. |
| `--no-menu`, `--no-bar`, `--no-watch` | Leaves out the file manager's menu entry, the mark in the bar, or the background watch. |
| `--defaults` | Installs everything again that you left out before. |
| `--force` | Builds again, also when the Foil you have is the newest. |
| `--uninstall` | Removes Foil (see [Removing](#removing)). |

What you leave out is remembered in `~/.config/foil/install-options`, so an update does not bring it back. `--geoip` forgets `--no-map`, and `--defaults` forgets all of it.

Three variables, set before `bash` in that line, change where the source comes from and goes:

| Variable | Does |
|---|---|
| `FOIL_REPO` | The git repository to get Foil from, a fork of your own for instance (default `https://github.com/C-Point-Labs/foil.git`). Counts when the source folder is not there yet. |
| `FOIL_REF` | The branch or tag to install (default: the newest release, see below). |
| `FOIL_SRC` | The folder the source goes in (default `~/.local/src/foil`). |

## Which version you get

A release is a tag such as `v0.1.0`, and you get the one with the highest number. While there is no release yet, you get the `main` branch. `FOIL_REF` gets another tag or a branch, also with `foil --update`. `FOIL_REF=main` gets the development version:

```sh
curl -fsSL https://raw.githubusercontent.com/C-Point-Labs/foil/main/bin/get | FOIL_REF=main bash
```

It counts for that one time. A plain `foil --update` afterwards leaves the development version as it is until a newer release is out. `FOIL_REF=v0.1.0 foil --update` goes back to that release.

## Updating

From the window: the gear, then **Check for updates** at the foot of the card. Foil asks GitHub which Foil is the newest (one anonymous question, only on that click). When this one is the newest it says **Up to date**. When a newer one is out the button becomes **Update**: Foil runs the command below in the background and shows its parts there as icons on a line (get, build, install), and the button then becomes **Restart**, which opens the new Foil in place of this one. When it does not work it says why at that same place, and the Foil you have is untouched. Nothing in it asks for a password: when Foil's helper changed, Foil sets the new one up from its window the first time it is needed. From a terminal:

```sh
foil --update
```

The installed Foil carries the install script, so this needs nothing but Foil itself. It fetches the newest release into `~/.local/src/foil`, and:

- when the Foil you have is built from exactly that source, it says so and builds nothing (`foil --version` names the commit; `--force` builds again all the same);
- it brings the source to the newest, and stops when that folder holds changes of your own;
- it builds first and puts the new Foil in place in one move afterwards, so a build that fails leaves the Foil you have as it was;
- it restarts the background watch on the new Foil and leaves your settings, history and quarantine alone.

## Removing

From the window: the gear, then **Remove…** at the foot of the card. A dialog shows what goes, with a switch beside each thing Foil kept: on, it stays; off, it is deleted. **Remove** does it there and then. Your password is asked in the desktop's own prompt, and only when Foil's firewall helper is installed. The dialog ends with **Foil is gone** and names what is still installed, with the command that removes it. When the desktop cannot ask for a password, the dialog offers a terminal instead. From a terminal:

```sh
foil --uninstall
```

This too needs nothing but Foil itself: no source folder, no download. In this order:

1. Foil's helper, with every block Foil added. This is the one step that asks for your password. When it is declined or fails, nothing else is removed, so Foil is still there to try again with.
2. Foil's place in the desktop: the file manager's menu entry, the mark in the bar, the background watch.
3. Foil itself, its launcher entry, icon and status file.
4. What Foil kept, each asked about and kept by default: your settings, the history and last scan, the quarantine, the city database. `--purge` deletes them all without asking; `--keep-data` keeps them without asking. `--delete=history,map` deletes only what it names (`settings`, `history`, `quarantine`, `map`) and keeps the rest.
5. The source in `~/.local/src/foil`, unless it may hold work of your own (changes, commits or stashes).

It ends with **Foil is removed.**, or says what is still there. When Foil itself is already gone but something of it is left, the install line with `--uninstall` fetches the same script and finishes the job.

## By hand

```sh
sudo pacman -S --needed git gcc pkgconf gtk4 libadwaita rust
```

```sh
git clone https://github.com/C-Point-Labs/foil.git && cd foil && bin/install
```

`bin/install` builds and installs to `~/.local`, and asks for your password once, for Foil's helper.

## What installing does

This puts `foil` in `~/.local/bin` and adds Foil, with its icon, to the app launcher (Super+Space on Omarchy). Run it again to update. `bin/install --no-build` refreshes only the launcher entry, the icon and Foil's place in the desktop. `bin/install --uninstall` removes Foil, its launcher entry, icon, its place in the desktop and its helper (with every block Foil added), and the status file, so nothing goes on saying "protected" with no Foil to check. Then it asks about each thing Foil kept: your settings, the history and last scan, the quarantine and the city database.

Installing also puts Foil where you will meet it, without a password and all inside your home folder (see [Foil in the desktop](desktop.md)): **Scan With Foil** in the file manager, the mark in Omarchy's bar, and the background watch. `--no-menu`, `--no-bar` and `--no-watch` leave one out; `foil --integrate` does the same by itself, and `foil --integrate remove` takes all three away.

The one thing installing asks your password for is Foil's helper, the small program that changes the firewall and sets up the software Foil stands on (see [Security model](security.md)). Decline it and nothing is broken: Foil sets the helper up from its window the first time it needs it. `bin/install --remove-helper` takes it away again, together with every block Foil added.

To see where connections go on the map, Foil needs the free city database (about 125 MB; DB-IP publishes a new one every month). Foil downloads it over https and compares it with the SHA-1 checksum on DB-IP's download page. When that page cannot be read, Foil gets the file from DB-IP's usual address and only checks that it is a city database it can read. A file that fails its check is thrown away. Installing downloads it when it is not there yet; `--no-map` leaves it out. Without it Foil's own card (a click on its logo) lists **Places not on the map** under **Set up**, with **Download**: Foil downloads it as you, without a password, into `~/.local/share/foil/`, shows how far it got in the row, and the download can be stopped. When it is more than 45 days old the row offers **Update**. From a terminal it is:

```sh
bin/install --no-build --geoip   # downloads DB-IP City Lite to ~/.local/share/foil/
```

Without it Foil works the same, but lists every connection under "Unknown location".

The virus scanner is set up from the window too, each from its own row, through the helper. **Review**, at the top of the window, walks to every row that needs you:

- **No virus scanner**, or **No virus signatures**: **Install…** (or **Download…**) installs ClamAV, downloads its virus signatures and starts its fast scanner.
- **Old virus signatures** (more than 3 days): **Update**. The same button stands beside **Signatures** in the settings, under **Files**. It works beside ClamAV's own updater.
- **Fast scanner not running** (under **Set up** on Foil's own card: scans work without it, only slower): **Start…**.
- **No firewall**: **Install…** installs ufw, Omarchy's firewall, and turns it on. **Firewall off**: **Turn on…**.

Each first shows the exact steps it will take, then asks for your password once (updating the signatures goes straight to the password); the row says which step is under way while it runs (installing, downloading signatures, starting the scanner), and says why in plain words when one fails.

A computer that has not been updated since it was installed (a fresh Omarchy) has to be updated first: it has no list of available software yet, or what the software servers offer today does not fit beside what the installer put there. Then nothing is changed, Foil says so, and offers **Update system…** (on the row **Update…**), which opens Omarchy's own update in its window (the same one as in Omarchy's menu). Foil never updates the system by itself. After the update, **Install…** is on the row again. **No scan yet** offers **Scan now**. `foil --self-check` lists the same checks. The same from a terminal:

```sh
sudo freshclam && sudo systemctl enable --now clamav-freshclam clamav-daemon
```

---

[← Back to the README](../README.md)
