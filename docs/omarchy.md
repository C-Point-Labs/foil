# Made for Omarchy: where Foil runs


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

[← Back to the README](../README.md)
