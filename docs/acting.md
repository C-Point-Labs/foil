# Doing something about it

Foil reads Omarchy's firewall (ufw) without any privilege, so a port that the firewall already keeps other computers out of does not count as open. What is left can be acted on from the card of the thing itself, which a click on it brings up:

- A place on the map: **Block this address** (nothing on this computer can reach it any more; open TCP connections are closed, and with `conntrack` installed all other open traffic too).
- An open port: **Close this port** (other computers can no longer connect; the program keeps working here). A port that may belong to a Docker container is never called closed: Docker lets other computers reach it past the firewall's rules.
- A program behind a port or a place: **Stop** it (your own programs only; Foil cannot undo it).
- A running program, from its own page: **Pause** and **Resume** it, **Stop** it, **Quarantine its program file** (a file of your own), or **Uninstall its package**: the package it came from (in a terminal, with the package manager's own command). See [Running programs](programs.md).
- A file the scanner flagged: **Move to quarantine**, and from there **Put it back** or **Delete for good**; or **No threat**, when you know the file. See [Scanning and quarantine](scanning.md).
- The firewall being off: **Turn on**. Foil never turns it off.

Every action first shows what will happen in plain words, with the exact firewall rule or command, and says whether it can be undone. Firewall changes then ask for your password. A block lasts until the computer restarts unless you choose to keep it. Everything Foil changed is listed under **Changes Foil made**, each with **Remove**: lay the network sheet flat (a click on **Network**, or `1`) and press `i`. The list is read from the firewall itself. An agent's second opinion can recommend an action but never carries one out.

| Action | On | Undo | Password |
|---|---|---|---|
| Block an address or a place | the network sheet | **Remove**, or by itself at restart | yes |
| Close a port to other computers | an open port | **Remove**, or by itself at restart | yes |
| Turn the firewall on | the firewall check | no (Foil never turns it off) | yes |
| Pause, resume | a running program of your own | **Resume** | no |
| Stop | a running program of your own, with its service when it has one | no | no |
| Quarantine a program file | a program file of your own, outside the system's folders | **Put it back** (a program stopped with it stays stopped) | no |
| Uninstall | a program from a package | install it again | in the terminal |
| Move to quarantine | a file the scanner flagged | **Put it back** | no |
| No threat | a file the scanner flagged; nothing happens to the file | **Flag again** | no |
| Delete for good | a file in quarantine | no | no |

---

[← Back to the README](../README.md)
