# Command line

Everything the window knows, from a terminal:

```sh
foil --self-check        # what Foil sees, no window; exit 1 if not fully protected
foil --status [--json]   # one line on whether this computer is protected; exit 1 if not
foil --activity [N]      # what Foil did, newest first (the last 20, or N)
foil --show [PAGE]       # open Foil, or bring it forward, on a page: activity, coverage, folder:PATH, port:KEY (as port:tcp/5432/postgres), check:NAME
foil --scan [--full] [PATH...]  # scan and save the result for the window; exit 1 if infected, 2 if not every file was scanned
                         # unchanged files found clean before are skipped; --full checks them again
foil --scan-list         # scan the folders in Foil's list in the background; the answer is a notification
foil --menu PATH...      # scan as the file manager's "Scan With Foil" does: the answer is a notification; exit 1 if infected
foil --watch on|off|status      # the background watch
foil --watch             # run the background watch here until it is stopped, as its service does
foil --watch pause|resume        # pause its checks until you resume them; what came in meanwhile is checked then
foil --integrate [remove] [--no-menu] [--no-bar] [--no-watch]   # Foil's place in the desktop
foil --geoip             # download or refresh the city database for the map
foil --processes [--all] [--json]  # running programs that look suspicious, and why; exit 1 if one does
foil --firewall          # what the firewall does with each open port, and what Foil changed in it
foil --block [--keep] ADDRESS|PORT/PROTO...   # block an address or close a port; shows the rule, then asks for your password
foil --unblock ADDRESS|PORT/PROTO... | --all  # remove blocks Foil added
foil --update [--force]  # get the newest Foil from GitHub, build and install it; nothing is built when this one is the newest
foil --uninstall [--purge | --keep-data | --delete=WHAT,…]   # remove Foil, its place in the desktop and its helper; asks about what Foil kept
foil --version           # which Foil this is: its version number and its commit, as in foil 0.1.0 (2b7f918e7252)
foil -h, --help          # every option
```

A word Foil does not know stops the command with exit 3; exit 2 means it could not be done.

---

[← Back to the README](../README.md)
