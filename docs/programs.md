# Running programs

The middle sheet of the window is every running program: a block per program, a pillar as tall as its processor use, a thread up to the places it talks to and a thread down to the folder its program file is in. The thread down is drawn for programs that talk, work hard or count, and for the one you point at or pick; every other program keeps only its mark on the files sheet. A program whose file is outside the folders Foil scans (`/usr`, `/opt`) has its thread from the line under **Files** that counts them ("22 system"), when it talks, works or counts; a click on that line opens the list of programs. **Programs** beside it (or `2`) opens a page with every running program: those with a sign first, then the busiest, each with its processor use (since it started) and memory. Foil reads them from `/proc`, as you and without privileges, every few seconds while its window is on screen, and once a minute by the background watch while the window is closed, so the mark in the bar shows a suspicious program on its middle sheet. Without the watch nothing reads them while the window is closed. Search finds any program by name or program file. ClamAV knows files; these are the signs of what malware does once it runs:

| Sign | Weight | Left out on purpose |
|---|---|---|
| Still runs, though its program file is in Foil's quarantine or was deleted there | strong when the scanner flagged the file, notable otherwise | |
| Runs from a program file that was deleted and not replaced | strong from a temporary folder or a hidden file, notable otherwise | a program updated while it runs (a file is at its path again), and a file Foil itself took away (the sign above) |
| Runs from memory only (`/memfd:`) | strong | Docker's `runc` |
| Runs from `/tmp` or `/var/tmp` | notable; strong from `/dev/shm` or a hidden folder in `/tmp` | AppImages (`/tmp/.mount_…`), `go run`, `cargo install` |
| Its command line poses as a kernel thread (`[kworker/0:1]`) | strong | the kernel's own threads |
| Named like a system program (`sshd`, `systemd`, `crond`…) but runs another file | strong | the packaged program itself |
| Mines crypto currency: a known miner's name, or a mining pool (`stratum+tcp://`) in its arguments | strong | |
| A shell or interpreter whose input or output is a connection to another computer (a reverse shell) | strong | connections to this computer |
| Its command line opens a raw connection (`> /dev/tcp/HOST/PORT`, `nc -e`, `socat exec:`) or decodes hidden code into a shell | strong while it is connected to another computer, notable otherwise (a script passed around as text reads the same) | programs that only mention these (`grep`) |
| Its command line downloads a script into a shell (`curl … \| sh`) | notable | |
| A library forced in with `LD_PRELOAD` from an unusual place | strong from a temporary folder, a hidden or a missing file; notable otherwise | the system's library folders, `/opt`, Steam's overlay |
| Another program is attached to it as a debugger is | notable | gdb, lldb, strace, ltrace, rr, valgrind, perf |
| A program file in `/usr` that no installed package put there (from pacman's own list) | notable | `/usr/local` |
| Has kept most of a processor core busy for 15 minutes or more | notable | programs from packages |

A strong sign makes a program **suspicious** (action needed); two notable signs make it **doubtful** (worth a look); one notable sign is shown on the **Running programs** page but never counts. A program that sees other folders than Foil (a container, a Flatpak) is not judged by its paths. `/etc/ld.so.preload`, which forces libraries into every program on the computer, counts as action needed whenever it names one.

A program's page lists **Places it talks to**, **Its other processes** and the scanned folder it **Runs from**, each a click away. The page of a [scanned folder](scanning.md) leads the other way: the programs that run from it, and the servers those are connected to. **Esc** goes back the way you came.

Of other users' programs (system services, usually root) Foil sees only the name and the command line, so only the signs in those apply; the page says how many that are. A rootkit in the kernel hides programs from `/proc` itself, and Foil does not see those.

A program's page lists what Foil saw (its program file, command line, user, use, parents, the programs it started, its systemd service, open ports and connections, and what Foil did with its file when that was quarantined) and each sign in plain words, with:

- **Pause** (`z`): your own programs only. The program stands still: it uses no processor and sends and answers nothing, but keeps its memory, its open files and its connections, so nothing in it is lost. **Resume** lets it run on from where it was. It is the careful first step when you are not sure yet.
- **Stop** (`s`): your own programs only, exactly that process (by its id and start time, so a new program that took its id is never hit), after saying what happens. When it is the main program of one of your own systemd services, systemd would start it again a few seconds later, so Foil stops the whole service (`systemctl --user stop`) and says so first, with every program in it; an enabled service starts again at the next login. A service with a part of the desktop in it is never stopped. Foil waits until the program is gone, says so when it is not, and writes the stop down in **What Foil did**. Foil cannot undo it.
- **Quarantine its program file**: for a program file of your own that no package installed, wherever it runs from (your home folder, `/tmp`). Foil moves it to the quarantine, where it cannot be started. Moving a file does not stop a program that already runs from it, so Foil stops that too, with its service and the programs it started, by force when it does not close by itself, and looks afterwards whether it is really gone; if not, it says what still runs. **Let it run on** (`k`) moves only the file. Foil finds programs by their program file: a script run by an interpreter (`python x.py`) is not found this way. **Put it back** undoes the move, not the stop.
- **Uninstall its package**: for a program a package installed. Foil asks the package manager which package the file belongs to, shows the exact command (`sudo pacman -Rns <package>`) and opens your terminal with it. The package manager lists there what it would remove and asks before it does, and your password is asked in that terminal, not by Foil. Foil removes nothing itself.
- **Check its program file**: a ClamAV scan of the file, while it is still there.
- **This is expected**: Foil stops counting this program (by its program file, or its name when Foil cannot see the file); **Flag again** undoes it. Kept in `~/.config/foil/expected-programs.json`.
- **Ask** for a second opinion: the agent explains what the program is and what Foil found; it does not decide. The **Running programs** page also asks about all flagged programs together, or about every program at once (one line per program file: name, file, user, count, use and signs, no command lines).

From a terminal, `foil --processes` lists what counts, `--all` also the unusual and expected ones, `--json` everything as data; it exits 1 when a program looks suspicious.

---

[← Back to the README](../README.md)
