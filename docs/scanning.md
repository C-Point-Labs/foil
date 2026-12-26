# Scanning and quarantine

The bottom sheet of the window is your files: a strip per folder of the scan list, as wide as the folder is large, with their names below in the same order and colours. A scan sweeps across it, a threat lights up where it was found, and the tray beside it is the quarantine.

Click a folder for its page. Under its facts it lists what is **Running from here** (one row per program, with its processes, processor use and memory; flagged programs first, then those with the most connections) and what those programs are **Connected to**, by place. Every row opens its own page, and **Esc** goes back. Foil cannot see the program files of other users' programs, so those are not listed.

A scan lists the folders first, then hands the files to ClamAV's fast scanner (its service, `clamav-daemon`) in parallel: one stream per processor, at most as many as it runs at once (`MaxThreads` in `clamd.conf`). The progress, the folder being scanned and a time estimate come from the scanner itself.

- **Unchanged files are skipped.** A file found clean before, with the same size, modification time, change time and inode, and scanned with the same virus signatures, is not scanned again. ClamAV gets new signatures every day. After that, the next scan checks again at once what malware comes as: programs and scripts, archives, documents such as PDF and Office files, and every file changed in the last 30 days. The other unchanged files, and every file over 100 MB, take turns, a third each day, so each of them has met the signatures of at most 3 days ago. **Virus scanner** in the settings shows how many files are still to be checked again, and **Scan every file again** there makes Foil forget what it found clean. **Scan everything again** behind the small arrow beside **Scan now** (or **Scan every file here again** on a folder's page), or `foil --scan --full`, ignores this.
- **Large files are scanned too.** The fast scanner stops at 100 MB (`MaxFileSize` in `clamd.conf`), and a file can be made larger than that just to slip past it. So Foil gives larger files to ClamAV's stand-alone scanner, one at a time, after all the others. That one loads every signature first (over 1 GB of memory while it runs), so a scan with many new large files takes minutes longer; unchanged ones are skipped as above. **Scan files up to** in the settings, under **Files**, sets how far this goes: 100 MB, 500 MB, 1 GB or 2 GB (the default, and all ClamAV can take). Games that Steam installs keep to 100 MB. So does the check ClamAV itself can do while a file is opened, which Foil does not set.
- **What is left out**: files over that size, archives with more in them than ClamAV unpacks (4 GB, a million files or 10 minutes, for a large one; an unchanged one is not tried again at every scan), and sockets, pipes and device files, which hold nothing to scan. The scan line counts them while a scan runs, and the scan's own card (a click on its ring on the timeline, or on **last scan** under the files laid flat) says afterwards what was left out and which files could not be read. A scan that left a file out is never called clean: it gets no check mark, and the files it left out are not in the number it names.
- **What ClamAV does not say**: inside an archive that is itself under 100 MB, the fast scanner looks at the first 100 MB of each file and at 400 MB in all, and answers "OK" when there was more. Foil cannot tell those from files that were scanned whole. Once unpacked, the files are scanned as any other.
- Folder listings never follow symbolic links inside a folder (a folder you list that is itself a link is scanned), never enter Foil's own quarantine, and stop at 250,000 files.
- Without the fast scanner Foil scans with the stand-alone scanner, which loads every signature first and is slower; the scan line says so.

## No threat

A scanner can be wrong, and a file can be one you know. **No threat** on a flagged file (key **e**) leaves it where it is: the verdict no longer counts it, scans no longer report it as a threat, and **Quarantine threats on arrival** leaves it alone. A scan that comes across it says that it did.

It counts for that one file with the contents it has now, by its SHA-256. When the file changes, or the same thing turns up at another place, Foil flags it again. Right after marking a file the notice offers **Undo**; later, lay the files flat (key **3**), open **All facts** and choose **Flag again**.

Do this only when you know where the file came from: Foil does not check whether you are right.

## Quarantine

**Quarantine** moves a flagged file to `~/.local/share/foil/quarantine`, read-only and not executable, where it cannot be started. A program that already runs from it is stopped too, unless you choose **Let it run on** (see [Running programs](programs.md)). When a notification or **Quarantine threats on arrival** moved the file, nothing is stopped by itself: Foil then tells you that it still runs. The overview lists what is there under **Quarantine (n)**; each file's page has its name, old folder, when it moved, signature, size and SHA-256, all copyable, and:

- **Put it back**: to where it was, with its old permissions. Foil says first that the scanner will flag it again, and refuses when something else is at that place now or the folder is gone.
- **Delete for good**, and **Delete all**: cannot be undone, and Foil says so before it acts.

Right after quarantining a file the notice offers **Undo**.

A program file of your own that you moved here from its program's page (see [Running programs](programs.md)) is listed the same way, marked as moved by you; no scan flagged it, so putting it back raises no threat.

---

[← Back to the README](../README.md)
