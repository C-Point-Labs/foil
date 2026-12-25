# Troubleshooting

Start with `foil --self-check` in a terminal. It lists what Foil sees on this computer: the scanner, the firewall, the background watch, the file manager and the bar.

## The build fails

- Foil needs GTK 4.14+, libadwaita 1.5+ and Rust 1.89+. `rustc --version` says which Rust you have. The one-line install leaves a Rust of your own alone, so an old one stays old: with rustup, `rustup update stable` brings the newest.
- Something else is missing? This installs all that building needs. Leave out `rust` when you have one of your own:

```sh
sudo pacman -S --needed git gcc pkgconf gtk4 libadwaita rust
```

- `pacman` cannot find or download a package? The computer may not have been updated for a while. Update Omarchy first, then install Foil again.
- "The source in … has changes of its own" means that the folder with Foil's source was changed, so Foil does not touch it. Move that folder aside and run the install line again.

A build that fails leaves the Foil you had as it was.

## There is no mark in the bar

- Run `foil --integrate`. It says what it did with the bar, and tries again when the bar did not answer before.
- "This is not Omarchy's shell" means there is no Omarchy bar here to add to. An older Omarchy, whose bar does not take plugins yet, has no mark either: see [Where Foil runs](omarchy.md).
- Foil puts the mark on the bar once. If you took it off, Foil leaves it off. This puts it back:

```sh
omarchy bar put com.cpointlabs.foil --section right
```

A mark that is there but dim means that the background watch is paused, off or not running, or that Foil has not looked yet. A right click on the mark, or `foil --watch status`, tells you more.

## I declined the password prompt

Nothing is broken, and nothing was changed.

- **While installing**: Foil is installed without its helper. It sets the helper up from its window the first time it needs it, and asks for your password then.
- **In the window**: choose the same action again.
- **While removing Foil**: nothing was removed. Try again, in the window or with `foil --uninstall`.

## The terminal does not know `foil`

Foil is installed as `~/.local/bin/foil`. The app launcher, the file manager and the bar use that full path, so they work anyway. In a terminal, `~/.local/bin` has to be in your `PATH`. For Bash, add this line to `~/.bashrc` and open a new terminal:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

## ClamAV is missing

Without ClamAV Foil scans no files. The network and the running programs work as always.

- On Omarchy or Arch, choose **Review** at the top of the window; it walks to the row **No virus scanner**, which has **Install…**. Foil shows the steps, asks for your password, installs ClamAV, downloads its virus signatures and starts it.
- When the row says that the computer has to be updated first, choose **Update…**, let Omarchy's update finish, and choose **Install…** again.
- Right after installing, the scanner needs a moment to start. The background watch gives it three minutes.
- On other systems, install ClamAV with your own package manager. [Installing](install.md) says more.

## Something else

Ask on [GitHub Issues](https://github.com/C-Point-Labs/foil/issues). The output of `foil --version` and `foil --self-check` helps. Read it before you post it: it names your open ports and the programs behind them.

---

[← Back to the README](../README.md)
