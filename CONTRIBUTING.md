# Contributing to Foil

Changes are welcome, and so are bug reports and ideas. Foil is maintained by one person, so an answer can take a while.

**Found a security problem?** Do not open an issue. [The security policy](SECURITY.md) says how to report it privately.

## Before you start

- A small fix can go straight into a pull request.
- For anything larger, open an issue first and say what you want to change and why. That saves you work on something that does not fit.
- Foil is made for Omarchy. [Where Foil runs](docs/omarchy.md) says what that means for other systems.

## Build and test

[Developing Foil](docs/develop.md) has a map of the source and the settings for testing. You need Rust 1.89 or newer, GTK 4.14 or newer and libadwaita 1.5 or newer.

```sh
bin/test
```

This checks the formatting, runs the lints and the tests, and opens the window for a moment. Every pull request runs the same script on stable Rust, with warnings as errors. A newer Rust can warn about more, so use the latest stable one if you can.

## What a change should keep to

- [The security model](docs/security.md) holds. If your change needs it to say something else, say so in the pull request and change the page with it.
- The helper in `helper/` is the only part that runs as root. It stays small and uses nothing but Rust's standard library.
- Foil asks before it changes anything, and says in plain words what will happen.
- Words in the window and the docs are short and plain, for people who are not technical.
- A change to the window comes with a picture of it. `bin/shots` makes them with example data, so nothing of your own computer is in them.

## Commit messages

The first line is a plain sentence that says what is different now, without a prefix such as `fix:` and without a full stop. If there is more to say, leave a line empty and explain below it what was wrong or missing and how it works now. Wrap that text at about 72 characters.

```
The icon in the window follows the installed one

An open window drew its icon once, so after an update or a change of
theme it kept the old one until it was opened again. It now watches the
installed icon and draws it again when that changes.
```

## Licence

Foil is under the [MIT licence](LICENSE). By contributing you agree that your change is too.
