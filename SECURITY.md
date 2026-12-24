# Security policy

Foil is a security tool with one part that runs as root. If you find a way to misuse it, please tell us privately first, so that it can be fixed before everyone knows.

## How to report

Use GitHub's private reporting: [report a vulnerability](https://github.com/C-Point-Labs/foil/security/advisories/new). You can also get there from the **Security** tab of the repository. Only you and the maintainer can read it. You need a GitHub account.

Please do not open a public issue or pull request for it. If the private form does not work for you, open an issue that says only that you want to report something privately, without any details.

What helps:

- what someone could do with it, and what they need to have first
- the steps to make it happen, or a small example
- the output of `foil --version`

## What to expect

Foil is maintained by one person, so there is no team on call and no bounty. You can expect:

- an answer within a week
- an honest view on whether it is a vulnerability, and why
- word from us when it is fixed
- a published advisory for anything that put users at risk, with credit to you if you want it

Please give us a reasonable time to fix it before you write about it. If you hear nothing for two weeks, ask again in the same report.

## Which version is supported

The newest Foil on the `main` branch. There are no tagged releases yet, and fixes are not made for older builds. **Check for updates** in Foil's settings, or `foil --update`, gets the newest one.

## What is in scope

[The security model](docs/security.md) says what Foil promises. Anything that breaks one of those promises is worth a report. These parts matter most:

| Part | For example |
|---|---|
| The root helper, in [`helper/`](helper) | Making it do anything outside its fixed requests, or change firewall rules that are not Foil's |
| The polkit policy, in [`helper/data/`](helper/data) | Getting a request through without the password, or with a prompt that says something else than what happens |
| The installer, [`bin/get`](bin/get) and [`bin/install`](bin/install) | Another user or program on the computer changing what gets installed, above all the helper |
| The self-update, in [`src/update.rs`](src/update.rs) | Making Foil build or start something that does not come from this repository |
| Quarantine, in [`src/quarantine.rs`](src/quarantine.rs) | Making Foil move, overwrite or delete a file it should not, or a file that can still be started from quarantine |
| The second opinion, in [`src/ai.rs`](src/ai.rs) | Sending more than [the page about it](docs/second-opinion.md) says, or a file name that makes an agent act |

## What is not

- Malware that is not recognised, or a harmless file that is flagged. ClamAV decides that: [report it to ClamAV](https://www.clamav.net/reports/malware).
- A vulnerability in ClamAV, ufw, polkit or GTK itself. Please report it to that project. If the way Foil uses it makes things worse, we do want to know.
- The limits that the security model names at its end, such as a kernel rootkit that hides programs.
- What someone can do who already has root on your computer.

If you are not sure, report it privately.
