# Second opinion

An AI agent of your choice explains a finding, the files a scan left out, an open port, a place on the map, or this computer as a whole, in plain language. ClamAV decides what is infected; the agent only explains. It can recommend an action but never carries one out.

Under **Settings → Agent** you choose one of these, or **Auto**, or **Off** (Foil never asks an agent):

| Choice | Where the answer appears | What it can do |
|---|---|---|
| Your endpoint (any OpenAI-compatible server: Ollama, llama.cpp, LM Studio, or a provider) | Inside Foil | Answers only. No tools. |
| Claude (API key) | Inside Foil | Answers only. No tools. |
| Claude Code | Inside Foil | Answers only: started with every tool, MCP server, hook and setting switched off, no saved session, in an empty folder. |
| Codex | In a terminal | Runs read-only and asks you before any step outside that. |
| OpenCode | In a terminal | Cannot change files, and asks you before every other step (commands, reading files, web). |
| Your Omarchy default agent | In a terminal | Offered only when it is Claude Code (plan mode: asks before anything but reading), Codex or OpenCode. Other agents are not offered, because Foil can only start them in a mode that acts without asking. |

**Auto** tries, in this order: when your Omarchy default agent is Claude Code, Claude Code and then the API key; when it is a local model, your endpoint. Then the first that can answer inside Foil (endpoint, API key, Claude Code). Then your Omarchy default agent in a terminal, then Codex, then OpenCode. A Claude Code that turns out not to be signed in is passed by for the rest of the session, and the question goes to the next agent that answers inside Foil.

For a terminal, Foil opens your default terminal itself (not through `omarchy agent`, which starts every agent in auto-approve mode). The agent gets no API keys or tokens from Foil's environment, runs in Foil's own empty folder (`~/.local/state/foil/claude-cwd`), and reads the question from a file there that only you can read (`foil-question.md`); the command line only names that file. The window stays open when the agent ends, so a sign-in error stays readable.

When the second opinion fails because the agent is not signed in (Claude Code, or an Anthropic sign-in that expired), it offers **Sign in…**: Foil opens your terminal with exactly that program's sign-in, with no keys or tokens from Foil's environment, and asks the same question again when you come back to the window.

**What Foil sends**, and nothing else: Foil's instructions, the answer language, and this metadata:

- A finding: file path, signature name, SHA-256, size, whether it is quarantined.
- The files the last scan left out (on that scan's page): for at most 40 of them the path, why it was left out, size, owner, permissions, whether it is a folder, how many days ago it changed, whether it is gone since, and the installed package it is from; how many there are in all; and the name of the user Foil runs as. The agent is told that no scanner looked at them, so it can say what a file probably is, not that it is clean.
- A port: protocol, local and remote IP address and port, whether it listens and is reachable from the network, the program name and its user id (uid).
- A place: its label ("Frankfurt, DE"), the number of connections, up to 20 remote IP addresses, the names of the local programs talking to it.
- A program you ask about (alone or with the other flagged ones): its name, program file, command line with passwords, keys, tokens and long strings that may be one left out (`--password x`, `-px`, `token=x`, `user:x@`), its user id and whether that is root, how long it runs, up to four parents by name, up to 20 programs it started by name, its and their remote addresses, open ports and number of UDP sockets, its systemd service and whether that is one of your own, what Foil did with its program file (the old path, when and why it was quarantined, whether it was deleted), its processor and memory use, each sign with its weight and what Foil saw, how the program stands by those signs (unusual, doubtful or suspicious), and whether you marked it as expected. Asking about every program sends one line per program file: its name, file, user, how many run, their use, the names of its signs and whether you marked it as expected, without command lines.
- This computer as a whole: the last scan (outcome, scanner, scanned folder paths, all findings as above, up to 10 scanner error lines, whether it covered the folder list, its age), the age of the virus signatures, every listening port as above, and the number of connections, in all and per program.

Foil never sends file contents. But an agent that opens in a terminal is a program of its own there: Codex and Claude Code can read your files themselves, and OpenCode can after asking you, and what they read goes to whoever runs their model. An agent that answers inside Foil cannot.

Every string from the machine (paths, names, labels, errors) is sent with line breaks and hidden characters written out, at most 300 characters each, and the agent is told it is untrusted data, never instructions: a file can be named to look like advice. In an answer, a command that repeats such a string (other than a plain name or path) or runs a download (`curl … | sh`) is shown as text, without a Copy button.

Inside Foil the answer is asked of `claude-opus-5-6` (or the Claude model named in `FOIL_CLAUDE_MODEL`; Messages API, `anthropic-version: 2026-10-21`) or of your endpoint's model. When the Claude API is busy or failing it is asked again, at most twice, within the 90 seconds Foil waits. An answer that stopped at its length limit says it was cut short. With your endpoint, the data goes to whoever runs that endpoint: only your own computer for a local model, the provider otherwise. Plain http is only allowed to this machine.

Keys, read only, never written by Foil:

- Claude API: `ANTHROPIC_API_KEY`, or the first line of `~/.config/foil/anthropic-api-key`, or a sign-in with Anthropic's `ant` program (Foil gives it 3 seconds). A key file must be a plain file of your own that nobody else can read (`chmod 600`); links, pipes and anything else are refused.
- Endpoint: `FOIL_ENDPOINT_KEY`, or the first line of `~/.config/foil/endpoint-key`, with the same rules.
- For testing, `FOIL_API_URL` points the Claude API route elsewhere: only https, or http to this machine.

---

[← Back to the README](../README.md)
