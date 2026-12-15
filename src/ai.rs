//! AI second opinion through the Claude API.
//!
//! ClamAV detects; Claude explains. Foil only ever sends metadata (paths,
//! signature names, hashes, sizes, ports, process names), never file contents.
//! The API key is read from the environment or a user-only file and is never
//! written anywhere by Foil.

use crate::net::{Snapshot, fmt_addr};
use crate::scan::ScanReport;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;

pub const MODEL: &str = "claude-opus-5-5";
const API_URL: &str = "https://api.anthropic.com/v1/messages";

#[derive(Debug, Clone, PartialEq)]
pub enum Credential {
    ApiKey(String),
    Bearer(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum CredentialSource {
    Env,
    File(PathBuf),
    AntCli,
}

impl CredentialSource {
    pub fn label(&self) -> String {
        match self {
            CredentialSource::Env => "ANTHROPIC_API_KEY".into(),
            CredentialSource::File(p) => p.display().to_string(),
            CredentialSource::AntCli => "ant auth login".into(),
        }
    }
}

pub fn key_file() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or(home.join(".config"))
        .join("foil/anthropic-api-key")
}

/// Read a key file, refusing it when others could read it.
pub fn read_key_file(path: &std::path::Path) -> Result<Option<String>, String> {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(None);
    };
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{} is readable by others; run: chmod 600 {}",
            path.display(),
            path.display()
        ));
    }
    let key = std::fs::read_to_string(path)
        .map_err(|e| e.to_string())?
        .trim()
        .to_string();
    Ok((!key.is_empty()).then_some(key))
}

/// Find a credential without prompting. Order: env, key file, `ant` CLI login.
pub fn find_credential() -> Result<(Credential, CredentialSource), String> {
    if let Ok(k) = std::env::var("ANTHROPIC_API_KEY")
        && !k.trim().is_empty()
    {
        return Ok((Credential::ApiKey(k.trim().into()), CredentialSource::Env));
    }
    let file = key_file();
    if let Some(k) = read_key_file(&file)? {
        return Ok((Credential::ApiKey(k), CredentialSource::File(file)));
    }
    if let Ok(out) = std::process::Command::new("ant")
        .args(["auth", "print-credentials", "--access-token"])
        .output()
    {
        let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() && !token.is_empty() && !token.contains(char::is_whitespace) {
            return Ok((Credential::Bearer(token), CredentialSource::AntCli));
        }
    }
    Err(format!(
        "No Claude credentials. Set ANTHROPIC_API_KEY, put a key in {} (chmod 600), or run `ant auth login`.",
        file.display()
    ))
}

/// Reply in the user's language when it is Dutch, English otherwise.
pub fn reply_language() -> &'static str {
    let lang = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|s| !s.is_empty()));
    match lang {
        Some(l) if l.starts_with("nl") => "Dutch",
        _ => "English",
    }
}

const SYSTEM: &str = "You are the second-opinion assistant inside Foil, a desktop security app for Omarchy (Arch Linux + Hyprland). \
ClamAV is the detector; you explain and assess. You receive only metadata as JSON (never file contents). \
Be calm, concrete and brief: start with a one-line verdict (Safe / Worth a look / Act now), then at most five short bullets \
on what it means and what the user should do, with exact commands where useful (Arch/pacman/systemd). \
Point out likely false positives (e.g. EICAR test files, developer tools) and say when something needs no action. \
Never ask for file contents and never suggest disabling protection.";

/// What the user is asking about.
pub enum Topic<'a> {
    Overview {
        scan: Option<&'a ScanReport>,
        net: &'a Snapshot,
        signature_age_hours: Option<u64>,
    },
    Finding {
        finding: &'a crate::scan::Finding,
    },
    Socket {
        socket: &'a crate::net::Socket,
    },
    /// A place on the globe: its label, remote addresses and local programs.
    Place {
        place: &'a crate::model::Place,
    },
}

/// The JSON context sent to Claude. Metadata only.
pub fn context(topic: &Topic) -> Value {
    let sock = |s: &crate::net::Socket| {
        json!({
            "protocol": s.proto.label(),
            "local": fmt_addr(&s.local, s.local_port),
            "remote": if s.is_listening() { Value::Null } else { json!(fmt_addr(&s.remote, s.remote_port)) },
            "listening": s.is_listening(),
            "reachableFromNetwork": s.is_exposed(),
            "process": s.process,
            "uid": s.uid,
        })
    };
    let finding = |f: &crate::scan::Finding| json!({"path": f.path, "signature": f.signature, "sha256": f.sha256, "size": f.size, "quarantined": f.quarantined});
    match topic {
        Topic::Overview {
            scan,
            net,
            signature_age_hours,
        } => json!({
            "question": "Give a one-glance second opinion on this machine's security state.",
            "lastScan": scan.map(|s| json!({
                "outcome": s.outcome, "engine": s.engine, "paths": s.paths,
                "findings": s.findings.iter().map(finding).collect::<Vec<_>>(),
                "errors": s.errors.iter().take(10).collect::<Vec<_>>(),
                "ageMinutes": crate::scan::now().saturating_sub(s.time) / 60,
            })),
            "signatureAgeHours": signature_age_hours,
            "listeningPorts": net.listening().map(sock).collect::<Vec<_>>(),
            "establishedConnections": net.established().count(),
            "establishedByProcess": by_process(net),
        }),
        Topic::Finding { finding: f } => json!({
            "question": "ClamAV flagged this file. What is it, how worried should I be, and what should I do?",
            "finding": finding(f),
        }),
        Topic::Place { place } => json!({
            "question": "This machine has connections to this place. Is that expected for a desktop, and should I do anything?",
            "place": {
                "location": place.label,
                "connections": place.connections,
                "remoteAddresses": place.addresses.iter().take(20).collect::<Vec<_>>(),
                "localPrograms": place.programs,
            },
        }),
        Topic::Socket { socket } => json!({
            "question": "Is this network socket expected on a desktop, and should I do anything about it?",
            "socket": sock(socket),
        }),
    }
}

fn by_process(net: &Snapshot) -> Value {
    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
    for s in net.established() {
        *counts
            .entry(s.process.clone().unwrap_or_else(|| "system".into()))
            .or_default() += 1;
    }
    json!(counts)
}

pub fn request_body(context: &Value) -> Value {
    json!({
        "model": MODEL,
        "max_tokens": 4000,
        "fallbacks": "default",
        "output_config": {"effort": "low"},
        "system": SYSTEM,
        "messages": [{
            "role": "user",
            "content": format!("Answer in {}.\n\n```json\n{}\n```", reply_language(), serde_json::to_string_pretty(context).unwrap_or_default()),
        }],
    })
}

/// Pull the answer text out of a Messages API response.
pub fn extract_text(resp: &Value) -> Result<String, String> {
    if resp.get("stop_reason").and_then(Value::as_str) == Some("refusal") {
        return Err("Claude declined to answer this one.".into());
    }
    let text: Vec<&str> = resp["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|b| b["type"] == "text")
        .filter_map(|b| b["text"].as_str())
        .collect();
    if text.is_empty() {
        return Err("Claude returned no text.".into());
    }
    Ok(text.join("\n").trim().to_string())
}

/// How Foil reaches Claude.
#[derive(Debug, Clone, PartialEq)]
pub enum Backend {
    /// Direct API call; the answer shows inside Foil.
    Api(CredentialSource),
    /// No API credential, but the `claude` program: run it headless with no
    /// tools and stream the answer into Foil.
    ClaudeCode(PathBuf),
    /// No API credential, but Omarchy's agent launcher is there: hand the
    /// question to the user's own coding agent in a terminal.
    OmarchyAgent,
}

pub fn backend() -> Result<Backend, String> {
    match find_credential() {
        Ok((_, source)) => Ok(Backend::Api(source)),
        Err(e) => choose_fallback(
            crate::scan::which("claude"),
            crate::scan::which("omarchy").is_some(),
        )
        .ok_or(e),
    }
}

/// Without an API credential: headless Claude Code first, the terminal
/// hand-off only when there is no `claude`.
pub fn choose_fallback(claude: Option<PathBuf>, omarchy: bool) -> Option<Backend> {
    match claude {
        Some(p) => Some(Backend::ClaudeCode(p)),
        None => omarchy.then_some(Backend::OmarchyAgent),
    }
}

/// The full prompt for an agent hand-over: same rules, same metadata.
pub fn agent_prompt(topic: &Topic) -> String {
    format!(
        "{SYSTEM}\n\nYou may use read-only commands (ss, systemctl status, pacman -Qi, ls -l) to investigate further, \
         but ask before reading file contents or changing anything.\n\nAnswer in {}.\n\n```json\n{}\n```",
        reply_language(),
        serde_json::to_string_pretty(&context(topic)).unwrap_or_default()
    )
}

/// Open the question in `omarchy agent prompt`, detached from Foil.
pub fn handoff(topic: &Topic) -> Result<String, String> {
    use std::process::{Command, Stdio};
    Command::new("omarchy")
        .args(["agent", "prompt"])
        .arg(agent_prompt(topic))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Could not start omarchy agent: {e}"))?;
    Ok("Opened in your Omarchy agent. The answer appears in the agent window that just opened.\n\n\
        Tip: for answers right here in Foil, set `ANTHROPIC_API_KEY` or put a key in `~/.config/foil/anthropic-api-key` (chmod 600)."
        .into())
}

fn ask_api(topic: &Topic) -> Result<String, String> {
    let (cred, _) = find_credential()?;
    let body = request_body(&context(topic));
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(120))
        .build();
    let mut req = agent
        .post(&std::env::var("FOIL_API_URL").unwrap_or_else(|_| API_URL.into()))
        .set("content-type", "application/json")
        .set("anthropic-version", "2026-10-21")
        .set("anthropic-beta", "server-side-fallback-2026-07-01");
    req = match &cred {
        Credential::ApiKey(k) => req.set("x-api-key", k),
        Credential::Bearer(t) => req.set("authorization", &format!("Bearer {t}")),
    };
    match req.send_json(body) {
        Ok(resp) => extract_text(&resp.into_json::<Value>().map_err(|e| e.to_string())?),
        Err(ureq::Error::Status(code, resp)) => {
            let detail = resp
                .into_json::<Value>()
                .ok()
                .and_then(|v| v["error"]["message"].as_str().map(String::from))
                .unwrap_or_default();
            Err(format!("Claude API error {code}: {detail}"))
        }
        Err(e) => Err(format!("Could not reach Claude: {e}")),
    }
}

// ---------------------------------------------------------------- Claude Code, headless

/// Longest Foil waits for an answer from `claude -p`.
pub const CLI_TIMEOUT: Duration = Duration::from_secs(90);
/// Most answer text kept; the child is stopped past this.
const MAX_ANSWER: usize = 64 * 1024;
/// Most raw output read from the child (JSON events are verbose).
const MAX_OUTPUT: usize = 4 * 1024 * 1024;

/// Why a question could not be answered, in plain words, with the fix.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    pub message: String,
    pub fix: Option<String>,
}

impl Failure {
    pub fn plain(message: impl Into<String>) -> Failure {
        Failure {
            message: message.into(),
            fix: None,
        }
    }

    fn with_fix(message: &str, fix: &str) -> Failure {
        Failure {
            message: message.into(),
            fix: Some(fix.into()),
        }
    }

    pub fn not_signed_in() -> Failure {
        Failure::with_fix(
            "Claude is not signed in.",
            "Run `claude` in a terminal and sign in, then try again.",
        )
    }

    pub fn not_installed() -> Failure {
        Failure::with_fix(
            "Claude Code is not installed.",
            "Install Claude Code, or put an API key in ~/.config/foil/anthropic-api-key (chmod 600).",
        )
    }

    pub fn timed_out() -> Failure {
        Failure::with_fix("Claude took too long to answer.", "Try again in a moment.")
    }

    pub fn offline() -> Failure {
        Failure::with_fix(
            "Claude could not be reached.",
            "Check your internet connection, then try again.",
        )
    }
}

/// The system prompt for a headless answer: Foil's rules, nothing about tools.
pub fn cli_system_prompt() -> String {
    format!(
        "{SYSTEM} You have no tools: answer from the metadata alone. Answer in {}.",
        reply_language()
    )
}

/// Arguments for `claude`: print mode, streamed JSON, no tools, no MCP
/// servers, no user/project settings (so no hooks), no slash commands, no
/// saved session. The question itself goes on stdin, never here.
pub fn cli_args() -> Vec<String> {
    [
        "-p",
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-partial-messages",
        "--tools",
        "",
        "--strict-mcp-config",
        "--setting-sources",
        "",
        "--disable-slash-commands",
        "--no-session-persistence",
        "--model",
        MODEL,
        "--system-prompt",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain([cli_system_prompt()])
    .collect()
}

/// The question sent on stdin: the metadata JSON only.
pub fn cli_question(topic: &Topic) -> String {
    format!(
        "```json\n{}\n```",
        serde_json::to_string_pretty(&context(topic)).unwrap_or_default()
    )
}

/// An empty private directory to run `claude` in, so it sees no project.
fn neutral_dir() -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = crate::scan::state_dir().join("claude-cwd");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    Ok(dir)
}

/// What the stream of JSON events said so far.
#[derive(Debug, Default, PartialEq)]
pub struct StreamState {
    pub text: String,
    /// The final answer from the `result` event.
    pub result: Option<String>,
    /// `is_error` of the `result` event, or an `error` on a message.
    pub error: Option<String>,
    pub done: bool,
}

impl StreamState {
    /// Apply one line of `--output-format stream-json`. Returns true when
    /// the visible text grew.
    pub fn feed(&mut self, line: &str) -> bool {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            return false;
        };
        match v["type"].as_str() {
            Some("stream_event") => {
                let e = &v["event"];
                if e["type"] == "content_block_delta"
                    && e["delta"]["type"] == "text_delta"
                    && let Some(t) = e["delta"]["text"].as_str()
                {
                    self.text.push_str(t);
                    return true;
                }
                false
            }
            Some("assistant") => {
                if let Some(kind) = v["error"].as_str() {
                    let msg = extract_text(&v["message"]).unwrap_or_default();
                    self.error = Some(format!("{kind}: {msg}"));
                    return false;
                }
                // Without partial messages the whole text arrives here.
                if self.text.is_empty()
                    && let Ok(t) = extract_text(&v["message"])
                {
                    self.text = t;
                    return true;
                }
                false
            }
            Some("result") => {
                self.done = true;
                let text = v["result"].as_str().unwrap_or_default().to_string();
                if v["is_error"].as_bool().unwrap_or(false) || v["subtype"] != "success" {
                    let e = self.error.get_or_insert_with(String::new);
                    e.push(' ');
                    e.push_str(&text);
                } else {
                    self.result = Some(text);
                }
                false
            }
            _ => false,
        }
    }
}

/// Turn what `claude` reported into plain words. Raw output never reaches
/// the window.
pub fn map_failure(error: &str, stderr: &str) -> Failure {
    let all = format!("{error}\n{stderr}").to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| all.contains(w));
    if has(&[
        "authentication_failed",
        "failed to authenticate",
        "/login",
        "not logged in",
        "oauth",
        "invalid api key",
        "please log in",
    ]) {
        Failure::not_signed_in()
    } else if has(&[
        "connection error",
        "enotfound",
        "eai_again",
        "econnrefused",
        "econnreset",
        "etimedout",
        "network",
        "fetch failed",
        "unable to connect",
    ]) {
        Failure::offline()
    } else if has(&[
        "rate_limit",
        "rate limit",
        "usage limit",
        "billing",
        "overloaded",
    ]) {
        Failure::with_fix(
            "Claude is busy or your usage limit is reached.",
            "Try again later.",
        )
    } else {
        Failure::plain("Claude could not answer this time.")
    }
}

/// Ask `claude` headless and stream the answer into `on_text` (the whole text
/// so far). `Ok(None)` when cancelled. Kills the child on cancel, timeout
/// or oversized output.
pub fn ask_cli(
    program: &std::path::Path,
    dir: &std::path::Path,
    topic: &Topic,
    on_text: &mut dyn FnMut(&str),
    cancel: &std::sync::atomic::AtomicBool,
    timeout: Duration,
) -> Result<Option<String>, Failure> {
    use std::io::{BufRead, Read, Write};
    use std::process::{Command, Stdio};
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;

    let mut child = Command::new(program)
        .args(cli_args())
        .current_dir(dir)
        .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Failure::not_installed(),
            _ => Failure::plain("Foil could not start Claude Code."),
        })?;
    let question = cli_question(topic);
    let mut stdin = child.stdin.take().expect("piped");
    std::thread::spawn(move || {
        let _ = stdin.write_all(question.as_bytes());
    });
    let err = child.stderr.take().expect("piped");
    let err_thread = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = err.take(64 * 1024).read_to_end(&mut s);
        String::from_utf8_lossy(&s).into_owned()
    });
    let out = child.stdout.take().expect("piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut read = 0;
        for l in std::io::BufReader::new(out)
            .split(b'\n')
            .map_while(Result::ok)
        {
            read += l.len();
            let over = read > MAX_OUTPUT;
            if tx
                .send((String::from_utf8_lossy(&l).into_owned(), over))
                .is_err()
                || over
            {
                break;
            }
        }
    });

    let deadline = std::time::Instant::now() + timeout;
    let mut state = StreamState::default();
    let stop = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };
    loop {
        if cancel.load(Ordering::Relaxed) {
            stop(&mut child);
            return Ok(None);
        }
        if std::time::Instant::now() >= deadline {
            stop(&mut child);
            return Err(Failure::timed_out());
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok((line, over)) => {
                if state.feed(&line) {
                    state.text.truncate(floor_char(&state.text, MAX_ANSWER));
                    on_text(&state.text);
                }
                if over || state.text.len() >= MAX_ANSWER {
                    stop(&mut child);
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let status = child.wait().ok();
    let stderr = err_thread.join().unwrap_or_default();
    if let Some(e) = &state.error {
        return Err(map_failure(e, &stderr));
    }
    let answer = state
        .result
        .filter(|r| !r.trim().is_empty())
        .unwrap_or(state.text);
    let answer = answer[..floor_char(&answer, MAX_ANSWER)].trim().to_string();
    if answer.is_empty() || !state.done && status.is_some_and(|s| !s.success()) {
        return Err(map_failure("", &stderr));
    }
    Ok(Some(answer))
}

fn floor_char(s: &str, max: usize) -> usize {
    let mut i = max.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Ask Claude by whichever route is available, streaming where possible.
/// `Ok(Some(answer))` when answered inside Foil, `Ok(None)` when handed to
/// `omarchy agent` or cancelled. Blocking: call from a worker thread.
pub fn ask_stream(
    topic: &Topic,
    on_text: &mut dyn FnMut(&str),
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<Option<String>, Failure> {
    match backend().map_err(Failure::plain)? {
        Backend::Api(_) => {
            let a = ask_api(topic).map_err(Failure::plain)?;
            on_text(&a);
            Ok(Some(a))
        }
        Backend::ClaudeCode(p) => {
            let dir = neutral_dir()
                .map_err(|_| Failure::plain("Foil could not prepare the question."))?;
            ask_cli(&p, &dir, topic, on_text, cancel, CLI_TIMEOUT)
        }
        Backend::OmarchyAgent => handoff(topic).map(|_| None).map_err(Failure::plain),
    }
}

/// Which route a question takes, for `--self-check`.
pub fn describe_backend() -> String {
    match backend() {
        Ok(Backend::Api(src)) => format!(
            "API ready ({}, model {MODEL}), answers in Foil",
            src.label()
        ),
        Ok(Backend::ClaudeCode(p)) => format!(
            "Claude Code headless ({}, no tools), answers in Foil",
            p.display()
        ),
        Ok(Backend::OmarchyAgent) => {
            "via omarchy agent in a terminal (no API key, no claude)".into()
        }
        Err(e) => format!("not configured: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Finding, Outcome};

    fn report() -> ScanReport {
        ScanReport {
            time: crate::scan::now(),
            paths: vec!["/home/me/Downloads".into()],
            engine: "clamd".into(),
            outcome: Outcome::Infected,
            findings: vec![Finding {
                path: "/home/me/Downloads/eicar.com".into(),
                signature: "Win.Test.EICAR_HDB-1".into(),
                sha256: Some(
                    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
                ),
                size: Some(68),
                quarantined: false,
            }],
            errors: vec![],
            duration_ms: 10,
            folders: vec![],
        }
    }

    #[test]
    fn context_is_metadata_only() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = tmp.path().join("eicar.com");
        std::fs::write(&secret, "SECRET-FILE-CONTENTS").unwrap();
        let mut r = report();
        r.findings[0].path = secret.display().to_string();
        let net = Snapshot::default();
        let ctx = context(&Topic::Overview {
            scan: Some(&r),
            net: &net,
            signature_age_hours: Some(3),
        });
        let text = serde_json::to_string(&request_body(&ctx)).unwrap();
        assert!(!text.contains("SECRET-FILE-CONTENTS"));
        assert!(text.contains("Win.Test.EICAR_HDB-1"));
        assert!(text.contains("\"model\":\"claude-opus-5-5\""));
    }

    #[test]
    fn extracts_text_and_handles_refusal() {
        let ok = json!({"stop_reason": "end_turn", "content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": " Safe. "}]});
        assert_eq!(extract_text(&ok).unwrap(), "Safe.");
        assert!(extract_text(&json!({"stop_reason": "refusal", "content": []})).is_err());
        assert!(extract_text(&json!({"content": []})).is_err());
    }

    #[test]
    fn agent_prompt_has_rules_and_metadata() {
        let r = report();
        let p = agent_prompt(&Topic::Finding {
            finding: &r.findings[0],
        });
        assert!(p.contains("ClamAV is the detector"));
        assert!(p.contains("Win.Test.EICAR_HDB-1"));
        assert!(p.contains("ask before reading file contents"));
    }

    /// A fake `claude` that records its arguments, working directory and
    /// stdin next to itself, then runs `body`.
    fn fake_claude(dir: &std::path::Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("claude");
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{d}/args.txt'\npwd > '{d}/pwd.txt'\ncat > '{d}/stdin.txt'\n{body}\n",
                d = dir.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn run_fake(
        body: &str,
        timeout: Duration,
    ) -> (
        Result<Option<String>, Failure>,
        Vec<String>,
        tempfile::TempDir,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path().join("cwd");
        std::fs::create_dir(&cwd).unwrap();
        let prog = fake_claude(tmp.path(), body);
        let r = report();
        let mut seen = Vec::new();
        let res = ask_cli(
            &prog,
            &cwd,
            &Topic::Finding {
                finding: &r.findings[0],
            },
            &mut |t| seen.push(t.to_string()),
            &std::sync::atomic::AtomicBool::new(false),
            timeout,
        );
        (res, seen, tmp)
    }

    #[test]
    fn cli_args_disable_tools_and_carry_no_question() {
        let a = cli_args();
        let at = |flag: &str| a.iter().position(|x| x == flag).unwrap();
        assert_eq!(a[at("--tools") + 1], "", "no tools at all");
        assert_eq!(a[at("--setting-sources") + 1], "", "no user hooks");
        for f in [
            "-p",
            "--strict-mcp-config",
            "--no-session-persistence",
            "--disable-slash-commands",
        ] {
            assert!(a.iter().any(|x| x == f), "{f}");
        }
        assert!(!a.join(" ").contains("read-only commands"));
        let r = report();
        let q = cli_question(&Topic::Finding {
            finding: &r.findings[0],
        });
        assert!(q.contains("Win.Test.EICAR_HDB-1"));
        assert!(
            !a.iter()
                .any(|x| x.contains("EICAR_HDB") || x.contains("eicar.com")),
            "question stays out of argv"
        );
    }

    #[test]
    fn streams_partial_text_from_a_fake_claude() {
        let body = r#"echo '{"type":"system","subtype":"init"}'
echo '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Safe. "}}}'
echo '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"A test file."}}}'
echo '{"type":"assistant","message":{"content":[{"type":"text","text":"Safe. A test file."}]}}'
echo '{"type":"result","subtype":"success","is_error":false,"result":"Safe. A test file."}'"#;
        let (res, seen, tmp) = run_fake(body, Duration::from_secs(10));
        assert_eq!(res, Ok(Some("Safe. A test file.".into())));
        assert_eq!(seen, ["Safe. ", "Safe. A test file."]);
        let stdin = std::fs::read_to_string(tmp.path().join("stdin.txt")).unwrap();
        assert!(stdin.contains("Win.Test.EICAR_HDB-1"), "question on stdin");
        let args = std::fs::read_to_string(tmp.path().join("args.txt")).unwrap();
        assert!(!args.contains("EICAR_HDB") && !args.contains("eicar.com"));
        let cwd = std::fs::read_to_string(tmp.path().join("pwd.txt")).unwrap();
        assert!(cwd.trim().ends_with("/cwd"), "neutral working directory");
    }

    #[test]
    fn expired_login_becomes_a_plain_sentence() {
        let body = r#"echo '{"type":"assistant","error":"authentication_failed","message":{"content":[{"type":"text","text":"Failed to authenticate: OAuth session expired"}]}}'
echo '{"type":"result","subtype":"success","is_error":true,"result":"Failed to authenticate: OAuth session expired"}'
echo 'raw secret stack trace' >&2
exit 1"#;
        let (res, _, _t) = run_fake(body, Duration::from_secs(10));
        let f = res.unwrap_err();
        assert_eq!(f, Failure::not_signed_in());
        assert!(!f.message.contains("raw") && !f.fix.unwrap().contains("raw"));
    }

    #[test]
    fn hanging_claude_is_killed_and_missing_claude_is_named() {
        let started = std::time::Instant::now();
        let (res, _, _t) = run_fake("sleep 30", Duration::from_millis(500));
        assert_eq!(res, Err(Failure::timed_out()));
        assert!(started.elapsed() < Duration::from_secs(5));
        let tmp = tempfile::tempdir().unwrap();
        let r = report();
        let res = ask_cli(
            &tmp.path().join("nope"),
            tmp.path(),
            &Topic::Finding {
                finding: &r.findings[0],
            },
            &mut |_| {},
            &std::sync::atomic::AtomicBool::new(false),
            Duration::from_secs(5),
        );
        assert_eq!(res, Err(Failure::not_installed()));
    }

    #[test]
    fn cancel_stops_the_child() {
        let tmp = tempfile::tempdir().unwrap();
        let prog = fake_claude(tmp.path(), "sleep 30");
        let r = report();
        let res = ask_cli(
            &prog,
            tmp.path(),
            &Topic::Finding {
                finding: &r.findings[0],
            },
            &mut |_| {},
            &std::sync::atomic::AtomicBool::new(true),
            Duration::from_secs(30),
        );
        assert_eq!(res, Ok(None));
    }

    #[test]
    fn errors_map_to_plain_words() {
        assert_eq!(
            map_failure("", "API Error: Connection error."),
            Failure::offline()
        );
        assert_eq!(
            map_failure("", "getaddrinfo ENOTFOUND api.anthropic.com"),
            Failure::offline()
        );
        assert_eq!(
            map_failure("", "Please run /login"),
            Failure::not_signed_in()
        );
        assert!(
            map_failure("rate_limit: slow down", "")
                .message
                .contains("busy")
        );
        let other = map_failure("unknown: kaboom", "trace at line 3");
        assert_eq!(other, Failure::plain("Claude could not answer this time."));
    }

    #[test]
    fn claude_code_beats_the_terminal_handoff() {
        let p = PathBuf::from("/usr/bin/claude");
        assert_eq!(
            choose_fallback(Some(p.clone()), true),
            Some(Backend::ClaudeCode(p))
        );
        assert_eq!(choose_fallback(None, true), Some(Backend::OmarchyAgent));
        assert_eq!(choose_fallback(None, false), None);
    }

    #[test]
    fn key_file_must_be_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("key");
        std::fs::write(&f, "sk-ant-test\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_key_file(&f).is_err());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_key_file(&f).unwrap().as_deref(), Some("sk-ant-test"));
        assert_eq!(read_key_file(&tmp.path().join("missing")).unwrap(), None);
    }
}
