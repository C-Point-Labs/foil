//! The second opinion: an agent of the user's choice explains what Foil saw.
//!
//! ClamAV detects; the agent explains. Every agent gets the same `Question`:
//! Foil's rules and metadata (paths, signature names, hashes, sizes, ports,
//! process names), never file contents, and no tools. Agents that cannot run
//! without tools are only offered as a terminal hand-off through `omarchy
//! agent`. Keys are read from the environment or user-only files and never
//! written anywhere by Foil.

use crate::net::{Snapshot, fmt_addr};
use crate::scan::ScanReport;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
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

/// The language Claude answers in: the one chosen in Settings, or for
/// `Auto` the system language when it is Dutch, English otherwise.
pub fn reply_language() -> &'static str {
    let system = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|s| !s.is_empty()));
    language_for(
        crate::settings::current().answer_language,
        system.as_deref(),
    )
}

pub fn language_for(choice: crate::settings::Language, system: Option<&str>) -> &'static str {
    choice.name().unwrap_or(match system {
        Some(l) if l.starts_with("nl") => "Dutch",
        _ => "English",
    })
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

// ---------------------------------------------------------------- the question

/// What every agent is asked: Foil's rules and the metadata, nothing else.
/// Built once above the adapters, so no adapter can add to what is sent.
#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    /// The metadata JSON, fenced: the only thing about this machine that goes out.
    pub json: String,
    /// Foil's rules, including that there are no tools and no file contents.
    pub system: String,
    pub language: &'static str,
}

impl Question {
    pub fn new(topic: &Topic, language: &'static str) -> Question {
        Question {
            json: format!(
                "```json\n{}\n```",
                serde_json::to_string_pretty(&context(topic)).unwrap_or_default()
            ),
            system: system_prompt(language),
            language,
        }
    }
}

/// The same system prompt for every agent that answers inside Foil.
pub fn system_prompt(language: &str) -> String {
    format!(
        "{SYSTEM} You have no tools: answer from the metadata alone, and do not ask for file contents. Answer in {language}."
    )
}

// ---------------------------------------------------------------- agents

/// One way to get a second opinion. Every adapter gets the same `Question`;
/// the shared code below it (`pump`, `read_lines`) holds the timeout, the
/// size caps and cancelling.
pub trait Agent {
    /// Stable id, as saved in `Settings.agent`.
    fn id(&self) -> &'static str;
    /// Shown in the window: "Claude Code", "Codex".
    fn name(&self) -> String;
    /// Answers inside Foil; false: opens the agent in a terminal.
    fn inline(&self) -> bool;
    /// Usable now, or why not in one plain sentence.
    fn available(&self) -> Result<(), String>;
    /// For one that is not inline: why, in one plain sentence.
    fn why_not_inline(&self) -> Option<String> {
        None
    }
    /// `Ok(Some(answer))` inside Foil, `Ok(None)` when handed to a terminal
    /// or cancelled. Blocking.
    fn ask(
        &self,
        q: &Question,
        on_text: &mut dyn FnMut(&str),
        cancel: &AtomicBool,
    ) -> Result<Option<String>, Failure>;
}

/// What is installed and signed in, looked up once in a while.
#[derive(Debug, Clone)]
pub struct Found {
    pub claude: Option<PathBuf>,
    pub codex: Option<PathBuf>,
    pub opencode: Option<PathBuf>,
    pub omarchy: Option<PathBuf>,
    /// `omarchy default agent`, read from its file.
    pub default_agent: Option<String>,
    pub credential: Result<CredentialSource, String>,
}

/// The machine's agents, cached for a short while: `model()` asks often and
/// finding an API credential may start `ant`.
pub fn found() -> Found {
    static CACHE: Mutex<Option<(std::time::Instant, Found)>> = Mutex::new(None);
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, f)) = g.as_ref()
        && at.elapsed() < Duration::from_secs(15)
    {
        return f.clone();
    }
    let which = crate::scan::which;
    let f = Found {
        claude: which("claude"),
        codex: which("codex"),
        opencode: which("opencode"),
        omarchy: which("omarchy"),
        default_agent: default_agent(),
        credential: find_credential().map(|(_, s)| s),
    };
    *g = Some((std::time::Instant::now(), f.clone()));
    f
}

/// The user's Omarchy default agent, without running anything.
pub fn default_agent() -> Option<String> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let text = std::fs::read_to_string(home.join(".config/omarchy/defaults/agent")).ok()?;
    let id = text.lines().next()?.trim().to_string();
    let ok = !id.is_empty()
        && id.len() <= 32
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ok.then_some(id)
}

/// How Omarchy names its agents, for the hand-off.
pub fn agent_name(id: &str) -> String {
    match id {
        "claude" => "Claude Code",
        "codex" => "Codex",
        "opencode" => "OpenCode",
        "amp" => "Amp",
        "local" => "Local model",
        "grok" => "Grok",
        "copilot" => "GitHub Copilot",
        "cursor-agent" => "Cursor CLI",
        "crush" => "Crush",
        "pi" => "Pi",
        other => other,
    }
    .to_string()
}

/// Every agent Foil knows, in the order `Auto` tries them.
pub fn agents(f: &Found, s: &crate::settings::Settings) -> Vec<Box<dyn Agent>> {
    vec![
        Box::new(Endpoint {
            url: s.endpoint_url.clone(),
            model: s.endpoint_model.clone(),
            key_file: endpoint_key_file(),
            key_env: std::env::var("FOIL_ENDPOINT_KEY")
                .ok()
                .filter(|k| !k.trim().is_empty()),
            timeout: ANSWER_TIMEOUT,
        }),
        Box::new(AnthropicApi {
            credential: f.credential.clone(),
        }),
        Box::new(ClaudeCode {
            program: f.claude.clone(),
            dir: None,
            timeout: ANSWER_TIMEOUT,
        }),
        Box::new(Handoff {
            id: "codex",
            agent: Some("codex"),
            name: "Codex".into(),
            program: f.codex.clone(),
            omarchy: f.omarchy.clone(),
            why: Some(CODEX_WHY),
        }),
        Box::new(Handoff {
            id: "opencode",
            agent: Some("opencode"),
            name: "OpenCode".into(),
            program: f.opencode.clone(),
            omarchy: f.omarchy.clone(),
            why: Some(OPENCODE_WHY),
        }),
        Box::new(Handoff {
            id: "omarchy",
            agent: None,
            name: match &f.default_agent {
                Some(d) => format!("{} in a terminal", agent_name(d)),
                None => "Your Omarchy agent".into(),
            },
            program: f.default_agent.as_ref().map(|_| PathBuf::new()),
            omarchy: f.omarchy.clone(),
            why: None,
        }),
    ]
}

pub const SWITCHED_OFF: &str = "The second opinion is switched off in Settings.";

const CODEX_WHY: &str = "Codex cannot run without tools: with its shell switched off it still offers code execution, file patching and sub-agents, and its read-only sandbox can read every file. Foil opens it in a terminal instead, where you see what it does.";
const OPENCODE_WHY: &str = "OpenCode has no way to run without tools for one question: it always loads your own MCP servers and plugins and saves the session. Foil opens it in a terminal instead.";

/// Which agent answers. `Auto`: the Omarchy default agent when it can answer
/// inside Foil, else the first agent that can, else the terminal hand-off.
pub fn select(
    choice: crate::settings::AgentChoice,
    agents: &[Box<dyn Agent>],
    default_agent: Option<&str>,
) -> Result<usize, String> {
    use crate::settings::AgentChoice;
    let find = |id: &str| agents.iter().position(|a| a.id() == id);
    match choice {
        AgentChoice::Off => Err(SWITCHED_OFF.into()),
        AgentChoice::Use(id) => {
            let i = find(id).ok_or("That agent is not known to this Foil.")?;
            agents[i].available().map(|()| i)
        }
        AgentChoice::Auto => {
            let preferred: &[&str] = match default_agent {
                Some("claude") => &["claude", "anthropic"],
                Some("local") => &["endpoint"],
                _ => &[],
            };
            let inline = preferred
                .iter()
                .filter_map(|id| find(id))
                .chain(0..agents.len())
                .find(|i| agents[*i].inline() && agents[*i].available().is_ok());
            if let Some(i) = inline {
                return Ok(i);
            }
            if let Some(i) = find("omarchy")
                && agents[i].available().is_ok()
            {
                return Ok(i);
            }
            Err("No agent is set up. Sign in to Claude Code, set an Anthropic API key, or add an endpoint under Settings.".into())
        }
    }
}

/// The agents for the settings dialog, with the one in use marked.
pub fn agent_infos(
    agents: &[Box<dyn Agent>],
    in_use: Option<usize>,
) -> Vec<crate::model::AgentInfo> {
    agents
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let available = a.available();
            crate::model::AgentInfo {
                id: a.id(),
                name: a.name(),
                available: available.is_ok(),
                inline: a.inline(),
                unavailable_reason: available.err().or_else(|| a.why_not_inline()),
                in_use: in_use == Some(i),
            }
        })
        .collect()
}

/// The agents as the settings say, and which one is in use.
pub fn current_agents() -> (Vec<crate::model::AgentInfo>, Result<usize, String>) {
    let f = found();
    let s = crate::settings::current();
    let list = agents(&f, &s);
    let chosen = select(s.agent, &list, f.default_agent.as_deref());
    (agent_infos(&list, chosen.as_ref().ok().copied()), chosen)
}

/// Ask the agent in force, streaming where it can. `Ok(Some(answer))` when
/// answered inside Foil, `Ok(None)` when handed to a terminal or cancelled.
/// Blocking: call from a worker thread.
pub fn ask_stream(
    topic: &Topic,
    on_text: &mut dyn FnMut(&str),
    cancel: &AtomicBool,
) -> Result<Option<String>, Failure> {
    let f = found();
    let s = crate::settings::current();
    let list = agents(&f, &s);
    let i = select(s.agent, &list, f.default_agent.as_deref()).map_err(|e| {
        if e == SWITCHED_OFF {
            Failure::switched_off()
        } else {
            Failure::plain(e)
        }
    })?;
    list[i].ask(&Question::new(topic, reply_language()), on_text, cancel)
}

/// The agent in use, in one line.
fn describe_backend() -> String {
    let (infos, chosen) = current_agents();
    match chosen {
        Ok(i) => {
            let a = &infos[i];
            if a.inline {
                format!("{}, answers in Foil (no tools)", a.name)
            } else {
                format!("{}, opens in a terminal", a.name)
            }
        }
        Err(e) if e == SWITCHED_OFF => "switched off in Settings".into(),
        Err(e) => format!("not available: {e}"),
    }
}

/// Every agent with what it can do, for `--self-check`.
pub fn describe_agents() -> Vec<String> {
    let (infos, _) = current_agents();
    let mut out = vec![format!("agent:    {}", describe_backend())];
    for a in infos {
        out.push(format!(
            "  {} {:<9} {:<28} {}{}",
            if a.in_use { "*" } else { " " },
            a.id,
            a.name,
            match (a.available, a.inline) {
                (true, true) => "available, inline",
                (true, false) => "available, terminal only",
                (false, _) => "not available",
            },
            a.unavailable_reason
                .map(|r| format!(": {r}"))
                .unwrap_or_default()
        ));
    }
    out
}

// ---------------------------------------------------------------- shared streaming

/// Longest Foil waits for an answer.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(90);
/// Most answer text kept; the agent is stopped past this.
const MAX_ANSWER: usize = 64 * 1024;
/// Most raw output read (JSON events are verbose).
const MAX_OUTPUT: usize = 4 * 1024 * 1024;

/// What a reader thread passes on.
pub enum Chunk {
    Line(String),
    /// Past `MAX_OUTPUT`: nothing more is read.
    Over,
    Fail(Failure),
}

/// Read `r` line by line on its own thread, up to `MAX_OUTPUT`.
fn read_lines(r: impl std::io::Read + Send + 'static) -> mpsc::Receiver<Chunk> {
    use std::io::BufRead;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut read = 0;
        for l in std::io::BufReader::new(r)
            .split(b'\n')
            .map_while(Result::ok)
        {
            read += l.len() + 1;
            if read > MAX_OUTPUT {
                let _ = tx.send(Chunk::Over);
                break;
            }
            if tx
                .send(Chunk::Line(String::from_utf8_lossy(&l).into_owned()))
                .is_err()
            {
                break;
            }
        }
    });
    rx
}

/// Turns lines of an answer into text.
pub trait Lines {
    /// Apply one line; true when the visible text grew.
    fn feed(&mut self, line: &str) -> bool;
    fn text(&mut self) -> &mut String;
}

#[derive(Debug, PartialEq)]
enum Pumped {
    Ended,
    Full,
    Cancelled,
    TimedOut,
    Failed(Failure),
}

/// Feed `rx` into `lines` until it ends, the answer is full, the user
/// cancels or time runs out. The text so far goes to `on_text`, capped.
fn pump(
    rx: &mpsc::Receiver<Chunk>,
    lines: &mut dyn Lines,
    on_text: &mut dyn FnMut(&str),
    cancel: &AtomicBool,
    timeout: Duration,
) -> Pumped {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Pumped::Cancelled;
        }
        if std::time::Instant::now() >= deadline {
            return Pumped::TimedOut;
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Chunk::Line(line)) => {
                if lines.feed(&line) {
                    let t = lines.text();
                    t.truncate(floor_char(t, MAX_ANSWER));
                    on_text(t);
                }
                if lines.text().len() >= MAX_ANSWER {
                    return Pumped::Full;
                }
            }
            Ok(Chunk::Over) => return Pumped::Full,
            Ok(Chunk::Fail(f)) => return Pumped::Failed(f),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return Pumped::Ended,
        }
    }
}

fn floor_char(s: &str, max: usize) -> usize {
    let mut i = max.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn finish(answer: String) -> String {
    answer[..floor_char(&answer, MAX_ANSWER)].trim().to_string()
}

/// An empty private directory to run agents in, so they see no project.
fn neutral_dir() -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = crate::scan::state_dir().join("claude-cwd");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    Ok(dir)
}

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

    pub fn switched_off() -> Failure {
        Failure::with_fix(SWITCHED_OFF, "Choose an agent under Settings.")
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
            "Install Claude Code, or choose another agent under Settings.",
        )
    }

    pub fn timed_out() -> Failure {
        Failure::with_fix("No answer came in time.", "Try again in a moment.")
    }

    pub fn offline(name: &str) -> Failure {
        Failure {
            message: format!("{name} could not be reached."),
            fix: Some("Check your internet connection, then try again.".into()),
        }
    }

    pub fn busy(name: &str) -> Failure {
        Failure {
            message: format!("{name} is busy or your usage limit is reached."),
            fix: Some("Try again later.".into()),
        }
    }

    pub fn no_answer(name: &str) -> Failure {
        Failure::plain(format!("{name} could not answer this time."))
    }
}

// ---------------------------------------------------------------- Claude Code, headless

/// `claude -p` with no tools, no MCP, no settings, no saved session.
pub struct ClaudeCode {
    pub program: Option<PathBuf>,
    /// Working directory; `None`: Foil's own empty one.
    pub dir: Option<PathBuf>,
    pub timeout: Duration,
}

impl Agent for ClaudeCode {
    fn id(&self) -> &'static str {
        "claude"
    }
    fn name(&self) -> String {
        "Claude Code".into()
    }
    fn inline(&self) -> bool {
        true
    }
    fn available(&self) -> Result<(), String> {
        self.program
            .as_ref()
            .map(|_| ())
            .ok_or_else(|| "Claude Code is not installed.".into())
    }
    fn ask(
        &self,
        q: &Question,
        on_text: &mut dyn FnMut(&str),
        cancel: &AtomicBool,
    ) -> Result<Option<String>, Failure> {
        let program = self.program.as_ref().ok_or_else(Failure::not_installed)?;
        let dir = match &self.dir {
            Some(d) => d.clone(),
            None => {
                neutral_dir().map_err(|_| Failure::plain("Foil could not prepare the question."))?
            }
        };
        ask_cli(program, &dir, q, on_text, cancel, self.timeout)
    }
}

/// Arguments for `claude`: print mode, streamed JSON, no tools, no MCP
/// servers, no user/project settings (so no hooks), no slash commands, no
/// saved session. The question itself goes on stdin, never here.
pub fn cli_args(system: &str) -> Vec<String> {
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
        system,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// What the stream of `claude` JSON events said so far.
#[derive(Debug, Default, PartialEq)]
pub struct StreamState {
    pub text: String,
    /// The final answer from the `result` event.
    pub result: Option<String>,
    /// `is_error` of the `result` event, or an `error` on a message.
    pub error: Option<String>,
    pub done: bool,
}

impl Lines for StreamState {
    fn feed(&mut self, line: &str) -> bool {
        StreamState::feed(self, line)
    }
    fn text(&mut self) -> &mut String {
        &mut self.text
    }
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
        Failure::offline("Claude")
    } else if has(&[
        "rate_limit",
        "rate limit",
        "usage limit",
        "billing",
        "overloaded",
    ]) {
        Failure::busy("Claude")
    } else {
        Failure::no_answer("Claude")
    }
}

/// Start `program`, retrying briefly on "text file busy" (the program being
/// replaced by an update, or another thread forking as it was written).
fn spawn_retrying(cmd: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    const ETXTBSY: i32 = 26;
    let mut started = cmd.spawn();
    for _ in 0..20 {
        match &started {
            Err(e) if e.raw_os_error() == Some(ETXTBSY) => {
                std::thread::sleep(Duration::from_millis(25));
                started = cmd.spawn();
            }
            _ => break,
        }
    }
    started
}

/// Ask `claude` headless and stream the answer into `on_text` (the whole text
/// so far). `Ok(None)` when cancelled. Kills the child on cancel, timeout
/// or oversized output.
pub fn ask_cli(
    program: &std::path::Path,
    dir: &std::path::Path,
    q: &Question,
    on_text: &mut dyn FnMut(&str),
    cancel: &AtomicBool,
    timeout: Duration,
) -> Result<Option<String>, Failure> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    let mut child = spawn_retrying(
        Command::new(program)
            .args(cli_args(&q.system))
            .current_dir(dir)
            .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Failure::not_installed(),
        _ => Failure::plain("Foil could not start Claude Code."),
    })?;
    let question = q.json.clone();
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
    let rx = read_lines(child.stdout.take().expect("piped"));
    let mut state = StreamState::default();
    let pumped = pump(&rx, &mut state, on_text, cancel, timeout);
    if pumped != Pumped::Ended {
        let _ = child.kill();
    }
    let status = child.wait().ok();
    match pumped {
        Pumped::Cancelled => return Ok(None),
        Pumped::TimedOut => return Err(Failure::timed_out()),
        Pumped::Failed(f) => return Err(f),
        Pumped::Ended | Pumped::Full => {}
    }
    let stderr = err_thread.join().unwrap_or_default();
    if let Some(e) = &state.error {
        return Err(map_failure(e, &stderr));
    }
    let answer = finish(
        state
            .result
            .filter(|r| !r.trim().is_empty())
            .unwrap_or(state.text),
    );
    if answer.is_empty() || !state.done && status.is_some_and(|s| !s.success()) {
        return Err(map_failure("", &stderr));
    }
    Ok(Some(answer))
}

// ---------------------------------------------------------------- Anthropic API

pub struct AnthropicApi {
    pub credential: Result<CredentialSource, String>,
}

impl Agent for AnthropicApi {
    fn id(&self) -> &'static str {
        "anthropic"
    }
    fn name(&self) -> String {
        "Claude (API key)".into()
    }
    fn inline(&self) -> bool {
        true
    }
    fn available(&self) -> Result<(), String> {
        self.credential.as_ref().map(|_| ()).map_err(Clone::clone)
    }
    fn ask(
        &self,
        q: &Question,
        on_text: &mut dyn FnMut(&str),
        cancel: &AtomicBool,
    ) -> Result<Option<String>, Failure> {
        let (tx, rx) = mpsc::channel();
        let q = q.clone();
        std::thread::spawn(move || {
            let _ = tx.send(match ask_api(&q) {
                Ok(text) => Chunk::Line(text),
                Err(e) => Chunk::Fail(Failure::plain(e)),
            });
        });
        let mut whole = Whole::default();
        match pump(&rx, &mut whole, on_text, cancel, ANSWER_TIMEOUT) {
            Pumped::Cancelled => Ok(None),
            Pumped::TimedOut => Err(Failure::timed_out()),
            Pumped::Failed(f) => Err(f),
            Pumped::Ended | Pumped::Full => Ok(Some(finish(whole.0))),
        }
    }
}

/// The answer arrives in one piece.
#[derive(Default)]
struct Whole(String);

impl Lines for Whole {
    fn feed(&mut self, line: &str) -> bool {
        self.0.push_str(line);
        true
    }
    fn text(&mut self) -> &mut String {
        &mut self.0
    }
}

pub fn request_body(q: &Question) -> Value {
    json!({
        "model": MODEL,
        "max_tokens": 4000,
        "fallbacks": "default",
        "output_config": {"effort": "low"},
        "system": q.system,
        "messages": [{"role": "user", "content": q.json}],
    })
}

fn ask_api(q: &Question) -> Result<String, String> {
    let (cred, _) = find_credential()?;
    let agent = ureq::AgentBuilder::new()
        .timeout(ANSWER_TIMEOUT)
        .redirects(0)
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
    match req.send_json(request_body(q)) {
        Ok(resp) => extract_text(&resp.into_json::<Value>().map_err(|e| e.to_string())?),
        Err(ureq::Error::Status(401 | 403, _)) => {
            Err("The Anthropic API refused the key. Check it, then try again.".into())
        }
        Err(ureq::Error::Status(429 | 529, _)) => {
            Err("Claude is busy or your usage limit is reached. Try again later.".into())
        }
        Err(ureq::Error::Status(code, _)) => {
            Err(format!("The Anthropic API answered with error {code}."))
        }
        Err(_) => Err("Claude could not be reached. Check your internet connection.".into()),
    }
}

// ---------------------------------------------------------------- OpenAI-compatible endpoint

/// Any OpenAI-compatible chat endpoint: a local model (Ollama, llama.cpp,
/// LM Studio) or a provider. Requests go only to the configured host, with
/// no redirects and no proxy; plain http only to this machine.
pub struct Endpoint {
    pub url: String,
    pub model: String,
    /// Optional key, 0600: `~/.config/foil/endpoint-key`.
    pub key_file: PathBuf,
    /// Or `FOIL_ENDPOINT_KEY`.
    pub key_env: Option<String>,
    pub timeout: Duration,
}

pub fn endpoint_key_file() -> PathBuf {
    crate::expected::config_dir().join("endpoint-key")
}

/// The chat URL for a base URL, or why it is refused.
pub fn chat_url(base: &str) -> Result<String, String> {
    let base = base.trim();
    let bad = || {
        "Use an address like http://localhost:11434/v1 or https://api.example.com/v1.".to_string()
    };
    let (scheme, rest) = base.split_once("://").ok_or_else(bad)?;
    if base.chars().any(|c| c.is_whitespace() || c.is_control())
        || base.contains(['?', '#'])
        || base.len() > 300
    {
        return Err(bad());
    }
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(bad());
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    if host.is_empty() {
        return Err(bad());
    }
    let local = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match scheme {
        "https" => {}
        "http" if local => {}
        "http" => {
            return Err(
                "Plain http is only allowed to this machine; use https for other machines.".into(),
            );
        }
        _ => return Err(bad()),
    }
    let base = base.trim_end_matches('/');
    Ok(if base.ends_with("/chat/completions") {
        base.to_string()
    } else {
        format!("{base}/chat/completions")
    })
}

impl Endpoint {
    fn host(&self) -> String {
        self.url
            .split_once("://")
            .map(|(_, r)| r.split('/').next().unwrap_or_default().to_string())
            .unwrap_or_default()
    }

    fn key(&self) -> Result<Option<String>, String> {
        if let Some(k) = &self.key_env {
            return Ok(Some(k.trim().to_string()));
        }
        read_key_file(&self.key_file)
    }

    /// The request body: the same rules and metadata as every agent.
    pub fn body(&self, q: &Question) -> Value {
        json!({
            "model": self.model,
            "stream": true,
            "messages": [
                {"role": "system", "content": q.system},
                {"role": "user", "content": q.json},
            ],
        })
    }
}

impl Agent for Endpoint {
    fn id(&self) -> &'static str {
        "endpoint"
    }
    fn name(&self) -> String {
        if self.model.is_empty() {
            "Your endpoint".into()
        } else {
            format!("{} at {}", self.model, self.host())
        }
    }
    fn inline(&self) -> bool {
        true
    }
    fn available(&self) -> Result<(), String> {
        if self.url.is_empty() || self.model.is_empty() {
            return Err("No endpoint is set: add its address and model under Settings.".into());
        }
        chat_url(&self.url)?;
        self.key().map(|_| ())
    }
    fn ask(
        &self,
        q: &Question,
        on_text: &mut dyn FnMut(&str),
        cancel: &AtomicBool,
    ) -> Result<Option<String>, Failure> {
        self.available().map_err(Failure::plain)?;
        let url = chat_url(&self.url).map_err(Failure::plain)?;
        let key = self.key().map_err(Failure::plain)?;
        let name = self.name();
        let body = self.body(q);
        let timeout = self.timeout;
        let (tx, rx) = mpsc::channel();
        let reader_tx = tx.clone();
        std::thread::spawn(move || {
            let agent = ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(10))
                .timeout_read(timeout)
                .redirects(0)
                .build();
            let mut req = agent.post(&url).set("content-type", "application/json");
            if let Some(k) = &key {
                req = req.set("authorization", &format!("Bearer {k}"));
            }
            match req.send_json(body) {
                Ok(resp) if resp.status() == 200 => {
                    // Hand the body to the shared line reader.
                    let lines = read_lines(resp.into_reader());
                    for c in lines {
                        if reader_tx.send(c).is_err() {
                            break;
                        }
                    }
                }
                Ok(_) => {
                    let _ = tx.send(Chunk::Fail(Failure::plain(format!(
                        "{name} sent Foil elsewhere; Foil only talks to the address you set."
                    ))));
                }
                Err(ureq::Error::Status(code, _)) => {
                    let _ = tx.send(Chunk::Fail(endpoint_failure(&name, Some(code))));
                }
                Err(_) => {
                    let _ = tx.send(Chunk::Fail(endpoint_failure(&name, None)));
                }
            }
        });
        let mut chat = ChatStream::default();
        match pump(&rx, &mut chat, on_text, cancel, timeout) {
            Pumped::Cancelled => Ok(None),
            Pumped::TimedOut => Err(Failure::timed_out()),
            Pumped::Failed(f) => Err(f),
            Pumped::Ended | Pumped::Full => match chat.finish() {
                Ok(t) if !t.is_empty() => Ok(Some(finish(t))),
                _ => Err(Failure::no_answer(&self.name())),
            },
        }
    }
}

/// An endpoint error in plain words.
pub fn endpoint_failure(name: &str, status: Option<u16>) -> Failure {
    let f = |m: String, fix: &str| Failure {
        message: m,
        fix: Some(fix.into()),
    };
    match status {
        Some(401 | 403) => f(
            format!("{name} refused the key."),
            "Put the right key in ~/.config/foil/endpoint-key (chmod 600) or FOIL_ENDPOINT_KEY.",
        ),
        Some(404) => f(
            format!("{name} does not know that address or model."),
            "Check the endpoint address and model name under Settings.",
        ),
        Some(429) => Failure::busy(name),
        Some(code) => Failure::plain(format!("{name} answered with error {code}.")),
        None => f(
            format!("{name} could not be reached."),
            "Check that the server is running and the address under Settings is right.",
        ),
    }
}

/// Server-sent chat completion chunks, or one plain JSON response.
#[derive(Debug, Default)]
pub struct ChatStream {
    pub text: String,
    /// Lines that were not `data:` events (a non-streaming reply).
    plain: String,
    pub error: Option<String>,
}

impl Lines for ChatStream {
    fn feed(&mut self, line: &str) -> bool {
        let line = line.trim();
        let Some(data) = line.strip_prefix("data:") else {
            if self.plain.len() < MAX_ANSWER * 4 {
                self.plain.push_str(line);
            }
            return false;
        };
        let data = data.trim();
        if data == "[DONE]" {
            return false;
        }
        let Ok(v) = serde_json::from_str::<Value>(data) else {
            return false;
        };
        if !v["error"].is_null() {
            self.error = Some(v["error"].to_string());
            return false;
        }
        let c = &v["choices"][0];
        match c["delta"]["content"]
            .as_str()
            .or(c["message"]["content"].as_str())
        {
            Some(t) if !t.is_empty() => {
                self.text.push_str(t);
                true
            }
            _ => false,
        }
    }
    fn text(&mut self) -> &mut String {
        &mut self.text
    }
}

impl ChatStream {
    /// The whole answer, from the stream or a plain JSON reply.
    pub fn finish(self) -> Result<String, String> {
        if let Some(e) = self.error {
            return Err(e);
        }
        if !self.text.is_empty() {
            return Ok(self.text);
        }
        let v: Value = serde_json::from_str(&self.plain).map_err(|e| e.to_string())?;
        v["choices"][0]["message"]["content"]
            .as_str()
            .map(String::from)
            .ok_or_else(|| "no text".into())
    }
}

// ---------------------------------------------------------------- terminal hand-off

/// Open the question in an agent through `omarchy agent`, in a terminal the
/// user watches. For agents Foil cannot run without tools.
pub struct Handoff {
    pub id: &'static str,
    /// `None`: the Omarchy default agent.
    pub agent: Option<&'static str>,
    pub name: String,
    /// The agent's program; for the default agent, set when one is chosen.
    pub program: Option<PathBuf>,
    pub omarchy: Option<PathBuf>,
    pub why: Option<&'static str>,
}

impl Agent for Handoff {
    fn id(&self) -> &'static str {
        self.id
    }
    fn name(&self) -> String {
        self.name.clone()
    }
    fn inline(&self) -> bool {
        false
    }
    fn available(&self) -> Result<(), String> {
        if self.omarchy.is_none() {
            return Err("Omarchy's agent launcher is not installed.".into());
        }
        match (&self.program, self.agent) {
            (Some(_), _) => Ok(()),
            (None, Some(_)) => Err(format!("{} is not installed.", self.name)),
            (None, None) => {
                Err("No Omarchy default agent is set; run `omarchy default agent`.".into())
            }
        }
    }
    fn why_not_inline(&self) -> Option<String> {
        Some(
            self.why
                .unwrap_or("Opens your Omarchy agent in a terminal, where you see what it does.")
                .into(),
        )
    }
    fn ask(
        &self,
        q: &Question,
        _on_text: &mut dyn FnMut(&str),
        _cancel: &AtomicBool,
    ) -> Result<Option<String>, Failure> {
        use std::process::{Command, Stdio};
        self.available().map_err(Failure::plain)?;
        let omarchy = self.omarchy.as_ref().expect("checked");
        spawn_retrying(
            Command::new(omarchy)
                .args(handoff_args(self.agent, &agent_prompt(q)))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null()),
        )
        .map_err(|_| Failure::plain("Foil could not open the agent."))?;
        Ok(None)
    }
}

/// `omarchy` arguments for a hand-off. Omarchy takes the prompt as an
/// argument; it opens where the user watches.
pub fn handoff_args(agent: Option<&str>, prompt: &str) -> Vec<String> {
    match agent {
        Some(id) => vec![
            "agent".into(),
            "--agent".into(),
            id.into(),
            "--prompt".into(),
            prompt.into(),
        ],
        None => vec!["agent".into(), "prompt".into(), prompt.into()],
    }
}

/// The prompt for a hand-off: same rules, same metadata. The agent runs in
/// a terminal under the user's eyes, with its own approvals.
pub fn agent_prompt(q: &Question) -> String {
    format!(
        "{SYSTEM}\n\nYou may use read-only commands (ss, systemctl status, pacman -Qi, ls -l) to investigate further, \
         but ask before reading file contents or changing anything.\n\nAnswer in {}.\n\n{}",
        q.language, q.json
    )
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
                raw_path: None,
            }],
            errors: vec![],
            duration_ms: 10,
            folders: vec![],
            warnings: Default::default(),
        }
    }

    fn question(r: &ScanReport) -> Question {
        Question::new(
            &Topic::Finding {
                finding: &r.findings[0],
            },
            "English",
        )
    }

    /// An agent with fixed answers, for choosing.
    struct Fake(&'static str, bool, bool);

    impl Agent for Fake {
        fn id(&self) -> &'static str {
            self.0
        }
        fn name(&self) -> String {
            self.0.into()
        }
        fn inline(&self) -> bool {
            self.1
        }
        fn available(&self) -> Result<(), String> {
            if self.2 {
                Ok(())
            } else {
                Err(format!("{} is missing", self.0))
            }
        }
        fn ask(
            &self,
            _: &Question,
            _: &mut dyn FnMut(&str),
            _: &AtomicBool,
        ) -> Result<Option<String>, Failure> {
            Ok(None)
        }
    }

    fn fakes(ok: &[&'static str]) -> Vec<Box<dyn Agent>> {
        [
            ("endpoint", true),
            ("anthropic", true),
            ("claude", true),
            ("codex", false),
            ("opencode", false),
            ("omarchy", false),
        ]
        .into_iter()
        .map(|(id, inline)| Box::new(Fake(id, inline, ok.contains(&id))) as Box<dyn Agent>)
        .collect()
    }

    #[test]
    fn auto_follows_the_omarchy_default_then_the_first_inline_then_the_handoff() {
        use crate::settings::AgentChoice::{self, *};
        let pick = |choice: AgentChoice, ok: &[&'static str], default: Option<&str>| {
            let list = fakes(ok);
            select(choice, &list, default).map(|i| list[i].id())
        };
        let all = [
            "endpoint",
            "anthropic",
            "claude",
            "codex",
            "opencode",
            "omarchy",
        ];
        assert_eq!(pick(Auto, &all, Some("claude")), Ok("claude"));
        assert_eq!(
            pick(Auto, &["anthropic", "omarchy"], Some("claude")),
            Ok("anthropic")
        );
        assert_eq!(pick(Auto, &all, Some("local")), Ok("endpoint"));
        // Codex cannot answer inline: the first agent that can does.
        assert_eq!(
            pick(Auto, &["claude", "codex", "omarchy"], Some("codex")),
            Ok("claude")
        );
        assert_eq!(
            pick(Auto, &["codex", "omarchy"], Some("codex")),
            Ok("omarchy")
        );
        assert!(
            pick(Auto, &[], None)
                .unwrap_err()
                .contains("No agent is set up")
        );
        assert_eq!(pick(Off, &all, None), Err(SWITCHED_OFF.into()));
        assert_eq!(pick(Use("codex"), &all, None), Ok("codex"));
        assert_eq!(
            pick(Use("claude"), &["codex"], None),
            Err("claude is missing".into())
        );
    }

    #[test]
    fn every_agent_is_listed_with_what_it_can_do() {
        let tmp = tempfile::tempdir().unwrap();
        let f = Found {
            claude: Some("/usr/bin/claude".into()),
            codex: Some("/usr/bin/codex".into()),
            opencode: None,
            omarchy: Some("/usr/bin/omarchy".into()),
            default_agent: Some("codex".into()),
            credential: Err("no key".into()),
        };
        let s = crate::settings::Settings {
            endpoint_url: "http://localhost:11434/v1".into(),
            endpoint_model: "qwen3".into(),
            ..Default::default()
        };
        let mut list = agents(&f, &s);
        if let Some(e) = list.iter_mut().find(|a| a.id() == "endpoint") {
            *e = Box::new(Endpoint {
                url: s.endpoint_url.clone(),
                model: s.endpoint_model.clone(),
                key_file: tmp.path().join("none"),
                key_env: None,
                timeout: ANSWER_TIMEOUT,
            });
        }
        let ids: Vec<&str> = list.iter().map(|a| a.id()).collect();
        assert_eq!(ids, crate::settings::AGENT_IDS, "settings know every agent");
        let chosen = select(s.agent, &list, f.default_agent.as_deref()).unwrap();
        let infos = agent_infos(&list, Some(chosen));
        let by = |id: &str| infos.iter().find(|a| a.id == id).unwrap();
        assert!(by("endpoint").in_use && by("endpoint").inline);
        assert_eq!(by("endpoint").name, "qwen3 at localhost:11434");
        assert!(by("claude").available && by("claude").inline && !by("claude").in_use);
        assert!(!by("anthropic").available);
        let codex = by("codex");
        assert!(codex.available && !codex.inline);
        assert!(
            codex
                .unavailable_reason
                .as_ref()
                .unwrap()
                .contains("cannot run without tools")
        );
        assert!(!by("opencode").available);
        assert_eq!(by("omarchy").name, "Codex in a terminal");
        assert_eq!(infos.iter().filter(|a| a.in_use).count(), 1);
    }

    #[test]
    fn every_agent_gets_the_same_rules_and_metadata() {
        let r = report();
        let q = question(&r);
        assert!(q.system.contains("You have no tools"));
        assert!(q.system.contains("do not ask for file contents"));
        assert!(q.system.ends_with("Answer in English."));
        let api = request_body(&q);
        assert_eq!(api["system"], json!(q.system));
        assert_eq!(api["messages"][0]["content"], json!(q.json));
        let e = Endpoint {
            url: "http://localhost:1/v1".into(),
            model: "m".into(),
            key_file: PathBuf::new(),
            key_env: None,
            timeout: ANSWER_TIMEOUT,
        }
        .body(&q);
        assert_eq!(e["messages"][0]["content"], json!(q.system));
        assert_eq!(e["messages"][1]["content"], json!(q.json));
        let a = cli_args(&q.system);
        assert_eq!(a.last().unwrap(), &q.system);
    }

    #[test]
    fn handoff_opens_the_chosen_agent_through_omarchy() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("args.txt");
        let fake = tmp.path().join("omarchy");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{0}.tmp' && mv '{0}.tmp' '{0}'\n",
                out.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let h = Handoff {
            id: "codex",
            agent: Some("codex"),
            name: "Codex".into(),
            program: Some("/usr/bin/codex".into()),
            omarchy: Some(fake),
            why: Some(CODEX_WHY),
        };
        let r = report();
        let res = h.ask(&question(&r), &mut |_| {}, &AtomicBool::new(false));
        assert_eq!(res, Ok(None));
        let started = std::time::Instant::now();
        while !out.exists() && started.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let args = std::fs::read_to_string(&out).unwrap();
        assert!(
            args.starts_with(
                "agent
--agent
codex
--prompt
"
            ),
            "{args}"
        );
        assert!(args.contains("Win.Test.EICAR_HDB-1"));
        assert_eq!(handoff_args(None, "p"), ["agent", "prompt", "p"]);
        let missing = Handoff { program: None, ..h };
        assert_eq!(missing.available(), Err("Codex is not installed.".into()));
        assert!(!missing.inline());
    }

    /// A one-shot HTTP server on loopback: answers `response`, returns the
    /// request it got.
    fn stub(response: String) -> (String, std::thread::JoinHandle<String>) {
        use std::io::{BufRead, Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}/v1", l.local_addr().unwrap().port());
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut r = std::io::BufReader::new(s.try_clone().unwrap());
            let mut head = String::new();
            let mut len = 0;
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                if let Some(v) = line.to_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                head.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let mut s = s;
            s.write_all(response.as_bytes()).unwrap();
            head + &String::from_utf8_lossy(&body)
        });
        (base, h)
    }

    fn endpoint(base: &str, key: Option<&str>) -> Endpoint {
        Endpoint {
            url: base.into(),
            model: "qwen3".into(),
            key_file: PathBuf::from("/nonexistent/endpoint-key"),
            key_env: key.map(String::from),
            timeout: Duration::from_secs(10),
        }
    }

    #[test]
    fn endpoint_streams_from_a_local_server_and_sends_only_the_question() {
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Safe. \"}}]}\n\n\
                   data: {\"choices\":[{\"delta\":{\"content\":\"A test file.\"}}]}\n\n\
                   data: [DONE]\n\n";
        let (base, req) = stub(format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{sse}"
        ));
        let r = report();
        let q = question(&r);
        let mut seen = Vec::new();
        let res = endpoint(&base, Some("sk-local")).ask(
            &q,
            &mut |t| seen.push(t.to_string()),
            &AtomicBool::new(false),
        );
        assert_eq!(res, Ok(Some("Safe. A test file.".into())));
        assert_eq!(seen, ["Safe. ", "Safe. A test file."]);
        let req = req.join().unwrap();
        assert!(req.starts_with("POST /v1/chat/completions "), "{req}");
        assert!(
            req.to_lowercase()
                .contains("authorization: bearer sk-local")
        );
        let body: Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body, endpoint(&base, None).body(&q));
        assert_eq!(body["stream"], json!(true));
    }

    #[test]
    fn endpoint_plain_reply_errors_and_redirects() {
        let r = report();
        let q = question(&r);
        let ask = |e: Endpoint| e.ask(&q, &mut |_| {}, &AtomicBool::new(false));
        // A server that does not stream.
        let (base, _h) = stub(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n\
             {\"choices\":[{\"message\":{\"content\":\"Worth a look.\"}}]}"
                .into(),
        );
        assert_eq!(ask(endpoint(&base, None)), Ok(Some("Worth a look.".into())));
        let (base, _h) = stub("HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n\r\n".into());
        let f = ask(endpoint(&base, None)).unwrap_err();
        assert_eq!(
            f.message,
            "qwen3 at 127.0.0.1:".to_string()
                + base.split(':').nth(2).unwrap().trim_end_matches("/v1")
                + " refused the key."
        );
        // Redirects are not followed: Foil talks only to the address set.
        let (base, _h) = stub(
            "HTTP/1.1 302 Found\r\nlocation: https://elsewhere.example/v1/chat/completions\r\ncontent-length: 0\r\n\r\n".into(),
        );
        assert!(
            ask(endpoint(&base, None))
                .unwrap_err()
                .message
                .contains("only talks to the address you set")
        );
        // Nothing listening.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let f = ask(endpoint(&format!("http://127.0.0.1:{port}/v1"), None)).unwrap_err();
        assert!(f.message.ends_with("could not be reached."), "{f:?}");
        // Not set up.
        let none = Endpoint {
            url: String::new(),
            ..endpoint("", None)
        };
        assert!(
            none.available().is_err()
                && none.ask(&q, &mut |_| {}, &AtomicBool::new(false)).is_err()
        );
    }

    #[test]
    fn endpoint_urls_and_key_file() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            chat_url("http://localhost:11434/v1/").unwrap(),
            "http://localhost:11434/v1/chat/completions"
        );
        assert_eq!(
            chat_url("http://[::1]:8080/v1").unwrap(),
            "http://[::1]:8080/v1/chat/completions"
        );
        assert_eq!(
            chat_url("https://api.example.com/v1/chat/completions").unwrap(),
            "https://api.example.com/v1/chat/completions"
        );
        for bad in [
            "http://example.com/v1",
            "http://127.0.0.1.evil.com/v1",
            "https://a@b/v1",
            "https://x/v1?k=1",
            "file:///etc/passwd",
            "localhost:11434",
        ] {
            assert!(chat_url(bad).is_err(), "{bad}");
        }
        let tmp = tempfile::tempdir().unwrap();
        let key = tmp.path().join("endpoint-key");
        std::fs::write(&key, "sk-x\n").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = Endpoint {
            key_file: key.clone(),
            ..endpoint("http://localhost:1/v1", None)
        };
        assert!(e.available().unwrap_err().contains("chmod 600"));
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(e.key(), Ok(Some("sk-x".into())));
    }

    #[test]
    fn context_is_metadata_only() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = tmp.path().join("eicar.com");
        std::fs::write(&secret, "SECRET-FILE-CONTENTS").unwrap();
        let mut r = report();
        r.findings[0].path = secret.display().to_string();
        let net = Snapshot::default();
        let q = Question::new(
            &Topic::Overview {
                scan: Some(&r),
                net: &net,
                signature_age_hours: Some(3),
            },
            "English",
        );
        let text = serde_json::to_string(&request_body(&q)).unwrap();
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
        let p = agent_prompt(&question(&r));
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
            &question(&r),
            &mut |t| seen.push(t.to_string()),
            &std::sync::atomic::AtomicBool::new(false),
            timeout,
        );
        (res, seen, tmp)
    }

    #[test]
    fn cli_args_disable_tools_and_carry_no_question() {
        let a = cli_args(&system_prompt("English"));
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
        let q = question(&r).json;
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
            &question(&r),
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
            &question(&r),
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
            Failure::offline("Claude")
        );
        assert_eq!(
            map_failure("", "getaddrinfo ENOTFOUND api.anthropic.com"),
            Failure::offline("Claude")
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
    fn answer_language_overrides_the_system_language() {
        use crate::settings::Language;
        assert_eq!(language_for(Language::Auto, Some("nl_NL.UTF-8")), "Dutch");
        assert_eq!(language_for(Language::Auto, Some("de_DE.UTF-8")), "English");
        assert_eq!(language_for(Language::Auto, None), "English");
        assert_eq!(language_for(Language::Dutch, Some("en_US.UTF-8")), "Dutch");
        assert_eq!(
            language_for(Language::German, Some("nl_NL.UTF-8")),
            "German"
        );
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
