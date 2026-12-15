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
    /// No API credential, but Omarchy's agent launcher is there: hand the
    /// question to the user's own coding agent in a terminal.
    OmarchyAgent,
}

pub fn backend() -> Result<Backend, String> {
    match find_credential() {
        Ok((_, source)) => Ok(Backend::Api(source)),
        Err(_) if crate::scan::which("omarchy").is_some() => Ok(Backend::OmarchyAgent),
        Err(e) => Err(e),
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

/// Ask Claude: in-app via the API, or by hand-over to the Omarchy agent.
/// Blocking: call from a worker thread.
pub fn ask(topic: &Topic) -> Result<String, String> {
    match backend()? {
        Backend::Api(_) => ask_api(topic),
        Backend::OmarchyAgent => handoff(topic),
    }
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
