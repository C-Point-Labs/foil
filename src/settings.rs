//! The user's preferences, from `$XDG_CONFIG_HOME/foil/settings.json`.
//!
//! Every key is optional: a missing key, file or value out of range means
//! the default. Keys Foil does not know (from a newer version) are kept when
//! the file is written again. A file that cannot be read as JSON is kept as
//! `settings.json.bak` and the defaults apply. Written atomically, mode 0600.
//!
//! Nothing here can widen what Foil sends or does: every agent gets the same
//! metadata and no tools, the agent can only be chosen among those that meet
//! that bar or switched off, and no key or token is ever stored here (an
//! endpoint's key lives in its own 0600 file or the environment).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

/// How long the network part of the model is reused, in seconds.
pub const REFRESH_CHOICES: [u64; 4] = [2, 5, 10, 30];
/// The largest file a scan looks at, in MB as ClamAV counts them (1024
/// times 1024 bytes). The first is what the fast scanner takes by itself;
/// ClamAV cannot scan more than the last.
pub const LARGEST_CHOICES: [u64; 4] = [100, 500, 1000, 2000];
pub const OPACITY_MIN: u8 = 25;
pub const OPACITY_MAX: u8 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Motion {
    /// Follow the desktop's animation setting.
    #[default]
    System,
    On,
    Off,
}

/// Which agent gives the second opinion (`Settings.agent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentChoice {
    /// The Omarchy default agent when Foil can ask it inside the window,
    /// otherwise the first agent that can, otherwise the terminal hand-off.
    #[default]
    Auto,
    /// This agent, by id (one of `AGENT_IDS`).
    Use(&'static str),
    /// Never ask an agent.
    Off,
}

/// Every agent id Foil knows; see `ai::agents`.
pub const AGENT_IDS: [&str; 6] = [
    "endpoint",
    "anthropic",
    "claude",
    "codex",
    "opencode",
    "omarchy",
];

impl AgentChoice {
    pub fn key(self) -> &'static str {
        match self {
            AgentChoice::Auto => "auto",
            AgentChoice::Off => "off",
            AgentChoice::Use(id) => id,
        }
    }

    pub fn parse(s: &str) -> Option<AgentChoice> {
        match s {
            "auto" => Some(AgentChoice::Auto),
            "off" => Some(AgentChoice::Off),
            _ => AGENT_IDS
                .iter()
                .find(|id| **id == s)
                .map(|id| AgentChoice::Use(id)),
        }
    }
}

impl Serialize for AgentChoice {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.key())
    }
}

impl<'de> Deserialize<'de> for AgentChoice {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        AgentChoice::parse(&s).ok_or_else(|| serde::de::Error::custom("unknown agent"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    /// Dutch when the system language is Dutch, English otherwise.
    #[default]
    Auto,
    English,
    Dutch,
    German,
    French,
    Spanish,
}

impl Language {
    pub const ALL: [Language; 6] = [
        Language::Auto,
        Language::English,
        Language::Dutch,
        Language::German,
        Language::French,
        Language::Spanish,
    ];

    /// The name Claude is asked to answer in; `None` for `Auto`.
    pub fn name(self) -> Option<&'static str> {
        match self {
            Language::Auto => None,
            Language::English => Some("English"),
            Language::Dutch => Some("Dutch"),
            Language::German => Some("German"),
            Language::French => Some("French"),
            Language::Spanish => Some("Spanish"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Window background opacity in percent, 25..=100. The interface applies it.
    pub background_opacity: u8,
    pub motion: Motion,
    /// Seconds between network readings: one of `REFRESH_CHOICES`.
    pub refresh_secs: u64,
    /// Also count connections to this machine and the home network
    /// (`Model.local_connections`). They are counted, never located or shown.
    pub show_local: bool,
    /// Record the 24-hour timeline. Off: nothing new is written.
    pub keep_history: bool,
    pub agent: AgentChoice,
    /// An OpenAI-compatible chat endpoint (Ollama, llama.cpp, LM Studio or
    /// a provider), e.g. "http://localhost:11434/v1"; empty when unset.
    /// Plain http only to this machine. Its key is never stored here.
    pub endpoint_url: String,
    /// The model name to ask at `endpoint_url`.
    pub endpoint_model: String,
    pub answer_language: Language,
    /// Tell the desktop when a scan ends or finds something while the
    /// window is not in front.
    pub notifications: bool,
    /// Keep watch while the window is closed (`watch`): check new and
    /// changed files in the folder list as they arrive, check a game when
    /// Steam installs or updates it, scan the folder list once a day, and
    /// keep the 24-hour record going. Off: Foil only works while its window
    /// is open.
    pub watch: bool,
    /// Move a file the background watch flags to quarantine at once,
    /// instead of leaving that choice to the user. It can be put back.
    pub quarantine_new: bool,
    /// The largest file a scan looks at, in MB: one of `LARGEST_CHOICES`.
    pub largest_file_mb: u64,
    /// Tell the desktop when the background watch sees a program connected
    /// to the internet that Foil had no note of (`outbound`). The record of
    /// what Foil did says it either way.
    pub first_connections: bool,
    /// Programs and folders in strong colours of every hue, in place of
    /// the theme's own (which may be few, or pale).
    pub vivid: bool,
    /// Keys from a newer Foil, kept as they are.
    #[serde(flatten)]
    pub unknown: serde_json::Map<String, serde_json::Value>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            background_opacity: 100,
            motion: Motion::System,
            refresh_secs: 2,
            show_local: false,
            keep_history: true,
            agent: AgentChoice::Auto,
            endpoint_url: String::new(),
            endpoint_model: String::new(),
            answer_language: Language::Auto,
            notifications: true,
            watch: true,
            quarantine_new: false,
            largest_file_mb: 2000,
            first_connections: true,
            vivid: false,
            unknown: serde_json::Map::new(),
        }
    }
}

/// One setting with its new value: `Action::SetSetting`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    BackgroundOpacity(u8),
    Motion(Motion),
    RefreshSecs(u64),
    ShowLocal(bool),
    KeepHistory(bool),
    Agent(AgentChoice),
    /// Refused with a sentence unless http(s), and https for other machines.
    EndpointUrl(String),
    EndpointModel(String),
    AnswerLanguage(Language),
    Notifications(bool),
    /// Also starts or stops the background watch (`live`).
    Watch(bool),
    QuarantineNew(bool),
    LargestFile(u64),
    FirstConnections(bool),
    Vivid(bool),
}

impl Settings {
    /// `largest_file_mb` in bytes.
    pub fn largest_bytes(&self) -> u64 {
        self.largest_file_mb * 1024 * 1024
    }

    /// Apply one setting. Values outside the allowed choices are refused
    /// with a sentence.
    pub fn set(&mut self, s: Setting) -> Result<(), String> {
        match s {
            Setting::BackgroundOpacity(p) => {
                if !(OPACITY_MIN..=OPACITY_MAX).contains(&p) {
                    return Err(format!(
                        "Opacity must be between {OPACITY_MIN} and {OPACITY_MAX} percent."
                    ));
                }
                self.background_opacity = p;
            }
            Setting::Motion(m) => self.motion = m,
            Setting::RefreshSecs(n) => {
                if !REFRESH_CHOICES.contains(&n) {
                    return Err("Refresh every 2, 5, 10 or 30 seconds.".into());
                }
                self.refresh_secs = n;
            }
            Setting::ShowLocal(b) => self.show_local = b,
            Setting::KeepHistory(b) => self.keep_history = b,
            Setting::Agent(a) => self.agent = a,
            Setting::EndpointUrl(u) => {
                let u = u.trim();
                if !u.is_empty() {
                    crate::ai::chat_url(u)?;
                }
                self.endpoint_url = u.to_string();
            }
            Setting::EndpointModel(m) => {
                let m = m.trim();
                if m.len() > 200 || m.chars().any(char::is_control) {
                    return Err("That is not a model name.".into());
                }
                self.endpoint_model = m.to_string();
            }
            Setting::AnswerLanguage(l) => self.answer_language = l,
            Setting::Notifications(b) => self.notifications = b,
            Setting::Watch(b) => self.watch = b,
            Setting::QuarantineNew(b) => self.quarantine_new = b,
            Setting::LargestFile(mb) => {
                if !LARGEST_CHOICES.contains(&mb) {
                    return Err("Scan files up to 100 MB, 500 MB, 1 GB or 2 GB.".into());
                }
                self.largest_file_mb = mb;
            }
            Setting::FirstConnections(b) => self.first_connections = b,
            Setting::Vivid(b) => self.vivid = b,
        }
        Ok(())
    }

    /// Values a hand-edited file may hold out of range, back to the nearest
    /// allowed one.
    fn sanitise(mut self) -> Self {
        self.background_opacity = self.background_opacity.clamp(OPACITY_MIN, OPACITY_MAX);
        if !REFRESH_CHOICES.contains(&self.refresh_secs) {
            self.refresh_secs = *REFRESH_CHOICES
                .iter()
                .min_by_key(|c| c.abs_diff(self.refresh_secs))
                .unwrap_or(&2);
        }
        if !LARGEST_CHOICES.contains(&self.largest_file_mb) {
            self.largest_file_mb = *LARGEST_CHOICES
                .iter()
                .min_by_key(|c| c.abs_diff(self.largest_file_mb))
                .unwrap_or(&2000);
        }
        // A hand-edited endpoint that breaks the rules is not used.
        if !self.endpoint_url.is_empty() && crate::ai::chat_url(&self.endpoint_url).is_err() {
            self.endpoint_url.clear();
        }
        self
    }

    /// The known settings back to their defaults; unknown keys stay.
    pub fn reset(&mut self) {
        *self = Settings {
            unknown: std::mem::take(&mut self.unknown),
            ..Settings::default()
        };
    }

    /// The known settings that differ from the defaults, as "key: value".
    pub fn changed(&self) -> Vec<String> {
        let mut a = serde_json::to_value(self).unwrap_or_default();
        let mut d = serde_json::to_value(Settings::default()).unwrap_or_default();
        let (Some(a), Some(d)) = (a.as_object_mut(), d.as_object_mut()) else {
            return Vec::new();
        };
        d.iter()
            .filter_map(|(k, v)| {
                let now = a.get(k)?;
                (now != v).then(|| format!("{k}: {now}"))
            })
            .collect()
    }

    /// Read `path`. A missing file means the defaults. An unreadable one is
    /// kept as `settings.json.bak`, the defaults apply, and the sentence
    /// says so.
    pub fn load(path: &Path) -> (Settings, Option<String>) {
        let Ok(bytes) = std::fs::read(path) else {
            return (Settings::default(), None);
        };
        match parse(&bytes) {
            Some(s) => (s.sanitise(), None),
            None => {
                let bak = path.with_extension("json.bak");
                let _ = std::fs::rename(path, &bak);
                (
                    Settings::default(),
                    Some(format!(
                        "Your settings could not be read, so Foil uses its defaults. The old file is kept as {}.",
                        bak.display()
                    )),
                )
            }
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        crate::expected::write_private(path, &serde_json::to_vec_pretty(self)?)
    }
}

/// Lenient per key: a key with a value of the wrong type falls back to its
/// default instead of losing the whole file. `None` only when the file is
/// not a JSON object at all.
fn parse(bytes: &[u8]) -> Option<Settings> {
    use serde_json::Value;
    let Value::Object(mut file) = serde_json::from_slice(bytes).ok()? else {
        return None;
    };
    // From before Foil spoke to other agents: `claude_route` becomes `agent`.
    if let Some(old) = file.remove("claude_route")
        && !file.contains_key("agent")
        && let Some(agent) = old.as_str().and_then(|r| match r {
            "auto" => Some(AgentChoice::Auto),
            "api_key" => Some(AgentChoice::Use("anthropic")),
            "claude_cli" => Some(AgentChoice::Use("claude")),
            "off" => Some(AgentChoice::Off),
            _ => None,
        })
    {
        file.insert("agent".into(), Value::String(agent.key().into()));
    }
    let Value::Object(mut merged) = serde_json::to_value(Settings::default()).ok()? else {
        return None;
    };
    for (k, v) in file {
        if merged.contains_key(&k) {
            let mut trial = merged.clone();
            trial.insert(k.clone(), v.clone());
            if serde_json::from_value::<Settings>(Value::Object(trial)).is_err() {
                continue;
            }
        }
        merged.insert(k, v);
    }
    serde_json::from_value(Value::Object(merged)).ok()
}

pub fn path() -> PathBuf {
    crate::expected::config_dir().join("settings.json")
}

fn store() -> &'static RwLock<(Settings, Option<String>)> {
    static S: OnceLock<RwLock<(Settings, Option<String>)>> = OnceLock::new();
    S.get_or_init(|| RwLock::new(Settings::load(&path())))
}

/// The settings in force (loaded from disk on first use).
pub fn current() -> Settings {
    store().read().unwrap_or_else(|e| e.into_inner()).0.clone()
}

/// Why the settings file was not used, when it could not be read.
pub fn problem() -> Option<String> {
    store().read().unwrap_or_else(|e| e.into_inner()).1.clone()
}

/// Read the settings from disk again: for a Foil that runs for days (the
/// background watch) while another one, the window, changes them.
pub fn reload() {
    let fresh = Settings::load(&path());
    *store().write().unwrap_or_else(|e| e.into_inner()) = fresh;
}

/// Change the settings and save them; in force at once.
pub fn update(f: impl FnOnce(&mut Settings) -> Result<(), String>) -> Result<(), String> {
    let mut g = store().write().unwrap_or_else(|e| e.into_inner());
    let mut next = g.0.clone();
    f(&mut next)?;
    next.save(&path())
        .map_err(|e| format!("Could not save your settings: {e}"))?;
    *g = (next, None);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_when_missing_and_round_trip_keeps_unknown_keys() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("foil/settings.json");
        assert_eq!(Settings::load(&p), (Settings::default(), None));

        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(
            &p,
            r#"{"refresh_secs": 10, "future_thing": {"a": 1}, "motion": "sideways", "show_local": true}"#,
        )
        .unwrap();
        let (mut s, problem) = Settings::load(&p);
        assert_eq!(problem, None);
        assert_eq!(s.refresh_secs, 10);
        assert!(s.show_local);
        // A value Foil does not know falls back to its default, alone.
        assert_eq!(s.motion, Motion::System);
        assert_eq!(s.unknown["future_thing"], serde_json::json!({"a": 1}));

        s.set(Setting::AnswerLanguage(Language::Dutch)).unwrap();
        s.save(&p).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let (back, _) = Settings::load(&p);
        assert_eq!(back, s);
        assert_eq!(back.unknown["future_thing"], serde_json::json!({"a": 1}));
        assert_eq!(
            back.changed(),
            vec![
                "answer_language: \"dutch\"".to_string(),
                "refresh_secs: 10".into(),
                "show_local: true".into()
            ]
        );

        let mut r = back.clone();
        r.reset();
        assert_eq!(r.changed(), Vec::<String>::new());
        assert!(r.unknown.contains_key("future_thing"));
    }

    #[test]
    fn old_claude_route_becomes_agent() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("settings.json");
        for (old, agent) in [
            ("api_key", AgentChoice::Use("anthropic")),
            ("claude_cli", AgentChoice::Use("claude")),
            ("off", AgentChoice::Off),
            ("auto", AgentChoice::Auto),
        ] {
            std::fs::write(&p, format!(r#"{{"claude_route": "{old}"}}"#)).unwrap();
            let (s, problem) = Settings::load(&p);
            assert_eq!((s.agent, problem), (agent, None), "{old}");
            assert!(s.unknown.is_empty(), "the old key is not kept");
            let saved = serde_json::to_string(&s).unwrap();
            assert!(!saved.contains("claude_route"), "{saved}");
        }
        // A newer `agent` wins over a stale old key.
        std::fs::write(&p, r#"{"claude_route": "off", "agent": "codex"}"#).unwrap();
        assert_eq!(Settings::load(&p).0.agent, AgentChoice::Use("codex"));
        // An agent this Foil does not know means Auto.
        std::fs::write(&p, r#"{"agent": "skynet"}"#).unwrap();
        assert_eq!(Settings::load(&p).0.agent, AgentChoice::Auto);
    }

    #[test]
    fn endpoint_url_refuses_plain_http_to_other_machines() {
        let mut s = Settings::default();
        assert!(
            s.set(Setting::EndpointUrl("http://192.168.1.5:11434/v1".into()))
                .is_err()
        );
        assert!(
            s.set(Setting::EndpointUrl("ftp://localhost/v1".into()))
                .is_err()
        );
        assert!(
            s.set(Setting::EndpointUrl(
                "https://user:pw@api.example.com/v1".into()
            ))
            .is_err()
        );
        s.set(Setting::EndpointUrl(" http://localhost:11434/v1 ".into()))
            .unwrap();
        assert_eq!(s.endpoint_url, "http://localhost:11434/v1");
        s.set(Setting::EndpointUrl("https://api.example.com/v1".into()))
            .unwrap();
        s.set(Setting::EndpointUrl(String::new())).unwrap();
        // A hand-edited file cannot slip one in either.
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("settings.json");
        std::fs::write(
            &p,
            r#"{"endpoint_url": "http://10.0.0.9/v1", "endpoint_model": "qwen3"}"#,
        )
        .unwrap();
        let (s, _) = Settings::load(&p);
        assert_eq!(
            (s.endpoint_url.as_str(), s.endpoint_model.as_str()),
            ("", "qwen3")
        );
    }

    #[test]
    fn corrupt_file_is_kept_and_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("settings.json");
        std::fs::write(&p, "{broken").unwrap();
        let (s, problem) = Settings::load(&p);
        assert_eq!(s, Settings::default());
        assert!(problem.unwrap().contains("settings.json.bak"));
        assert!(!p.exists());
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("settings.json.bak")).unwrap(),
            "{broken"
        );
        std::fs::write(&p, "[1, 2]").unwrap();
        assert!(Settings::load(&p).1.is_some());
    }

    #[test]
    fn notifications_are_on_unless_turned_off_and_survive_a_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("settings.json");
        // A file from before the setting existed: on.
        std::fs::write(&p, r#"{"refresh_secs": 5}"#).unwrap();
        assert!(Settings::load(&p).0.notifications);
        let mut s = Settings::default();
        assert!(s.notifications);
        s.set(Setting::Notifications(false)).unwrap();
        s.save(&p).unwrap();
        let (back, _) = Settings::load(&p);
        assert!(!back.notifications);
        assert_eq!(back.changed(), vec!["notifications: false".to_string()]);
        // A wrong type falls back to on, alone.
        std::fs::write(&p, r#"{"notifications": "yes", "refresh_secs": 5}"#).unwrap();
        let (s, _) = Settings::load(&p);
        assert!(s.notifications);
        assert_eq!(s.refresh_secs, 5);
    }

    #[test]
    fn first_connections_are_told_until_switched_off() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("settings.json");
        // A file from before the switch existed: told.
        std::fs::write(&p, r#"{"refresh_secs": 5}"#).unwrap();
        assert!(Settings::load(&p).0.first_connections);
        let mut s = Settings::default();
        s.set(Setting::FirstConnections(false)).unwrap();
        s.save(&p).unwrap();
        let (back, _) = Settings::load(&p);
        assert!(!back.first_connections);
        assert_eq!(back.changed(), vec!["first_connections: false".to_string()]);
    }

    #[test]
    fn the_watch_is_on_and_quarantining_by_itself_is_off_until_chosen() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("settings.json");
        // A file from before the watch existed: watching, never moving
        // files on its own.
        std::fs::write(&p, r#"{"refresh_secs": 5}"#).unwrap();
        let (s, _) = Settings::load(&p);
        assert!(s.watch && !s.quarantine_new);
        let mut s = Settings::default();
        s.set(Setting::Watch(false)).unwrap();
        s.set(Setting::QuarantineNew(true)).unwrap();
        s.save(&p).unwrap();
        let (back, _) = Settings::load(&p);
        assert!(!back.watch && back.quarantine_new);
        assert_eq!(
            back.changed(),
            vec![
                "quarantine_new: true".to_string(),
                "watch: false".to_string()
            ]
        );
    }

    #[test]
    fn large_files_are_scanned_up_to_the_size_chosen() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("settings.json");
        // A file from before the choice existed: all ClamAV can take.
        std::fs::write(&p, r#"{"refresh_secs": 5}"#).unwrap();
        assert_eq!(Settings::load(&p).0.largest_bytes(), 2000 * 1024 * 1024);
        let mut s = Settings::default();
        assert!(s.set(Setting::LargestFile(4000)).is_err());
        s.set(Setting::LargestFile(100)).unwrap();
        // The smallest choice is the fast scanner's own limit.
        assert_eq!(s.largest_bytes(), crate::scan::LARGE);
        s.save(&p).unwrap();
        assert_eq!(Settings::load(&p).0.largest_file_mb, 100);
        std::fs::write(&p, r#"{"largest_file_mb": 90000}"#).unwrap();
        assert_eq!(Settings::load(&p).0.largest_file_mb, 2000);
    }

    #[test]
    fn out_of_range_values_are_refused_or_clamped() {
        let mut s = Settings::default();
        assert!(s.set(Setting::BackgroundOpacity(10)).is_err());
        assert!(s.set(Setting::RefreshSecs(1)).is_err());
        s.set(Setting::BackgroundOpacity(85)).unwrap();
        assert_eq!(s.background_opacity, 85);
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("settings.json");
        std::fs::write(&p, r#"{"background_opacity": 10, "refresh_secs": 25}"#).unwrap();
        let (s, _) = Settings::load(&p);
        assert_eq!((s.background_opacity, s.refresh_secs), (25, 30));
    }
}
