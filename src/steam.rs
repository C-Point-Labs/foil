//! Steam's libraries and the games in them, read from Steam's own files,
//! so Foil can check a game when Steam has installed or updated it.
//!
//! Steam keeps one `appmanifest_<id>.acf` per installed game in each
//! library's `steamapps` folder, and rewrites it as an install or update
//! goes on. `StateFlags` 4 means "fully installed", and `buildid` names the
//! version: a game is checked when it is fully installed under a build Foil
//! has not checked yet. Nothing here talks to Steam or the network.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A manifest or library file larger than this is not Steam's.
const MAX_FILE: u64 = 1 << 20;
const MAX_DEPTH: usize = 16;

/// A value in Valve's text format: text, or a block of named values.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Text(String),
    Block(Vec<(String, Value)>),
}

impl Value {
    fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Block(b) => b
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v),
            Value::Text(_) => None,
        }
    }

    fn text(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            Value::Text(t) => Some(t),
            Value::Block(_) => None,
        }
    }
}

/// Read Valve's text format: `"key" "value"` and `"key" { … }`, with `//`
/// comments. `None` when it is not that.
pub fn parse(text: &str) -> Option<Value> {
    let mut tokens = Tokens {
        rest: text.chars().peekable(),
    };
    let block = block(&mut tokens, 0, true)?;
    Some(Value::Block(block))
}

struct Tokens<'a> {
    rest: std::iter::Peekable<std::str::Chars<'a>>,
}

enum Token {
    Text(String),
    Open,
    Close,
}

impl Tokens<'_> {
    fn next(&mut self) -> Option<Token> {
        loop {
            match *self.rest.peek()? {
                c if c.is_whitespace() => {
                    self.rest.next();
                }
                '/' => {
                    // A comment runs to the end of its line.
                    for c in self.rest.by_ref() {
                        if c == '\n' {
                            break;
                        }
                    }
                }
                '{' => {
                    self.rest.next();
                    return Some(Token::Open);
                }
                '}' => {
                    self.rest.next();
                    return Some(Token::Close);
                }
                '"' => {
                    self.rest.next();
                    let mut s = String::new();
                    loop {
                        match self.rest.next()? {
                            '"' => return Some(Token::Text(s)),
                            '\\' => match self.rest.next()? {
                                'n' => s.push('\n'),
                                't' => s.push('\t'),
                                c => s.push(c),
                            },
                            c => s.push(c),
                        }
                    }
                }
                _ => {
                    let mut s = String::new();
                    while let Some(c) = self.rest.peek().copied() {
                        if c.is_whitespace() || matches!(c, '{' | '}' | '"') {
                            break;
                        }
                        s.push(c);
                        self.rest.next();
                    }
                    return Some(Token::Text(s));
                }
            }
        }
    }
}

fn block(t: &mut Tokens, depth: usize, top: bool) -> Option<Vec<(String, Value)>> {
    if depth > MAX_DEPTH {
        return None;
    }
    let mut out = Vec::new();
    loop {
        let key = match t.next() {
            Some(Token::Text(k)) => k,
            Some(Token::Close) if !top => return Some(out),
            None if top => return Some(out),
            _ => return None,
        };
        let value = match t.next()? {
            Token::Text(v) => Value::Text(v),
            Token::Open => Value::Block(block(t, depth + 1, false)?),
            Token::Close => return None,
        };
        out.push((key, value));
    }
}

/// One installed game (or tool: Proton and the runtimes are apps too).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Game {
    pub id: String,
    pub name: String,
    /// Its folder: `steamapps/common/<installdir>`.
    pub dir: PathBuf,
    /// The version Steam has installed.
    pub build: String,
    /// Fully installed, nothing being downloaded or updated.
    pub ready: bool,
    /// When Steam last changed it (seconds since 1970).
    pub updated: u64,
}

/// Whether a file name is a game's manifest: "appmanifest_105600.acf".
pub fn is_manifest(name: &str) -> bool {
    name.strip_prefix("appmanifest_")
        .and_then(|r| r.strip_suffix(".acf"))
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

/// The game a manifest's text describes; `steamapps` is the folder the
/// manifest is in. `None` unless it names an app and a folder of its own
/// inside the library.
pub fn game(text: &str, steamapps: &Path) -> Option<Game> {
    let root = parse(text)?;
    let app = root.get("AppState")?;
    let id = app.text("appid")?;
    let dir = app.text("installdir")?;
    // Its own folder in the library, never a path out of it.
    let one_name = {
        let mut parts = Path::new(dir).components();
        matches!(parts.next(), Some(std::path::Component::Normal(_))) && parts.next().is_none()
    };
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) || !one_name {
        return None;
    }
    let name: String = app
        .text("name")
        .unwrap_or(dir)
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    Some(Game {
        id: id.to_string(),
        name: if name.trim().is_empty() {
            dir.to_string()
        } else {
            name.trim().to_string()
        },
        dir: steamapps.join("common").join(dir),
        build: app.text("buildid").unwrap_or("").to_string(),
        ready: app.text("StateFlags") == Some("4"),
        updated: app
            .text("LastUpdated")
            .and_then(|t| t.parse().ok())
            .unwrap_or(0),
    })
}

/// The game of one manifest file.
pub fn manifest(path: &Path) -> Option<Game> {
    let name = path.file_name()?.to_str()?;
    if !is_manifest(name) {
        return None;
    }
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    game(
        &String::from_utf8_lossy(&std::fs::read(path).ok()?),
        path.parent()?,
    )
}

/// Every game with a manifest in one library's `steamapps` folder.
pub fn games(steamapps: &Path) -> Vec<Game> {
    let Ok(dir) = std::fs::read_dir(steamapps) else {
        return Vec::new();
    };
    let mut out: Vec<Game> = dir.flatten().filter_map(|e| manifest(&e.path())).collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// Where Steam keeps itself, for each way it is installed: the package,
/// Flatpak and Snap.
fn installs(home: &Path) -> Vec<PathBuf> {
    [
        ".local/share/Steam",
        ".steam/steam",
        ".steam/root",
        ".var/app/com.valvesoftware.Steam/.local/share/Steam",
        ".var/app/com.valvesoftware.Steam/data/Steam",
        "snap/steam/common/.local/share/Steam",
    ]
    .iter()
    .map(|p| home.join(p))
    .collect()
}

/// The library paths a `libraryfolders.vdf` names.
pub fn library_paths(text: &str) -> Vec<PathBuf> {
    let Some(root) = parse(text) else {
        return Vec::new();
    };
    let Some(Value::Block(folders)) = root.get("libraryfolders") else {
        return Vec::new();
    };
    folders
        .iter()
        .filter_map(|(_, v)| v.text("path"))
        .filter(|p| Path::new(p).is_absolute())
        .map(PathBuf::from)
        .collect()
}

/// Every Steam library's `steamapps` folder on this computer, each once
/// (Steam's own folders are reached through several links).
pub fn libraries(home: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |steamapps: PathBuf| {
        if let Ok(real) = steamapps.canonicalize()
            && real.is_dir()
            && !out.contains(&real)
        {
            out.push(real);
        }
    };
    for install in installs(home) {
        let steamapps = install.join("steamapps");
        let listed = std::fs::read(steamapps.join("libraryfolders.vdf"))
            .ok()
            .filter(|b| b.len() as u64 <= MAX_FILE)
            .map(|b| library_paths(&String::from_utf8_lossy(&b)))
            .unwrap_or_default();
        add(steamapps);
        for l in listed {
            add(l.join("steamapps"));
        }
    }
    out
}

/// The builds Foil has checked (or took as they were when it first
/// looked): app id to build id, in `steam.json` in Foil's state folder.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Known {
    #[serde(default)]
    pub builds: BTreeMap<String, String>,
}

pub fn known_path() -> PathBuf {
    crate::scan::state_dir().join("steam.json")
}

impl Known {
    /// `None` when Foil never looked at Steam on this computer.
    pub fn load(path: &Path) -> Option<Known> {
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        crate::expected::write_private(path, &serde_json::to_vec(self)?)
    }

    /// Whether `game` deserves a check now: fully installed, under a build
    /// Foil has not checked, with a folder to check.
    pub fn due(&self, game: &Game) -> bool {
        game.ready && self.builds.get(&game.id) != Some(&game.build)
    }

    pub fn note(&mut self, game: &Game) {
        self.builds.insert(game.id.clone(), game.build.clone());
    }
}

/// A game changed while the watch was not running: checked when the change
/// is no older than this, taken as it is otherwise (a watch switched on
/// after months must not start by scanning a whole library).
pub const CATCH_UP_SECS: u64 = 24 * 3600;

/// What to do with the games found when the watch starts: which to check,
/// after noting the rest as they are. `known` is `None` the first time.
pub fn at_start(known: Option<Known>, games: &[Game], now: u64) -> (Known, Vec<Game>) {
    let first = known.is_none();
    let mut known = known.unwrap_or_default();
    let mut check = Vec::new();
    for g in games.iter().filter(|g| g.ready) {
        if !known.due(g) {
            continue;
        }
        if !first && now.saturating_sub(g.updated) <= CATCH_UP_SECS {
            check.push(g.clone());
        } else {
            known.note(g);
        }
    }
    (known, check)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TERRARIA: &str = r#""AppState"
{
	"appid"		"105600"
	"Universe"		"1"
	"name"		"Terraria"
	"StateFlags"		"4"
	"installdir"		"Terraria"
	"LastUpdated"		"1796310908"
	"buildid"		"27049944"
	"InstalledDepots"
	{
		"105602"
		{
			"manifest"		"1029489656982406569"
			"size"		"840040963"
		}
	}
	"UserConfig"
	{
		"language"		"english"
	}
}
"#;

    #[test]
    fn reads_a_game_from_its_manifest() {
        let g = game(TERRARIA, Path::new("/lib/steamapps")).unwrap();
        assert_eq!(
            g,
            Game {
                id: "105600".into(),
                name: "Terraria".into(),
                dir: "/lib/steamapps/common/Terraria".into(),
                build: "27049944".into(),
                ready: true,
                updated: 1_796_310_908,
            }
        );
        // While Steam is still downloading or updating it: not yet.
        let updating = TERRARIA.replace("\"StateFlags\"\t\t\"4\"", "\"StateFlags\"\t\t\"1026\"");
        assert!(!game(&updating, Path::new("/lib/steamapps")).unwrap().ready);
    }

    #[test]
    fn a_manifest_cannot_point_outside_its_library() {
        for dir in ["../../etc", "/etc", "a/b", "..", ""] {
            let text = TERRARIA.replace(
                "\"installdir\"\t\t\"Terraria\"",
                &format!("\"installdir\"\t\t\"{dir}\""),
            );
            assert_eq!(game(&text, Path::new("/lib/steamapps")), None, "{dir}");
        }
        assert_eq!(game("not a manifest {{{", Path::new("/l")), None);
        assert_eq!(game("", Path::new("/l")), None);
    }

    #[test]
    fn tells_manifests_from_steams_other_files() {
        assert!(is_manifest("appmanifest_105600.acf"));
        for other in [
            "libraryfolders.vdf",
            "appmanifest_.acf",
            "appmanifest_12a.acf",
            "appmanifest_105600.acf.tmp",
            "appmanifest_105600.acf.abc123.tmp",
        ] {
            assert!(!is_manifest(other), "{other}");
        }
    }

    #[test]
    fn reads_quotes_escapes_comments_and_bare_words() {
        let v = parse("// a comment\n\"a\" \"x \\\"y\\\" \\\\z\"\nb { c d }\n").unwrap();
        assert_eq!(v.text("a"), Some("x \"y\" \\z"));
        assert_eq!(v.get("b").unwrap().text("c"), Some("d"));
        assert_eq!(parse("\"a\" {"), None, "a block that never ends");
        assert_eq!(parse("\"a\""), None, "a key without a value");
        let deep = "a { ".repeat(40) + &"} ".repeat(40);
        assert_eq!(parse(&deep), None, "nested deeper than any Steam file");
    }

    #[test]
    fn finds_every_library_once() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let main = home.join(".local/share/Steam/steamapps");
        let second = tmp.path().join("mnt/games/steamapps");
        std::fs::create_dir_all(&main).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        std::fs::create_dir_all(home.join(".steam")).unwrap();
        // Steam's own link to itself must not make a second library.
        std::os::unix::fs::symlink(home.join(".local/share/Steam"), home.join(".steam/steam"))
            .unwrap();
        std::fs::write(
            main.join("libraryfolders.vdf"),
            format!(
                "\"libraryfolders\"\n{{\n\t\"0\"\n\t{{\n\t\t\"path\"\t\t\"{}\"\n\t}}\n\t\"1\"\n\t{{\n\t\t\"path\"\t\t\"{}\"\n\t}}\n\t\"2\"\n\t{{\n\t\t\"path\"\t\t\"/gone/away\"\n\t}}\n}}\n",
                home.join(".local/share/Steam").display(),
                tmp.path().join("mnt/games").display()
            ),
        )
        .unwrap();
        assert_eq!(
            libraries(home),
            vec![main.canonicalize().unwrap(), second.canonicalize().unwrap()]
        );
        std::fs::write(main.join("appmanifest_105600.acf"), TERRARIA).unwrap();
        std::fs::write(main.join("appmanifest_105600.acf.tmp"), TERRARIA).unwrap();
        let found = games(&main);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].dir, main.join("common/Terraria"));
    }

    #[test]
    fn the_first_look_takes_every_game_as_it_is_and_later_ones_check_what_changed() {
        let now = 2_000_000_000;
        let g = |id: &str, build: &str, ready: bool, updated: u64| Game {
            id: id.into(),
            name: id.into(),
            dir: PathBuf::from("/lib/steamapps/common").join(id),
            build: build.into(),
            ready,
            updated,
        };
        let games = [
            g("1", "10", true, now - 60),
            g("2", "20", true, now - 90 * 86_400),
            g("3", "30", false, now - 60),
        ];
        // Never looked before: no scan of a whole library out of nowhere.
        let (known, check) = at_start(None, &games, now);
        assert_eq!(check, vec![]);
        assert_eq!(
            known.builds.len(),
            2,
            "what is still installing is not noted"
        );
        assert!(!known.due(&games[0]));

        // Later: an update from minutes ago is checked, one from months ago
        // (the watch was off all that time) is taken as it is.
        let fresh = g("1", "11", true, now - 60);
        let stale = g("2", "21", true, now - 90 * 86_400);
        let (after, check) = at_start(Some(known.clone()), &[fresh.clone(), stale.clone()], now);
        assert_eq!(check, vec![fresh.clone()]);
        assert!(after.due(&fresh), "noted only once it was checked");
        assert!(!after.due(&stale));

        // A build is checked once.
        let mut k = known;
        assert!(k.due(&fresh));
        k.note(&fresh);
        assert!(!k.due(&fresh));
        // And only when Steam is done with it.
        assert!(!k.due(&g("3", "31", false, now)));

        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("steam.json");
        assert_eq!(Known::load(&p), None);
        k.save(&p).unwrap();
        assert_eq!(Known::load(&p), Some(k));
    }
}
