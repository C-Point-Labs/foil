//! Foil ships its own symbolic icons, so it looks the same under every icon
//! theme. They are written to the user's cache once and added to GTK's icon
//! search path; GTK recolours `-symbolic` icons to the theme's foreground.

use std::path::PathBuf;

const SHIELD: &str = "M8 1 2 3.2v4.3c0 3.6 2.5 6.3 6 7.5 3.5-1.2 6-3.9 6-7.5V3.2zm0 1.6 4.5 1.6v3.3c0 2.7-1.8 4.8-4.5 5.9-2.7-1.1-4.5-3.2-4.5-5.9V4.2z";

pub const ICONS: &[(&str, &str)] = &[
    (
        "foil-shield-ok-symbolic",
        "M7.2 10.6 4.6 8l1-1 1.6 1.6 3.3-3.3 1 1z",
    ),
    (
        "foil-shield-warn-symbolic",
        "M7.25 4.5h1.5v4.5h-1.5zm0 5.5h1.5v1.5h-1.5z",
    ),
    (
        "foil-shield-bad-symbolic",
        "m5.4 6.1 1-1L8 6.7l1.6-1.6 1 1L9 7.7l1.6 1.6-1 1L8 8.7l-1.6 1.6-1-1L7 7.7z",
    ),
    (
        "foil-scan-symbolic",
        "M6.5 1a5.5 5.5 0 0 1 4.4 8.8l4 4-1.1 1.1-4-4A5.5 5.5 0 1 1 6.5 1zm0 1.5a4 4 0 1 0 0 8 4 4 0 0 0 0-8z",
    ),
    (
        "foil-network-symbolic",
        "M8 1a7 7 0 1 1 0 14A7 7 0 0 1 8 1zm-1 1.6C5 3 3.4 4.5 2.8 6.3h2.3c.3-1.5.9-2.8 1.9-3.7zm2 0c1 .9 1.6 2.2 1.9 3.7h2.3C12.6 4.5 11 3 9 2.6zM8 3c-.8.8-1.3 2-1.5 3.3h3C9.3 5 8.8 3.8 8 3zM2.6 7.8a5.6 5.6 0 0 0 0 .4c0 .3 0 .6.1 1h2.3a10 10 0 0 1 0-1.4zm3.9 0a8.6 8.6 0 0 0 0 1.4h3a8.6 8.6 0 0 0 0-1.4zm4.5 0a10 10 0 0 1 0 1.4h2.3l.1-1-.1-.4zM2.9 10.7c.6 1.7 2.1 3 4 3.5-.9-.9-1.5-2.1-1.8-3.5zm3.7 0c.3 1.2.8 2.3 1.4 3 .6-.7 1.1-1.8 1.4-3zm4.3 0c-.3 1.4-.9 2.6-1.8 3.5 1.9-.5 3.4-1.8 4-3.5z",
    ),
    (
        "foil-spark-symbolic",
        "M8 1c.4 3.2 1.8 4.6 5 5-3.2.4-4.6 1.8-5 5-.4-3.2-1.8-4.6-5-5 3.2-.4 4.6-1.8 5-5zm4.5 8c.2 1.5.9 2.3 2.5 2.5-1.6.2-2.3 1-2.5 2.5-.2-1.5-1-2.3-2.5-2.5 1.5-.2 2.3-1 2.5-2.5z",
    ),
    (
        "foil-folder-symbolic",
        "M1 3h5l1.5 1.5H15V13H1zm1.5 3v5.5h11V6z",
    ),
    (
        "foil-finding-symbolic",
        "M8 1.5 15 14H1zm0 3L3.6 12.5h8.8zm-.75 2.5h1.5v3h-1.5zm0 3.75h1.5v1.5h-1.5z",
    ),
    (
        "foil-port-symbolic",
        "M5 1h1.5v3h3V1H11v3h1.5v4a4.5 4.5 0 0 1-3.75 4.4V15h-1.5v-2.6A4.5 4.5 0 0 1 3.5 8V4H5zm0 4.5V8a3 3 0 0 0 6 0V5.5z",
    ),
    (
        "foil-connections-symbolic",
        "M11 1.5 14.5 5 11 8.5V6H3V4h8zM5 7.5V10h8v2H5v2.5L1.5 11z",
    ),
    (
        "foil-refresh-symbolic",
        "M8 2a6 6 0 0 1 5.2 3H11v1.5h4.5V2H14v1.8A7.5 7.5 0 0 0 .5 8H2a6 6 0 0 1 6-6zm6 6a6 6 0 0 1-11.2 3H5V9.5H.5V14H2v-1.8A7.5 7.5 0 0 0 15.5 8z",
    ),
];

fn svg(path: &str, with_shield: bool) -> String {
    let shield = if with_shield {
        format!("<path d=\"{SHIELD}\"/>")
    } else {
        String::new()
    };
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"16\" height=\"16\" viewBox=\"0 0 16 16\"><g fill=\"#2e3436\">{shield}<path d=\"{path}\"/></g></svg>\n"
    )
}

/// Write the icons (if changed) and return the theme root to add to GTK.
pub fn install() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .unwrap_or(home.join(".cache"));
    let root = cache.join(format!("foil/icons-{}", env!("CARGO_PKG_VERSION")));
    let dir = root.join("hicolor/scalable/actions");
    std::fs::create_dir_all(&dir).ok()?;
    for (name, path) in ICONS {
        let file = dir.join(format!("{name}.svg"));
        let content = svg(path, name.starts_with("foil-shield"));
        if std::fs::read_to_string(&file).ok().as_deref() != Some(content.as_str()) {
            std::fs::write(&file, content).ok()?;
        }
    }
    Some(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icons_are_written_as_valid_symbolic_svgs() {
        let tmp = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("XDG_CACHE_HOME", tmp.path()) };
        let root = install().unwrap();
        unsafe { std::env::remove_var("XDG_CACHE_HOME") };
        for (name, _) in ICONS {
            assert!(name.ends_with("-symbolic"));
            let text =
                std::fs::read_to_string(root.join(format!("hicolor/scalable/actions/{name}.svg")))
                    .unwrap();
            assert!(text.starts_with("<svg") && text.contains("viewBox=\"0 0 16 16\""));
        }
    }
}
