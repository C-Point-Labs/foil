//! Omarchy theme support.
//!
//! Foil reads the active Omarchy theme's `colors.toml` and turns it into a
//! libadwaita stylesheet. The theme directory is watched, so a theme switch
//! (`omarchy theme set …`) restyles the open window within a moment.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The colours Foil needs, resolved from a theme with sensible fallbacks.
#[derive(Debug, Clone, PartialEq)]
pub struct Palette {
    pub dark: bool,
    pub background: String,
    pub surface: String,
    pub surface_raised: String,
    pub foreground: String,
    pub muted: String,
    pub accent: String,
    pub accent_fg: String,
    pub border: String,
    pub green: String,
    pub yellow: String,
    pub red: String,
    pub blue: String,
}

impl Default for Palette {
    /// Used when no Omarchy theme can be found (e.g. on CI).
    fn default() -> Self {
        Palette::from_colors(&HashMap::new())
    }
}

impl Palette {
    /// Build a palette from the key/value pairs of an Omarchy `colors.toml`.
    pub fn from_colors(c: &HashMap<String, String>) -> Palette {
        let get = |keys: &[&str], fallback: &str| -> String {
            keys.iter()
                .find_map(|k| c.get(*k).filter(|v| is_hex_color(v)).cloned())
                .unwrap_or_else(|| fallback.to_string())
        };
        let background = get(&["background"], "#1a1b26");
        let dark = match c.get("mode").map(String::as_str) {
            Some("light") => false,
            Some("dark") => true,
            _ => luminance(&background) < 0.5,
        };
        let foreground = get(&["foreground"], if dark { "#c0caf5" } else { "#1a1b26" });
        let accent = get(&["accent", "blue", "color4"], "#7aa2f7");
        let accent_fg = if luminance(&accent) > 0.45 {
            "#000000"
        } else {
            "#ffffff"
        }
        .to_string();
        Palette {
            dark,
            surface: get(&["dark_background", "background"], &background),
            surface_raised: get(
                &["lighter_background", "selection"],
                &mix(&background, &foreground, 0.06),
            ),
            muted: get(
                &["light_foreground", "dark_foreground", "color8"],
                &mix(&foreground, &background, 0.4),
            ),
            border: get(
                &["selection", "muted", "color8"],
                &mix(&background, &foreground, 0.15),
            ),
            // Status colours must read as ok/warn/bad, so a theme colour is
            // only used when its hue really is green/yellow/red. Some themes
            // fill the ANSI slots with entirely different colours.
            green: status_color(
                c,
                &["green", "color2", "bright_green", "color10"],
                (75.0, 170.0),
                if dark { "#9ece6a" } else { "#40a02b" },
            ),
            yellow: status_color(
                c,
                &["yellow", "color3", "orange", "bright_yellow", "color11"],
                (28.0, 65.0),
                if dark { "#e0af68" } else { "#df8e1d" },
            ),
            red: status_color(
                c,
                &["red", "color1", "bright_red", "color9"],
                (335.0, 20.0),
                if dark { "#f7768e" } else { "#d20f39" },
            ),
            blue: get(&["blue", "color4"], "#7aa2f7"),
            background,
            foreground,
            accent,
            accent_fg,
        }
    }

    /// Parse the text of a `colors.toml`. Non-string values are ignored.
    pub fn parse(toml_text: &str) -> Result<Palette, String> {
        let table: toml::Table = toml_text.parse().map_err(|e| format!("colors.toml: {e}"))?;
        let colors = table
            .into_iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k, s.trim().to_string())))
            .collect();
        Ok(Palette::from_colors(&colors))
    }

    /// The stylesheet that maps this palette onto libadwaita.
    ///
    /// `css_variables` is true on GTK 4.16+, where libadwaita reads CSS
    /// custom properties; older versions use `@define-color`.
    pub fn to_css(&self, font: Option<&str>, css_variables: bool) -> String {
        let named = [
            ("accent_color", &self.accent),
            ("accent_bg_color", &self.accent),
            ("accent_fg_color", &self.accent_fg),
            ("window_bg_color", &self.background),
            ("window_fg_color", &self.foreground),
            ("view_bg_color", &self.surface),
            ("view_fg_color", &self.foreground),
            ("headerbar_bg_color", &self.background),
            ("headerbar_fg_color", &self.foreground),
            ("headerbar_backdrop_color", &self.background),
            ("sidebar_bg_color", &self.surface),
            ("card_bg_color", &self.surface_raised),
            ("card_fg_color", &self.foreground),
            ("popover_bg_color", &self.surface_raised),
            ("popover_fg_color", &self.foreground),
            ("dialog_bg_color", &self.surface_raised),
            ("dialog_fg_color", &self.foreground),
            ("success_color", &self.green),
            ("success_bg_color", &self.green),
            ("warning_color", &self.yellow),
            ("warning_bg_color", &self.yellow),
            ("error_color", &self.red),
            ("error_bg_color", &self.red),
            ("destructive_color", &self.red),
            ("destructive_bg_color", &self.red),
        ];
        let mut css = String::new();
        for (name, value) in named {
            css.push_str(&format!("@define-color {name} {value};\n"));
        }
        if css_variables {
            css.push_str(":root {\n");
            for (name, value) in named {
                css.push_str(&format!("  --{}: {value};\n", name.replace('_', "-")));
            }
            css.push_str("}\n");
        }
        css.push_str(&format!(
            "@define-color foil_muted {muted};\n@define-color foil_border {border};\n\
             @define-color foil_ok {green};\n@define-color foil_warn {yellow};\n\
             @define-color foil_bad {red};\n",
            muted = self.muted,
            border = self.border,
            green = self.green,
            yellow = self.yellow,
            red = self.red,
        ));
        if let Some(font) = font.filter(|f| is_safe_font_name(f)) {
            css.push_str(&format!(
                "window, window * {{ font-family: \"{font}\"; }}\n"
            ));
        }
        css.push_str(APP_CSS);
        css
    }
}

/// Foil's own widget styling. Only uses the named colours above, so every
/// theme restyles it.
const APP_CSS: &str = r#"
.foil-hero { padding: 28px 8px 12px 8px; }
.foil-headline { font-size: 26pt; font-weight: 800; }
.foil-subline { color: @foil_muted; }
.foil-badge { border-radius: 999px; min-width: 76px; min-height: 76px; }
.foil-badge.ok { background: alpha(@foil_ok, 0.18); color: @foil_ok; }
.foil-badge.warn { background: alpha(@foil_warn, 0.18); color: @foil_warn; }
.foil-badge.bad { background: alpha(@foil_bad, 0.18); color: @foil_bad; }
.foil-card { padding: 18px; border: 1px solid @foil_border; }
.foil-card-title { font-weight: 700; color: @foil_muted; font-size: 9pt; letter-spacing: 1px; }
.foil-card-value { font-size: 18pt; font-weight: 800; }
.foil-card-detail { color: @foil_muted; font-size: 9.5pt; }
.foil-dot { min-width: 10px; min-height: 10px; border-radius: 999px; }
.foil-dot.ok { background: @foil_ok; }
.foil-dot.warn { background: @foil_warn; }
.foil-dot.bad { background: @foil_bad; }
.foil-mono { font-family: monospace; font-size: 9.5pt; }
.foil-muted { color: @foil_muted; }
.foil-ok { color: @foil_ok; }
.foil-warn { color: @foil_warn; }
.foil-bad { color: @foil_bad; }
.foil-ai { padding: 14px; }
.foil-ai text { background: transparent; }
"#;

/// The first candidate whose hue lies in `hue` (degrees, may wrap past 360)
/// and that is saturated enough to read as a signal colour.
fn status_color(
    c: &HashMap<String, String>,
    keys: &[&str],
    hue: (f64, f64),
    fallback: &str,
) -> String {
    keys.iter()
        .filter_map(|k| c.get(*k).filter(|v| is_hex_color(v)))
        .find(|v| {
            let (h, s, l) = hsl(v);
            let in_range = if hue.0 <= hue.1 {
                h >= hue.0 && h <= hue.1
            } else {
                h >= hue.0 || h <= hue.1
            };
            in_range && s >= 0.3 && (0.2..=0.85).contains(&l)
        })
        .cloned()
        .unwrap_or_else(|| fallback.to_string())
}

/// Hue (0..360), saturation and lightness (0..1).
fn hsl(hex: &str) -> (f64, f64, f64) {
    let (r, g, b) = rgb(hex);
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let l = (max + min) / 2.0;
    let d = max - min;
    if d < 1e-9 {
        return (0.0, 0.0, l);
    }
    let s = d / (1.0 - (2.0 * l - 1.0).abs());
    let h = if max == r {
        60.0 * (((g - b) / d).rem_euclid(6.0))
    } else if max == g {
        60.0 * ((b - r) / d + 2.0)
    } else {
        60.0 * ((r - g) / d + 4.0)
    };
    (h, s, l)
}

fn is_hex_color(s: &str) -> bool {
    let h = s.strip_prefix('#').unwrap_or("");
    matches!(h.len(), 3 | 6 | 8) && h.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_safe_font_name(s: &str) -> bool {
    !s.is_empty() && s.len() < 100 && s.chars().all(|c| c.is_alphanumeric() || " -_.".contains(c))
}

fn rgb(hex: &str) -> (f64, f64, f64) {
    let h = hex.trim_start_matches('#');
    let h: String = if h.len() == 3 {
        h.chars().flat_map(|c| [c, c]).collect()
    } else {
        h[..6.min(h.len())].to_string()
    };
    let p = |i: usize| {
        u8::from_str_radix(h.get(i..i + 2).unwrap_or("00"), 16).unwrap_or(0) as f64 / 255.0
    };
    (p(0), p(2), p(4))
}

/// Relative luminance, 0 (black) to 1 (white).
pub fn luminance(hex: &str) -> f64 {
    let lin = |c: f64| {
        if c <= 0.03928 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    let (r, g, b) = rgb(hex);
    0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

/// Mix `a` towards `b` by `t` (0..1).
fn mix(a: &str, b: &str, t: f64) -> String {
    let (ar, ag, ab) = rgb(a);
    let (br, bg, bb) = rgb(b);
    let m = |x: f64, y: f64| ((x + (y - x) * t) * 255.0).round() as u8;
    format!("#{:02x}{:02x}{:02x}", m(ar, br), m(ag, bg), m(ab, bb))
}

/// Directories that hold the active theme, newest Omarchy layout first.
pub fn theme_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(d) = std::env::var("FOIL_THEME_DIR") {
        dirs.push(PathBuf::from(d));
        return dirs;
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let state = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or(home.join(".local/state"));
        dirs.push(state.join("omarchy/current/theme"));
        dirs.push(home.join(".config/omarchy/current/theme"));
    }
    dirs
}

/// Load the active theme, falling back to the default palette.
pub fn load_active() -> (Palette, Option<PathBuf>) {
    for dir in theme_dirs() {
        let file = dir.join("colors.toml");
        if let Ok(text) = std::fs::read_to_string(&file)
            && let Ok(p) = Palette::parse(&text)
        {
            return (p, Some(dir));
        }
    }
    (Palette::default(), None)
}

/// The Omarchy UI font, if Omarchy can tell us.
pub fn omarchy_font() -> Option<String> {
    let out = std::process::Command::new("omarchy-font-current")
        .output()
        .ok()?;
    let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && is_safe_font_name(&name)).then_some(name)
}

/// The parent directories to watch for theme switches.
pub fn watch_dirs() -> Vec<PathBuf> {
    theme_dirs()
        .iter()
        .filter_map(|d| d.parent().map(Path::to_path_buf))
        .filter(|d| d.is_dir())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIDNIGHT: &str = r##"
mode = "dark"
accent = "#407e70"
selection = "#333333"
background = "#000000"
dark_background = "#0d0d0d"
lighter_background = "#121212"
foreground = "#EFEFEF"
light_foreground = "#8a8a8d"
red = "#D35F5F"
yellow = "#FFC107"
green = "#8A9A7B"
blue = "#8A9FBE"
"##;

    #[test]
    fn parses_omarchy_colors() {
        let p = Palette::parse(MIDNIGHT).unwrap();
        assert!(p.dark);
        assert_eq!(p.accent, "#407e70");
        assert_eq!(p.background, "#000000");
        assert_eq!(p.surface, "#0d0d0d");
        assert_eq!(p.surface_raised, "#121212");
        assert_eq!(p.red, "#D35F5F");
        assert_eq!(p.accent_fg, "#ffffff");
    }

    #[test]
    fn falls_back_for_missing_and_invalid_keys() {
        let p = Palette::parse("background = \"#fafafa\"\naccent = \"url(evil)\"\n").unwrap();
        assert!(!p.dark, "light background without mode should be light");
        assert_eq!(p.accent, "#7aa2f7");
        assert_eq!(p.surface, "#fafafa");
    }

    #[test]
    fn status_colors_ignore_misleading_ansi_slots() {
        // A real Omarchy theme: color1 (the "red" slot) is beige, color2 is orange.
        let p = Palette::parse("background = \"#171717\"\ncolor1 = \"#aeab94\"\ncolor2 = \"#F25623\"\ncolor3 = \"#757864\"\n").unwrap();
        assert_eq!(p.red, "#f7768e");
        assert_eq!(p.green, "#9ece6a");
        assert_eq!(p.yellow, "#e0af68");
        // Proper theme colours are kept.
        let q = Palette::parse(MIDNIGHT).unwrap();
        assert_eq!(q.yellow, "#FFC107");
        assert_eq!(q.red, "#D35F5F");
    }

    #[test]
    fn rejects_broken_toml() {
        assert!(Palette::parse("this is = = not toml").is_err());
    }

    #[test]
    fn css_maps_named_colors() {
        let p = Palette::parse(MIDNIGHT).unwrap();
        let css = p.to_css(Some("JetBrainsMono Nerd Font"), true);
        assert!(css.contains("@define-color accent_bg_color #407e70;"));
        assert!(css.contains("--window-bg-color: #000000;"));
        assert!(css.contains("font-family: \"JetBrainsMono Nerd Font\""));
        let old = p.to_css(None, false);
        assert!(!old.contains(":root"));
    }

    #[test]
    fn css_refuses_unsafe_font_names() {
        let css = Palette::default().to_css(Some("x\"; } * { color: red"), false);
        assert!(!css.contains("font-family: \"x"));
    }

    #[test]
    fn loads_theme_from_override_dir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("colors.toml"), MIDNIGHT).unwrap();
        // SAFETY: tests touching this variable run in this test only.
        unsafe { std::env::set_var("FOIL_THEME_DIR", dir.path()) };
        let (p, found) = load_active();
        unsafe { std::env::remove_var("FOIL_THEME_DIR") };
        assert_eq!(found.as_deref(), Some(dir.path()));
        assert_eq!(p.accent, "#407e70");
    }

    #[test]
    fn luminance_extremes() {
        assert!(luminance("#000000") < 0.01);
        assert!(luminance("#ffffff") > 0.99);
        assert_eq!(mix("#000000", "#ffffff", 0.5), "#808080");
    }
}
