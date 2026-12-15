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
        let t = Tones::from_palette(self);
        for (name, value) in t.named() {
            css.push_str(&format!("@define-color {name} {};\n", value.hex()));
        }
        if let Some(font) = font.filter(|f| is_safe_font_name(f)) {
            css.push_str(&format!(
                "window, window * {{ font-family: \"{font}\"; }}\n"
            ));
        }
        css.push_str(APP_CSS);
        css
    }
}

/// An sRGB colour, 0..1 per channel.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rgb(pub f64, pub f64, pub f64);

impl Rgb {
    pub fn parse(hex: &str) -> Rgb {
        let (r, g, b) = rgb(hex);
        Rgb(r, g, b)
    }
    pub fn hex(self) -> String {
        let c = |v: f64| (v.clamp(0.0, 1.0) * 255.0).round() as u8;
        format!("#{:02x}{:02x}{:02x}", c(self.0), c(self.1), c(self.2))
    }
    /// Mix towards `o` by `t` (0..1).
    pub fn mix(self, o: Rgb, t: f64) -> Rgb {
        Rgb(
            self.0 + (o.0 - self.0) * t,
            self.1 + (o.1 - self.1) * t,
            self.2 + (o.2 - self.2) * t,
        )
    }
    pub fn luminance(self) -> f64 {
        luminance(&self.hex())
    }
}

/// WCAG contrast ratio between two colours.
pub fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (x, y) = (a.luminance(), b.luminance());
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

/// Every colour the window draws with, derived from the theme palette.
///
/// Greys are steps between background and foreground, so any theme, dark or
/// light, keeps the same hierarchy. The accent is only for the scan button,
/// focus and the scan sweep; amber and red are kept apart from it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tones {
    pub dark: bool,
    pub bg: Rgb,
    /// Body text.
    pub fg: Rgb,
    /// Titles and the selected thing.
    pub strong: Rgb,
    pub muted: Rgb,
    /// Panel separators and row rules.
    pub hair: Rgb,
    /// Button outlines and leader lines.
    pub border: Rgb,
    /// The globe outline and quiet strokes.
    pub mid: Rgb,
    pub land: Rgb,
    pub grat: Rgb,
    pub sphere: Rgb,
    /// Folder segments, subfolder segments, and a dimmed selection.
    pub seg: Rgb,
    pub sub: Rgb,
    pub seg_hi: Rgb,
    pub hover: Rgb,
    pub bars: Rgb,
    pub accent: Rgb,
    pub on_accent: Rgb,
    pub ok: Rgb,
    pub warn: Rgb,
    /// Threat fill; `bad_text` is the same red made readable as text.
    pub bad: Rgb,
    pub bad_text: Rgb,
    pub bad_dim: Rgb,
}

impl Tones {
    pub fn from_palette(p: &Palette) -> Tones {
        let bg = Rgb::parse(&p.background);
        let fg = Rgb::parse(&p.foreground);
        let extreme = if p.dark {
            Rgb(1.0, 1.0, 1.0)
        } else {
            Rgb(0.0, 0.0, 0.0)
        };
        let step = |t: f64| bg.mix(fg, t);
        let accent = Rgb::parse(&p.accent);
        let readable = |c: Rgb, min: f64| {
            let mut c = c;
            let mut i = 0;
            while contrast(c, bg) < min && i < 20 {
                c = c.mix(extreme.mix(fg, if p.dark { 0.0 } else { 0.3 }), 0.1);
                i += 1;
            }
            c
        };
        let warn = readable(apart(Rgb::parse(&p.yellow), accent), 4.5);
        let bad = apart(Rgb::parse(&p.red), accent);
        Tones {
            dark: p.dark,
            bg,
            fg,
            strong: readable(fg.mix(extreme, 0.5), 7.0),
            muted: readable(step(0.75), 4.5),
            hair: step(0.12),
            border: step(0.19),
            mid: step(0.37),
            land: step(if p.dark { 0.48 } else { 0.42 }),
            grat: step(0.10),
            sphere: bg.mix(Rgb(0.0, 0.0, 0.0), if p.dark { 0.13 } else { 0.025 }),
            seg: step(0.155),
            sub: step(0.085),
            seg_hi: step(0.28),
            hover: step(0.045),
            bars: step(0.62),
            on_accent: if contrast(bg, accent) >= contrast(Rgb(1.0, 1.0, 1.0), accent) {
                bg
            } else {
                Rgb(1.0, 1.0, 1.0)
            },
            accent,
            ok: readable(Rgb::parse(&p.green), 3.0),
            warn,
            bad,
            bad_text: readable(bad.mix(extreme, 0.3), 4.5),
            bad_dim: bg.mix(bad, 0.28),
        }
    }

    fn named(&self) -> [(&'static str, Rgb); 12] {
        [
            ("foil_fg", self.fg),
            ("foil_strong", self.strong),
            ("foil_muted", self.muted),
            ("foil_hair", self.hair),
            ("foil_border", self.border),
            ("foil_hover", self.hover),
            ("foil_accent", self.accent),
            ("foil_on_accent", self.on_accent),
            ("foil_ok", self.ok),
            ("foil_warn", self.warn),
            ("foil_bad", self.bad_text),
            ("foil_mid", self.mid),
        ]
    }
}

/// `c`, turned away from `accent` when the two would read as one colour.
fn apart(c: Rgb, accent: Rgb) -> Rgb {
    let (h, s, l) = hsl(&c.hex());
    let (ha, sa, la) = hsl(&accent.hex());
    let mut d = (h - ha).abs();
    if d > 180.0 {
        d = 360.0 - d;
    }
    if sa < 0.25 || d >= 18.0 || (l - la).abs() >= 0.18 {
        return c;
    }
    // Push the hue a little further from the accent, keeping its family.
    let away = if (h - ha).rem_euclid(360.0) < 180.0 {
        1.0
    } else {
        -1.0
    };
    from_hsl((h + away * (18.0 - d + 4.0)).rem_euclid(360.0), s, l)
}

fn from_hsl(h: f64, s: f64, l: f64) -> Rgb {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - ((h / 60.0).rem_euclid(2.0) - 1.0).abs());
    let m = l - c / 2.0;
    let (r, g, b) = match (h / 60.0) as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    Rgb(r + m, g + m, b + m)
}

/// Foil's own widget styling. Only uses the named colours above, so every
/// theme restyles it. Hairlines, no fills, small radii: the drawing carries it.
const APP_CSS: &str = r#"
window.foil-window { background-color: @window_bg_color; color: @foil_fg; }
.foil-top { padding: 10px 24px; border-bottom: 1px solid @foil_hair; }
.foil-strong { color: @foil_strong; }
.foil-bold { font-weight: 700; }
.foil-muted { color: @foil_muted; }
.foil-small { font-size: 0.93em; }
.foil-tnum { font-feature-settings: "tnum"; }
.foil-mark.ok { color: @foil_ok; }
.foil-mark.warn { color: @foil_warn; }
.foil-mark.bad { color: @foil_bad; }
.foil-panel { padding: 16px 24px; }
.foil-panel.rule-left { border-left: 1px solid @foil_hair; }
.foil-panel.rule-top { border-top: 1px solid @foil_hair; }
.foil-inspector, .foil-inspector > viewport { background: none; }
.foil-insp-head { padding: 16px 20px 10px 20px; }
.foil-insp-body { padding: 4px 20px 16px 20px; }
.foil-insp-foot { padding: 8px 20px 14px 20px; border-top: 1px solid @foil_hair; }
.foil-insp-foot > .foil-rows { border-top: none; }
.foil-fade { transition: opacity 120ms ease-out; }
.foil-enter { opacity: 0; }
.foil-inspector.rule-left { border-left: 1px solid @foil_hair; }
.foil-inspector.rule-top { border-top: 1px solid @foil_hair; }
.foil-h2 { font-size: 1.14em; font-weight: 700; color: @foil_strong; }
.foil-title { font-size: 1.57em; font-weight: 700; color: @foil_strong; }
button.foil-b {
  min-height: 28px; padding: 0 10px; border-radius: 4px;
  border: 1px solid @foil_border; background: none; box-shadow: none;
  font-size: 0.93em; font-weight: 400; color: @foil_fg;
  transition: background-color 120ms, border-color 120ms, color 120ms;
}
button.foil-b:hover { border-color: @foil_mid; background-color: @foil_hover; }
button.foil-b.pri { border-color: @foil_accent; color: @foil_accent; }
button.foil-b.pri:hover { background-color: @foil_accent; color: @foil_on_accent; }
button.foil-b.quiet { border-color: transparent; padding-left: 0; color: @foil_muted; }
button.foil-b.quiet:hover { background: none; color: @foil_strong; }
button.foil-b:focus-visible, button.foil-row:focus-visible { outline: 1px solid @foil_accent; outline-offset: 2px; }
.foil-key {
  font-size: 0.78em; color: @foil_muted; border: 1px solid @foil_border; border-radius: 3px;
  padding: 0 4px; margin-left: 6px; min-height: 0;
}
.pri .foil-key { color: inherit; border-color: currentColor; opacity: 0.8; }
.foil-notice.warn { color: @foil_warn; }
.foil-notice.bad { color: @foil_bad; }
.foil-code { border-top: 1px solid @foil_hair; border-bottom: 1px solid @foil_hair; padding: 2px 0 2px 2px; }
.foil-code + .foil-code { border-top: none; }
.foil-mono { font-family: monospace; }
button.foil-icon { min-height: 22px; min-width: 22px; padding: 2px; color: @foil_muted; }
button.foil-icon:hover { color: @foil_strong; background: none; }
.foil-rows { border-top: 1px solid @foil_hair; }
button.foil-row {
  min-height: 36px; padding: 0 8px; border-radius: 0; background: none; box-shadow: none;
  border-bottom: 1px solid @foil_hair; font-weight: 400; color: @foil_fg;
}
button.foil-row.tall { min-height: 48px; padding-top: 4px; padding-bottom: 4px; }
button.foil-row:hover { background-color: @foil_hover; }
button.foil-row.focused { outline: 1px solid @foil_accent; outline-offset: -1px; }
.foil-keys {
  background-color: @window_bg_color; border: 1px solid @foil_border; border-radius: 4px;
  padding: 16px 20px;
}
scrolledwindow.foil-page > viewport, scrolledwindow.foil-page { background: none; }
.foil-pair { border-bottom: 1px solid @foil_hair; }
.foil-pair > button.foil-row { border-bottom: none; }
.foil-drawer { background-color: @window_bg_color; border-left: 1px solid @foil_border; }
.foil-verdict link { color: @foil_strong; text-decoration-line: underline; }
.foil-verdict link:hover { color: @foil_accent; }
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

/// The directories to watch for theme switches and edits.
pub fn watch_dirs() -> Vec<PathBuf> {
    // The parent sees Omarchy swap the whole theme directory; the directory
    // itself sees colors.toml edited in place.
    let mut dirs: Vec<PathBuf> = Vec::new();
    for d in theme_dirs() {
        for w in [d.parent().map(Path::to_path_buf), Some(d.clone())]
            .into_iter()
            .flatten()
        {
            if w.is_dir() && !dirs.contains(&w) {
                dirs.push(w);
            }
        }
    }
    dirs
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
