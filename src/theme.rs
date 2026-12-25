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
    /// The theme's named colours, in the order they are tried as category
    /// colours (`Categories`): accent first, then the ANSI colours.
    pub hues: Vec<String>,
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
        let hues = HUE_KEYS
            .iter()
            .filter_map(|k| c.get(*k).filter(|v| is_hex_color(v)).cloned())
            .collect();
        Palette {
            hues,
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

/// The keys of `colors.toml` whose colours may become category colours.
const HUE_KEYS: [&str; 25] = [
    "accent",
    "blue",
    "magenta",
    "cyan",
    "green",
    "yellow",
    "red",
    "bright_blue",
    "bright_magenta",
    "bright_cyan",
    "bright_green",
    "bright_yellow",
    "bright_red",
    "color4",
    "color5",
    "color6",
    "color2",
    "color3",
    "color1",
    "color12",
    "color13",
    "color14",
    "color10",
    "color11",
    "color9",
];

/// A colour in OKLab: perceptual lightness and two opponent axes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Lab(pub f64, pub f64, pub f64);

fn lin(c: f64) -> f64 {
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn gam(c: f64) -> f64 {
    if c <= 0.0031308 {
        12.92 * c
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }
}

impl Lab {
    pub fn of(c: Rgb) -> Lab {
        let (r, g, b) = (lin(c.0), lin(c.1), lin(c.2));
        let l = (0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b).cbrt();
        let m = (0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b).cbrt();
        let s = (0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b).cbrt();
        Lab(
            0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s,
            1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s,
            0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s,
        )
    }

    /// The sRGB colour, or `None` outside what a screen shows.
    pub fn rgb(self) -> Option<Rgb> {
        let l = self.0 + 0.3963377774 * self.1 + 0.2158037573 * self.2;
        let m = self.0 - 0.1055613458 * self.1 - 0.0638541728 * self.2;
        let s = self.0 - 0.0894841775 * self.1 - 1.2914855480 * self.2;
        let (l, m, s) = (l * l * l, m * m * m, s * s * s);
        let r = 4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s;
        let g = -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s;
        let b = -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s;
        let ok = |v: f64| (-0.0005..=1.0005).contains(&v);
        (ok(r) && ok(g) && ok(b)).then(|| {
            Rgb(
                gam(r.clamp(0.0, 1.0)),
                gam(g.clamp(0.0, 1.0)),
                gam(b.clamp(0.0, 1.0)),
            )
        })
    }

    pub fn chroma(self) -> f64 {
        self.1.hypot(self.2)
    }

    /// Hue in degrees.
    pub fn hue(self) -> f64 {
        self.2.atan2(self.1).to_degrees().rem_euclid(360.0)
    }

    pub fn lch(l: f64, c: f64, h: f64) -> Lab {
        let h = h.to_radians();
        Lab(l, c * h.cos(), c * h.sin())
    }

    /// The nearest colour a screen shows: chroma lowered until it fits.
    pub fn fit(self) -> Rgb {
        let (c, h) = (self.chroma(), self.hue());
        let (mut lo, mut hi) = (0.0, c);
        if let Some(rgb) = self.rgb() {
            return rgb;
        }
        for _ in 0..24 {
            let mid = (lo + hi) / 2.0;
            if Lab::lch(self.0, mid, h).rgb().is_some() {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        Lab::lch(self.0, lo, h)
            .rgb()
            .unwrap_or(Rgb(self.0, self.0, self.0))
    }

    pub fn dist(self, o: Lab) -> f64 {
        ((self.0 - o.0).powi(2) + (self.1 - o.1).powi(2) + (self.2 - o.2).powi(2)).sqrt()
    }
}

/// Category colours (one per program slot, one per top folder): drawn from
/// the theme, never confusable with the status colours, readable as marks.
#[derive(Debug, Clone, PartialEq)]
pub struct Categories {
    /// Lines, dots and squares: at least `MARK_CONTRAST` against the
    /// background, and `CAT_GAP` apart from each other and from the status
    /// colours.
    pub marks: Vec<Rgb>,
    /// Everything without a colour of its own ("other").
    pub other: Rgb,
    bg: Rgb,
    dark: bool,
}

/// The least contrast of a category mark against the background.
pub const MARK_CONTRAST: f64 = 3.0;
/// The least OKLab distance between two category colours.
pub const CAT_GAP: f64 = 0.08;
/// The least OKLab distance between a category colour and ok/warn/bad.
pub const STATUS_GAP: f64 = 0.1;
/// How many category colours Foil asks for: the data layer's program slots.
pub const CAT_SLOTS: usize = 6;

impl Categories {
    /// From the theme's own colours, or, when `vivid`, strong colours all
    /// round the wheel whatever the theme has: for a theme of greys, or
    /// for whoever wants to tell programs apart at a glance.
    pub fn new(p: &Palette, t: &Tones, vivid: bool) -> Categories {
        let bg = t.bg;
        let status = [Lab::of(t.ok), Lab::of(t.warn), Lab::of(t.bad)];
        let mut keep: Vec<Rgb> = Vec::new();
        let fits = |c: Rgb, keep: &[Rgb]| {
            let l = Lab::of(c);
            status
                .iter()
                .all(|s| l.dist(*s) >= STATUS_GAP && !same_hue(l, *s))
                && keep.iter().all(|k| l.dist(Lab::of(*k)) >= CAT_GAP)
        };
        if vivid {
            let start = Lab::of(t.accent).hue();
            let l = if t.dark { 0.78 } else { 0.56 };
            // The golden angle puts each next hue far from all before it;
            // one that lands on a status colour is passed over. Those take
            // half the wheel, so a second round a step darker (lighter on a
            // light theme) fills the slots.
            let step = if t.dark { -0.17 } else { 0.17 };
            'full: for l in [l, l + step] {
                for k in 0..36 {
                    let hue = start + k as f64 * 137.5;
                    if let Some(c) = readable_mark(Lab::lch(l, 0.16, hue), t)
                        && fits(c, &keep)
                    {
                        keep.push(c);
                    }
                    if keep.len() == CAT_SLOTS {
                        break 'full;
                    }
                }
            }
        }
        let theme: Vec<Lab> = if vivid {
            Vec::new()
        } else {
            p.hues.iter().map(|h| Lab::of(Rgb::parse(h))).collect()
        };
        // The theme's own colours first, made readable, in its order.
        for c in &theme {
            if c.chroma() < 0.04 {
                continue;
            }
            if let Some(c) = readable_mark(*c, t)
                && fits(c, &keep)
            {
                keep.push(c);
            }
            if keep.len() == CAT_SLOTS {
                break;
            }
        }
        // Too few: more hues at the theme's own lightness and chroma, as
        // far as possible from what is there; a theme without colour gets
        // a ramp of tones instead of a rainbow.
        let accent = Lab::of(t.accent);
        let mut coloured: Vec<&Lab> = theme.iter().filter(|c| c.chroma() >= 0.04).collect();
        if theme.is_empty() && accent.chroma() >= 0.04 {
            coloured.push(&accent);
        }
        let median = |mut v: Vec<f64>, or: f64| {
            if v.is_empty() {
                return or;
            }
            v.sort_by(f64::total_cmp);
            v[v.len() / 2]
        };
        if vivid || keep.len() >= CAT_SLOTS {
            // Enough as it is, and vivid never falls back on greys.
        } else if coloured.len() < 2 {
            let hue = accent.hue();
            let c = accent.chroma().min(0.035);
            // From the faintest readable tone to the far end (white on a
            // dark theme, black on a light one).
            let end = if t.dark { 0.99 } else { 0.05 };
            let floor = readable_mark(Lab::lch(if t.dark { 0.3 } else { 0.9 }, c, hue), t)
                .map_or(end, |x| Lab::of(x).0);
            let n = CAT_SLOTS;
            for i in 0..n {
                let l = floor + (end - floor) * i as f64 / (n - 1) as f64;
                let col = Lab::lch(l, c, hue).fit();
                if contrast(col, bg) >= MARK_CONTRAST && fits(col, &keep) {
                    keep.push(col);
                }
            }
        } else {
            let l = median(coloured.iter().map(|c| c.0).collect(), accent.0);
            let c = median(coloured.iter().map(|c| c.chroma()).collect(), 0.1).max(0.06);
            let start = accent.hue();
            for lightness in [l, l + 0.08, l - 0.08] {
                while keep.len() < CAT_SLOTS {
                    let best = (0..36)
                        .filter_map(|k| {
                            let h = start + k as f64 * 10.0;
                            let col = readable_mark(Lab::lch(lightness, c, h), t)?;
                            fits(col, &keep).then_some(col)
                        })
                        .max_by(|a, b| {
                            let far = |x: &Rgb| {
                                let l = Lab::of(*x);
                                keep.iter()
                                    .map(|k| l.dist(Lab::of(*k)))
                                    .chain(status.iter().map(|s| l.dist(*s)))
                                    .fold(f64::MAX, f64::min)
                            };
                            far(a).total_cmp(&far(b))
                        });
                    match best {
                        Some(col) => keep.push(col),
                        None => break,
                    }
                }
            }
        }
        Categories {
            marks: keep,
            other: t.bars,
            bg,
            dark: t.dark,
        }
    }

    /// The colour of slot `i`, or "other" past the end.
    pub fn mark(&self, i: Option<usize>) -> Rgb {
        i.and_then(|i| self.marks.get(i).copied())
            .unwrap_or(self.other)
    }

    /// A calm fill of slot `i` for an area: mixed toward the background.
    /// `step` 0 is the folder itself; 1 is a step further for its children.
    pub fn tint(&self, i: Option<usize>, step: u8) -> Rgb {
        let base = if self.dark { 0.62 } else { 0.68 };
        let t = base + if step == 0 { 0.0 } else { 0.12 };
        self.mark(i).mix(self.bg, t)
    }
}

/// Both coloured, and close enough in hue to be taken for one another:
/// a category colour never borrows the hue of ok, warn or bad.
fn same_hue(a: Lab, b: Lab) -> bool {
    let d = (a.hue() - b.hue()).rem_euclid(360.0);
    a.chroma() >= 0.04 && b.chroma() >= 0.04 && d.min(360.0 - d) < 30.0
}

/// `c` with its lightness moved toward the foreground until it reads as a
/// mark on the background; the hue stays. `None` when no lightness will do.
fn readable_mark(c: Lab, t: &Tones) -> Option<Rgb> {
    let fg = Lab::of(t.fg).0;
    let mut l = c.0;
    let step = if fg > c.0 { 0.01 } else { -0.01 };
    for _ in 0..100 {
        let col = Lab::lch(l, c.chroma(), c.hue()).fit();
        if contrast(col, t.bg) >= MARK_CONTRAST + 0.05 {
            return Some(col);
        }
        l += step;
        if (step > 0.0 && l > fg.max(c.0)) || (step < 0.0 && l < fg.min(c.0)) {
            break;
        }
    }
    None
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
    /// Quiet strokes.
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
.foil-seg.small > button { min-height: 22px; padding: 0 9px; font-size: 0.92em; }
.foil-fade { transition: opacity 120ms ease-out; }
.foil-enter { opacity: 0; }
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
button.foil-b.foil-scan {
  min-height: 30px; padding: 0 12px; font-weight: 600; letter-spacing: 0.04em;
  background-color: alpha(@foil_accent, 0.10);
  box-shadow: inset 0 0 0 1px alpha(@foil_accent, 0.0), 0 0 0 alpha(@foil_accent, 0.0);
  transition: background-color 160ms, color 160ms, box-shadow 220ms;
}
button.foil-b.foil-scan:hover {
  background-color: @foil_accent; color: @foil_on_accent;
  box-shadow: 0 0 16px alpha(@foil_accent, 0.45);
}
button.foil-b.foil-scan:active { box-shadow: 0 0 6px alpha(@foil_accent, 0.6); }
button.foil-b.foil-scan.scanning {
  background-color: alpha(@foil_accent, 0.16);
  box-shadow: 0 0 12px alpha(@foil_accent, 0.25);
}
button.foil-b.foil-scan.scanning:hover { background-color: @foil_accent; }
/* The scan and the small arrow against it: one control, two buttons. */
.foil-scan-pair button.foil-b.foil-scan { border-top-right-radius: 0; border-bottom-right-radius: 0; }
button.foil-b.foil-scan-more {
  min-height: 30px; min-width: 22px; padding: 0 4px; margin-left: -1px;
  border-color: @foil_accent; color: @foil_accent;
  border-top-left-radius: 0; border-bottom-left-radius: 0;
  background-color: alpha(@foil_accent, 0.10);
}
button.foil-b.foil-scan-more:hover { background-color: @foil_accent; color: @foil_on_accent; }
button.foil-b.foil-logo { padding: 0; min-height: 0; border: none; }
button.foil-b.foil-logo:hover { opacity: 0.8; }
.foil-fact-long { margin: 5px 0; }
button.foil-b.quiet { border-color: transparent; padding-left: 0; color: @foil_muted; }
button.foil-b.quiet:hover { background: none; color: @foil_strong; }
button.foil-b.foil-square { min-width: 28px; padding: 0; }
.foil-key {
  font-size: 0.78em; color: @foil_muted; border: 1px solid @foil_border; border-radius: 3px;
  padding: 0 4px; margin-left: 6px; min-height: 0;
}
.pri .foil-key { color: inherit; border-color: currentColor; opacity: 0.8; }
.foil-notice.warn { color: @foil_warn; }
.foil-card-said { margin-top: 2px; padding: 5px 8px; border-left: 2px solid @foil_accent; background: alpha(@foil_accent, 0.08); }
.foil-card-said.warn { border-left-color: @foil_warn; background: alpha(@foil_warn, 0.08); }
.foil-card-said.bad { border-left-color: @foil_bad; background: alpha(@foil_bad, 0.08); }
.foil-card-said .foil-notice { color: @foil_strong; }
.foil-card-said .foil-notice.warn { color: @foil_warn; }
.foil-card-said .foil-notice.bad { color: @foil_bad; }
.foil-notice.bad { color: @foil_bad; }
.foil-code { border-top: 1px solid @foil_hair; border-bottom: 1px solid @foil_hair; padding: 2px 0 2px 2px; }
.foil-code + .foil-code { border-top: none; }
/* What an agent wrote: a card of its own, apart from what Foil says. */
.foil-ai {
  padding: 12px 14px 14px 14px; border-radius: 6px;
  background-color: alpha(@foil_accent, 0.07);
  border: 1px solid alpha(@foil_accent, 0.28); border-left: 3px solid @foil_accent;
}
.foil-ai-spark { color: @foil_accent; }
.foil-ai-verdict { padding: 7px 10px; border-radius: 4px; background-color: alpha(@foil_fg, 0.06); }
.foil-ai-verdict.ok { background-color: alpha(@foil_ok, 0.14); }
.foil-ai-verdict.warn { background-color: alpha(@foil_warn, 0.14); }
.foil-ai-verdict.bad { background-color: alpha(@foil_bad, 0.14); }
.foil-ai .foil-code { border: none; border-radius: 4px; padding: 4px 4px 4px 10px; background-color: alpha(@foil_fg, 0.07); }
.foil-ai .foil-code + .foil-code { margin-top: -4px; }
.foil-mono { font-family: monospace; }
button.foil-icon { min-height: 22px; min-width: 22px; padding: 2px; color: @foil_muted; }
button.foil-icon:hover { color: @foil_strong; background: none; }
.foil-rows { border-top: 1px solid @foil_hair; }
/* A page to read: a caption, then a line per thing, its small print folded. */
.foil-told > .foil-sec-cap { margin-bottom: 6px; }
.foil-told .foil-said { color: @foil_fg; }
.foil-told box.foil-said-row { padding: 8px; border-bottom: 1px solid @foil_hair; }
.foil-told button.foil-said-row { padding: 8px; min-height: 0; }
.foil-told button.foil-said-row:hover { background-color: @foil_hover; }
.foil-said-more { padding: 8px 8px 10px 20px; border-bottom: 1px solid @foil_hair; background-color: alpha(@foil_fg, 0.03); }
.foil-said-more.dated { padding-left: 90px; }
/* The sign before a line of the record, in the colour of its kind. */
.foil-rec.ok { color: @foil_ok; }
.foil-rec.warn { color: @foil_warn; }
.foil-rec.bad { color: @foil_bad; }
.foil-rec.net { color: @foil_accent; }
.foil-rec.you { color: @foil_strong; }
.foil-rec.quiet { color: @foil_muted; }
button.foil-row {
  min-height: 36px; padding: 0 8px; border-radius: 0; background: none; box-shadow: none;
  border-bottom: 1px solid @foil_hair; font-weight: 400; color: @foil_fg;
}
button.foil-row.tall { min-height: 48px; padding-top: 4px; padding-bottom: 4px; }
button.foil-row:hover { background-color: @foil_hover; }
button.foil-row.focused { outline: 1px solid @foil_accent; outline-offset: -1px; }

/* One focus ring for everything in the window: a 1 px line in the accent,
   following the control's own shape, shown for keyboard focus only. GTK's
   own wide, round ring never appears. */
window.foil-window * { outline-width: 0; outline-style: none; }
/* GTK marks the focused widget's ancestors :focus-visible too; only the
   focused widget itself (:focus) gets the ring. */
window.foil-window *:focus:focus-visible {
  outline: 1px solid @foil_accent; outline-offset: 2px;
}
window.foil-window button.foil-row:focus:focus-visible,
window.foil-window .foil-seg > button:focus:focus-visible { outline-offset: -3px; }
window.foil-window scale:focus:focus-visible { outline: none; }
window.foil-window scale:focus:focus-visible slider { outline: 1px solid @foil_accent; outline-offset: 2px; }
window.foil-window label:focus:focus-visible { outline-offset: 1px; border-radius: 2px; }

.foil-legend { margin: -3px -6px -3px 0; }
button.foil-b.foil-pick { padding: 0 6px; min-height: 22px; font-size: 0.86em; color: @foil_muted; border-radius: 4px; }
button.foil-pick:hover { color: @foil_strong; }
button.foil-pick.on { color: @foil_strong; border-color: @foil_border; }
button.foil-pick.off { opacity: 0.55; }

/* Settings: a sheet in the place of the side panel. */
.foil-sheet {
  background-color: @window_bg_color; color: @foil_fg;
  border: 1px solid @foil_border; border-radius: 6px;
}
.foil-sheet-head { padding: 16px 24px 12px 24px; border-bottom: 1px solid @foil_hair; }
.foil-sheet-body { padding: 0 24px 20px 24px; }
.foil-sec { margin-top: 20px; margin-bottom: 2px; }
.foil-set { padding: 9px 0; border-bottom: 1px solid @foil_hair; }
.foil-promise { margin-top: 8px; }
.foil-sec-cap {
  margin-top: 26px; margin-bottom: 2px; font-size: 0.8em; font-weight: 600;
  letter-spacing: 0.1em; text-transform: uppercase; color: @foil_muted;
}
.foil-sheet-foot {
  padding: 14px 24px 8px 24px; border-top: 1px solid @foil_hair;
  background-color: alpha(@foil_fg, 0.03);
}
.foil-foot-links { border-top: 1px solid @foil_hair; padding-top: 6px; }
.foil-foot-links button.foil-b.quiet { padding: 0; }
.foil-newest { color: @foil_ok; font-size: 0.93em; }
/* Parts of one thing on a line: updating Foil, and removing it. */
.foil-steps { margin: 2px 0; }
.foil-step-dot {
  min-width: 34px; min-height: 34px; border-radius: 18px;
  border: 1px solid @foil_border; color: @foil_muted;
  transition: background-color 200ms, border-color 200ms, color 200ms;
}
.foil-step-dot.now { border-color: @foil_accent; color: @foil_accent; animation: foil-step 1.6s ease-in-out infinite; }
.foil-step-dot.done { border-color: @foil_accent; background-color: @foil_accent; color: @foil_on_accent; }
@keyframes foil-step { 50% { box-shadow: 0 0 0 4px alpha(@foil_accent, 0.22); } }
.foil-step-name { font-size: 0.86em; color: @foil_muted; }
.foil-step-name.now, .foil-step-name.done { color: @foil_strong; }
progressbar.foil-step-line { min-width: 4px; }
progressbar.foil-step-line > trough { min-width: 4px; min-height: 2px; border-radius: 0; background-color: @foil_border; border: none; }
progressbar.foil-step-line > trough > progress { min-width: 0; min-height: 2px; border-radius: 0; background-color: @foil_accent; border: none; }
/* Taking Foil off this computer. */
.foil-remove { padding: 24px; color: @foil_fg; }
.foil-remove .foil-keep-cap { margin-top: 0; }
.foil-goes { color: @foil_bad; }
button.foil-b.foil-big { min-height: 36px; }
box.foil-big { min-height: 38px; }
.foil-dialog sheet { border-radius: 8px; border: 1px solid @foil_border; }
button.foil-b.bad { border-color: @foil_bad; color: @foil_bad; }
button.foil-b.bad:hover { background-color: alpha(@foil_bad, 0.14); border-color: @foil_bad; }
.bad .foil-key { color: inherit; border-color: currentColor; opacity: 0.8; }
button.foil-row.foil-act { border-bottom: none; padding: 0; min-height: 0; }
button.foil-row.foil-act:hover { background-color: @foil_hover; }
.foil-seg > button {
  min-height: 26px; padding: 0 10px; margin: 0; border-radius: 0;
  border: 1px solid @foil_border; border-left-width: 0;
  background: none; box-shadow: none; font-weight: 400; color: @foil_muted;
}
.foil-seg > button:first-child { border-left-width: 1px; border-radius: 4px 0 0 4px; }
.foil-seg > button:last-child { border-radius: 0 4px 4px 0; }
.foil-seg > button:hover { color: @foil_strong; background-color: @foil_hover; }
list.foil-agents { background: none; border: 1px solid @foil_border; border-radius: 4px; }
list.foil-agents > row.foil-agent { padding: 8px 10px; border-bottom: 1px solid @foil_hair; background: none; }
list.foil-agents > row.foil-agent:last-child { border-bottom: none; }
list.foil-agents > row.foil-agent:hover { background-color: @foil_hover; }
list.foil-agents > row.foil-agent:selected { background-color: @foil_hover; color: inherit; }
list.foil-agents > row.unavailable .foil-strong { color: @foil_muted; }
window.foil-window list.foil-agents > row:focus:focus-visible { outline-offset: -3px; }
.foil-radio { min-width: 10px; min-height: 10px; margin-top: 4px; border-radius: 6px; border: 1px solid @foil_border; }
row.foil-agent:selected .foil-radio { border-color: @foil_accent; background-color: @foil_accent; box-shadow: inset 0 0 0 2px @window_bg_color; }
.foil-tag { font-size: 0.8em; color: @foil_ok; }
.foil-field-name { min-width: 72px; }
entry.foil-field { min-height: 26px; padding: 0 8px; border-radius: 4px; border: 1px solid @foil_border; background: none; box-shadow: none; outline: none; }
entry.foil-field:focus-within { border-color: @foil_accent; }
.foil-seg > button:checked { color: @foil_strong; background-color: @foil_hover; box-shadow: inset 0 -2px @foil_accent; }
switch {
  min-width: 34px; min-height: 18px; padding: 0; border-radius: 10px;
  border: 1px solid @foil_border; background: none; box-shadow: none;
}
switch:checked { background-color: @foil_accent; border-color: @foil_accent; }
switch slider {
  min-width: 12px; min-height: 12px; margin: 2px; border-radius: 9px;
  background-color: @foil_muted; border: none; box-shadow: none;
}
switch:checked slider { background-color: @foil_on_accent; }
switch image { color: transparent; }
scale { padding: 8px 0; }
scale trough { min-height: 2px; border-radius: 1px; background-color: @foil_border; }
scale highlight { background-color: @foil_accent; border-radius: 1px; }
scale slider {
  min-width: 14px; min-height: 14px; margin: -7px; border-radius: 8px;
  background-color: @window_bg_color; border: 1px solid @foil_strong; box-shadow: none;
}
scale marks mark indicator { min-height: 5px; min-width: 1px; background-color: @foil_border; }
.foil-keys {
  background-color: @window_bg_color; border: 1px solid @foil_border; border-radius: 4px;
  padding: 16px 20px;
}
scrolledwindow.foil-page > viewport, scrolledwindow.foil-page { background: none; }
.foil-pair { border-bottom: 1px solid @foil_hair; }
.foil-pair > button.foil-row { border-bottom: none; }
/* What is picked: a card at the thing itself, never a column beside it. */
.foil-card {
  background-color: @window_bg_color; color: @foil_fg;
  border: 1px solid @foil_accent; border-radius: 6px;
  padding: 11px 14px 8px 14px; box-shadow: 0 6px 22px alpha(black, 0.28);
}
.foil-card.warn { border-color: @foil_warn; }
.foil-card.bad { border-color: @foil_bad; }
.foil-kind { font-size: 0.8em; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; }
.foil-kind.warn { color: @foil_warn; }
.foil-kind.bad { color: @foil_bad; }
.foil-card-title { font-size: 1.22em; font-weight: 700; color: @foil_strong; }
.foil-accent { color: @foil_accent; }
.foil-chip {
  font-size: 0.86em; padding: 1px 7px; border: 1px solid @foil_border; border-radius: 9px;
}
.foil-chip.warn { color: @foil_warn; border-color: alpha(@foil_warn, 0.6); }
.foil-chip.bad { color: @foil_bad; border-color: alpha(@foil_bad, 0.6); }
.foil-verbs { margin-top: 9px; padding-top: 6px; border-top: 1px solid @foil_hair; }
button.foil-b.foil-verb {
  border-color: transparent; padding: 0; min-height: 24px; color: @foil_strong; background: none;
}
button.foil-b.foil-verb:hover { color: @foil_accent; background: none; }
button.foil-b.foil-verb .foil-key { margin-left: 0; }
button.foil-b.foil-verb.lead { color: @foil_accent; }
button.foil-b.foil-verb.quiet { color: @foil_muted; }
button.foil-b.foil-verb.quiet:hover { color: @foil_strong; }
button.foil-b.foil-back { font-size: 0.86em; min-height: 0; }
.foil-inside { margin: 2px -6px 0 -6px; }
button.foil-row.foil-fold, button.foil-row.foil-inner {
  border-bottom: none; min-height: 24px; padding: 1px 6px; border-radius: 4px;
}
button.foil-row.foil-inner { padding-left: 14px; }
.foil-none { padding: 3px 6px; }
/* Under the stage: one line, never higher. */
.foil-line { min-height: 28px; margin-top: 6px; }
button.foil-b.foil-found { color: @foil_strong; border-color: @foil_border; padding: 0 8px; }
/* Over that line when there is more to say: a question, an answer, every fact. */
.foil-band {
  background-color: @window_bg_color; color: @foil_fg;
  border-top: 1px solid @foil_accent; border-bottom: 1px solid @foil_hair;
  box-shadow: 0 -8px 22px alpha(black, 0.22);
}
.foil-band-part { padding: 12px 24px; }
/* The cells that keep a band's columns: nothing of their own to see. */
flowbox.foil-cols > flowboxchild { padding: 0; margin: 0; border: none; outline: none; background: none; box-shadow: none; min-width: 0; min-height: 0; }
.foil-band-part + .foil-band-part { border-top: 1px solid @foil_hair; }
.foil-num {
  min-width: 20px; min-height: 20px; border-radius: 10px; font-size: 0.86em; font-weight: 700;
  background-color: @foil_accent; color: @foil_on_accent;
}
/* Settings: a card at the part of the window they are about. */
.foil-prefs { border-radius: 6px; box-shadow: 0 6px 22px alpha(black, 0.28); }
.foil-prefs, .foil-prefs > viewport { background: none; }
.foil-prefs-tabs { margin: 10px 24px 0 24px; }
/* Room for two lines always, so a longer verdict does not move the page. */
.foil-verdict { min-height: 39px; }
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

pub fn is_safe_font_name(s: &str) -> bool {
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

// The Omarchy UI font is read by the window (`ui::omarchy_font`), off its
// main thread and with a time limit, and checked with `is_safe_font_name`.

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

    /// Every theme this machine has (stock Omarchy themes and the one in
    /// use), plus hard cases written out here.
    fn every_theme() -> Vec<(String, Palette)> {
        let mut out = vec![
            (
                "monochrome".to_string(),
                Palette::parse(
                    "background = \"#101010\"\nforeground = \"#e0e0e0\"\naccent = \"#9a9a9a\"\nred = \"#888888\"\nblue = \"#a0a0a0\"\ngreen = \"#999999\"\n",
                )
                .unwrap(),
            ),
            (
                "duplicates".to_string(),
                Palette::parse(
                    "background = \"#0c0b0c\"\nforeground = \"#fafcfb\"\naccent = \"#b59790\"\nblue = \"#b59790\"\nred = \"#c38b7b\"\nyellow = \"#6B5E73\"\n",
                )
                .unwrap(),
            ),
            (
                "light".to_string(),
                Palette::parse(
                    "mode = \"light\"\nbackground = \"#fdfdfd\"\nforeground = \"#222222\"\naccent = \"#3b82f6\"\nyellow = \"#ffee88\"\n",
                )
                .unwrap(),
            ),
            ("none".to_string(), Palette::default()),
        ];
        let mut dirs: Vec<PathBuf> = std::fs::read_dir("/usr/share/omarchy/themes")
            .map(|d| d.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        dirs.extend(theme_dirs());
        dirs.sort();
        for d in dirs {
            if let Ok(text) = std::fs::read_to_string(d.join("colors.toml"))
                && let Ok(p) = Palette::parse(&text)
            {
                out.push((d.display().to_string(), p));
            }
        }
        out
    }

    #[test]
    fn vivid_colours_are_strong_in_every_theme() {
        for (name, p) in every_theme() {
            let t = Tones::from_palette(&p);
            let c = Categories::new(&p, &t, true);
            let hex: Vec<String> = c.marks.iter().map(|m| m.hex()).collect();
            assert_eq!(c.marks.len(), CAT_SLOTS, "{name}: {hex:?}");
            for m in &c.marks {
                assert!(contrast(*m, t.bg) >= MARK_CONTRAST, "{name}: {}", m.hex());
                assert!(Lab::of(*m).chroma() >= 0.09, "{name}: {} is pale", m.hex());
            }
        }
    }

    #[test]
    fn category_colours_read_differ_and_stay_clear_of_status() {
        for (name, p) in every_theme() {
            let t = Tones::from_palette(&p);
            let c = Categories::new(&p, &t, false);
            let hex: Vec<String> = c.marks.iter().map(|m| m.hex()).collect();
            assert!(c.marks.len() >= 4, "{name}: only {hex:?}");
            for (i, m) in c.marks.iter().enumerate() {
                assert!(
                    contrast(*m, t.bg) >= MARK_CONTRAST,
                    "{name}: {} contrast {:.2}",
                    m.hex(),
                    contrast(*m, t.bg)
                );
                for s in [t.ok, t.warn, t.bad] {
                    let d = Lab::of(*m).dist(Lab::of(s));
                    assert!(
                        d >= STATUS_GAP,
                        "{name}: {} too close to status {} ({d:.3})",
                        m.hex(),
                        s.hex()
                    );
                    assert!(
                        !same_hue(Lab::of(*m), Lab::of(s)),
                        "{name}: {} has the hue of status {}",
                        m.hex(),
                        s.hex()
                    );
                }
                for o in &c.marks[i + 1..] {
                    let d = Lab::of(*m).dist(Lab::of(*o));
                    assert!(
                        d >= CAT_GAP,
                        "{name}: {} and {} too alike ({d:.3}) in {hex:?}",
                        m.hex(),
                        o.hex()
                    );
                }
            }
        }
    }

    #[test]
    fn oklab_round_trips() {
        for hex in ["#000000", "#ffffff", "#b59790", "#3b82f6", "#6b5e73"] {
            let c = Rgb::parse(hex);
            assert_eq!(Lab::of(c).rgb().unwrap().hex(), hex);
        }
    }

    /// `cargo test palettes -- --ignored --nocapture` prints every theme's.
    #[test]
    #[ignore]
    fn palettes() {
        for (name, p) in every_theme() {
            let t = Tones::from_palette(&p);
            let c = Categories::new(&p, &t, false);
            let hex: Vec<String> = c.marks.iter().map(|m| m.hex()).collect();
            println!(
                "{name}: bg {} status {} {} {} -> {hex:?}",
                t.bg.hex(),
                t.ok.hex(),
                t.warn.hex(),
                t.bad.hex()
            );
        }
    }
}
