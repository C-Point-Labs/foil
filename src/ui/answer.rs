//! A second opinion as readable text: the verdict first, with the app's own
//! marker; bullets with a hanging indent; commands in a box you can copy.
//! The answer may still be growing, so every prefix must parse sensibly.

/// How serious the agent thinks it is, from the answer's first line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Safe,
    Look,
    Act,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Safe => "Safe",
            Level::Look => "Worth a look",
            Level::Act => "Act now",
        }
    }
    /// The same shape and colour as the verdict in the top bar.
    pub fn glyph(self) -> (&'static str, &'static str) {
        match self {
            Level::Safe => ("●", "ok"),
            Level::Look => ("▲", "warn"),
            Level::Act => ("■", "bad"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    /// The verdict, and the rest of its line.
    Verdict(Level, String),
    /// A paragraph, as Pango markup.
    Text(String),
    /// A bullet, as Pango markup.
    Bullet(String),
    /// A command or code, to show in a box with "Copy".
    Code(String),
}

/// Strip what markdown puts around a heading or a verdict.
fn bare(line: &str) -> &str {
    line.trim()
        .trim_start_matches('#')
        .trim()
        .trim_matches(|c| c == '*' || c == '_')
        .trim()
}

/// "Verdict: Safe." and "**Verdict:** Safe" both start with the verdict.
fn unlabel(b: &str) -> &str {
    let lower = b.to_lowercase();
    if lower.starts_with("verdict") {
        b["verdict".len()..]
            .trim_start_matches(|c: char| {
                c == ':' || c == '*' || c == '_' || c == ' ' || c == '—' || c == '-'
            })
            .trim_start()
    } else {
        b
    }
}

const WORDS: [(&str, Level); 3] = [
    ("worth a look", Level::Look),
    ("act now", Level::Act),
    ("safe", Level::Safe),
];

fn verdict(line: &str) -> Option<(Level, String)> {
    let b = unlabel(bare(line));
    let lower = b.to_lowercase();
    for (word, level) in WORDS {
        if lower.starts_with(word) {
            let rest = b[word.len()..]
                .trim_start_matches(|c: char| {
                    c == '.'
                        || c == ':'
                        || c == '*'
                        || c == '!'
                        || c == '—'
                        || c == '-'
                        || c.is_whitespace()
                })
                .trim();
            return Some((level, inline(rest)));
        }
    }
    None
}

/// Markdown inline to Pango markup: `code` and **bold**; the rest escaped.
pub fn inline(s: &str) -> String {
    let mut out = String::new();
    let mut code = false;
    let mut bold = false;
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        if rest.starts_with("**") {
            out.push_str(if bold { "</b>" } else { "<b>" });
            bold = !bold;
            rest = &rest[2..];
            continue;
        }
        if c == '`' {
            out.push_str(if code { "</b>" } else { "<b>" });
            code = !code;
            rest = &rest[1..];
            continue;
        }
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
        rest = &rest[c.len_utf8()..];
    }
    // An answer cut off mid-word still has to be valid markup.
    if code {
        out.push_str("</b>");
    }
    if bold {
        out.push_str("</b>");
    }
    out
}

/// Commands written inline (`sudo systemctl …`) that are worth copying:
/// longer than a word.
fn commands(s: &str) -> Vec<String> {
    s.split('`')
        .enumerate()
        .filter(|(i, part)| i % 2 == 1 && part.trim().contains(' ') && part.len() >= 8)
        .map(|(_, part)| part.trim().to_string())
        .collect()
}

fn bullet(line: &str) -> Option<&str> {
    let t = line.trim_start();
    for p in ["- ", "* ", "• ", "– "] {
        if let Some(r) = t.strip_prefix(p) {
            return Some(r);
        }
    }
    // "1. " or "1) "
    let digits = t.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0 {
        let r = &t[digits..];
        if let Some(r) = r.strip_prefix(". ").or_else(|| r.strip_prefix(") ")) {
            return Some(r);
        }
    }
    None
}

/// What of a still-growing answer to show: whole words only, and nothing
/// of the first line until it is clear whether it holds the verdict (so
/// the marker never appears late or flips).
pub fn settled(text: &str, done: bool) -> &str {
    if done {
        return text;
    }
    let text = match text.rfind(char::is_whitespace) {
        Some(i) => &text[..i],
        None => "",
    };
    let start = text.len() - text.trim_start().len();
    let first_end = text[start..].find('\n').map(|i| start + i);
    if first_end.is_none() {
        let b = unlabel(bare(&text[start..])).to_lowercase();
        let open = b.is_empty()
            || "verdict".starts_with(b.trim_end_matches(':'))
            || WORDS
                .iter()
                .any(|(w, _)| w.starts_with(&b) || b.len() <= w.len() + 1 && b.starts_with(w));
        if open {
            return "";
        }
    }
    text
}

pub fn parse(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut fence: Option<Vec<&str>> = None;
    let mut first = true;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            match fence.take() {
                Some(lines) => out.push(Block::Code(lines.join("\n"))),
                None => fence = Some(Vec::new()),
            }
            continue;
        }
        if let Some(lines) = fence.as_mut() {
            lines.push(line);
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        if first {
            first = false;
            if let Some((level, rest)) = verdict(line) {
                out.push(Block::Verdict(level, rest));
                continue;
            }
        }
        let (body, is_bullet) = match bullet(line) {
            Some(b) => (b, true),
            None => (bare(line), false),
        };
        // A line that is only a command becomes the box itself.
        let t = body.trim();
        if t.len() > 2 && t.starts_with('`') && t.ends_with('`') && t.matches('`').count() == 2 {
            out.push(Block::Code(t.trim_matches('`').to_string()));
            continue;
        }
        let markup = inline(body);
        out.push(if is_bullet {
            Block::Bullet(markup)
        } else {
            Block::Text(markup)
        });
        out.extend(commands(body).into_iter().map(Block::Code));
    }
    // Still streaming inside a code block: show what there is.
    if let Some(lines) = fence
        && !lines.is_empty()
    {
        out.push(Block::Code(lines.join("\n")));
    }
    // A command shows once, however often the answer mentions it.
    out.retain(|b| match b {
        Block::Code(c) => seen.insert(c.trim().to_string()),
        _ => true,
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_bullets_and_commands() {
        let b = parse(
            "**Worth a look.** sshd is open.\n\n- If you use it, fine.\n- If not: `sudo systemctl disable --now sshd`\n```\npacman -Qi openssh\n```",
        );
        assert_eq!(b[0], Block::Verdict(Level::Look, "sshd is open.".into()));
        assert_eq!(b[1], Block::Bullet("If you use it, fine.".into()));
        assert_eq!(
            b[2],
            Block::Bullet("If not: <b>sudo systemctl disable --now sshd</b>".into())
        );
        assert_eq!(
            b[3],
            Block::Code("sudo systemctl disable --now sshd".into())
        );
        assert_eq!(b[4], Block::Code("pacman -Qi openssh".into()));
    }

    #[test]
    fn a_growing_answer_is_always_valid() {
        let full = "Safe. A test file.\n- It is `EICAR <test>` & harmless\n```\nrm x\n```";
        for end in (0..=full.len()).filter(|i| full.is_char_boundary(*i)) {
            for b in parse(&full[..end]) {
                if let Block::Text(m) | Block::Bullet(m) | Block::Verdict(_, m) = b {
                    assert!(
                        gtk::pango::parse_markup(&m, '\0').is_ok(),
                        "bad markup at {end}: {m}"
                    );
                }
            }
        }
        assert_eq!(
            parse(full)[0],
            Block::Verdict(Level::Safe, "A test file.".into())
        );
    }

    #[test]
    fn verdict_label_and_holding_back() {
        assert_eq!(
            parse("Verdict: Safe. Nothing odd.")[0],
            Block::Verdict(Level::Safe, "Nothing odd.".into())
        );
        assert_eq!(
            parse("**Verdict:** Worth a look — sshd")[0],
            Block::Verdict(Level::Look, "sshd".into())
        );
        // Growing: nothing until the verdict word is whole, then it stays.
        let full = "Verdict: Worth a look. sshd is open to the network.";
        let mut seen = None;
        for end in (0..=full.len()).filter(|i| full.is_char_boundary(*i)) {
            let shown = parse(settled(&full[..end], false));
            if let Some(b) = shown.first() {
                assert!(matches!(b, Block::Verdict(Level::Look, _)), "{end}: {b:?}");
                seen = Some(end);
            }
        }
        assert!(seen.is_some());
        // Words only, never half of one.
        assert_eq!(settled("Safe. A test fi", false), "Safe. A test");
    }

    #[test]
    fn commands_show_once() {
        let b = parse("Run `sudo systemctl stop sshd` now.\n```\nsudo systemctl stop sshd\n```");
        assert_eq!(b.iter().filter(|b| matches!(b, Block::Code(_))).count(), 1);
    }

    #[test]
    fn no_verdict_is_plain_text() {
        assert_eq!(
            parse("Hello <there>")[0],
            Block::Text("Hello &lt;there&gt;".into())
        );
    }
}
