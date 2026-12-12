use serde_json::Value;

/// What a command produced. `cli` prints `data` with `--json` and `text` without it.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub data: Value,
    pub text: String,
    /// Process exit status: 0, or 1 when the result needs attention.
    pub exit: u8,
}

impl Outcome {
    pub fn new(data: impl serde::Serialize, text: impl Into<String>) -> Self {
        Outcome {
            data: serde_json::to_value(data).expect("results are plain data"),
            text: text.into(),
            exit: 0,
        }
    }
    pub fn with_exit(mut self, exit: u8) -> Self {
        self.exit = exit;
        self
    }
}

/// Text that came from the router (host names, SSIDs, log lines) and is shown in a
/// terminal: control characters are escaped, so that it cannot move the cursor or fake lines.
pub fn safe(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            let hidden = c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
            if hidden { c.escape_default().collect() } else { vec![c] }
        })
        .collect()
}

/// Left-aligned columns separated by two spaces. The first row is the heading.
pub fn table(rows: &[Vec<String>]) -> String {
    use unicode_width::UnicodeWidthStr;
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(|c| safe(c)).collect())
        .collect();
    let width: Vec<usize> = (0..columns)
        .map(|i| {
            rows.iter()
                .filter_map(|r| r.get(i))
                .map(|c| c.width())
                .max()
                .unwrap_or(0)
        })
        .collect();
    rows.iter()
        .map(|r| {
            let line: String = r
                .iter()
                .enumerate()
                .map(|(i, c)| format!("{c}{}", " ".repeat(width[i] - c.width() + 2)))
                .collect();
            line.trim_end().to_string() + "\n"
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_the_router_cannot_control_the_terminal() {
        assert_eq!(
            safe("a\u{1b}[2Jb\nc\u{202e}d"),
            "a\\u{1b}[2Jb\\nc\\u{202e}d"
        );
        assert_eq!(safe("客廳 5G"), "客廳 5G");
    }

    #[test]
    fn columns_line_up_with_wide_characters() {
        let row = |a: &str, b: &str| vec![a.to_string(), b.to_string()];
        assert_eq!(
            table(&[row("NAME", "X"), row("客廳", "1")]),
            "NAME  X\n客廳  1\n"
        );
    }
}
