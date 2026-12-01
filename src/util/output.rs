use std::io::{IsTerminal, Write};

use crate::error::{PurgeError, Result};
use crate::util::path::truncate_middle;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";

#[derive(Clone, Copy, Debug)]
pub struct Output {
    pub color: bool,
    pub quiet: bool,
}

impl Output {
    #[must_use]
    pub fn new(no_color: bool, quiet: bool, json: bool) -> Self {
        let color = !no_color
            && !json
            && std::env::var_os("NO_COLOR").is_none()
            && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
            && std::io::stdout().is_terminal();
        Self { color, quiet }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("{code}{text}{RESET}")
        } else {
            text.to_string()
        }
    }

    #[must_use]
    pub fn success(&self, text: &str) -> String {
        self.paint(GREEN, text)
    }

    #[must_use]
    pub fn warning(&self, text: &str) -> String {
        self.paint(YELLOW, text)
    }

    #[must_use]
    pub fn danger(&self, text: &str) -> String {
        self.paint(RED, text)
    }

    #[must_use]
    pub fn muted(&self, text: &str) -> String {
        self.paint(DIM, text)
    }

    #[must_use]
    pub fn strong(&self, text: &str) -> String {
        self.paint(BOLD, text)
    }

    pub fn heading(&self, text: &str) {
        if !self.quiet {
            println!("{}", self.strong(text));
        }
    }

    pub fn info(&self, text: &str) {
        if !self.quiet {
            println!("{text}");
        }
    }

    pub fn warn(&self, text: &str) {
        eprintln!("{}", self.warning(text));
    }

    pub fn error(&self, text: &str) {
        eprintln!("{}", self.danger(text));
    }
}

#[derive(Debug, Clone)]
pub struct Table {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub right_align: Vec<bool>,
}

impl Table {
    #[must_use]
    pub fn new(headers: &[&str]) -> Self {
        Self {
            headers: headers.iter().map(ToString::to_string).collect(),
            rows: Vec::new(),
            right_align: vec![false; headers.len()],
        }
    }

    pub fn numeric_column(mut self, index: usize) -> Self {
        if let Some(column) = self.right_align.get_mut(index) {
            *column = true;
        }
        self
    }

    pub fn push(&mut self, row: Vec<String>) {
        if row.len() == self.headers.len() {
            self.rows.push(row);
        }
    }

    #[must_use]
    pub fn render(&self, max_width: usize) -> String {
        if self.headers.is_empty() {
            return String::new();
        }
        let mut widths = self
            .headers
            .iter()
            .map(|header| display_width(header))
            .collect::<Vec<_>>();
        for row in &self.rows {
            for (index, cell) in row.iter().enumerate() {
                if let Some(width) = widths.get_mut(index) {
                    *width = (*width).max(display_width(cell));
                }
            }
        }
        let separators = self.headers.len().saturating_sub(1) * 2;
        let mut total = widths.iter().sum::<usize>() + separators;
        let mut shrink = vec![true; widths.len()];
        while total > max_width && shrink.contains(&true) {
            let mut candidate = 0;
            for (index, width) in widths.iter().enumerate() {
                if shrink[index] && *width > widths[candidate] {
                    candidate = index;
                }
            }
            if widths[candidate] <= 5 {
                shrink[candidate] = false;
                if !shrink.contains(&true) {
                    break;
                }
                continue;
            }
            widths[candidate] -= 1;
            total -= 1;
        }
        let render_row = |cells: &[String]| {
            let mut line = String::new();
            for (index, width) in widths.iter().enumerate() {
                if index > 0 {
                    line.push_str("  ");
                }
                let cell = cells.get(index).map_or("", String::as_str);
                let cell = truncate_middle(cell, *width);
                let padding = width.saturating_sub(display_width(&cell));
                let right = self.right_align.get(index).copied().unwrap_or(false);
                if right {
                    line.push_str(&" ".repeat(padding));
                    line.push_str(&cell);
                } else {
                    line.push_str(&cell);
                    line.push_str(&" ".repeat(padding));
                }
            }
            line.trim_end().to_string()
        };
        let mut text = render_row(&self.headers);
        text.push('\n');
        for row in &self.rows {
            text.push_str(&render_row(row));
            text.push('\n');
        }
        text.trim_end().to_string()
    }

    pub fn print(&self, max_width: usize) {
        println!("{}", self.render(max_width));
    }
}

fn display_width(text: &str) -> usize {
    // Count chars rather than bytes. ANSI styling must not be passed into cells.
    text.chars().count()
}

#[must_use]
pub fn terminal_width() -> usize {
    crossterm::terminal::size().map_or(100, |(width, _)| usize::from(width).max(40))
}

/// Destructive prompt. Requires the literal word `yes`; empty or any other
/// answer cancels. Non-interactive callers must explicitly pass `--yes`.
pub fn confirm_destructive(question: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        return Err(PurgeError::Safety(
            "confirmation requires an interactive terminal; pass --yes only after reviewing the plan"
                .into(),
        ));
    }
    eprint!("{question} Type 'yes' to continue: ");
    std::io::stderr().flush().ok();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|error| PurgeError::io("stdin", error))?;
    Ok(answer.trim().eq_ignore_ascii_case("yes"))
}

/// Non-destructive confirmation, used for operations that cannot overwrite.
pub fn confirm(question: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        return Ok(false);
    }
    eprint!("{question} [y/N] ");
    std::io::stderr().flush().ok();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|error| PurgeError::io("stdin", error))?;
    let answer = answer.trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}

#[must_use]
pub fn separator(title: Option<&str>, width: usize) -> String {
    match title {
        Some(title) => {
            let remaining = width.saturating_sub(title.chars().count() + 3);
            format!("── {title} {}", "─".repeat(remaining))
        }
        None => "─".repeat(width),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_truncates_within_width() {
        let mut table = Table::new(&["Path", "Size"]);
        table.push(vec![
            "/a/very/long/path/that/should/be/shortened".into(),
            "1 GB".into(),
        ]);
        let rendered = table.render(40);
        assert!(rendered.lines().all(|line| line.chars().count() <= 40));
    }
}
