//! What a person sees: the findings by what they are about, worst first.

use crate::{Finding, Severity};
use anstyle::{AnsiColor, Style};
use std::io::{self, Write};

fn style(s: Severity) -> Style {
    let color = match s {
        Severity::High => AnsiColor::Red,
        Severity::Medium => AnsiColor::Yellow,
        Severity::Low => AnsiColor::Cyan,
        Severity::Info => AnsiColor::BrightBlack,
    };
    Style::new().bold().fg_color(Some(color.into()))
}

/// Breaks a text at spaces so that lines stay below `width`.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in text.split(' ') {
        let last = lines.last_mut().expect("never empty");
        if !last.is_empty() && last.chars().count() + 1 + word.chars().count() > width {
            lines.push(word.to_string());
        } else {
            if !last.is_empty() {
                last.push(' ');
            }
            last.push_str(word);
        }
    }
    lines
}

/// `shown` is sorted, worst first. What has the worst finding comes first, with all of its
/// findings below it.
pub fn print(shown: &[&Finding], out: &mut impl Write) -> io::Result<()> {
    let mut done: Vec<&str> = Vec::new();
    for f in shown {
        if done.contains(&f.subject.as_str()) {
            continue;
        }
        done.push(&f.subject);
        let bold = Style::new().bold();
        writeln!(out, "{bold}{}{bold:#}", crate::clean(&f.subject, 300))?;
        for f in shown.iter().filter(|x| x.subject == f.subject) {
            let s = style(f.severity);
            let level = f.severity.to_string();
            for (i, line) in wrap(&f.detail, 84).iter().enumerate() {
                let level = if i == 0 { level.as_str() } else { "" };
                writeln!(out, "  {s}{level:<7}{s:#} {line}")?;
            }
            let dim = Style::new().dimmed();
            writeln!(out, "          {dim}{}{dim:#}", f.kind)?;
        }
        writeln!(out)?;
    }
    Ok(())
}
