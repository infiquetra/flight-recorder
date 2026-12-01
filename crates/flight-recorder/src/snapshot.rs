use crate::{FlightError, bundle::atomic_file, redact::redact_text};
use flate2::{Compression, write::GzEncoder};
use serde::{Deserialize, Serialize};
use std::{fmt::Write as _, path::Path};

/// A run of equally styled cells, indexed from the top left (zero based).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CellStyle {
    pub col: u16,
    pub row: u16,
    pub width: u16,
    pub foreground: [u8; 3],
    pub background: [u8; 3],
    pub bold: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScreenSnapshot {
    pub cols: u16,
    pub rows: u16,
    pub reason: String,
    pub lines: Vec<String>,
    pub styles: Vec<CellStyle>,
}

impl ScreenSnapshot {
    pub(crate) fn scrub(mut self) -> Self {
        self.reason = redact_text(&self.reason);
        // A credential can wrap across terminal rows. Without the terminal's soft-wrap
        // flags we cannot safely attribute a multi-line redaction to individual cells.
        if self.lines.len() > 1
            && ["\n", ""].iter().any(|separator| {
                let text = self.lines.join(separator);
                redact_text(&text) != text
            })
        {
            self.lines = vec![crate::redact::REDACTED.to_owned()];
            return self;
        }
        for line in &mut self.lines {
            *line = redact_text(line);
        }
        self
    }

    pub(crate) fn save(&self, path: &Path) -> Result<(), FlightError> {
        atomic_file(path, |file| {
            let mut gz = GzEncoder::new(file, Compression::fast());
            serde_json::to_writer(&mut gz, self)?;
            gz.finish()?;
            Ok(())
        })
    }

    /// Render the plain-text rows and overlay colored cell runs using grid coordinates.
    pub fn to_svg(&self) -> String {
        let mut svg = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="{}" height="{}" font-family="monospace" font-size="14" xml:space="preserve"><rect width="100%" height="100%" fill="#000"/>"##,
            u32::from(self.cols) * 9,
            u32::from(self.rows) * 18
        );
        // Reuse each shaped row, clipping its foreground to cell coordinates. Counting
        // Rust chars would place colors incorrectly after a wide or combining character.
        svg.push_str("<defs>");
        for (row, line) in self.lines.iter().take(usize::from(self.rows)).enumerate() {
            let _ = write!(svg, r#"<text id="row{row}" x="0" y="{}">"#, row * 18 + 14);
            for ch in line.chars() {
                escape(&mut svg, ch);
            }
            svg.push_str("</text>");
        }
        svg.push_str("</defs>");
        for run in &self.styles {
            let [r, g, b] = run.background;
            let _ = write!(
                svg,
                r##"<rect x="{}" y="{}" width="{}" height="18" fill="#{r:02x}{g:02x}{b:02x}"/>"##,
                u32::from(run.col) * 9,
                u32::from(run.row) * 18,
                u32::from(run.width) * 9
            );
        }
        for row in 0..self.lines.len().min(usize::from(self.rows)) {
            let _ = write!(svg, r##"<use href="#row{row}" fill="white"/>"##);
        }
        for run in &self.styles {
            let row = run.row;
            let x = u32::from(run.col) * 9;
            let y = u32::from(row) * 18;
            let width = u32::from(run.width) * 9;
            if width == 0 {
                continue;
            }
            let [r, g, b] = run.foreground;
            let weight = if run.bold { "bold" } else { "normal" };
            let _ = write!(
                svg,
                r##"<svg x="{x}" y="{y}" width="{width}" height="18" viewBox="{x} {y} {width} 18"><use href="#row{row}" fill="#{r:02x}{g:02x}{b:02x}" font-weight="{weight}"/></svg>"##
            );
        }
        svg.push_str("</svg>");
        svg
    }
}

fn escape(out: &mut String, ch: char) {
    match ch {
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        '&' => out.push_str("&amp;"),
        c if !c.is_control() && c != '\u{fffe}' && c != '\u{ffff}' => out.push(c),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_scrubs_secrets_across_wrapped_rows() {
        let screen = ScreenSnapshot {
            cols: 32,
            rows: 3,
            reason: "notice".into(),
            lines: vec![
                "-----BEGIN PRIVATE KEY-----".into(),
                "private-body".into(),
                "-----END PRIVATE KEY-----".into(),
            ],
            styles: Vec::new(),
        };
        assert!(!screen.scrub().to_svg().contains("private-body"));
    }
}
