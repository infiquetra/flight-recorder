use crate::{FlightError, Geometry, bundle::new_file, redact::redact_text};
use serde::Serialize;
use serde_json::json;
use std::{fs::File, io::Write, path::Path};

#[derive(Debug)]
pub enum CastEvent {
    Output(String),
    Resize(Geometry),
    Marker(String),
    Exit(i32),
}

impl CastEvent {
    pub(crate) fn scrub(self) -> Self {
        match self {
            Self::Output(s) => Self::Output(redact_text(&s)),
            Self::Marker(s) => Self::Marker(redact_text(&s)),
            other => other,
        }
    }
}

pub(crate) fn line(file: &mut impl Write, record: &impl Serialize) -> Result<(), FlightError> {
    let mut bytes = serde_json::to_vec(record)?;
    bytes.push(b'\n');
    file.write_all(&bytes)?;
    Ok(())
}

pub(crate) struct Cast {
    file: File,
    last_ms: u64,
}

impl Cast {
    pub(crate) fn open(dir: &Path, term: Geometry, started_ms: u64) -> Result<Self, FlightError> {
        let mut file = new_file(&dir.join("terminal.cast"))?;
        line(
            &mut file,
            &json!({"version":3,"term":term,"timestamp":started_ms/1000}),
        )?;
        Ok(Self {
            file,
            last_ms: started_ms,
        })
    }
    pub(crate) fn write(&mut self, ms: u64, event: CastEvent) -> Result<(), FlightError> {
        let (kind, data) = match event {
            CastEvent::Output(s) => ("o", s),
            CastEvent::Resize(g) => ("r", format!("{}x{}", g.cols, g.rows)),
            CastEvent::Marker(s) => ("m", s),
            CastEvent::Exit(code) => ("x", code.to_string()),
        };
        let delta = ms.saturating_sub(self.last_ms) as f64 / 1000.0;
        self.last_ms = self.last_ms.max(ms);
        line(&mut self.file, &(delta, kind, data))
    }
    pub(crate) fn flush(&mut self) -> Result<(), FlightError> {
        Ok(self.file.flush()?)
    }
}
