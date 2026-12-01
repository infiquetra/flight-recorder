//! Private local flight bundles.

pub mod blobs;
pub mod bundle;
pub mod cast;
pub mod event;
pub mod fixture;
pub mod perfetto;
pub mod query;
pub mod redact;
pub mod ring;
pub mod scrub;
pub mod snapshot;
pub mod writer;

pub use bundle::{BundleFiles, FlightConfig, FlightMode, Geometry, Manifest, PinReason};
pub use cast::CastEvent;
pub use event::{Event, EventRecord, FlightRedactor, RedactedBlob, RedactedEvent, Severity};
pub use ring::{RingPolicy, RingReport};
pub use scrub::ScrubAllowlist;
pub use snapshot::{CellStyle, ScreenSnapshot};
pub use writer::FlightWriter;

#[derive(thiserror::Error, Debug)]
pub enum FlightError {
    #[error("flight storage: {0}")]
    Io(#[from] std::io::Error),
    #[error("flight format: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(&'static str),
}
