use crate::{FlightError, RingPolicy, redact::redact_text};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// Open existing regular files relative to a selected bundle. Servers can supply a
/// directory handle that confines every open, including reads of nested attachments.
pub trait BundleFiles {
    fn open_file(&self, relative: &Path) -> io::Result<File>;
}

impl BundleFiles for Path {
    fn open_file(&self, relative: &Path) -> io::Result<File> {
        let mut path = self.to_owned();
        let mut parts = relative.components().peekable();
        while let Some(Component::Normal(name)) = parts.next() {
            path.push(name);
            let metadata = path.symlink_metadata()?;
            if parts.peek().is_none() && metadata.is_file() {
                return File::open(path);
            }
            if !metadata.is_dir() {
                break;
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid bundle file",
        ))
    }
}

impl BundleFiles for PathBuf {
    fn open_file(&self, relative: &Path) -> io::Result<File> {
        self.as_path().open_file(relative)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlightMode {
    #[default]
    Full,
    Metadata,
    Off,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PinReason {
    NonZeroExit,
    Panic,
    UnexpectedDisconnect,
    ParseError,
    DroppedEvents,
    SubprocessCrash,
    UserMark,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct Geometry {
    pub cols: u16,
    pub rows: u16,
}

impl Default for Geometry {
    fn default() -> Self {
        Self { cols: 80, rows: 24 }
    }
}

/// Command is a subcommand name supplied by the integration, never its arguments.
#[derive(Debug, Clone)]
pub struct FlightConfig {
    pub cast: bool,
    pub mode: FlightMode,
    pub parent_flight_id: Option<String>,
    pub seat: Option<String>,
    pub command: String,
    pub app_name: String,
    pub app_version: String,
    pub git_commit: Option<&'static str>,
    pub terminal: Geometry,
    pub ring: RingPolicy,
}

impl Default for FlightConfig {
    fn default() -> Self {
        Self {
            cast: true,
            mode: FlightMode::Full,
            parent_flight_id: None,
            seat: None,
            command: "app".into(),
            app_name: "flight-recorder".into(),
            app_version: env!("CARGO_PKG_VERSION").into(),
            git_commit: None,
            terminal: Geometry::default(),
            ring: RingPolicy::default(),
        }
    }
}

impl FlightConfig {
    pub fn for_app(app_name: impl Into<String>, app_version: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
            app_version: app_version.into(),
            ..Self::default()
        }
    }
}

fn default_legacy_app_name() -> String {
    "talaria".into()
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Manifest {
    pub schema_version: u32,
    pub flight_id: String,
    pub parent_flight_id: Option<String>,
    pub seat: Option<String>,
    pub command: String,
    pub mode: FlightMode,
    pub started_at_ms: u64,
    pub ended_at_ms: Option<u64>,
    #[serde(default = "default_legacy_app_name")]
    pub app_name: String,
    #[serde(alias = "talaria_version")]
    pub app_version: String,
    pub git_commit: Option<String>,
    pub terminal: Geometry,
    pub exit_code: Option<i32>,
    pub pinned: bool,
    pub pin_reasons: Vec<PinReason>,
    pub dropped_events: u64,
    pub event_count: u64,
    pub first_error_seq: Option<u64>,
    pub marks: Vec<u64>,
}

impl Manifest {
    pub(crate) fn new(id: String, config: &FlightConfig) -> Self {
        Self {
            schema_version: 1,
            flight_id: id,
            parent_flight_id: config.parent_flight_id.clone().filter(|s| valid_id(s)),
            seat: config
                .seat
                .as_deref()
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 128
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-._/".contains(&b))
                })
                .map(redact_text),
            command: redact_text(&config.command),
            mode: config.mode,
            started_at_ms: now_ms(),
            ended_at_ms: None,
            app_name: redact_text(&config.app_name),
            app_version: redact_text(&config.app_version),
            git_commit: config.git_commit.map(redact_text),
            terminal: config.terminal,
            exit_code: None,
            pinned: false,
            pin_reasons: Vec::new(),
            dropped_events: 0,
            event_count: 0,
            first_error_seq: None,
            marks: Vec::new(),
        }
    }

    pub fn read(dir: &(impl BundleFiles + ?Sized)) -> Result<Self, FlightError> {
        let mut data = Vec::new();
        dir.open_file(Path::new("manifest.json"))?
            .read_to_end(&mut data)?;
        let manifest: Self = serde_json::from_slice(&data)
            .map_err(|_| FlightError::Invalid("invalid flight manifest"))?;
        if manifest.schema_version != 1 || !valid_id(&manifest.flight_id) {
            return Err(FlightError::Invalid("invalid flight manifest"));
        }
        Ok(manifest)
    }

    pub(crate) fn save(&self, dir: &Path) -> Result<(), FlightError> {
        atomic_file(&dir.join("manifest.json"), |file| {
            Ok(io::Write::write_all(file, &serde_json::to_vec(self)?)?)
        })
    }

    pub(crate) fn pin(&mut self, reason: PinReason) {
        self.pinned = true;
        if !self.pin_reasons.contains(&reason) {
            self.pin_reasons.push(reason);
        }
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit())
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn random_id() -> io::Result<String> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| io::Error::other("flight identifier unavailable"))?;
    Ok(hex::encode(id))
}

pub(crate) fn private_dir(path: &Path, recursive: bool) -> io::Result<()> {
    let mut dir = DirBuilder::new();
    dir.recursive(recursive);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
    dir.create(path)
}

pub(crate) fn new_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).read(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

pub(crate) fn atomic_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> Result<(), FlightError>,
) -> Result<(), FlightError> {
    let tmp = path.with_file_name(format!(".tmp-{}", random_id()?));
    let mut file = new_file(&tmp)?;
    let result = write(&mut file).and_then(|()| {
        io::Write::flush(&mut file)?;
        drop(file);
        Ok(fs::rename(&tmp, path)?)
    });
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
