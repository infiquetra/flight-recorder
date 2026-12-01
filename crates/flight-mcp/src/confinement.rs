use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use flight_recorder::{BundleFiles, FlightError, Manifest, query::Recording};
use std::{
    collections::HashSet,
    fs::File,
    io,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum AccessError {
    #[error("flight ID must be 32 hexadecimal characters")]
    InvalidId,
    #[error("no matching flight bundle")]
    Missing,
    #[error("flight path must be inside a configured store and contain no symbolic links")]
    UnsafePath,
    #[error("could not read flight store")]
    Io(#[from] io::Error),
    #[error("invalid or unreadable flight bundle")]
    InvalidBundle,
}

fn invalid_path() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid flight path")
}

/// Start at the filesystem root. Each open pins a directory before resolving its child.
fn open_root(absolute: &Path) -> io::Result<Dir> {
    let base = absolute
        .ancestors()
        .last()
        .filter(|path| path.has_root())
        .ok_or_else(invalid_path)?;
    let mut dir = Dir::open_ambient_dir(base, ambient_authority())?;
    for part in absolute
        .strip_prefix(base)
        .map_err(|_| invalid_path())?
        .components()
    {
        let Component::Normal(name) = part else {
            return Err(invalid_path());
        };
        dir = dir.open_dir_nofollow(name)?;
    }
    Ok(dir)
}

struct Store {
    configured: PathBuf,
    canonical: Option<PathBuf>,
}

impl Store {
    fn open(&self) -> Result<Option<Dir>, AccessError> {
        match open_root(&self.configured) {
            Ok(dir) => Ok(Some(dir)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn locate(&self, root: &Arc<Dir>, id: &str) -> Result<Option<Bundle>, AccessError> {
        let path = self.configured.join(id);
        let source = BundlePath {
            store: Arc::clone(root),
            id: id.to_owned(),
            path,
        };
        let manifest = match Manifest::read(&source) {
            Ok(manifest) if manifest.flight_id == id => manifest,
            Err(FlightError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            _ => return Err(AccessError::InvalidBundle),
        };
        let canonical_root = match &self.canonical {
            Some(path) => path.clone(),
            None => self.configured.canonicalize()?,
        };
        if !source.path.canonicalize()?.starts_with(canonical_root) {
            return Err(AccessError::UnsafePath);
        }
        Ok(Some(Bundle { source, manifest }))
    }
}

pub(crate) struct BundlePath {
    store: Arc<Dir>,
    id: String,
    path: PathBuf,
}

impl BundleFiles for BundlePath {
    fn open_file(&self, relative: &Path) -> io::Result<File> {
        let mut dir = self.store.open_dir_nofollow(&self.id)?;
        let mut parts = relative.components().peekable();
        while let Some(Component::Normal(name)) = parts.next() {
            if parts.peek().is_none() {
                let mut options = OpenOptions::new();
                options.read(true).follow(FollowSymlinks::No).nonblock(true);
                let file = dir.open_with(name, &options)?.into_std();
                if file.metadata()?.is_file() {
                    return Ok(file);
                }
                break;
            }
            dir = dir.open_dir_nofollow(name)?;
        }
        Err(invalid_path())
    }
}

pub(crate) struct Bundle {
    pub(crate) source: BundlePath,
    pub(crate) manifest: Manifest,
}

impl Bundle {
    pub(crate) fn recording(self) -> Result<(BundlePath, Recording), FlightError> {
        let recording =
            Recording::from_files(self.source.path.clone(), self.manifest, &self.source)?;
        Ok((self.source, recording))
    }
}

pub(crate) struct Roots(Vec<Store>);

impl Roots {
    pub(crate) fn new(paths: impl IntoIterator<Item = PathBuf>) -> Result<Self, AccessError> {
        let mut roots = Vec::new();
        let mut seen = HashSet::new();
        for path in paths {
            let configured = std::path::absolute(path)?;
            if configured
                .components()
                .any(|part| part == Component::ParentDir)
            {
                return Err(AccessError::UnsafePath);
            }
            if seen.insert(configured.clone()) {
                let mut store = Store {
                    configured,
                    canonical: None,
                };
                if store.open()?.is_some() {
                    store.canonical = Some(store.configured.canonicalize()?);
                }
                roots.push(store);
            }
        }
        Ok(Self(roots))
    }

    pub(crate) fn paths(&self) -> Vec<PathBuf> {
        self.0
            .iter()
            .map(|store| store.configured.clone())
            .collect()
    }

    pub(crate) fn newest(&self) -> Result<Vec<Bundle>, AccessError> {
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        for store in &self.0 {
            let Some(dir) = store.open()? else {
                continue;
            };
            let dir = Arc::new(dir);
            for entry in dir.entries()? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(id) = name.to_str().filter(|s| valid_hex(s, 32)) else {
                    continue;
                };
                if !seen.contains(id)
                    && entry.file_type()?.is_dir()
                    && let Ok(Some(bundle)) = store.locate(&dir, id)
                {
                    seen.insert(id.to_owned());
                    found.push(bundle);
                }
            }
        }
        found.sort_unstable_by(|a, b| {
            b.manifest
                .started_at_ms
                .cmp(&a.manifest.started_at_ms)
                .then_with(|| b.manifest.flight_id.cmp(&a.manifest.flight_id))
        });
        Ok(found)
    }

    pub(crate) fn find(&self, id: Option<&str>) -> Result<Bundle, AccessError> {
        let Some(id) = id else {
            return self
                .newest()?
                .into_iter()
                .next()
                .ok_or(AccessError::Missing);
        };
        if !valid_hex(id, 32) {
            return Err(AccessError::InvalidId);
        }
        let mut failure = AccessError::Missing;
        for store in &self.0 {
            let Some(dir) = store.open()? else {
                continue;
            };
            match store.locate(&Arc::new(dir), id) {
                Ok(Some(bundle)) => return Ok(bundle),
                Ok(None) => {}
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }
}

pub(crate) fn valid_hex(input: &str, length: usize) -> bool {
    input.len() == length && input.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use flight_recorder::{FlightConfig, FlightWriter};
    use std::{fs, io::Read, os::unix::fs::symlink};

    #[test]
    fn selected_bundle_reads_from_the_open_store_after_directory_rotation() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().canonicalize().unwrap();
        let store = parent.join("store");
        let writer = FlightWriter::open(&store, FlightConfig::default());
        let id = writer.id().unwrap().to_owned();
        writer.finish(0).unwrap();
        let roots = Roots::new([store.clone()]).unwrap();
        let selected = roots.find(Some(&id)).unwrap();
        let name = Path::new("events.jsonl");
        fs::write(store.join(&id).join(name), "first store").unwrap();
        fs::rename(&store, parent.join("rotated")).unwrap();
        let replacement = parent.join("replacement");
        fs::create_dir_all(replacement.join(&id)).unwrap();
        fs::write(replacement.join(&id).join(name), "second store").unwrap();
        symlink(replacement, &store).unwrap();

        let mut content = String::new();
        selected
            .source
            .open_file(name)
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert_eq!(content, "first store");
        assert!(roots.find(Some(&id)).is_err());
    }
}
