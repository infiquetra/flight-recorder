use flight_recorder::{FlightError, Manifest, query::Recording};
use std::{
    collections::HashSet,
    fs, io,
    path::{Component, Path, PathBuf},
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

pub(crate) struct BundlePath {
    root: PathBuf,
    pub(crate) path: PathBuf,
}

impl BundlePath {
    pub(crate) fn file(&self, relative: impl AsRef<Path>) -> Result<bool, AccessError> {
        let relative = relative.as_ref();
        if !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(AccessError::UnsafePath);
        }
        Ok(confined(&self.root, &self.path.join(relative), false)?.is_some())
    }

    pub(crate) fn check_recording(&self) -> Result<(), AccessError> {
        if !self.file("events.jsonl")? {
            return Err(AccessError::InvalidBundle);
        }
        self.file("terminal.cast")?;
        Ok(())
    }

    pub(crate) fn subdirectory(&self, name: &str) -> Result<bool, AccessError> {
        Ok(confined(&self.root, &self.path.join(name), true)?.is_some())
    }
}

pub(crate) struct Bundle {
    pub(crate) source: BundlePath,
    pub(crate) manifest: Manifest,
}

impl Bundle {
    pub(crate) fn recording(self) -> Result<(BundlePath, Recording), FlightError> {
        self.source
            .check_recording()
            .map_err(|_| FlightError::Invalid("invalid or unreadable flight bundle"))?;
        let recording = Recording::open(self.source.path.clone(), self.manifest)?;
        Ok((self.source, recording))
    }
}

pub(crate) struct Roots(Vec<PathBuf>);

impl Roots {
    pub(crate) fn new(paths: impl IntoIterator<Item = PathBuf>) -> Result<Self, AccessError> {
        let mut roots = Vec::new();
        for root in paths {
            let absolute = std::path::absolute(root)?;
            if absolute
                .components()
                .any(|part| part == Component::ParentDir)
            {
                return Err(AccessError::UnsafePath);
            }
            let root = checked(&absolute, true)?.unwrap_or(absolute);
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
        Ok(Self(roots))
    }

    pub(crate) fn paths(&self) -> &[PathBuf] {
        &self.0
    }

    pub(crate) fn newest(&self) -> Result<Vec<Bundle>, AccessError> {
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        for root in &self.0 {
            let Some(root) = checked(root, true)? else {
                continue;
            };
            for entry in fs::read_dir(&root)? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(id) = name.to_str().filter(|s| valid_hex(s, 32)) else {
                    continue;
                };
                if !seen.contains(id)
                    && entry.file_type()?.is_dir()
                    && let Ok(Some(bundle)) = locate(&root, id)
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
        for root in &self.0 {
            let Some(root) = checked(root, true)? else {
                continue;
            };
            match locate(&root, id) {
                Ok(Some(bundle)) => return Ok(bundle),
                Ok(None) => {}
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }
}

fn locate(root: &Path, id: &str) -> Result<Option<Bundle>, AccessError> {
    let Some(path) = confined(root, &root.join(id), true)? else {
        return Ok(None);
    };
    if confined(root, &path.join("manifest.json"), false)?.is_none() {
        return Ok(None);
    }
    let manifest = Manifest::read(&path).map_err(|_| AccessError::InvalidBundle)?;
    if manifest.flight_id != id {
        return Err(AccessError::InvalidBundle);
    }
    Ok(Some(Bundle {
        source: BundlePath {
            root: root.to_owned(),
            path,
        },
        manifest,
    }))
}

pub(crate) fn valid_hex(input: &str, length: usize) -> bool {
    input.len() == length && input.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn confined(root: &Path, path: &Path, directory: bool) -> Result<Option<PathBuf>, AccessError> {
    let actual = checked(path, directory)?;
    if actual.as_ref().is_some_and(|p| !p.starts_with(root)) {
        return Err(AccessError::UnsafePath);
    }
    Ok(actual)
}

fn checked(path: &Path, directory: bool) -> Result<Option<PathBuf>, AccessError> {
    let ancestors: Vec<_> = path
        .ancestors()
        .filter(|ancestor| ancestor.has_root())
        .collect();
    for ancestor in ancestors.into_iter().rev() {
        let file_type = match ancestor.symlink_metadata() {
            Ok(metadata) => metadata.file_type(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let expected = if directory || ancestor != path {
            file_type.is_dir()
        } else {
            file_type.is_file()
        };
        if !expected || file_type.is_symlink() {
            return Err(AccessError::UnsafePath);
        }
    }
    Ok(Some(path.canonicalize()?))
}
