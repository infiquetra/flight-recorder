use crate::{
    FlightError, Manifest,
    bundle::{now_ms, valid_id},
};
use std::{
    fs::{self, File, TryLockError},
    io,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug)]
pub struct RingPolicy {
    pub max_bytes: u64,
    pub max_age_days: u64,
    pub max_pinned_bytes: u64,
}

impl Default for RingPolicy {
    fn default() -> Self {
        Self {
            max_bytes: 512 << 20,
            max_age_days: 14,
            max_pinned_bytes: 1 << 30,
        }
    }
}

#[derive(Default, Debug)]
pub struct RingReport {
    pub evicted: usize,
    pub pinned_bytes: u64,
    pub warning: Option<String>,
}

// Only follow the known flat bundle layout. In particular, never descend through links.
fn stored_bytes(dir: &Path, walk_children: bool) -> io::Result<u64> {
    let mut bytes = 0u64;
    for entry in dir.read_dir()? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_file() {
            bytes = bytes.saturating_add(entry.metadata()?.len());
        }
        if walk_children && ty.is_dir() {
            bytes = bytes.saturating_add(stored_bytes(&entry.path(), false)?);
        }
    }
    Ok(bytes)
}

fn lock_inactive(dir: &Path) -> Result<Option<(File, Manifest)>, FlightError> {
    // The initial manifest is published after the writer owns the lock. Do not
    // race a new writer between creation of its lockfile and its first try_lock.
    if !dir.join("manifest.json").is_file() {
        return Ok(None);
    }
    let lock = match File::options()
        .read(true)
        .write(true)
        .open(dir.join(".active.lock"))
    {
        Ok(lock) => lock,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(None),
        Err(TryLockError::Error(e)) => return Err(e.into()),
    }
    // Without a valid manifest we cannot tell whether this flight is pinned.
    let Ok(manifest) = Manifest::read(dir) else {
        return Ok(None);
    };
    if dir.file_name().and_then(|s| s.to_str()) != Some(&manifest.flight_id) {
        return Ok(None);
    }
    Ok(Some((lock, manifest)))
}

pub fn cleanup(root: &Path, policy: RingPolicy) -> Result<RingReport, FlightError> {
    // Serialize the survey and deletion so two peers cannot both evict against an
    // obsolete total. Writers never take this lock on their capture path.
    let mut options = File::options();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let ring_lock = options.open(root.join(".ring.lock"))?;
    ring_lock.lock()?;
    let mut report = RingReport::default();
    let mut total = 0u64;
    let mut candidates: Vec<(u64, PathBuf, u64)> = Vec::new();
    for entry in root.read_dir()? {
        let entry = entry?;
        if !valid_id(&entry.file_name().to_string_lossy()) || !entry.file_type()?.is_dir() {
            continue;
        }
        let dir = entry.path();
        if let Some((_lock, manifest)) = lock_inactive(&dir)? {
            let bytes = stored_bytes(&dir, true)?;
            if manifest.pinned {
                report.pinned_bytes = report.pinned_bytes.saturating_add(bytes);
            } else {
                total = total.saturating_add(bytes);
                candidates.push((manifest.started_at_ms, dir, bytes));
            }
        }
    }
    candidates.sort_unstable();
    let now = now_ms();
    let age = policy.max_age_days.saturating_mul(86_400_000);
    for (started_at, dir, bytes) in candidates {
        if total <= policy.max_bytes && now.saturating_sub(started_at) <= age {
            break;
        }
        // A peer may have removed or pinned the flight since the size survey.
        if let Some((_lock, manifest)) = lock_inactive(&dir)?
            && !manifest.pinned
        {
            fs::remove_dir_all(dir)?;
            total = total.saturating_sub(bytes);
            report.evicted += 1;
        } else if !dir.exists() {
            total = total.saturating_sub(bytes);
        }
    }
    if report.pinned_bytes > policy.max_pinned_bytes {
        report.warning = Some(format!(
            "Pinned flights occupy {} bytes (budget {}).",
            report.pinned_bytes, policy.max_pinned_bytes
        ));
    }
    Ok(report)
}
