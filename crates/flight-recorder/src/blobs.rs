use crate::{
    BundleFiles, FlightError, RedactedBlob,
    bundle::{new_file, random_id},
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    path::Path,
};

pub(crate) fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn read(dir: &Path, id: &str) -> Result<Vec<u8>, FlightError> {
    Ok(read_range(dir, Path::new(""), id, 0, usize::MAX)?.bytes)
}

pub struct BlobRange {
    pub bytes: Vec<u8>,
    pub total_bytes: u64,
}

pub(crate) fn read_range(
    source: &(impl BundleFiles + ?Sized),
    directory: &Path,
    id: &str,
    offset: u64,
    limit: usize,
) -> Result<BlobRange, FlightError> {
    if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(FlightError::Invalid("invalid blob digest"));
    }
    let mut file = source.open_file(&directory.join(id))?;
    let mut hash = Sha256::new();
    let mut total_bytes = 0u64;
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let n = match file.read(&mut buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        let start = offset.saturating_sub(total_bytes).min(n as u64) as usize;
        let take = (n - start).min(limit - bytes.len());
        bytes.extend_from_slice(&buffer[start..start + take]);
        total_bytes += n as u64;
    }
    if hex::encode(hash.finalize()) != id {
        return Err(FlightError::Invalid("blob checksum mismatch"));
    }
    if offset > total_bytes {
        return Err(FlightError::Invalid("offset exceeds blob length"));
    }
    Ok(BlobRange { bytes, total_bytes })
}

pub fn store(dir: &Path, blob: &RedactedBlob) -> Result<String, FlightError> {
    let bytes = blob.as_bytes();
    let id = digest(bytes);
    match read(dir, &id) {
        Ok(_) => return Ok(id),
        Err(FlightError::Io(e)) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let tmp = dir.join(format!(".tmp-{}", random_id()?));
    let mut file = new_file(&tmp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.flush()?;
        drop(file);
        match fs::hard_link(&tmp, dir.join(&id)) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                read(dir, &id)?;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(id)
    })();
    fs::remove_file(tmp)?;
    result
}
