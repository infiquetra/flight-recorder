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
    read_from(dir, Path::new(""), id)
}

pub(crate) fn read_from(
    source: &(impl BundleFiles + ?Sized),
    directory: &Path,
    id: &str,
) -> Result<Vec<u8>, FlightError> {
    if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(FlightError::Invalid("invalid blob digest"));
    }
    let mut bytes = Vec::new();
    source
        .open_file(&directory.join(id))?
        .read_to_end(&mut bytes)?;
    if digest(&bytes) != id {
        return Err(FlightError::Invalid("blob checksum mismatch"));
    }
    Ok(bytes)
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
