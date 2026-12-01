//! Read-only SQL inspection of Flight Bundle recordings.

mod query;
mod schema;

pub use query::{
    DEFAULT_MAX_BYTES, DEFAULT_ROW_LIMIT, MAX_BYTES, MAX_ROW_LIMIT, QueryOptions, QueryResult,
};

use flight_recorder::{BundleFiles, FlightError, Manifest};
use rusqlite::{Connection, OpenFlags};
use std::{env, io, path::PathBuf};
use tempfile::NamedTempFile;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FlightSqlError {
    #[error("query timed out")]
    Timeout,
    #[error("{0}")]
    InvalidQuery(&'static str),
    #[error("could not read the flight bundle")]
    Flight(#[from] FlightError),
    #[error("could not prepare a private index outside the flight stores")]
    Temp(#[from] io::Error),
    #[error("SQLite query or index failed")]
    Sqlite(#[from] rusqlite::Error),
    #[error("could not encode flight index data")]
    Json(#[from] serde_json::Error),
}

/// An ephemeral index. The reader closes before the private file is removed.
pub struct FlightIndex {
    connection: Connection,
    _file: NamedTempFile,
}

impl FlightIndex {
    /// Index selected bundles from their file readers. Supply every configured store to exclude it from
    /// temporary-file placement, including stores that do not exist yet.
    pub fn build<S: BundleFiles>(
        bundles: impl IntoIterator<Item = Result<(Manifest, S), FlightError>>,
        stores: &[PathBuf],
    ) -> Result<Self, FlightSqlError> {
        let file = private_file(stores)?;
        let flags = OpenFlags::SQLITE_OPEN_NOFOLLOW | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        {
            let mut writer = Connection::open_with_flags(
                file.path(),
                OpenFlags::SQLITE_OPEN_READ_WRITE | flags,
            )?;
            schema::populate(&mut writer, bundles)?;
            writer.close().map_err(|(_, error)| error)?;
        }
        let mut connection =
            Connection::open_with_flags(file.path(), OpenFlags::SQLITE_OPEN_READ_ONLY | flags)?;
        query::restrict(&mut connection)?;
        Ok(Self {
            connection,
            _file: file,
        })
    }

    pub fn query(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> Result<QueryResult, FlightSqlError> {
        query::run(&mut self.connection, sql, options)
    }
}

fn private_file(stores: &[PathBuf]) -> io::Result<NamedTempFile> {
    let mut canonical = Vec::with_capacity(stores.len());
    for store in stores {
        canonical.push(match store.canonicalize() {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => std::path::absolute(store)?,
            Err(error) => return Err(error),
        });
    }

    let candidates = [
        env::temp_dir(),
        #[cfg(unix)]
        PathBuf::from("/tmp"),
        #[cfg(unix)]
        PathBuf::from("/var/tmp"),
    ];
    let mut failure = io::Error::new(
        io::ErrorKind::PermissionDenied,
        "no temporary directory outside flight stores",
    );
    for candidate in candidates {
        let Ok(dir) = candidate.canonicalize() else {
            continue;
        };
        if canonical.iter().any(|root| dir.starts_with(root)) {
            continue;
        }
        let mut builder = tempfile::Builder::new();
        builder.prefix("flight-index-").suffix(".sqlite");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o600));
        }
        match builder.tempfile_in(dir) {
            Ok(file) => return Ok(file),
            Err(error) => failure = error,
        }
    }
    Err(failure)
}
