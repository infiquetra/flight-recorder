//! A read-only Model Context Protocol server for local Flight Bundles.

mod confinement;
mod protocol;
mod tools;

use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
};

/// Serve one line-delimited JSON-RPC connection using only the configured stores.
pub fn serve(
    paths: impl IntoIterator<Item = PathBuf>,
    input: impl BufRead,
    output: impl Write,
) -> io::Result<()> {
    let roots = confinement::Roots::new(paths).map_err(io::Error::other)?;
    protocol::serve(&roots, input, output)
}
