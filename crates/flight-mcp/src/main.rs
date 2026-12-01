use std::{
    env,
    io::{self, BufWriter},
    path::PathBuf,
    process::ExitCode,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("flight-mcp: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let mut roots = Vec::new();
    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("--flight-dir") => {
                let path = args
                    .next()
                    .filter(|path| !path.is_empty())
                    .ok_or("--flight-dir requires a path")?;
                roots.push(PathBuf::from(path));
            }
            Some("--help" | "-h") => {
                println!("Usage: flight-mcp [--flight-dir PATH]...");
                println!("When no paths are supplied, read FLIGHT_RECORDER_DIR as a path list.");
                return Ok(());
            }
            _ => return Err("unknown argument; use --help for usage".into()),
        }
    }
    if roots.is_empty()
        && let Some(paths) = env::var_os("FLIGHT_RECORDER_DIR")
    {
        roots.extend(env::split_paths(&paths).filter(|path| !path.as_os_str().is_empty()));
    }
    flight_mcp::serve(
        roots,
        io::stdin().lock(),
        BufWriter::new(io::stdout().lock()),
    )?;
    Ok(())
}
