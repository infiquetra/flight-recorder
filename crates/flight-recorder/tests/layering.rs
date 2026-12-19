#[test]
fn core_crate_has_zero_native_or_app_dependencies() {
    let output = std::process::Command::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "-p",
            "flight-recorder",
            "--all-features",
            "--target",
            "all",
            "-e",
            "normal,build",
            "--prefix",
            "none",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for line in String::from_utf8(output.stdout).unwrap().lines().skip(1) {
        let name = line.split_whitespace().next().unwrap();
        assert!(
            !name.starts_with("talaria-")
                && !name.starts_with("hermes-")
                && !matches!(
                    name,
                    "flight-sql"
                        | "flight-mcp"
                        | "rusqlite"
                        | "libsqlite3-sys"
                        | "duckdb"
                        | "cc"
                        | "ratatui"
                        | "crossterm"
                        | "flight-snapshots"
                        | "accesskit"
                        | "gpui"
                        | "egui"
                        | "winit"
                        | "web-sys"
                        | "flight-ffi"
                        | "bindgen"
                        | "cbindgen"
                        | "clang-sys"
                ),
            "{line}"
        );
    }
}
