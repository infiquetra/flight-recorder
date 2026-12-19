use std::collections::BTreeSet;

// All-target normal and build dependencies at the pre-adapter baseline b5ab2e8.
// Compare names so a version bump alone does not change the layer boundary.
const CORE_PACKAGES: &[&str] = &[
    "adler2",
    "block-buffer",
    "cfg-if",
    "const-oid",
    "cpufeatures",
    "crc32fast",
    "crypto-common",
    "digest",
    "displaydoc",
    "flate2",
    "form_urlencoded",
    "getrandom",
    "hex",
    "hybrid-array",
    "icu_collections",
    "icu_locale_core",
    "icu_normalizer",
    "icu_normalizer_data",
    "icu_properties",
    "icu_properties_data",
    "icu_provider",
    "idna",
    "idna_adapter",
    "itoa",
    "libc",
    "litemap",
    "memchr",
    "miniz_oxide",
    "percent-encoding",
    "potential_utf",
    "proc-macro2",
    "quote",
    "r-efi",
    "serde",
    "serde_core",
    "serde_derive",
    "serde_json",
    "sha2",
    "simd-adler32",
    "smallvec",
    "stable_deref_trait",
    "syn",
    "synstructure",
    "thiserror",
    "thiserror-impl",
    "tinystr",
    "typenum",
    "unicode-ident",
    "url",
    "utf8_iter",
    "wasip2",
    "wit-bindgen",
    "writeable",
    "yoke",
    "yoke-derive",
    "zerofrom",
    "zerofrom-derive",
    "zerotrie",
    "zerovec",
    "zerovec-derive",
    "zmij",
];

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
    let tree = String::from_utf8(output.stdout).unwrap();
    let mut lines = tree.lines();
    assert_eq!(
        lines.next().unwrap().split_whitespace().next(),
        Some("flight-recorder")
    );
    let mut actual = BTreeSet::new();
    for line in lines {
        let name = line.split_whitespace().next().unwrap();
        actual.insert(name);
        assert!(
            !name.starts_with("talaria-")
                && !name.starts_with("hermes-")
                && !name.starts_with("opentelemetry")
                && !name.starts_with("sentry")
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
                        | "flight-exporters"
                        | "reqwest"
                        | "ureq"
                        | "ureq-proto"
                        | "hyper"
                        | "http"
                        | "http-body"
                        | "tonic"
                        | "tokio"
                        | "rustls"
                        | "rustls-pq-rustcrypto"
                        | "rustls-webpki"
                        | "rustls-pki-types"
                        | "webpki-roots"
                        | "native-tls"
                        | "openssl"
                        | "openssl-sys"
                        | "curl"
                        | "curl-sys"
                        | "aws-lc-rs"
                        | "aws-lc-sys"
                        | "ring"
                ),
            "{line}"
        );
    }
    let expected = CORE_PACKAGES.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(actual, expected, "core dependencies changed");
}
