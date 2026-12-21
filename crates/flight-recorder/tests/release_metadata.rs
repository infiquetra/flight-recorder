//! Keeps the release version, internal dependency requirements and the README
//! crate table synchronized across the workspace.

use std::{fs, path::PathBuf};

const RELEASE_VERSION: &str = "0.2.0";

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn read(relative: &str) -> String {
    let path = workspace_root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

/// Returns the lines of one top-level TOML table, without the header.
fn table<'a>(manifest: &'a str, header: &str) -> Vec<&'a str> {
    manifest
        .lines()
        .skip_while(|line| line.trim() != header)
        .skip(1)
        .take_while(|line| !line.trim_start().starts_with('['))
        .collect()
}

/// Returns the quoted string assigned to `key` in a table, if any.
fn string_value(lines: &[&str], key: &str) -> Option<String> {
    lines.iter().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        if name.trim() != key {
            return None;
        }
        Some(value.trim().trim_matches('"').to_owned())
    })
}

fn workspace_members() -> Vec<String> {
    let manifest = read("Cargo.toml");
    let start = manifest.find("members = [").expect("workspace members");
    let list = &manifest[start..];
    let list = &list[..list.find(']').expect("end of members")];
    let members: Vec<String> = list
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    assert!(!members.is_empty(), "workspace lists no members");
    members
}

fn package_name(member: &str) -> String {
    let manifest = read(&format!("{member}/Cargo.toml"));
    string_value(&table(&manifest, "[package]"), "name")
        .unwrap_or_else(|| panic!("{member} has no package name"))
}

#[test]
fn workspace_version_is_the_release_version() {
    let manifest = read("Cargo.toml");
    let version = string_value(&table(&manifest, "[workspace.package]"), "version");
    assert_eq!(version.as_deref(), Some(RELEASE_VERSION));
}

#[test]
fn every_member_inherits_the_workspace_version() {
    for member in workspace_members() {
        let manifest = read(&format!("{member}/Cargo.toml"));
        let package = table(&manifest, "[package]");
        assert!(
            package
                .iter()
                .any(|line| line.trim() == "version.workspace = true"),
            "{member} must inherit the workspace version"
        );
    }
}

#[test]
fn internal_path_dependencies_require_the_release_version() {
    let names: Vec<String> = workspace_members()
        .iter()
        .map(|member| package_name(member))
        .collect();
    let mut checked = 0;
    for member in workspace_members() {
        let manifest = read(&format!("{member}/Cargo.toml"));
        for line in manifest.lines() {
            let Some((name, spec)) = line.split_once('=') else {
                continue;
            };
            let name = name.trim();
            if !names.iter().any(|known| known == name) || !spec.contains("path") {
                continue;
            }
            let expected = format!("version = \"{RELEASE_VERSION}\"");
            assert!(
                spec.contains(&expected),
                "{member} depends on {name} without {expected}: {}",
                line.trim()
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "no internal path dependencies were found");
}

#[test]
fn readme_lists_every_workspace_crate() {
    let readme = read("README.md");
    for member in workspace_members() {
        let name = package_name(&member);
        let row = format!("| `{name}` |");
        assert!(
            readme.lines().any(|line| line.starts_with(&row)),
            "README.md crate table is missing {name}"
        );
    }
}

#[test]
fn changelog_documents_the_release_version() {
    let changelog = read("CHANGELOG.md");
    let heading = format!("## [{RELEASE_VERSION}]");
    assert!(
        changelog.lines().any(|line| line.starts_with(&heading)),
        "CHANGELOG.md has no {RELEASE_VERSION} entry"
    );
}
