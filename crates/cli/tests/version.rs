//! `rootnod --version` (R-01): the release smoke test and the package check read it, and an operator compares it with
//! the release they installed.
#![allow(clippy::unwrap_used)]

use std::process::Command;

#[test]
fn version_prints_the_package_version_and_nothing_else() {
    let out = Command::new(env!("CARGO_BIN_EXE_rootnod")).arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("rootnod {}\n", env!("CARGO_PKG_VERSION")));
    assert!(out.stderr.is_empty());
}

#[test]
fn version_with_more_arguments_is_a_usage_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_rootnod")).args(["--version", "x"]).output().unwrap();
    assert!(!out.status.success());
}
