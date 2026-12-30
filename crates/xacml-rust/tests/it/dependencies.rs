//! Tests that the library depends on no package with cryptography or random number
//! generation.

use std::collections::BTreeSet;
use std::process::Command;

/// All dependencies of the library, with all features and on every platform. None has
/// cryptography or random number generation, as `docs/security.md` states. Check a new
/// package for both before you add it here.
const KNOWN: [&str; 23] = [
    "aho-corasick",
    "autocfg",
    "base64",
    "itoa",
    "libc",
    "memchr",
    "num-bigint",
    "num-integer",
    "num-traits",
    "proc-macro2",
    "quote",
    "regex-automata",
    "regex-syntax",
    "roxmltree",
    "serde",
    "serde_core",
    "serde_derive",
    "serde_json",
    "syn",
    "tinyvec",
    "unicode-ident",
    "unicode-normalization",
    "zmij",
];

/// Returns the names of all dependencies of a workspace member, including those of build
/// scripts and macros, but not those that only tests use.
fn packages(of: &str, more: &[&str]) -> BTreeSet<String> {
    let output = Command::new(env!("CARGO"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .args(["tree", "--locked", "-p", of, "-e", "normal,build", "--prefix", "none", "-f", "{p}"])
        .args(more)
        .output()
        .expect("cargo runs");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let lines = String::from_utf8(output.stdout).expect("text");
    let names = lines.lines().filter_map(|line| line.split(' ').next());
    names.filter(|name| !name.is_empty() && *name != of).map(str::to_owned).collect()
}

fn unknown(packages: &BTreeSet<String>) -> Vec<&str> {
    packages.iter().map(String::as_str).filter(|name| !KNOWN.contains(name)).collect()
}

#[test]
fn the_library_has_no_cryptography() {
    let found = packages("xacml-rust", &["--all-features", "--target", "all"]);
    assert_eq!(unknown(&found), [""; 0], "check that a new package has no cryptography, then add it to the list");
    // A package that is no longer used must leave the list. Otherwise it could be added
    // again later without a check.
    assert_eq!(found.len(), KNOWN.len(), "the list has packages that are gone: {found:?}");
}

/// Tests that the search works: it must find the cryptography of `xacml-rust-server`,
/// which has TLS and verifies signatures.
#[test]
fn the_search_finds_cryptography_where_there_is_some() {
    let found = packages("xacml-rust-server", &[]);
    let unknown = unknown(&found);
    for name in ["aws-lc-rs", "aws-lc-sys", "getrandom", "hmac", "rustls", "sha2"] {
        assert!(unknown.contains(&name), "it misses {name}: {unknown:?}");
    }
}
