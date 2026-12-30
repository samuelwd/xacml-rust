//! The library has no cryptography, and no package that makes random numbers.

use std::collections::BTreeSet;
use std::process::Command;

/// Every package that the library is built from, with all its features and on
/// every platform. None does cryptography or makes random numbers. Before you
/// add one, check that this is true of it too: `docs/security.md` says so.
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

/// The packages that a member of the workspace is built from, those of its
/// build scripts and macros too, and not those of its tests alone.
fn packages(of: &str, more: &[&str]) -> BTreeSet<String> {
    let output = Command::new(env!("CARGO"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .args(["tree", "--locked", "--offline", "-p", of, "-e", "normal,build", "--prefix", "none", "-f", "{p}"])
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
    // A list with more on it than there is would let one of them in unseen.
    assert_eq!(found.len(), KNOWN.len(), "the list has packages that are gone: {found:?}");
}

/// The same search over the server, which has TLS and checks signatures.
#[test]
fn the_search_finds_cryptography_where_there_is_some() {
    let found = packages("xacml-rust-server", &[]);
    let unknown = unknown(&found);
    for name in ["aws-lc-rs", "aws-lc-sys", "getrandom", "hmac", "rustls", "sha2"] {
        assert!(unknown.contains(&name), "it misses {name}: {unknown:?}");
    }
}
