//! Reads the input as the arguments of the `xacml-rust` program, separated by zero
//! bytes.
//!
//! The target fails if reading the arguments panics, or if the help or version is
//! printed although the arguments don't only ask for it. It also fails if an
//! argument is ignored, used twice, or used as the value of another option.
//! `fuzz/README.md` describes how to run it.

#![no_main]

#[path = "../../crates/xacml-rust/src/bin/xacml-rust/arguments.rs"]
mod arguments;

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

use arguments::{Command, Format, Misuse, Options};

/// The arguments that a single byte stands for. The fuzzer finds these bytes sooner
/// than the words.
const WORDS: [&str; 22] = [
    "check",
    "decide",
    "--policy",
    "--policies",
    "--combine",
    "--reference",
    "--request",
    "--quiet",
    "--json",
    "--help",
    "-h",
    "--version",
    "-V",
    "-",
    "--",
    "deny-overrides",
    "permit-overrides",
    "a.xml",
    "",
    "-a.xml",
    "--policy=a.xml",
    "first-applicable",
];

fn argument(bytes: &[u8]) -> OsString {
    let word = match bytes {
        [one] => usize::from(*one).checked_sub(1).and_then(|at| WORDS.get(at)),
        _ => None,
    };
    word.map_or_else(|| OsString::from_vec(bytes.to_vec()), OsString::from)
}

/// Returns the values of an option, in order, according to a simple reading of the
/// arguments. The name of the values before the first option is empty.
fn values<'a>(arguments: &'a [OsString], of: &str) -> Vec<&'a [u8]> {
    let mut name: &[u8] = b"";
    let mut found = Vec::new();
    for argument in arguments {
        let argument = argument.as_bytes();
        if argument.len() > 1 && argument[0] == b'-' {
            name = argument;
        } else if name == of.as_bytes() {
            found.push(argument);
        }
    }
    found
}

fn check(options: &Options, arguments: &[OsString], is_check: bool) {
    let has = |name: &str| arguments.iter().any(|one| one == name);
    let files = |files: &[std::path::PathBuf]| {
        files.iter().map(|file| file.as_os_str().as_bytes().to_vec()).collect::<Vec<_>>()
    };
    let one = |file: &Option<std::path::PathBuf>| files(&file.iter().cloned().collect::<Vec<_>>());
    assert_eq!(files(&options.policies), [values(arguments, ""), values(arguments, "--policy")].concat());
    assert_eq!(files(&options.references), values(arguments, "--reference"));
    assert_eq!(one(&options.folder), values(arguments, "--policies"));
    assert_eq!(one(&options.request), values(arguments, "--request"));
    assert_eq!(usize::from(options.combine.is_some()), values(arguments, "--combine").len());
    assert_eq!(options.quiet, has("--quiet"));
    assert_eq!(matches!(options.format, Format::Json), has("--json"));
    // Each option is one that the command has, and an option that takes a value has
    // at least one.
    for name in arguments.iter().filter(|one| one.len() > 1 && one.as_bytes()[0] == b'-') {
        let name = name.to_str().expect("an option that is known is text");
        let is_known = match name {
            "--quiet" | "--json" => !is_check && values(arguments, name).is_empty(),
            "--policies" | "--reference" => !values(arguments, name).is_empty(),
            "--policy" | "--request" | "--combine" => !is_check && !values(arguments, name).is_empty(),
            _ => false,
        };
        assert!(is_known, "{name}");
    }
    assert!(is_check || values(arguments, "").is_empty());
}

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let arguments: Vec<_> = input.split(|byte| *byte == 0).map(argument).collect();
    let (command, rest) = arguments.split_first().expect("a split has a part");
    let asked = match &arguments[..] {
        [one] => Some(one),
        [_, one] if command == "check" || command == "decide" => Some(one),
        _ => None,
    };
    match Command::read(&arguments) {
        Ok(Command::Help) => assert!(asked.is_some_and(|one| one == "-h" || one == "--help"), "{arguments:?}"),
        Ok(Command::Version) => assert!(asked.is_some_and(|one| one == "-V" || one == "--version"), "{arguments:?}"),
        Ok(Command::Check(options)) => {
            assert_eq!(command, "check");
            check(&options, rest, true);
        }
        Ok(Command::Decide(options)) => {
            assert_eq!(command, "decide");
            check(&options, rest, false);
        }
        Err(Misuse(message)) => assert!(!message.is_empty()),
    }
});
