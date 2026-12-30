//! Parses the arguments of the program, without opening files or printing
//! anything.

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

use xacml_rust::Combining;

/// The command to run.
#[derive(Debug)]
pub enum Command {
    Help,
    Version,
    Check(Options),
    Decide(Options),
}

/// A message that says what is wrong with the arguments.
#[derive(Debug)]
pub struct Misuse(pub String);

fn misuse<T>(message: impl fmt::Display) -> Result<T, Misuse> {
    Err(Misuse(message.to_string()))
}

impl Command {
    /// Reads the command and its options.
    ///
    /// Help and version exit with the same code as a Permit. Each is accepted
    /// alone or immediately after `check` or `decide`, with no other arguments.
    /// Otherwise, `decide --request "$file"` could succeed for a file named `-h`.
    pub fn read(arguments: &[OsString]) -> Result<Self, Misuse> {
        let is_command = |one: &OsString| one == "check" || one == "decide";
        match arguments {
            [one] if is_help(one) => return Ok(Command::Help),
            [one] if is_version(one) => return Ok(Command::Version),
            [command, one] if is_command(command) && is_help(one) => return Ok(Command::Help),
            [command, one] if is_command(command) && is_version(one) => return Ok(Command::Version),
            _ => {}
        }
        let Some((command, rest)) = arguments.split_first() else {
            return misuse("a command is expected: check or decide");
        };
        match command.to_str() {
            Some("check") => Ok(Command::Check(Options::read(rest, &["--policies", "--reference"], true)?)),
            Some("decide") => {
                let known = ["--policy", "--policies", "--combine", "--reference", "--request", "--quiet", "--json"];
                let known = if cfg!(feature = "json") { &known[..] } else { &known[..6] };
                Ok(Command::Decide(Options::read(rest, known, false)?))
            }
            _ if is_help(command) || is_version(command) => misuse(only_alone(command)),
            _ => misuse(format_args!("{} is not a command: use check or decide", command.display())),
        }
    }
}

fn is_help(argument: &OsString) -> bool {
    argument == "--help" || argument == "-h"
}

fn is_version(argument: &OsString) -> bool {
    argument == "--version" || argument == "-V"
}

fn only_alone(argument: &OsString) -> String {
    format!("{} can only be used without other arguments", argument.display())
}

/// The options of a command.
#[derive(Debug, Default)]
pub struct Options {
    pub policies: Vec<PathBuf>,
    pub folder: Option<PathBuf>,
    pub references: Vec<PathBuf>,
    pub combine: Option<Combining>,
    pub request: Option<PathBuf>,
    pub quiet: bool,
    pub format: Format,
}

/// The format of the request and the response.
#[derive(Debug, Clone, Copy, Default)]
pub enum Format {
    #[default]
    Xml,
    /// The JSON Profile of XACML 3.0.
    #[cfg(feature = "json")]
    Json,
}

impl Options {
    /// Reads the options that a command knows. An option for files takes every
    /// argument up to the next option. With `takes_policies`, the arguments
    /// before the first option are policies.
    fn read(arguments: &[OsString], known: &[&str], takes_policies: bool) -> Result<Self, Misuse> {
        let mut options = Options::default();
        let mut at = 0;
        // Returns the arguments up to the next option.
        let values = |at: &mut usize| {
            let start = *at;
            while arguments.get(*at).is_some_and(|one| !is_option(one)) {
                *at += 1;
            }
            &arguments[start..*at]
        };
        let first = values(&mut at);
        if takes_policies {
            options.policies.extend(first.iter().map(PathBuf::from));
        } else if let Some(one) = first.first() {
            return misuse(format_args!("unexpected argument {}", one.display()));
        }
        while let Some(option) = arguments.get(at) {
            let Some(name) = option.to_str().filter(|name| known.contains(name)) else {
                return misuse(if is_help(option) || is_version(option) {
                    only_alone(option)
                } else {
                    format!("unknown option {}", option.display())
                });
            };
            at += 1;
            let values = values(&mut at);
            match (name, values) {
                ("--quiet", []) => options.quiet = true,
                #[cfg(feature = "json")]
                ("--json", []) => options.format = Format::Json,
                ("--quiet" | "--json", [value, ..]) => {
                    return misuse(format_args!("unexpected argument {}", value.display()));
                }
                (_, []) => return misuse(format_args!("{name} needs a value")),
                ("--policy", files) => options.policies.extend(files.iter().map(PathBuf::from)),
                ("--reference", files) => options.references.extend(files.iter().map(PathBuf::from)),
                ("--policies", [folder]) if options.folder.is_none() => options.folder = Some(folder.into()),
                ("--request", [file]) if options.request.is_none() => options.request = Some(file.into()),
                ("--combine", [value]) if options.combine.is_none() => options.combine = Some(algorithm(value)?),
                _ => return misuse(format_args!("{name} takes one value, once")),
            }
        }
        Ok(options)
    }
}

/// Returns whether an argument is an option: it starts with `-`, and isn't `-`
/// alone, which `--request` reads as standard input.
fn is_option(argument: &OsString) -> bool {
    argument.as_encoded_bytes().starts_with(b"-") && argument != "-"
}

fn algorithm(name: &OsString) -> Result<Combining, Misuse> {
    match name.to_str() {
        Some("deny-overrides") => Ok(Combining::DenyOverrides),
        Some("permit-overrides") => Ok(Combining::PermitOverrides),
        Some("deny-unless-permit") => Ok(Combining::DenyUnlessPermit),
        Some("permit-unless-deny") => Ok(Combining::PermitUnlessDeny),
        Some("first-applicable") => Ok(Combining::FirstApplicable),
        Some("only-one-applicable") => Ok(Combining::OnlyOneApplicable),
        _ => misuse(format_args!("unknown combining algorithm {}", name.display())),
    }
}
