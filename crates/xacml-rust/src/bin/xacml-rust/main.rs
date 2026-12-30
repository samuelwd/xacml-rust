//! The command line: `check` loads policies, and `decide` evaluates one request
//! with them. It only uses the public API of the library.

use std::ffi::OsString;
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use xacml_rust::{
    Combining, Limits, LoadError, Outcome, Pdp, PdpBuilder, PolicyDocument, PolicyFolder, Request, Response,
};

mod arguments;

use arguments::{Command, Format, Misuse, Options};

const HELP: &str = "\
Evaluates access requests against XACML 3.0 policies.

Usage:
  xacml-rust check [<policy>...] [--policies <folder>] [--reference <file>...]
  xacml-rust decide [--policy <file>...] [--policies <folder>] --request <file>
                    [options]

check loads each policy and prints its errors. It prints nothing for a valid
policy.

decide evaluates a <Request> document and prints the <Response>.

Options:
  --policy <file>...     A Policy or PolicySet to evaluate
  --policies <folder>    A folder with policies to evaluate, <folder>/*.xml, and
                         policies for references, <folder>/references/*.xml
  --combine <algorithm>  The policy-combining algorithm for several policies to
                         evaluate: deny-overrides, permit-overrides,
                         deny-unless-permit, permit-unless-deny,
                         first-applicable, or only-one-applicable
  --reference <file>...  A Policy or PolicySet for PolicyIdReference and
                         PolicySetIdReference
  --request <file>       The request, or - for standard input
{json}  --quiet                Print only the decision, one per line for several
  -h, --help             Print this help. Only without other arguments.
  -V, --version          Print the version. Only without other arguments.

Exit codes:
  0  check: all policies are valid. decide: every decision is Permit, without
     obligations.
  1  decide: any other decision. Deny access.
  2  An error, printed on standard error. Deny access.
";

/// The line of [`HELP`] for an option that is only in builds with JSON.
const JSON_HELP: &str = "  --json                 Read the request and write the response as JSON\n";

/// Also the exit code of commands that make no decision: `check`, help, and
/// version.
const PERMITTED: u8 = 0;
const NOT_PERMITTED: u8 = 1;
const FAILED: u8 = 2;

fn main() -> ExitCode {
    match run(std::env::args_os().skip(1)) {
        Ok(code) => ExitCode::from(code),
        Err(Failed(message)) => {
            // A failure to print the message is ignored, because the exit code
            // also reports the error.
            let _ = writeln!(io::stderr(), "{message}");
            ExitCode::from(FAILED)
        }
    }
}

/// A message for standard error. The exit code is then 2.
struct Failed(String);

impl Failed {
    fn usage(message: impl fmt::Display) -> Self {
        Failed(format!("xacml-rust: {message}\nRun `xacml-rust --help` for the usage."))
    }
}

fn run(arguments: impl Iterator<Item = OsString>) -> Result<u8, Failed> {
    let arguments: Vec<OsString> = arguments.collect();
    match Command::read(&arguments).map_err(|Misuse(message)| Failed::usage(message))? {
        Command::Help => print(&HELP.replace("{json}", if cfg!(feature = "json") { JSON_HELP } else { "" }))?,
        Command::Version => print(&format!("xacml-rust {}\n", env!("CARGO_PKG_VERSION")))?,
        Command::Check(options) => return check(&options),
        Command::Decide(options) => return decide(&options),
    }
    Ok(PERMITTED)
}

impl Options {
    /// Returns a builder with these documents and those of the folder.
    fn builder(&self, roots: &Documents<'_>, references: &Documents<'_>) -> PdpBuilder {
        let builder = references.as_references(roots.as_roots(Pdp::builder()));
        match &self.folder {
            Some(folder) => builder.policy_provider(PolicyFolder::new(folder)),
            None => builder,
        }
    }
}

fn check(options: &Options) -> Result<u8, Failed> {
    if options.policies.is_empty() && options.folder.is_none() {
        return Err(Failed::usage("check needs a policy"));
    }
    let mut errors: Vec<String> = Vec::new();
    // Checking policies separately can produce the same reference error
    // several times. Keep each distinct message only once.
    let mut note = |error: String| {
        if !errors.contains(&error) {
            errors.push(error);
        }
    };
    let mut read_all = |files| {
        let mut documents = Documents { files, texts: Vec::new() };
        for file in files {
            match read_file(file, Format::Xml, &Limits::policies()) {
                Ok(text) => documents.texts.push(text),
                Err(Failed(error)) => note(error),
            }
        }
        // Returns `None` if a file couldn't be read. The file of an error is
        // found by its number, and errors about references depend on all of
        // them.
        (documents.texts.len() == files.len()).then_some(documents)
    };
    let references = read_all(&options.references);
    let mut policies: Vec<_> = options.policies.chunks(1).filter_map(&mut read_all).collect();
    if options.policies.is_empty() {
        policies.push(Documents { files: &[], texts: Vec::new() });
    }
    if let Some(references) = &references {
        // Checks each policy separately, so that one error doesn't hide the
        // others.
        for policy in &policies {
            // The folder can add more policies. The combining algorithm doesn't
            // affect the errors.
            let builder = options.builder(policy, references).combine_roots(Combining::DenyOverrides);
            if let Err(error) = builder.build() {
                note(described(&error, policy, references));
            }
        }
    }
    if errors.is_empty() { Ok(PERMITTED) } else { Err(Failed(errors.join("\n"))) }
}

fn decide(options: &Options) -> Result<u8, Failed> {
    if options.policies.is_empty() && options.folder.is_none() {
        return Err(Failed::usage("decide needs --policy or --policies"));
    }
    if options.policies.len() > 1 && options.combine.is_none() {
        return Err(Failed::usage("several policies need --combine"));
    }
    let request = options.request.as_deref().ok_or_else(|| Failed::usage("decide needs --request"))?;
    let (roots, references) = (Documents::read(&options.policies)?, Documents::read(&options.references)?);
    let mut builder = options.builder(&roots, &references);
    if let Some(combining) = options.combine {
        builder = builder.combine_roots(combining);
    }
    let pdp = builder.build().map_err(|error| Failed(described(&error, &roots, &references)))?;
    let (name, text) = if request == Path::new("-") {
        ("standard input".to_owned(), read("standard input", io::stdin().lock(), options.format, pdp.request_limits())?)
    } else {
        (request.display().to_string(), read_file(request, options.format, pdp.request_limits())?)
    };
    let (response, written) =
        answer(&pdp, &text, options.format, options.quiet).map_err(|error| Failed(format!("{name}: {error}")))?;
    print(&written)?;
    let permitted = !response.results.is_empty() && response.results.iter().all(Outcome::is_unconditional_permit);
    Ok(if permitted { PERMITTED } else { NOT_PERMITTED })
}

/// Reads the request, evaluates it, and returns the response with its text.
/// With `quiet`, the text has only the name of each decision.
fn answer(pdp: &Pdp, request: &str, format: Format, quiet: bool) -> Result<(Response, String), String> {
    let request = match format {
        Format::Xml => Request::from_xml(request, pdp.request_limits()),
        #[cfg(feature = "json")]
        Format::Json => Request::from_json(request, pdp.request_limits()),
    };
    let request = request.map_err(|status| status.message.to_string())?;
    let response = pdp.respond(&request).map_err(|error| error.to_string())?;
    let written = match format {
        _ if quiet => response.results.iter().fold(String::new(), |mut words, one| {
            let _ = writeln!(words, "{}", one.decision.name());
            words
        }),
        Format::Xml => response.to_xml().map_err(|error| error.to_string())?,
        #[cfg(feature = "json")]
        Format::Json => response.to_json().map_err(|error| error.to_string())? + "\n",
    };
    Ok((response, written))
}

/// Policy documents and their files, in the same order.
struct Documents<'a> {
    files: &'a [PathBuf],
    texts: Vec<String>,
}

impl<'a> Documents<'a> {
    fn read(files: &'a [PathBuf]) -> Result<Self, Failed> {
        let texts =
            files.iter().map(|file| read_file(file, Format::Xml, &Limits::policies())).collect::<Result<_, _>>()?;
        Ok(Documents { files, texts })
    }

    fn as_roots(&self, builder: PdpBuilder) -> PdpBuilder {
        self.texts.iter().fold(builder, PdpBuilder::root)
    }

    fn as_references(&self, builder: PdpBuilder) -> PdpBuilder {
        self.texts.iter().fold(builder, PdpBuilder::reference)
    }
}

/// Formats an error with its file and line, like a compiler.
fn described(error: &LoadError, roots: &Documents<'_>, references: &Documents<'_>) -> String {
    let file = match &error.document {
        Some(PolicyDocument::Root(number)) => roots.files.get(number - 1).map(PathBuf::as_path),
        Some(PolicyDocument::Reference(number)) => references.files.get(number - 1).map(PathBuf::as_path),
        Some(PolicyDocument::Provided(file)) => Some(Path::new(&**file)),
        _ => None,
    };
    let place = match (file, error.line) {
        (Some(file), Some(line)) => format!("{}:{line}", file.display()),
        (Some(file), None) => file.display().to_string(),
        (None, _) => "xacml-rust".to_owned(),
    };
    format!("{place}: {:?} error: {}", error.kind, error.message)
}

fn read_file(file: &Path, format: Format, limits: &Limits) -> Result<String, Failed> {
    let name = file.display();
    let open = File::open(file).map_err(|error| Failed(format!("{name}: {error}")))?;
    read(name, open, format, limits)
}

/// Reads a document. Stops one byte after the limit, which is enough to detect
/// that the document is too large.
fn read(name: impl fmt::Display, from: impl Read, format: Format, limits: &Limits) -> Result<String, Failed> {
    let limit = limits.document_bytes;
    let mut bytes = Vec::new();
    let most = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    from.take(most).read_to_end(&mut bytes).map_err(|error| Failed(format!("{name}: {error}")))?;
    if bytes.len() > limit {
        return Err(Failed(format!("{name}: Limit error: the document is over the limit of {limit} bytes")));
    }
    String::from_utf8(bytes).map_err(|error| {
        let valid = &error.as_bytes()[..error.utf8_error().valid_up_to()];
        let line = 1 + valid.iter().filter(|byte| **byte == b'\n').count();
        let kind = match format {
            Format::Xml => "Xml",
            #[cfg(feature = "json")]
            Format::Json => "Syntax",
        };
        Failed(format!("{name}:{line}: {kind} error: the document isn't UTF-8"))
    })
}

/// Writes to standard output. A failure is an error, because a script must not
/// mistake part of an answer for the whole answer.
fn print(text: &str) -> Result<(), Failed> {
    let mut out = io::stdout().lock();
    let written = out.write_all(text.as_bytes()).and_then(|()| out.flush());
    written.map_err(|error| Failed(format!("xacml-rust: standard output: {error}")))
}
