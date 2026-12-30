//! Runs the program `xacml-rust` as a script would, and tests its output on each
//! stream and its exit codes.

use std::fs::File;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use xacml_rust::{Pdp, category};

use crate::support::{XACML, apply, policy, rule, set, string, subject};

/// A folder of files for one test.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Folder {
    fn new(test: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli").join(test);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Folder(path)
    }

    fn with(self, name: &str, content: impl AsRef<[u8]>) -> Self {
        std::fs::write(self.0.join(name), content).unwrap();
        self
    }

    /// Runs the program in the folder. The arguments are separated by spaces.
    fn run(&self, arguments: &str) -> Ran {
        self.fed(arguments, b"")
    }

    fn command(&self, arguments: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_xacml-rust"));
        command.args(arguments.split_whitespace()).current_dir(&self.0);
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    }

    fn fed(&self, arguments: &str, input: &[u8]) -> Ran {
        let mut child = self.command(arguments).spawn().unwrap();
        // The write can fail, because the program can exit before it reads all of
        // its input.
        let _ = child.stdin.take().unwrap().write_all(input);
        child.wait_with_output().unwrap().into()
    }
}

#[derive(Debug, PartialEq)]
struct Ran {
    code: Option<i32>,
    out: String,
    errors: String,
}

impl From<Output> for Ran {
    fn from(output: Output) -> Self {
        let text = |bytes| String::from_utf8(bytes).unwrap();
        Ran { code: output.status.code(), out: text(output.stdout), errors: text(output.stderr) }
    }
}

impl Ran {
    /// Asserts the exit code and the output, and that there are no errors.
    #[track_caller]
    fn printed(&self, code: i32, out: &str) {
        assert_eq!((self.code, &*self.out, &*self.errors), (Some(code), out, ""));
    }

    /// Asserts exit code 2, no output, and one line for each of `errors`. Each line
    /// starts with the first text of its pair, and contains the second.
    #[track_caller]
    fn failed(&self, errors: &[(&str, &str)]) {
        assert_eq!((self.code, &*self.out), (Some(2), ""), "{self:?}");
        assert_eq!(self.errors.lines().count(), errors.len(), "{self:?}");
        for (line, (start, part)) in self.errors.lines().zip(errors) {
            assert!(line.starts_with(start) && line.contains(part), "{line} has not {start} and {part}");
        }
    }

    /// Asserts that the program refused its arguments, with an error that contains
    /// `part` and a hint to use `--help`.
    #[track_caller]
    fn misused(&self, part: &str) {
        assert_eq!((self.code, &*self.out), (Some(2), ""), "{self:?}");
        let lines: Vec<&str> = self.errors.lines().collect();
        assert!(lines.len() == 2 && lines[0].starts_with("xacml-rust: ") && lines[0].contains(part), "{self:?}");
        assert!(lines[1].contains("--help"));
    }
}

/// Returns a policy that permits only the team whose name is also the policy's ID.
fn permits(team: &str, more: &str) -> String {
    let condition = apply("string-is-in", &[&string(team), &subject("team", false)]);
    policy(team, "deny-unless-permit", &(rule("Permit", &condition) + more))
}

const OBLIGATION: &str =
    r#"<ObligationExpressions><ObligationExpression ObligationId="tell" FulfillOn="Permit"/></ObligationExpressions>"#;

/// Returns a request for one decision about each team.
fn asks(teams: &[&str], combined: bool) -> String {
    let group = |team: &&str| {
        let subject = category::SUBJECT;
        format!(
            r#"<Attributes Category="{subject}"><Attribute AttributeId="team" IncludeInResult="false">{}</Attribute></Attributes>"#,
            string(team)
        )
    };
    let groups: String = teams.iter().map(group).collect();
    format!(r#"<Request xmlns="{XACML}" ReturnPolicyIdList="false" CombinedDecision="{combined}">{groups}</Request>"#)
}

#[test]
fn check_is_silent_about_what_is_valid() {
    let refers = set("all", "deny-overrides", "<PolicyIdReference>a</PolicyIdReference>");
    let folder =
        Folder::new("valid").with("a.xml", permits("a", "")).with("b.xml", permits("b", "")).with("all.xml", refers);
    folder.run("check a.xml").printed(0, "");
    folder.run("check a.xml b.xml").printed(0, "");
    folder.run("check all.xml b.xml --reference a.xml").printed(0, "");
    folder.run("check all.xml --reference a.xml b.xml").printed(0, "");
    folder.run("check all.xml --reference a.xml --reference b.xml").printed(0, "");
}

#[test]
fn check_tells_every_error_with_its_file_and_line() {
    let wrong = permits("w", "").replace("<Target/>", "\n<Target/>\n<Targets/>");
    let refers = set("all", "deny-overrides", "<PolicyIdReference>a</PolicyIdReference>");
    let folder = Folder::new("invalid")
        .with("good.xml", permits("a", ""))
        .with("wrong.xml", &wrong)
        .with("broken.xml", "<Policy\n>\n<")
        .with("latin.xml", b"<a>\n\n\xe9</a>")
        .with("all.xml", refers);
    let line = 1 + wrong.lines().position(|line| line.contains("<Targets/>")).unwrap();
    let wrong_line = format!("wrong.xml:{line}: Syntax error: ");
    let missing = ("none.xml: ", "No such file");
    folder.run("check wrong.xml good.xml broken.xml none.xml latin.xml all.xml").failed(&[
        missing,
        ("latin.xml:3: Xml error: ", "UTF-8"),
        (&wrong_line, "Targets"),
        ("broken.xml:3: Xml error: ", ""),
        ("all.xml:", "Reference error: "),
    ]);
    // An error in a referenced policy is reported once, with the name of its own
    // file.
    folder.run("check good.xml all.xml --reference good.xml wrong.xml").failed(&[(&wrong_line, "Targets")]);
    // If a referenced file can't be read, broken references aren't reported.
    folder.run("check all.xml --reference none.xml").failed(&[missing]);
    folder.run("check .").failed(&[(".: ", "directory")]);
}

#[test]
fn decide_prints_the_response_and_tells_the_decision_by_its_code() {
    let fails = policy("fails", "deny-overrides", &rule("Permit", &crate::support::unknown()));
    let nothing = policy("nothing", "deny-overrides", "");
    let folder = Folder::new("decisions")
        .with("a.xml", permits("a", ""))
        .with("obliged.xml", permits("a", OBLIGATION))
        .with("fails.xml", &fails)
        .with("nothing.xml", &nothing)
        .with("request.xml", asks(&["a"], false))
        .with("other.xml", asks(&["b"], false));
    let request = asks(&["a"], false);
    for (name, xml, code, word) in [
        ("a", permits("a", ""), 0, "Permit"),
        ("obliged", permits("a", OBLIGATION), 1, "Permit"),
        ("fails", fails, 1, "Indeterminate"),
        ("nothing", nothing, 1, "NotApplicable"),
    ] {
        let response = Pdp::builder().root(xml).build().unwrap().respond_to_xml(&request).unwrap();
        let ask = format!("decide --policy {name}.xml --request");
        folder.run(&format!("{ask} request.xml")).printed(code, &response.to_xml().unwrap());
        folder.run(&format!("{ask} request.xml --quiet")).printed(code, &format!("{word}\n"));
        folder.fed(&format!("{ask} - --quiet"), request.as_bytes()).printed(code, &format!("{word}\n"));
    }
    folder.run("decide --quiet --request other.xml --policy a.xml").printed(1, "Deny\n");
}

/// If only some of several decisions are Permit, the exit code must not be the one
/// for Permit.
#[test]
fn every_decision_has_to_be_a_permit() {
    let folder = Folder::new("several").with("a.xml", permits("a", ""));
    let ask = |teams: &[&str], combined| {
        folder.fed("decide --policy a.xml --request - --quiet", asks(teams, combined).as_bytes())
    };
    ask(&["a", "a"], false).printed(0, "Permit\nPermit\n");
    ask(&["a", "b"], false).printed(1, "Permit\nDeny\n");
    ask(&["b", "a"], false).printed(1, "Deny\nPermit\n");
    ask(&["a", "a"], true).printed(0, "Permit\n");
    ask(&["a", "b"], true).printed(1, "Indeterminate\n");
}

#[test]
fn several_policies_are_combined_and_references_followed() {
    let refers = set("all", "deny-overrides", "<PolicyIdReference>a</PolicyIdReference>");
    let folder = Folder::new("combined")
        .with("a.xml", permits("a", ""))
        .with("b.xml", permits("b", ""))
        .with("wrong.xml", "<Policy/>")
        .with("all.xml", refers)
        .with("request.xml", asks(&["a"], false));
    let decide = |rest: &str| folder.run(&format!("decide --quiet --request request.xml {rest}"));
    for (algorithm, code, word) in [
        ("deny-overrides", 1, "Deny\n"),
        ("permit-overrides", 0, "Permit\n"),
        ("deny-unless-permit", 0, "Permit\n"),
        ("permit-unless-deny", 1, "Deny\n"),
        ("first-applicable", 0, "Permit\n"),
        ("only-one-applicable", 1, "Indeterminate\n"),
    ] {
        decide(&format!("--policy a.xml b.xml --combine {algorithm}")).printed(code, word);
        decide(&format!("--policy a.xml --policy b.xml --combine {algorithm}")).printed(code, word);
    }
    decide("--policy a.xml b.xml").misused("--combine");
    decide("--policy a.xml b.xml --combine deny").misused("deny");
    decide("--policy all.xml --reference b.xml a.xml").printed(0, "Permit\n");
    decide("--policy all.xml").failed(&[("all.xml:", "Reference error: ")]);
    let both = "--combine deny-overrides";
    decide(&format!("--policy a.xml wrong.xml {both}")).failed(&[("wrong.xml:1: ", "")]);
    decide("--policy all.xml --reference a.xml wrong.xml").failed(&[("wrong.xml:1: ", "")]);
}

#[test]
fn a_folder_has_policies_and_those_for_references() {
    let refers = set("all", "deny-overrides", "<PolicyIdReference>a</PolicyIdReference>");
    let folder = Folder::new("folder").with("request.xml", asks(&["a"], false));
    std::fs::create_dir_all(folder.0.join("p/references")).unwrap();
    let folder = folder.with("p/all.xml", &refers).with("p/references/a.xml", permits("a", "")).with("all.xml", refers);
    let decide = |rest: &str| folder.run(&format!("decide --quiet --request request.xml {rest}"));
    folder.run("check --policies p").printed(0, "");
    folder.run("check all.xml --policies p").printed(0, "");
    decide("--policies p").printed(0, "Permit\n");
    decide("--policy all.xml --policies p --combine deny-overrides").printed(0, "Permit\n");
    decide("--policy all.xml --policies p").failed(&[("xacml-rust: Syntax error: ", "several policies")]);
    decide("--policies none").failed(&[("xacml-rust: Provider error: ", "No such file")]);

    let wrong = permits("b", "").replace("<Target/>", "\n<Targets/>");
    let line = 1 + wrong.lines().position(|line| line.contains("<Targets/>")).unwrap();
    std::fs::write(folder.0.join("p/b.xml"), wrong).unwrap();
    let error = [(&*format!("p/b.xml:{line}: Syntax error: "), "Targets")];
    folder.run("check --policies p").failed(&error);
    folder.run("check all.xml --policies p").failed(&error);
    decide("--policies p --combine permit-overrides").failed(&error);
}

/// `--help` and `--version` have the same exit code as a Permit. A file with such a
/// name must therefore not trigger them.
#[test]
fn no_name_of_a_file_asks_for_help() {
    let folder = Folder::new("names").with("a.xml", permits("a", "")).with("request.xml", asks(&["b"], false));
    let flags = ["-h", "--help", "-V", "--version"];
    let folder = flags.iter().fold(folder, |folder, flag| folder.with(flag, asks(&["b"], false)));
    for flag in flags {
        folder
            .run(&format!("decide --policy a.xml --request ./{flag}"))
            .printed(1, &folder.run("decide --policy a.xml --request request.xml").out);
        folder.run(&format!("decide --policy a.xml --request {flag}")).misused("--request needs a value");
        folder.run(&format!("decide --request {flag} --policy a.xml")).misused("--request needs a value");
        for arguments in [
            "decide --policy a.xml --request request.xml {}",
            "decide --policy a.xml --quiet {} --request request.xml",
            "decide --policy a.xml {} --request request.xml",
            "decide {} --policy a.xml --request request.xml",
            "decide {} {}",
            "check a.xml {}",
            "check missing.xml {}",
            "check {} missing.xml",
            "{} decide --policy a.xml --request request.xml",
            "{} {}",
            "{} a.xml",
        ] {
            folder
                .run(&arguments.replace("{}", flag))
                .misused(&format!("{flag} can only be used without other arguments"));
        }
        folder.run(&format!("a.xml {flag}")).misused("a.xml is not a command");
    }
}

/// Tests that every failure has the exit code of an error, and prints no decision.
#[test]
fn what_is_no_decision_is_an_error() {
    let folder = Folder::new("errors")
        .with("a.xml", permits("a", ""))
        .with("broken.xml", "<Request\n>\n<")
        .with("request.xml", asks(&["a"], false));
    let decide = |request: &str| folder.run(&format!("decide --policy a.xml --request {request}"));
    decide("none.xml").failed(&[("none.xml: ", "No such file")]);
    decide("broken.xml").failed(&[("broken.xml: ", "line 3")]);
    decide("a.xml").failed(&[("a.xml: ", "line 1")]);
    decide("-").failed(&[("standard input: ", "")]);
    folder.run("decide --policy none.xml --request request.xml").failed(&[("none.xml: ", "No such file")]);

    // This request takes more steps than the budget allows.
    let bag = |name: &str| {
        let values: String = (0..4000).map(|number| string(&format!("{name}{number}"))).collect();
        format!(r#"<Attribute AttributeId="{name}" IncludeInResult="false">{values}</Attribute>"#)
    };
    let request = asks(&["a"], false).replace("<Attribute ", &(bag("b") + &bag("a") + "<Attribute "));
    let less = r#"<Function FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-less-than"/>"#;
    let any = "urn:oasis:names:tc:xacml:3.0:function:any-of-any";
    let condition = apply(any, &[less, &subject("b", false), &subject("a", false)]);
    let folder = folder.with("long.xml", policy("long", "deny-overrides", &rule("Permit", &condition)));
    let ran = folder.fed("decide --policy long.xml --request -", request.as_bytes());
    ran.failed(&[("standard input: ", "no decision was made")]);
}

/// The program must stop reading a file as soon as it exceeds the limit. Reading
/// these files whole would take an hour, and more memory than the machine has.
#[test]
fn what_is_over_the_limit_is_not_read_whole() {
    let folder = Folder::new("limits").with("a.xml", permits("a", ""));
    for name in ["request.xml", "policy.xml"] {
        File::create(folder.0.join(name)).unwrap().set_len(1 << 40).unwrap();
    }
    let of_requests = ("request.xml: Limit error: ", "4194304 bytes");
    folder.run("decide --policy a.xml --request request.xml").failed(&[of_requests]);
    let of_policies = ("policy.xml: Limit error: ", "16777216 bytes");
    folder.run("check policy.xml").failed(&[of_policies]);
    folder.run("check a.xml --reference policy.xml").failed(&[of_policies]);
    folder.run("decide --policy policy.xml --request request.xml").failed(&[of_policies]);
    if cfg!(target_os = "linux") {
        let endless = File::open("/dev/zero").unwrap();
        let output = folder.command("decide --policy a.xml --request -").stdin(endless).output().unwrap();
        Ran::from(output).failed(&[("standard input: Limit error: ", "4194304 bytes")]);
    }
    // A request of exactly the maximum size is accepted.
    let mut request = asks(&["a"], false);
    request.push_str(&" ".repeat((4 << 20) - request.len()));
    folder.fed("decide --policy a.xml --request - --quiet", request.as_bytes()).printed(0, "Permit\n");
}

/// If the output can't be written, the program must not exit with the code for
/// Permit.
#[test]
#[cfg(target_os = "linux")]
fn an_answer_that_is_not_printed_is_an_error() {
    let folder = Folder::new("full").with("a.xml", permits("a", "")).with("request.xml", asks(&["a"], false));
    for arguments in ["decide --policy a.xml --request request.xml", "--help", "--version"] {
        let full = File::options().write(true).open("/dev/full").unwrap();
        let output = folder.command(arguments).stdout(full).output().unwrap();
        Ran::from(output).failed(&[("xacml-rust: standard output: ", "")]);
    }
}

#[test]
fn it_says_how_to_use_it() {
    let folder = Folder::new("usage").with("a.xml", permits("a", ""));
    let version = format!("xacml-rust {}\n", env!("CARGO_PKG_VERSION"));
    folder.run("--version").printed(0, &version);
    folder.run("-V").printed(0, &version);
    let help = folder.run("--help");
    help.printed(0, &help.out);
    for part in [
        "check",
        "decide",
        "--policy ",
        "--policies ",
        "--combine",
        "--reference",
        "--request",
        "--quiet",
        "Exit codes:",
    ] {
        assert!(help.out.contains(part), "{part}");
    }
    assert!(help.out.lines().all(|line| line.len() <= 80));
    for arguments in ["-h", "check --help", "check -h", "decide --help", "decide -h"] {
        assert_eq!(folder.run(arguments), help, "{arguments}");
    }
    folder.run("check --version").printed(0, &version);
    folder.run("decide -V").printed(0, &version);
    for (arguments, part) in [
        ("", "check or decide"),
        ("evaluate", "evaluate"),
        ("a.xml", "a.xml"),
        ("check", "needs a policy"),
        ("check --reference a.xml", "needs a policy"),
        ("check a.xml --reference", "--reference"),
        ("check a.xml --policy a.xml", "--policy"),
        ("check a.xml --quiet", "--quiet"),
        ("decide", "--policy"),
        ("decide a.xml", "a.xml"),
        ("decide --policy", "--policy"),
        ("decide --policy a.xml", "--request"),
        ("decide --request a.xml", "--policy"),
        ("decide --policy a.xml --request", "--request"),
        ("decide --policy a.xml --request a.xml a.xml", "--request"),
        ("decide --policy a.xml --request a.xml --request a.xml", "--request"),
        ("decide --policy a.xml --request a.xml --quiet a.xml", "a.xml"),
        ("decide --policy a.xml --request a.xml --combine deny-overrides --combine deny-overrides", "--combine"),
        ("decide --policy=a.xml --request a.xml", "--policy=a.xml"),
        ("check a.xml --json", "--json"),
        ("check --policies", "--policies"),
        ("check --policies a b", "--policies"),
        ("decide --policies a --policies b --request a.xml", "--policies"),
    ] {
        folder.run(arguments).misused(part);
    }
    // A build with JSON has this option, which takes no value.
    let has_json = cfg!(feature = "json");
    assert_eq!(help.out.contains("  --json "), has_json);
    let ran = folder.run("decide --policy a.xml --request a.xml --json value");
    ran.misused(if has_json { "unexpected argument value" } else { "unknown option --json" });
}

#[test]
#[cfg(feature = "json")]
fn a_request_and_its_response_are_in_json() {
    let request = |teams: &[&str]| {
        let group = |team: &&str| format!(r#"{{"Attribute":[{{"AttributeId":"team","Value":"{team}"}}]}}"#);
        let groups: Vec<_> = teams.iter().map(group).collect();
        format!(r#"{{"Request":{{"AccessSubject":[{}]}}}}"#, groups.join(","))
    };
    let folder = Folder::new("json")
        .with("a.xml", permits("a", ""))
        .with("request.json", request(&["a"]))
        .with("broken.json", "{\n\"Request\":\n]")
        .with("latin.json", b"{\n\"\xe9")
        .with("request.xml", asks(&["a"], false));
    let pdp = Pdp::builder().root(permits("a", "")).build().unwrap();
    let written = |teams: &[&str]| pdp.respond_to_json(&request(teams)).unwrap().to_json().unwrap() + "\n";
    let decide = |rest: &str| folder.run(&format!("decide --policy a.xml --json --request {rest}"));
    decide("request.json").printed(0, &written(&["a"]));
    decide("request.json --quiet").printed(0, "Permit\n");
    let both = request(&["a", "b"]);
    folder.fed("decide --policy a.xml --json --request -", both.as_bytes()).printed(1, &written(&["a", "b"]));
    folder.fed("decide --json --quiet --policy a.xml --request -", both.as_bytes()).printed(1, "Permit\nDeny\n");
    // Only the option `--json` selects the format. The program doesn't detect it
    // from the document.
    decide("request.xml").failed(&[("request.xml: ", "line 1")]);
    folder.run("decide --policy a.xml --request request.json").failed(&[("request.json: ", "line 1")]);
    decide("broken.json").failed(&[("broken.json: ", "line 3")]);
    decide("latin.json").failed(&[("latin.json:2: Syntax error: ", "UTF-8")]);
    decide("none.json").failed(&[("none.json: ", "No such file")]);
}
