//! Tests which files are loaded as policies, and when the server doesn't start.

use std::fs::{create_dir, write};
use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::symlink;
use std::process::{Command, Stdio};

use crate::support::{Server, XACML, folder, folder_with, is, permits, policy, run, with_string};

fn refers_to(id: &str) -> String {
    format!(
        "<PolicySet xmlns=\"{XACML}\" PolicySetId=\"set\" Version=\"1.0\" \
         PolicyCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:deny-overrides\">\
         <Target/><PolicyIdReference>{id}</PolicyIdReference></PolicySet>"
    )
}

#[test]
fn a_folder_has_roots_and_references() {
    let folder = folder_with(&refers_to("permits"));
    create_dir(folder.join("references")).expect("a folder");
    write(folder.join("references/permits.xml"), permits()).expect("a file");
    // A Kubernetes volume contains folders with such names.
    create_dir(folder.join("..2026_12_24")).expect("a folder");
    let server = Server::start(&folder, &[]);
    assert!(is(&server.decide(&with_string("a", false)).body, "Permit", "ok"));
    assert!(server.log().contains("roots=1 references=1"), "{}", server.log());
}

#[test]
fn files_are_named_one_by_one_too() {
    let elsewhere = folder_with(&refers_to("permits"));
    let (root, reference) = (elsewhere.join("root.xml"), elsewhere.join("other"));
    write(&reference, permits()).expect("a file");
    let folder = folder_with(&policy("denies", "Deny", ""));
    let named = ["--policy", root.to_str().expect("a name"), "--reference", reference.to_str().expect("a name")];
    let server = Server::start(&folder, &[&named[..], &["--combine", "deny-overrides"]].concat());
    assert!(is(&server.decide(&with_string("a", false)).body, "Deny", "ok"));
    // The policies of the folder come after the named files.
    let server = Server::start(&folder, &[&named[..], &["--combine", "first-applicable"]].concat());
    assert!(is(&server.decide(&with_string("a", false)).body, "Permit", "ok"));
}

/// A reference uses the newest matching named file, even if the folder contains a
/// newer match. A reload reads the named files again.
#[test]
fn a_named_file_is_found_by_its_id_and_version() {
    let elsewhere = folder();
    let write_version = |version: &str, effect: &str| {
        let text = policy("rule", effect, "").replace("Version=\"1.0\"", &format!("Version=\"{version}\""));
        write(elsewhere.join(version), text).expect("a file");
    };
    write_version("1.9", "Deny");
    write_version("1.10", "Permit");
    write_version("2.0", "Deny");
    let refers = refers_to("rule").replace("<PolicyIdReference>", "<PolicyIdReference Version=\"1.*\">");
    let folder = folder_with(&refers);
    create_dir(folder.join("references")).expect("a folder");
    write(folder.join("references/rule.xml"), policy("rule", "Deny", "").replace("\"1.0\"", "\"1.11\""))
        .expect("a file");
    let names: Vec<String> =
        ["1.9", "1.10", "2.0"].map(|name| format!("--reference={}", elsewhere.join(name).display())).into();
    let server = Server::start(&folder, &names.iter().map(String::as_str).collect::<Vec<_>>());
    let decides = |decision: &str| is(&server.decide(&with_string("a", false)).body, decision, "ok");
    assert!(decides("Permit") && server.log().contains("roots=1 references=1"));
    write_version("1.10", "Deny");
    assert_eq!(server.reload().status, 200);
    assert!(decides("Deny"));
    write(elsewhere.join("1.9"), "<Rule/>").expect("a file");
    let answer = server.reload();
    assert!(answer.status == 500 && answer.body.contains("1.9"), "{}", answer.body);
    assert!(decides("Deny"));
}

/// Such a link could lead to a file that other users can write.
#[test]
fn a_link_out_of_the_folder_is_refused() {
    let elsewhere = folder_with(&policy("denies", "Deny", ""));
    let folder = folder_with(&permits());
    symlink(elsewhere.join("root.xml"), folder.join("other.xml")).expect("a link");
    let name = folder.to_str().expect("a name");
    let settings = ["--policies", name, "--combine", "deny-overrides", "--listen", "127.0.0.1:0"];
    let output = run(&settings, &[("XACML_SERVER_LOG_POLICY_ERRORS", "true")]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("outside the policy folder"));
}

#[test]
fn a_server_without_good_policies_does_not_start() {
    let secret = "urn:example:secret-function";
    let variable =
        format!("<Target/><VariableDefinition VariableId=\"v\"><Apply FunctionId=\"{secret}\"/></VariableDefinition>");
    let bad = permits().replace("<Target/>", &variable);
    let with_other = |name: &str, text: &str| {
        let folder = folder_with(&permits());
        write(folder.join(name), text).expect("a file");
        folder
    };
    for (folder, line) in [
        (folder(), "there's no root policy"),
        (folder().join("missing"), "missing\": No such file or directory"),
        (folder_with("<Policy/>"), "Syntax error"),
        (folder_with(&refers_to("missing")), "Reference error"),
        (folder_with(&bad), "Unsupported error"),
        (with_other("b.xml", &policy("b", "Deny", "")), "--combine is required"),
        // The file could be a policy that denies, with a wrong name that nobody
        // notices.
        (with_other("deny.xml.bak", &permits()), "deny.xml.bak\": only .xml files"),
        (with_other("references", ""), "references"),
    ] {
        let name = folder.to_str().expect("a name");
        let output = run(&["--policies", name, "--listen", "127.0.0.1:0"], &[]);
        let log = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{log}");
        assert!(!log.contains("provider"), "{log}");
        assert!(log.contains(line), "{log}");
        assert!(!log.contains(secret) && !log.contains("listening"), "{log}");
    }
    // An error in a policy for references can quote the policy, regardless of
    // which code finds the error.
    let folder = folder_with(&permits());
    std::fs::create_dir(folder.join("references")).expect("a folder");
    let quoted =
        "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"a\" Version=\"x&#10;secret\"/>";
    write(folder.join("references/other.xml"), quoted).expect("a file");
    let name = folder.to_str().expect("a name");
    for (more, is_there) in [(&[][..], false), (&["--log-policy-errors"], true)] {
        let output = run(&[&["--policies", name, "--listen", "127.0.0.1:0"], more].concat(), &[]);
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(log.contains("other.xml") && log.contains("secret") == is_there, "{log}");
    }
    let folder = folder_with(&bad);
    let name = folder.to_str().expect("a name");
    let output = run(&["--log-policy-errors"], &[("XACML_SERVER_POLICIES", name)]);
    assert!(String::from_utf8_lossy(&output.stderr).contains(secret));
}

#[test]
fn wrong_settings_end_the_program_with_2() {
    for (arguments, variables) in [
        (&["--policies"][..], &[][..]),
        (&["--unknown"], &[]),
        (&[], &[]),
        (&["--policies", "/p"], &[("XACML_SERVER_CLINET_CA", "/ca")]),
    ] {
        assert_eq!(run(arguments, variables).status.code(), Some(2));
    }
    let help = run(&["--help"], &[]);
    assert!(help.status.success() && String::from_utf8_lossy(&help.stdout).contains("--admin-listen"));
    let version = format!("xacml-rust-server {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(run(&["--version"], &[]).stdout, version.as_bytes());
}

#[test]
fn the_health_check_asks_a_running_server() {
    let folder = folder_with(&permits());
    let mut server = Server::start(&folder, &[]);
    let (address, admin) = (server.address.to_string(), server.admin.to_string());
    let check = |arguments: &[&str]| {
        let ask = |what: &str| run(&[&["--health-check", what], arguments].concat(), &[]).status.code();
        let (live, ready) = (ask("live"), ask("ready"));
        assert_eq!(live, ready, "{arguments:?}");
        live
    };
    assert_eq!(check(&["--listen", &address]), Some(0));
    let all = format!("0.0.0.0:{}", server.address.port());
    assert_eq!(check(&["--listen", &all, "--insecure-listen"]), Some(0));
    assert_eq!(check(&["--admin-listen", &admin]), Some(0));
    // The health check can't use TLS.
    assert_eq!(check(&["--listen", &address, "--tls-cert", "/c", "--tls-key", "/k"]), Some(1));
    server.signal("TERM");
    server.end();
    assert_eq!(check(&["--listen", &address]), Some(1));
}

#[test]
fn an_address_that_others_reach_must_be_meant() {
    let folder = folder_with(&permits());
    let name = folder.to_str().expect("a name");
    let policies = ("XACML_SERVER_POLICIES", name);
    let mut local = Server::start_by_environment(&[policies, ("XACML_SERVER_LISTEN", "127.0.0.1:0")]);
    local.signal("INT");
    assert!(local.end().success());
    local.wait_for_log("stopping");
    assert!(!local.log().contains("WARN"), "{}", local.log());
    let all = ("XACML_SERVER_LISTEN", "0.0.0.0:0");
    assert_eq!(run(&[], &[policies, all]).status.code(), Some(2));
    let server = Server::start_by_environment(&[policies, all, ("XACML_SERVER_INSECURE_LISTEN", "true")]);
    server.wait_for_log("clients aren't authenticated");
    server.wait_for_log("there's no TLS");
}

#[test]
fn settings_come_from_a_file_too() {
    let folder = folder_with(&permits());
    let file = folder.join(".settings");
    let settings = format!("policies = {}\nlisten = 127.0.0.1:0\nlog-format = json\n", folder.display());
    write(&file, settings).expect("a file");
    let name = file.to_str().expect("a name");
    let server = Server::start_by_environment(&[("XACML_SERVER_CONFIG", name), ("XACML_SERVER_LOG_LEVEL", "debug")]);
    let answer = server.decide(&with_string("a", false));
    assert!(is(&answer.body, "Permit", "ok"));
    server.wait_for_log(&format!("\"decision_id\":\"{}\"", answer.header("decision-id").expect("an ID")));
    for line in server.log().lines() {
        assert!(line.starts_with("{\"timestamp\":\"20") && line.ends_with('}'), "{line}");
    }
}

#[test]
fn a_server_without_files_for_its_connections_does_not_start() {
    let folder = folder_with(&permits());
    let run = |connections: &str| {
        let command = format!(
            "ulimit -n 200; exec {} --policies {} --listen 127.0.0.1:0 --connections {connections}",
            env!("CARGO_BIN_EXE_xacml-rust-server"),
            folder.display(),
        );
        let mut child = Command::new("sh").args(["-c", &command]).stderr(Stdio::piped()).spawn().expect("it runs");
        let mut line = String::new();
        BufReader::new(child.stderr.take().expect("its log")).read_line(&mut line).expect("a line");
        if line.contains("policies loaded") {
            child.kill().expect("it runs");
        }
        (line, child.wait().expect("its end").code())
    };
    let (line, code) = run("101");
    assert!(line.contains("needs a limit of 201 open files, but this process has 200"), "{line}");
    assert_eq!(code, Some(1));
    assert!(run("100").0.contains("policies loaded"));
}
