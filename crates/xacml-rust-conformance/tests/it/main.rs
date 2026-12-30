//! Runs the conformance suite as a test, and tests the runner's own rules.

use std::collections::BTreeMap;
use std::path::Path;

use xacml_rust::PolicyFolder;
use xacml_rust_conformance::{Answer, cases, known, own_cases, pdp_from, run_own, run_suite};

const KNOWN: &str = include_str!("../../../../docs/conformance.md");

/// Skips if `XACML_SUITE` is unset. `cargo test` hides the output of passing
/// tests, so `scripts/check.sh` reports the skipped suite at its end.
#[test]
fn the_suite_agrees_but_for_the_listed_cases() {
    let Some(folder) = std::env::var_os("XACML_SUITE") else {
        eprintln!("SKIPPED: XACML_SUITE is not set, so the OASIS conformance suite was not run");
        return;
    };
    let known = known(KNOWN).expect("the table can be read");
    for report in run_suite(Path::new(&folder), &known).expect("the suite can be read") {
        assert_eq!(report.failures, Vec::<String>::new());
        assert_eq!(report.cases, report.agree + report.refused_as_allowed.len() + report.known.len());
    }
}

/// Runs the cases of core spec 7.15 with a repository in files, as their
/// instructions require. [`run_suite`] uses a repository in memory.
#[test]
fn the_reference_cases_agree_with_a_folder() {
    let Some(suite) = std::env::var_os("XACML_SUITE") else {
        eprintln!("SKIPPED: XACML_SUITE is not set, so the OASIS conformance suite was not run");
        return;
    };
    let cases = cases(Path::new(&suite)).expect("the suite can be read");
    let cases: Vec<_> = cases.into_iter().filter(|case| !case.references.is_empty()).collect();
    assert_eq!(cases.iter().map(|case| &*case.id).collect::<Vec<_>>(), ["IIE001", "IIE002", "IIE003"]);
    for case in cases {
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("repository").join(&case.id);
        std::fs::create_dir_all(folder.join("references")).expect("a folder");
        for (at, xml) in case.references.iter().enumerate() {
            std::fs::write(folder.join(format!("references/{at}.xml")), xml).expect("a file");
        }
        let pdp = pdp_from(&case, PolicyFolder::new(folder)).expect("the policies load");
        let found = pdp.respond_to_xml(&case.request).expect("within the budget").to_xml().expect("a response");
        let differences =
            Answer::read(&case.response).expect("a response").differences(&Answer::read(&found).expect("a response"));
        assert_eq!(differences, Vec::<&str>::new(), "{}", case.id);
    }
}

/// An incomplete copy of the suite must fail, even if every case in the copy
/// agrees.
#[test]
fn a_part_of_the_suite_fails() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("part");
    let deprecated = folder.join("xacml3.0-deprecated");
    std::fs::create_dir_all(&deprecated).expect("a folder");
    for file in std::fs::read_dir(own_cases()).expect("the folder") {
        let path = file.expect("a file").path();
        for copy in [&folder, &deprecated] {
            std::fs::copy(&path, copy.join(path.file_name().expect("a name"))).expect("a copy");
        }
    }
    let [current, deprecated] = run_suite(&folder, &BTreeMap::new()).expect("the cases can be read");
    assert_eq!(current.failures, ["8 cases ran, and there must be 487"]);
    assert_eq!(deprecated.failures, ["8 cases ran, and there must be 72"]);
}

/// This project's own cases have no known differences, so all of them must
/// agree.
#[test]
fn every_case_of_our_own_agrees_and_says_whose_it_is() {
    let report = run_own().expect("the cases can be read");
    assert_eq!(report.failures, Vec::<String>::new());
    assert_eq!(report.agree, report.cases);
    for file in std::fs::read_dir(own_cases()).expect("the folder") {
        let path = file.expect("a file").path();
        if path.extension().is_some_and(|extension| extension == "xml") {
            let text = std::fs::read_to_string(&path).expect("a case");
            assert!(text.contains("NOT an OASIS case."), "{}", path.display());
            assert!(path.file_name().is_some_and(|name| name.to_string_lossy().starts_with("XR-")));
        }
    }
}

#[test]
fn every_listed_case_has_a_reason() {
    assert!(!known(KNOWN).expect("the table can be read").is_empty());
    let table =
        |row: &str| format!("<!-- known differences -->\n| Case | What | Why |\n|---|---|---|\n{row}\n<!-- end -->");
    assert!(known(&table("| A | decision | why |")).is_ok());
    assert!(known(&table("| A | decision |  |")).is_err());
    assert!(known(&table("| A | decision | why |\n| A | decision | why |")).is_err());
}

fn answer(decision: &str, rest: &str) -> Answer {
    let result = format!("<Result><Decision>{decision}</Decision>{rest}</Result>");
    let xacml = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
    Answer::read(&format!("<Response xmlns=\"{xacml}\">{result}</Response>")).expect("a response")
}

#[test]
fn only_a_response_of_xacml_is_read() {
    for other in ["", " xmlns=\"urn:other\""] {
        assert!(Answer::read(&format!("<Response{other}><Result/></Response>")).is_err());
    }
}

#[test]
fn permitting_too_much_is_seen() {
    for other in ["Deny", "Indeterminate", "NotApplicable"] {
        assert!(answer("Permit", "").over_permits(&answer(other, "")));
        assert!(!answer(other, "").over_permits(&answer("Permit", "")));
    }
}

#[test]
fn obligations_are_compared_by_type_and_value() {
    let obligation = |kind: &str, value: &str| {
        answer(
            "Permit",
            &format!(
                "<Obligations><Obligation ObligationId=\"o\"><AttributeAssignment AttributeId=\"a\" \
                 DataType=\"http://www.w3.org/2001/XMLSchema#{kind}\">{value}</AttributeAssignment>\
                 </Obligation></Obligations>"
            ),
        )
    };
    assert!(obligation("integer", "5").differences(&obligation("integer", " +5 ")).is_empty());
    assert_eq!(obligation("integer", "5").differences(&obligation("string", "5")), ["obligations"]);
    assert_eq!(obligation("integer", "5").differences(&obligation("integer", "6")), ["obligations"]);
    assert_eq!(obligation("integer", "5").differences(&answer("Permit", "")), ["obligations"]);
}

/// An ID or a value can contain the punctuation that separates the items of a list
/// when a difference is printed.
#[test]
fn one_text_does_not_equal_several() {
    let assignment = |id: &str, more: &str, value: &str| {
        format!(
            "<AttributeAssignment AttributeId=\"{id}\" {more} \
             DataType=\"http://www.w3.org/2001/XMLSchema#string\">{value}</AttributeAssignment>"
        )
    };
    let obligation = |id: &str, inside: &str| format!("<Obligation ObligationId=\"{id}\">{inside}</Obligation>");
    let obligations = |inside: &str| answer("Permit", &format!("<Obligations>{inside}</Obligations>"));
    let differ = |one: &str, other: &str| {
        assert_eq!(obligations(one).differences(&obligations(other)), ["obligations"], "{one}\n{other}");
    };
    differ(&(obligation("a", "") + &obligation("b", "")), &obligation("a {}; b", ""));
    differ(
        &obligation("o", &(assignment("a", "", "1") + &assignment("b", "", "2"))),
        &obligation("o", &assignment("a", "", "1, b - - = String:2")),
    );
    differ(&obligation("o", &assignment("a", "Issuer=\"-\"", "1")), &obligation("o", &assignment("a", "", "1")));
    let policies = |ids: &[&str]| {
        let ids: String =
            ids.iter().map(|id| format!("<PolicyIdReference Version=\"1\">{id}</PolicyIdReference>")).collect();
        answer("Permit", &format!("<PolicyIdentifierList>{ids}</PolicyIdentifierList>"))
    };
    assert_eq!(policies(&["a", "b"]).differences(&policies(&["a 1; PolicyIdReference b"])), ["policy list"]);
}

/// A comment inside an element isn't part of its value.
#[test]
fn a_comment_does_not_change_a_response() {
    assert!(answer("Per<!--not -->mit", "").differences(&answer("Permit", "")).is_empty());
    assert_eq!(answer("<!--Permit-->Deny", "").differences(&answer("Permit", "")), ["decision"]);
}
