//! Tests policies that a provider returns while the other policies are loaded.

use std::sync::{Arc, Mutex};

use xacml_rust::{
    BrokenReferences, Combining, Decision, Limits, LoadError, LoadErrorKind, LookupError, Outcome, Pdp, PdpBuilder,
    PolicyDocument, PolicyProvider, PolicyReference, ProvidedPolicy, Request, StatusCode,
};

use crate::support::{apply, policy, rule, set, string};

type Answer = Result<Option<ProvidedPolicy>, LookupError>;

/// A provider that calls a function for its answer, and records each reference.
struct Answers<F> {
    answer: F,
    asked: Arc<Mutex<Vec<String>>>,
}

impl<F: Fn(&PolicyReference) -> Answer + Send + Sync> PolicyProvider for Answers<F> {
    fn policy(&self, wanted: &PolicyReference) -> Answer {
        self.asked.lock().unwrap().push(wanted.to_string());
        (self.answer)(wanted)
    }
}

fn asks(builder: PdpBuilder, answer: impl Fn(&PolicyReference) -> Answer + Send + Sync + 'static) -> PdpBuilder {
    noting(builder, answer).0
}

fn noting(
    builder: PdpBuilder,
    answer: impl Fn(&PolicyReference) -> Answer + Send + Sync + 'static,
) -> (PdpBuilder, Arc<Mutex<Vec<String>>>) {
    let asked = Arc::default();
    (builder.policy_provider(Answers { answer, asked: Arc::clone(&asked) }), asked)
}

/// A provider that has these documents as rows, as a database would.
struct Store {
    /// Whether the document is a policy set, its identifier, its version, and its
    /// text.
    rows: Vec<(bool, String, String, String)>,
    roots: Vec<String>,
}

impl PolicyProvider for Store {
    fn policy(&self, wanted: &PolicyReference) -> Answer {
        let rows = || self.rows.iter().filter(|row| row.0 == wanted.is_set && *wanted.id == *row.1);
        let newest = wanted.newest(rows().map(|row| row.2.as_str()))?;
        Ok(rows().find(|row| Some(row.2.as_str()) == newest).map(|row| row.3.as_str().into()))
    }

    fn roots(&self, _: &Limits) -> Result<Vec<ProvidedPolicy>, LookupError> {
        Ok(self.roots.iter().map(|xml| xml.as_str().into()).collect())
    }
}

fn versioned(xml: &str, version: &str) -> String {
    xml.replace(r#"Version="1.0""#, &format!(r#"Version="{version}""#))
}

fn refers(to: &str) -> String {
    format!("<PolicyIdReference>{to}</PolicyIdReference>")
}

fn refers_to_set(to: &str) -> String {
    format!("<PolicySetIdReference>{to}</PolicySetIdReference>")
}

fn permit(id: &str) -> String {
    policy(id, "deny-overrides", &rule("Permit", ""))
}

fn deny(id: &str) -> String {
    policy(id, "deny-overrides", &rule("Deny", ""))
}

/// Returns every part of a result, including the steps.
fn all(outcome: &Outcome) -> String {
    format!("{outcome:?}")
}

/// Returns the result for an empty request, with the policies that applied.
fn outcome(pdp: &Pdp) -> Outcome {
    let mut request = Request::new();
    request.return_policy_ids = true;
    pdp.decide(&request).unwrap()
}

fn decision(builder: PdpBuilder) -> Result<Decision, LoadErrorKind> {
    builder.build().map(|pdp| outcome(&pdp).decision).map_err(|error| error.kind)
}

fn fault(builder: PdpBuilder) -> LoadError {
    builder.build().err().expect("a load error")
}

/// Core spec 5.10 to 5.13: every reference finds the same policy in a provider as
/// among the policies that were added with `reference`.
#[test]
fn a_provider_and_reference_give_the_same() {
    let versions = ["1.9", "1.10", "1.10.1", "2", "2.0", "03.4"];
    let patterns = ["1.+", "1.*", "*", "2.0", "1.10", "3.04", "+", "9"];
    let mut attributes = vec![String::new()];
    for name in ["Version", "EarliestVersion", "LatestVersion"] {
        attributes.extend(patterns.map(|pattern| format!(r#" {name}="{pattern}""#)));
    }
    for (from, to) in [("1.10", "2"), ("1.*", "2.+"), ("2.1", "2.0")] {
        attributes.push(format!(r#" EarliestVersion="{from}" LatestVersion="{to}""#));
        attributes.push(format!(r#" Version="1.+" EarliestVersion="{from}" LatestVersion="{to}""#));
    }
    let (mut found, mut missing) = (0, 0);
    for chosen in 1_u32..1 << versions.len() {
        let versions: Vec<&str> =
            versions.iter().enumerate().filter(|(at, _)| chosen >> at & 1 == 1).map(|(_, version)| *version).collect();
        for attributes in &attributes {
            let root =
                set("s", "deny-overrides", &refers("p").replacen("Reference", &format!("Reference{attributes}"), 1));
            let documents = versions.iter().map(|version| versioned(&permit("p"), version));
            let by_hand = documents.clone().fold(Pdp::builder().root(&*root), PdpBuilder::reference);
            let rows = documents.zip(&versions).map(|(xml, version)| (false, "p".into(), (*version).into(), xml));
            let provided = Pdp::builder().root(&*root).policy_provider(Store { rows: rows.collect(), roots: vec![] });
            match (by_hand.build(), provided.build()) {
                (Ok(by_hand), Ok(provided)) => {
                    found += 1;
                    assert_eq!(all(&outcome(&by_hand)), all(&outcome(&provided)), "{versions:?} {attributes}");
                }
                (Err(by_hand), Err(provided)) => {
                    missing += 1;
                    assert_eq!(by_hand.kind, LoadErrorKind::Reference);
                    assert_eq!((by_hand.kind, by_hand.line), (provided.kind, provided.line));
                }
                (one, other) => panic!("{versions:?} {attributes}: {:?} {:?}", one.is_ok(), other.is_ok()),
            }
        }
    }
    assert!(found > 500 && missing > 300, "{found} {missing}");
}

/// In a large load, the documents of a provider get the same share of the limit for
/// indexes as documents that were added with `reference`. Otherwise, the steps
/// would differ.
#[test]
fn many_policies_are_indexed_as_with_reference() {
    let ids: Vec<String> = (0..300).map(|at| format!("p{at}")).collect();
    let document = |id: &str| {
        let own = apply("string-is-in", &[&string(id), &crate::support::subject("team", false)]);
        policy(id, "deny-overrides", &rule("Permit", &own))
    };
    let middle = set("middle", "permit-overrides", &ids.iter().map(|id| refers(id)).collect::<String>());
    let root = set("s", "deny-overrides", &refers_to_set("middle"));
    let by_hand =
        ids.iter().fold(Pdp::builder().root(&*root).reference(&*middle), |builder, id| builder.reference(document(id)));
    let mut rows: Vec<_> = ids.iter().map(|id| (false, id.clone(), "1.0".to_owned(), document(id))).collect();
    rows.push((true, "middle".into(), "1.0".into(), middle));
    let (by_hand, provided) =
        (by_hand.build().unwrap(), Pdp::builder().policy_provider(Store { rows, roots: vec![root] }));
    let provided = provided.build().unwrap();
    for team in ["p0", "p299", "other"] {
        let request = crate::support::request("team", &[team]);
        let (by_hand, provided) = (by_hand.decide(&request).unwrap(), provided.decide(&request).unwrap());
        assert_eq!(all(&by_hand), all(&provided));
        assert!(provided.steps < 50, "{}", provided.steps);
    }
}

/// The provider is asked once in a build for each reference, wherever and however
/// often the reference occurs. It's never asked during a decision.
#[test]
fn a_reference_is_asked_for_once() {
    let twice = refers("p") + &refers(" p\n") + &refers_to_set("inner");
    let nested =
        set("nested", "deny-overrides", &(refers("p") + r#"<PolicyIdReference Version="1.+">p</PolicyIdReference>"#));
    let root = set("s", "deny-overrides", &(twice + &nested));
    let (builder, asked) =
        noting(Pdp::builder().root(root).reference(set("other", "deny-overrides", &refers("q"))), |wanted| {
            Ok(Some(match wanted.id.as_str() {
                "inner" => set("inner", "deny-overrides", &(refers("p") + &refers("r"))).into(),
                id => permit(id).into(),
            }))
        });
    let pdp = builder.build().unwrap();
    let expected =
        [r#"Policy "p""#, r#"PolicySet "inner""#, r#"Policy "p" Version="1.+""#, r#"Policy "q""#, r#"Policy "r""#];
    assert_eq!(*asked.lock().unwrap(), expected);
    assert_eq!(outcome(&pdp).decision, Decision::Permit);
    assert_eq!(asked.lock().unwrap().len(), expected.len(), "a decision asks for nothing");

    let (builder, asked) = noting(Pdp::builder().root(permit("p")), |_| Err("never asked".into()));
    assert_eq!(decision(builder), Ok(Decision::Permit));
    assert!(asked.lock().unwrap().is_empty());
}

/// "In the case that more than one matching version can be obtained, then the most
/// recent one SHOULD be used" (5.10). It doesn't matter for which reference the
/// version was obtained.
#[test]
fn each_reference_takes_the_newest_that_it_accepts() {
    let root = set(
        "s",
        "deny-overrides",
        &(refers("p")
            + r#"<PolicyIdReference Version="1.*">p</PolicyIdReference><PolicyIdReference LatestVersion="2">p</PolicyIdReference>"#),
    );
    let rows =
        ["1.2", "1.10", "3.0"].map(|version| (false, "p".into(), version.into(), versioned(&permit("p"), version)));
    let pdp = Pdp::builder().root(root).policy_provider(Store { rows: rows.into(), roots: vec![] }).build().unwrap();
    let versions = |pdp: &Pdp| -> Vec<String> {
        outcome(pdp).policies.iter().filter(|name| !name.is_set).map(|name| name.version.to_string()).collect()
    };
    assert_eq!(versions(&pdp), ["3.0", "1.10", "1.10"]);
}

/// A document that isn't the requested one is never used, and never counts as a
/// missing one.
#[test]
fn another_document_than_was_asked_for_is_an_error() {
    let root = |reference: &str| set("s", "permit-unless-deny", reference);
    let old = r#"<PolicyIdReference Version="1.*">p</PolicyIdReference>"#;
    for (reference, answer, found) in [
        (refers("p"), permit("q"), r#"the Policy "q" version "1.0" for the reference to Policy "p""#),
        (refers("p"), permit("P"), r#"the Policy "P" version "1.0" for the reference to Policy "p""#),
        (
            refers("p"),
            set("p", "deny-overrides", ""),
            r#"the PolicySet "p" version "1.0" for the reference to Policy "p""#,
        ),
        (refers_to_set("p"), permit("p"), r#"the Policy "p" version "1.0" for the reference to PolicySet "p""#),
        (
            old.into(),
            versioned(&permit("p"), "2.0"),
            r#"the Policy "p" version "2.0" for the reference to Policy "p" Version="1.*""#,
        ),
    ] {
        for broken in [BrokenReferences::Refuse, BrokenReferences::Indeterminate] {
            let answer = answer.clone();
            let builder = Pdp::builder().root(root(&reference)).broken_references(broken);
            let error = fault(asks(builder, move |_| Ok(Some(ProvidedPolicy::new(&*answer).with_source("row 7")))));
            assert_eq!(error.kind, LoadErrorKind::Provider);
            assert_eq!(error.message, format!("the policy provider returned {found}"));
            assert_eq!(error.document, Some(PolicyDocument::Provided("row 7".into())));
        }
    }
}

/// Two different documents for the same policy and version are ambiguous, so the
/// build fails. This can happen if a policy changes between two calls.
#[test]
fn two_documents_of_one_version_are_an_error() {
    let root = set("s", "deny-overrides", &(refers("p") + r#"<PolicyIdReference Version="+">p</PolicyIdReference>"#));
    for version in ["1.0", "01.0"] {
        let answer = move |wanted: &PolicyReference| {
            Ok(Some(if wanted.version.is_some() { versioned(&deny("p"), version) } else { permit("p") }.into()))
        };
        let error = fault(asks(Pdp::builder().root(&*root), answer));
        assert_eq!(error.kind, LoadErrorKind::Provider);
        assert!(error.message.contains("two different documents for Policy \"p\" Version=\"+\""), "{error}");
    }
    assert_eq!(decision(asks(Pdp::builder().root(root), |_| Ok(Some(permit("p").into())))), Ok(Decision::Permit));
}

/// The provider isn't asked for a policy whose identifier was added with
/// `reference`, whatever the version. Another source therefore can't replace that
/// policy unnoticed. A policy set with the same identifier doesn't count.
#[test]
fn what_was_added_by_hand_is_not_asked_for() {
    let newer = |_: &PolicyReference| Ok(Some(versioned(&permit("p"), "2.0").into()));
    let root = |attributes: &str| {
        set("s", "deny-overrides", &refers("p").replacen("Reference", &format!("Reference{attributes}"), 1))
    };
    let (builder, asked) = noting(Pdp::builder().root(root("")).reference(deny("p")), newer);
    assert_eq!(decision(builder), Ok(Decision::Deny));
    assert!(asked.lock().unwrap().is_empty());
    let (builder, asked) = noting(Pdp::builder().root(root(r#" Version="2.0""#)).reference(deny("p")), newer);
    let error = fault(builder);
    assert_eq!(error.kind, LoadErrorKind::Reference);
    assert!(error.message.contains("no version of \"p\" that was loaded fits"), "{error}");
    assert!(asked.lock().unwrap().is_empty());
    // A policy set can have the identifier of a policy (5.10, 5.11), and references
    // never lead to a root.
    let builder = Pdp::builder().root(root("")).root(deny("p")).combine_roots(Combining::PermitOverrides);
    assert_eq!(decision(asks(builder.reference(set("p", "deny-overrides", "")), newer)), Ok(Decision::Permit));
}

/// If a provider fails, it's unknown whether the policy exists. If the reference
/// became "Indeterminate" as in 7.15, a policy that denies could be missing for the
/// lifetime of the PDP.
#[test]
fn a_provider_that_fails_stops_the_build_and_a_missing_policy_need_not() {
    let root = set("s", "permit-unless-deny", &format!("\n{}", refers_to_set("inner")));
    let inner = |after: &str| set("inner", "deny-overrides", &(refers("p") + after));
    let answer = move |missing: Answer| {
        let missing = Mutex::new(Some(missing));
        move |wanted: &PolicyReference| match wanted.id.as_str() {
            "inner" => Ok(Some(inner("").into())),
            _ => missing.lock().unwrap().take().expect("asked once"),
        }
    };
    for broken in [BrokenReferences::Refuse, BrokenReferences::Indeterminate] {
        let builder = || Pdp::builder().root(&*root).broken_references(broken);
        let error = fault(asks(builder(), answer(Err("no connection".into()))));
        assert_eq!(error.kind, LoadErrorKind::Provider);
        assert_eq!(error.message, "the policy provider failed: no connection, for Policy \"p\"");
        assert_eq!(error.document, Some(PolicyDocument::Provided("PolicySet inner".into())), "where the reference is");
        assert_eq!(error.line, Some(3));
        assert!(error.to_string().ends_with("(line 3 of \"PolicySet inner\")"), "{error}");
        let missing = decision(asks(builder(), answer(Ok(None))));
        match broken {
            BrokenReferences::Refuse => assert_eq!(missing, Err(LoadErrorKind::Reference)),
            _ => assert_eq!(missing, Ok(Decision::Permit), "as `permit-unless-deny` has it"),
        }
    }
    // A reference that leads nowhere has the status of 7.15.
    let root = set("s", "deny-overrides", &refers("p"));
    let builder = Pdp::builder().root(root).broken_references(BrokenReferences::Indeterminate);
    let outcome = outcome(&asks(builder, |_| Ok(None)).build().unwrap());
    assert_eq!((outcome.decision, outcome.status.code), (Decision::Indeterminate, StatusCode::ProcessingError));
}

/// A provider's document is checked like one that was added with `reference`. If it
/// can't be parsed, or has no name or no valid version, the build fails. With
/// `BrokenReferences::Indeterminate`, an error in its rules only makes the reference
/// a broken one.
#[test]
fn a_faulty_document_of_a_provider_names_itself() {
    let root = set("s", "deny-overrides", &refers("p"));
    let with = |xml: &str, broken| {
        let xml = xml.to_owned();
        asks(Pdp::builder().root(&*root).broken_references(broken), move |_| Ok(Some(xml.as_str().into())))
    };
    let own = Some(PolicyDocument::Provided("Policy p".into()));
    let faults = [
        ("<Policy", LoadErrorKind::Xml, false),
        ("<Policy/>", LoadErrorKind::Syntax, false),
        (&*versioned(&permit("p"), "1.x"), LoadErrorKind::Syntax, false),
        (&*policy("p", "deny-overrides", &rule("Permit", &string("x"))), LoadErrorKind::Type, true),
        (&*policy("p", "deny-overrides", "<Rule/>"), LoadErrorKind::Syntax, true),
    ];
    for (xml, kind, may_be_broken) in faults {
        let error = fault(with(xml, BrokenReferences::Refuse));
        assert_eq!((error.kind, &error.document), (kind, &own), "{xml}");
        let broken = decision(with(xml, BrokenReferences::Indeterminate));
        assert_eq!(broken, if may_be_broken { Ok(Decision::Indeterminate) } else { Err(kind) }, "{xml}");
        // The result is the same with `reference`.
        let by_hand = Pdp::builder().root(&*root).broken_references(BrokenReferences::Indeterminate).reference(xml);
        assert_eq!(decision(by_hand), broken, "{xml}");
    }
    // The error is the first one in the document, even though the provider wasn't
    // asked for the rest.
    let root = set("s", "deny-overrides", &(refers("p") + r#"<PolicyIdReference Version="x">q</PolicyIdReference>"#));
    let (builder, asked) = noting(Pdp::builder().root(root), |_| Ok(Some(permit("p").into())));
    let error = fault(builder);
    assert!(error.message.contains("the version pattern \"x\""), "{error}");
    assert_eq!(asked.lock().unwrap().len(), 1);
}

/// Core spec 7.15: "The PDP MUST detect circular references".
#[test]
fn a_circle_through_the_provider_is_found() {
    let next = |wanted: &PolicyReference| {
        let next = match wanted.id.as_str() {
            "a" => "b",
            "b" => "c",
            _ => "a",
        };
        Ok(Some(set(&wanted.id, "deny-overrides", &refers_to_set(next)).into()))
    };
    let alone =
        |wanted: &PolicyReference| Ok(Some(set(&wanted.id, "deny-overrides", &refers_to_set(&wanted.id)).into()));
    let root = || Pdp::builder().root(set("a", "deny-overrides", &refers_to_set("b")));
    for error in [fault(asks(root(), next)), fault(asks(root(), alone))] {
        assert_eq!(error.kind, LoadErrorKind::Reference);
        assert!(error.message.contains("refers to itself"), "{error}");
    }
    let builder = root().broken_references(BrokenReferences::Indeterminate);
    assert_eq!(decision(asks(builder, next)), Ok(Decision::Indeterminate));
}

#[test]
fn a_chain_of_policies_has_an_end() {
    let next = |wanted: &PolicyReference| {
        let next = wanted.id.parse::<usize>().unwrap() + 1;
        Ok(Some(set(&wanted.id, "deny-overrides", &refers_to_set(&next.to_string())).into()))
    };
    let root = || Pdp::builder().root(set("s", "deny-overrides", &refers_to_set("0")));
    for broken in [BrokenReferences::Refuse, BrokenReferences::Indeterminate] {
        let (builder, asked) = noting(root().broken_references(broken), next);
        let error = fault(builder);
        assert_eq!((error.kind, asked.lock().unwrap().len()), (LoadErrorKind::Limit, 10_000), "{error}");
        assert_eq!(error.message, "more than 10000 policies from the policy provider");
    }
    // A chain that ends still has to stay within the maximum depth of all policies.
    let to = |last: usize| {
        move |wanted: &PolicyReference| {
            if wanted.id == *last.to_string() {
                Ok(Some(set(&wanted.id, "deny-overrides", "").into()))
            } else {
                next(wanted)
            }
        }
    };
    assert!(asks(root(), to(98)).build().is_ok());
    assert_eq!(fault(asks(root(), to(99))).kind, LoadErrorKind::Limit);
    // The limit counts every call to the provider, including those that return
    // nothing.
    let many: String = (0..10_001).map(|at| refers(&at.to_string())).collect();
    let builder = Pdp::builder().root(set("s", "deny-overrides", &many));
    let (builder, asked) = noting(builder.broken_references(BrokenReferences::Indeterminate), |_| Ok(None));
    assert_eq!((fault(builder).kind, asked.lock().unwrap().len()), (LoadErrorKind::Limit, 10_000));
}

#[test]
fn a_document_of_a_provider_is_held_to_the_limits() {
    let root = set("s", "deny-overrides", &refers("p"));
    let mut limits = Limits::policies();
    limits.document_bytes = root.len();
    let long = permit("p") + &" ".repeat(root.len());
    let error = fault(asks(Pdp::builder().limits(limits).root(root), move |_| Ok(Some(long.as_str().into()))));
    assert_eq!((error.kind, error.document), (LoadErrorKind::Limit, Some(PolicyDocument::Provided("Policy p".into()))));
}

#[test]
fn the_roots_of_a_provider_come_after_those_that_were_added() {
    let store = |roots: &[String]| Store { rows: vec![], roots: roots.to_vec() };
    assert_eq!(decision(Pdp::builder().policy_provider(store(&[permit("a")]))), Ok(Decision::Permit));
    assert_eq!(decision(Pdp::builder().policy_provider(store(&[]))), Err(LoadErrorKind::Syntax), "there is none");
    let both = || Pdp::builder().root(permit("a")).policy_provider(store(&[deny("b"), permit("c")]));
    assert_eq!(decision(both()), Err(LoadErrorKind::Syntax), "nothing says how to combine them");
    assert_eq!(decision(both().combine_roots(Combining::DenyOverrides)), Ok(Decision::Deny));
    assert_eq!(decision(both().combine_roots(Combining::FirstApplicable)), Ok(Decision::Permit));
    let error = fault(Pdp::builder().policy_provider(store(&[permit("a"), "<a/>".into()])));
    assert_eq!(error.document, Some(PolicyDocument::Provided("provided root 2".into())));

    struct Fails;
    impl PolicyProvider for Fails {
        fn policy(&self, _: &PolicyReference) -> Answer {
            Ok(None)
        }
        fn roots(&self, limits: &Limits) -> Result<Vec<ProvidedPolicy>, LookupError> {
            Err(format!("no more than {} bytes", limits.document_bytes).into())
        }
    }
    // The provider could have had more roots than the one that was added.
    let mut limits = Limits::policies();
    limits.document_bytes = 5000;
    let builder = Pdp::builder().root(permit("a")).limits(limits).policy_provider(Fails);
    let error = fault(builder.broken_references(BrokenReferences::Indeterminate));
    assert_eq!((error.kind, error.line, &error.document), (LoadErrorKind::Provider, None, &None));
    assert_eq!(error.message, "the policy provider failed: no more than 5000 bytes");
}

/// Tests `newest` directly. The tests above use it through [`Store`].
#[test]
fn the_newest_version_is_never_a_guess() {
    let ask = |versions: &'static [&'static str]| {
        let newest = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&newest);
        let root = r#"<PolicyIdReference EarliestVersion="1.9">p</PolicyIdReference>"#;
        let builder = asks(Pdp::builder().root(set("s", "deny-overrides", root)), move |wanted| {
            *kept.lock().unwrap() = Some(wanted.newest(versions.iter().copied()).map_err(|error| error.to_string()));
            Ok(None)
        });
        assert!(builder.build().is_err());
        let newest = newest.lock().unwrap().take();
        newest.expect("it was asked")
    };
    assert_eq!(ask(&[]), Ok(None));
    assert_eq!(ask(&["1.8", "1"]), Ok(None));
    assert_eq!(ask(&["1.9", "1.10", "1.8"]), Ok(Some("1.10")));
    assert_eq!(ask(&["1.8", "1.8", "2.0", "2", "1.9"]), Ok(Some("2.0")));
    assert_eq!(ask(&["1.9", "1.9", "2"]), Ok(Some("2")), "an older one that is there twice");
    for twice in [&["2.0", "2.0"][..], &["2.0", "1.9", "02.0"], &["1.9", "2.00", "2.0"]] {
        assert!(ask(twice).unwrap_err().contains("twice"), "{twice:?}");
    }
    for wrong in [&["2.0", "latest"][..], &["1.0-beta", "2.0"], &["", "2.0"], &["99999999999999999999"]] {
        assert!(ask(wrong).unwrap_err().contains("the version"), "{wrong:?}");
    }
}
