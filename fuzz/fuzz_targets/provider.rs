//! Generates policies that refer to each other, and a provider that returns them or
//! makes an error in some of its calls.
//!
//! The target fails if the library panics, or if a build succeeds although the
//! provider made an error. It also fails if the policies of a correct provider give
//! different answers than the same policies added with `reference`, or if a failed
//! reload changes an answer. `fuzz/README.md` describes how to run it.

#![no_main]

mod choices;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use choices::Choices;
use xacml_rust::{
    BrokenReferences, Combining, Limits, LookupError, Pdp, PdpBuilder, PolicyProvider, PolicyReference, ProvidedPolicy,
    ReloadablePdp, Request, Value, category,
};

const NAMESPACE: &str = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
const VERSIONS: [&str; 5] = ["1", "1.0", "1.10", "1.9", "2.0"];
const PATTERNS: [&str; 7] = ["1", "1.*", "1.+", "*", "+", "2.0", "1.9"];

#[derive(Clone, Debug)]
struct Document {
    is_set: bool,
    id: &'static str,
    version: &'static str,
    xml: String,
}

fn document(choices: &mut Choices<'_>, number: usize) -> Document {
    let is_set = choices.below(2) == 1;
    let id = choices.one(&["a", "b", "c", "d"]);
    let version = choices.one(&VERSIONS);
    let xml = if is_set {
        let mut children = String::new();
        for _ in 0..choices.below(4) {
            let kind = choices.one(&["PolicyIdReference", "PolicySetIdReference"]);
            let mut versions = String::new();
            for name in ["Version", "EarliestVersion", "LatestVersion"] {
                if choices.below(4) == 1 {
                    versions += &format!(r#" {name}="{}""#, choices.one(&PATTERNS));
                }
            }
            children += &format!("<{kind}{versions}>{}</{kind}>", choices.one(&["a", "b", "c", "d"]));
        }
        let combining = choices.one(&["deny-overrides", "permit-overrides", "permit-unless-deny"]);
        format!(
            r#"<PolicySet xmlns="{NAMESPACE}" PolicySetId="{id}" Version="{version}"
            PolicyCombiningAlgId="urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:{combining}"><Description
            >{number}</Description><Target/>{children}</PolicySet>"#
        )
    } else {
        let effect = choices.one(&["Permit", "Deny"]);
        let value = choices.below(3);
        format!(
            r#"<Policy xmlns="{NAMESPACE}" PolicyId="{id}" Version="{version}"
            RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides"><Description
            >{number}</Description><Target><AnyOf><AllOf><Match
            MatchId="urn:oasis:names:tc:xacml:1.0:function:integer-greater-than-or-equal"><AttributeValue
            DataType="http://www.w3.org/2001/XMLSchema#integer">{value}</AttributeValue><AttributeDesignator
            Category="{}" AttributeId="n" DataType="http://www.w3.org/2001/XMLSchema#integer" MustBePresent="false"/>
            </Match></AllOf></AnyOf></Target><Rule RuleId="r" Effect="{effect}"/></Policy>"#,
            category::SUBJECT
        )
    };
    Document { is_set, id, version, xml }
}

/// What a provider does in each call, and what it returned.
struct State {
    roots: Vec<Document>,
    library: Vec<Document>,
    /// What to do in each call to `policy`. After the end, the provider is correct.
    script: Mutex<Vec<u8>>,
    calls: AtomicUsize,
    /// Whether the provider made an error that every build must report.
    was_wrong: AtomicBool,
    /// The references for which the provider returned nothing.
    had_none: Mutex<Vec<PolicyReference>>,
    gave: Mutex<Vec<Document>>,
}

#[derive(Clone)]
struct Provider(Arc<State>);

impl State {
    /// Returns the newest document that matches, as `PolicyReference::newest` selects
    /// it, or `None` if none matches. Returns an error if `newest` does.
    fn honest(&self, wanted: &PolicyReference) -> Result<Option<&Document>, LookupError> {
        let of_name = || self.library.iter().filter(|one| one.is_set == wanted.is_set && wanted.id == *one.id);
        let newest = wanted.newest(of_name().map(|one| one.version))?;
        Ok(newest.and_then(|version| of_name().find(|one| one.version == version)))
    }

    /// Returns whether a reference leads to none of the returned documents. A
    /// reference for which the provider returned nothing can still lead to a
    /// document that it returned for another one.
    fn is_missing(&self) -> bool {
        let gave = self.gave.lock().unwrap();
        self.had_none.lock().unwrap().iter().any(|wanted| {
            let fits = |version| wanted.newest([version]).is_ok_and(|newest| newest.is_some());
            !gave.iter().any(|one| one.is_set == wanted.is_set && wanted.id == *one.id && fits(one.version))
        })
    }

    fn wrong(&self) {
        self.was_wrong.store(true, SeqCst);
    }
}

impl PolicyProvider for Provider {
    fn roots(&self, _: &Limits) -> Result<Vec<ProvidedPolicy>, LookupError> {
        Ok(self.0.roots.iter().map(|one| one.xml.as_str().into()).collect())
    }

    fn policy(&self, wanted: &PolicyReference) -> Result<Option<ProvidedPolicy>, LookupError> {
        let state = &self.0;
        let call = state.calls.fetch_add(1, SeqCst);
        let action = state.script.lock().unwrap().get(call).copied().unwrap_or_default();
        let honest = state.honest(wanted).inspect_err(|_| state.wrong())?;
        let none = || {
            state.had_none.lock().unwrap().push(wanted.clone());
            Ok(None)
        };
        let give = |one: Option<&Document>| {
            let Some(one) = one else { return none() };
            state.gave.lock().unwrap().push(one.clone());
            Ok(Some(one.xml.as_str().into()))
        };
        match action {
            // Another kind of document, or another name.
            200..=219 => {
                let other = state.library.iter().find(|one| one.is_set != wanted.is_set || wanted.id != *one.id);
                if other.is_some() {
                    state.wrong();
                }
                give(other.or(honest))
            }
            // A version that the reference doesn't accept.
            220..=229 => {
                let named = |one: &&Document| one.is_set == wanted.is_set && wanted.id == *one.id;
                let fits = |one: &&Document| wanted.newest([one.version]).is_ok_and(|newest| newest.is_some());
                let other = state.library.iter().filter(named).find(|one| !fits(one));
                if other.is_some() {
                    state.wrong();
                }
                give(other.or(honest))
            }
            230..=239 => {
                state.wrong();
                Err("no connection".into())
            }
            240..=249 => {
                state.wrong();
                let cut = honest.map_or("", |one| &one.xml[..one.xml.len() / 2]);
                Ok(Some(cut.into()))
            }
            250.. => none(),
            _ => give(honest),
        }
    }
}

fn builder(broken: BrokenReferences) -> PdpBuilder {
    Pdp::builder().combine_roots(Combining::DenyOverrides).broken_references(broken)
}

/// Returns the decisions for a few requests, each with the policies that applied.
fn answers(pdp: &Pdp) -> Vec<String> {
    (0..4)
        .map(|number| {
            let mut request = Request::new().with(category::SUBJECT, "n", [Value::from(number)]);
            request.return_policy_ids = true;
            let outcome = pdp.decide(&request).expect("so few policies take few steps");
            let names: Vec<_> = outcome.policies.iter().map(|name| (&name.id, &name.version, name.is_set)).collect();
            format!("{:?} {:?} {names:?}", outcome.decision, outcome.status.code)
        })
        .collect()
}

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let mut choices = Choices::new(input);
    let count = 1 + choices.below(8);
    let mut library: Vec<_> = (0..count).map(|number| document(&mut choices, number)).collect();
    let roots = library.split_off(library.len() - 1 - choices.below(2).min(library.len() - 1));
    let script: Vec<u8> = (0..8).map(|_| choices.byte()).collect();
    let state = |script: Vec<u8>| {
        Provider(Arc::new(State {
            roots: roots.clone(),
            library: library.clone(),
            script: Mutex::new(script),
            calls: AtomicUsize::new(0),
            was_wrong: AtomicBool::new(false),
            had_none: Mutex::default(),
            gave: Mutex::default(),
        }))
    };
    for broken in [BrokenReferences::Refuse, BrokenReferences::Indeterminate] {
        // A provider that is always correct, and the same policies added with
        // `reference`.
        let honest = state(Vec::new());
        let provided = builder(broken).policy_provider(honest.clone()).build();
        let added = roots.iter().fold(builder(broken), |builder, one| builder.root(&one.xml));
        let added = library.iter().fold(added, |builder, one| builder.reference(&one.xml)).build();
        match (&provided, &added) {
            (Ok(provided), Ok(added)) => assert_eq!(answers(provided), answers(added), "the same policies"),
            // This can happen, for example, if two documents that nothing refers to
            // have the same ID and version. The provider never loads them.
            (Ok(_), Err(_)) => {}
            (Err(error), Ok(_)) => panic!("a provider that does what it should: {error}"),
            (Err(_), Err(_)) => {}
        }
        if provided.is_ok() {
            assert!(!honest.0.was_wrong.load(SeqCst), "an error of the provider was passed over");
        }

        let faulty = state(script.clone());
        let built = builder(broken).policy_provider(faulty.clone()).build();
        if built.is_ok() {
            assert!(!faulty.0.was_wrong.load(SeqCst), "a fault of the provider was passed over");
            let may_miss = broken == BrokenReferences::Indeterminate;
            assert!(may_miss || !faulty.0.is_missing(), "a missing policy was passed over");
        }

        // The provider makes no errors in the first load, and can make some in the
        // second.
        let changing = state(Vec::new());
        let Ok(pdp) = ReloadablePdp::new(builder(broken).policy_provider(changing.clone())) else { continue };
        let before = answers(&pdp.current());
        assert_eq!(before, answers(provided.as_ref().expect("it loaded")));
        changing.0.calls.store(0, SeqCst);
        changing.0.script.lock().unwrap().clone_from(&script);
        if pdp.reload().is_err() {
            assert_eq!(answers(&pdp.current()), before, "a reload that failed");
        } else {
            assert!(!changing.0.was_wrong.load(SeqCst), "a fault of the provider was passed over");
            assert_eq!(answers(&pdp.current()), answers(built.as_ref().expect("it built")));
        }
    }
});
