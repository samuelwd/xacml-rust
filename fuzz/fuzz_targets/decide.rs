//! Loads the input as a policy, a zero byte, and a request, and decides twice.
//!
//! The target fails if the library panics or overflows the stack, or if an
//! optimization gives a different answer than the plain evaluation. It also fails
//! if the response isn't XML, if a `deny-unless-permit` policy without rules permits,
//! if a combined decision is a Permit although one of the decisions isn't, or if an
//! attribute in another namespace is read as XACML's own. `fuzz/README.md`
//! describes how to run it.

#![no_main]

use std::sync::LazyLock;

use xacml_rust::testing::with_foreign_attribute;
use xacml_rust::{BudgetExceeded, Decision, Limits, Pdp, Request, Response};

const BUDGET: u64 = 200_000;

/// A policy that denies every request.
static NEVER: LazyLock<Pdp> = LazyLock::new(|| {
    let policy = r#"<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="never" Version="1.0"
        RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/></Policy>"#;
    Pdp::builder().root(policy).budget(BUDGET).build().expect("the policy loads")
});

/// Returns all of an answer except its steps, which differ between the ways to load
/// a policy. Returns `None` if the budget was exceeded.
fn answer(response: Result<Response, BudgetExceeded>) -> Option<String> {
    let mut response = response.ok()?;
    response.results.iter_mut().for_each(|result| result.steps = 0);
    Some(format!("{:?}", response.results))
}

/// Adds an attribute that has a XACML name and another namespace to the policy and
/// to the request. Each of them must then be refused or mean the same as before.
fn foreign_attributes_change_nothing(policy: &str, xml: &str) {
    // A hash of the input (FNV-1a) selects the attribute and its place.
    let choice = policy.bytes().chain(xml.bytes());
    let choice =
        choice.fold(0xcbf2_9ce4_8422_2325, |sum: u64, byte| (sum ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3));
    let limits = Limits::requests();
    let read = |xml: &str| Request::from_xml(xml, &limits).ok().map(|request| format!("{request:?}"));
    if let Some((_, changed)) = with_foreign_attribute(xml, choice)
        && let Some(request) = read(&changed)
    {
        assert_eq!(Some(request), read(xml), "a foreign attribute in a request");
    }
    let load = |policy: &str| Pdp::builder().root(policy).budget(BUDGET).build().ok();
    if let Some((_, changed)) = with_foreign_attribute(policy, choice)
        && let Some(changed) = load(&changed)
    {
        let pdp = load(policy).expect("a policy that loads with a foreign attribute loads without it");
        assert_eq!(
            answer(changed.respond_to_xml(xml)),
            answer(pdp.respond_to_xml(xml)),
            "a foreign attribute in a policy"
        );
    }
}

/// A combined decision is a Permit exactly if every decision is a Permit without
/// obligations or advice (Multiple Decision Profile, section 4).
fn a_combined_permit_is_for_all(pdp: &Pdp, request: &Request) {
    let mut request = request.clone();
    let [one, each] = [true, false].map(|combined| {
        request.combined_decision = combined;
        pdp.respond(&request)
    });
    let (Ok(one), Ok(each)) = (one, each) else { return };
    let is_permit = each.results.iter().all(|one| one.is_unconditional_permit() && one.advice.is_empty());
    let one = one.single().expect("a combined decision is one");
    assert_eq!(one.decision == Decision::Permit, is_permit, "a combined decision");
}

libfuzzer_sys::fuzz_target!(|input: &str| {
    let (policy, xml) = input.split_once('\0').unwrap_or((input, ""));
    let response = NEVER.respond_to_xml(xml);
    assert!(response.is_ok_and(|response| response.results.iter().all(|one| one.decision != Decision::Permit)));

    foreign_attributes_change_nothing(policy, xml);

    let limits = Limits::requests();
    let request = Request::from_xml(xml, &limits);
    let whole = Request::from_xml_whole(xml, &limits);
    assert_eq!(format!("{request:?}"), format!("{whole:?}"), "the quick reader and the whole one");
    let request = request.unwrap_or_default();

    // No index over the policies, an index wherever possible, and the default
    // setting. The first two are combined with bags that are only searched from
    // start to end, and with fast searches.
    let mut plain: Option<String> = None;
    for (index_from, plain_bags) in
        [(Some(usize::MAX), true), (Some(usize::MAX), false), (Some(1), true), (Some(1), false), (None, false)]
    {
        let mut builder = Pdp::builder().root(policy).budget(BUDGET).plain_bags(plain_bags);
        if let Some(children) = index_from {
            builder = builder.index_from(children);
        }
        let Ok(pdp) = builder.build() else {
            assert!(plain.is_none(), "whether a policy loads does not depend on the way");
            return;
        };
        let response = pdp.respond(&request);
        if plain.is_none() {
            a_combined_permit_is_for_all(&pdp, &request);
        }
        if plain.is_none()
            && let Ok(response) = &response
            && let Ok(written) = response.to_xml()
        {
            roxmltree::Document::parse(&written).expect("the response is XML");
        }
        let once = answer(response);
        // Data that an evaluation keeps for the next one must not change the
        // result.
        let again = answer(pdp.respond(&request));
        assert_eq!(once, again);
        if let (Some(plain), Some(once)) = (&plain, &once) {
            assert_eq!(plain, once, "indexed from {index_from:?}, plain bags {plain_bags}");
        }
        plain = plain.or(once);
    }
});
