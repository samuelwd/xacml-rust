//! Loads the input as a policy, a zero byte, and a request, and decides twice.
//!
//! The target fails if the library panics or overflows the stack, if one of the
//! quick ways gives another answer than the plain one, if the response isn't
//! XML, if a policy without a Permit rule permits, if a combined decision is a
//! Permit that not every decision is, or if an attribute of another namespace is
//! taken for XACML's own. `fuzz/README.md` says how to run it.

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

/// All of an answer but its steps, which depend on the way. That a way ran
/// out of them is no answer.
fn answer(response: Result<Response, BudgetExceeded>) -> Option<String> {
    let mut response = response.ok()?;
    response.results.iter_mut().for_each(|result| result.steps = 0);
    Some(format!("{:?}", response.results))
}

/// Adds an attribute of another namespace, with a name of XACML's, somewhere in
/// the policy and in the request. Each must then be refused, or mean the same.
fn foreign_attributes_change_nothing(policy: &str, xml: &str) {
    // Which attribute, and where, goes by the input (FNV-1a).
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

/// One Permit for several decisions is given only when each of them is a Permit
/// with nothing to fulfil (Multiple Decision Profile, section 4).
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

    // No index over the policies, one wherever it can be, and as by default;
    // each with bags that are only read through, and with quick searches.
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
        // What one evaluation keeps for the next changes nothing.
        let again = answer(pdp.respond(&request));
        assert_eq!(once, again);
        if let (Some(plain), Some(once)) = (&plain, &once) {
            assert_eq!(plain, once, "indexed from {index_from:?}, plain bags {plain_bags}");
        }
        plain = plain.or(once);
    }
});
