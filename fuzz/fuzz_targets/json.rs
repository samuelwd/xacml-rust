//! Loads the input as a policy, a zero byte, and a request in JSON or in XML.
//!
//! The target fails if the library panics or overflows the stack, if it
//! accepts or writes a text that isn't JSON, if a policy without a Permit rule
//! permits, or if a request in XML means something else once it is written in
//! JSON. `fuzz/README.md` says how to run it.

#![no_main]

use std::sync::LazyLock;

use serde_json::Value as Json;
use serde_json::value::RawValue;
use xacml_rust::testing::compare_with_json;
use xacml_rust::{BudgetExceeded, Decision, Limits, Pdp, Request, Response, StatusCode, Value};

const BUDGET: u64 = 200_000;

/// A policy that denies every request.
static NEVER: LazyLock<Pdp> = LazyLock::new(|| {
    let policy = r#"<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="never" Version="1.0"
        RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/></Policy>"#;
    Pdp::builder().root(policy).budget(BUDGET).build().expect("the policy loads")
});

/// `serde_json` has no number over the range of a double, and an integer of
/// XACML may be over it.
fn is_json(text: &str) -> bool {
    match serde_json::from_str::<Json>(text) {
        Ok(_) => true,
        Err(error) => {
            error.to_string().starts_with("number out of range") && RawValue::from_string(text.to_owned()).is_ok()
        }
    }
}

/// The response in JSON is JSON. One is refused for its length, or for a
/// double that the profile has not (3.3.4).
fn written(response: &Response) {
    match response.to_json() {
        Ok(json) => assert!(is_json(&json), "{json}"),
        Err(error) => assert!(error.to_string().contains("which JSON cannot hold") || response.to_xml().is_err()),
    }
}

fn answer(response: Result<Response, BudgetExceeded>) -> Option<String> {
    Some(format!("{:?}", response.ok()?.results))
}

libfuzzer_sys::fuzz_target!(|input: &str| {
    let (policy, request) = input.split_once('\0').unwrap_or((input, ""));
    let limits = Limits::requests();
    let pdp = Pdp::builder().root(policy).budget(BUDGET).build().ok();

    if let Ok(read) = Request::from_json(request, &limits) {
        assert!(is_json(request), "it was accepted");
        let denied = NEVER.respond(&read);
        assert!(denied.is_ok_and(|response| response.results.iter().all(|one| one.decision != Decision::Permit)));
        // No double that the profile has not comes from a request.
        let mut values = read.groups.iter().flat_map(|group| &group.attributes).flat_map(|one| one.values());
        assert!(!values.any(|value| matches!(value, Value::Double(one) if !one.is_finite())));
    } else {
        let refused = NEVER.respond_to_json(request).expect("no step is taken").single().expect("one result");
        assert_eq!(refused.decision, Decision::Indeterminate);
        assert!(matches!(refused.status.code, StatusCode::SyntaxError | StatusCode::ProcessingError));
    }
    if let Some(pdp) = &pdp
        && let Ok(response) = pdp.respond_to_json(request)
    {
        written(&response);
    }

    // The same request in XML and in JSON. How it is written goes by the input
    // (FNV-1a).
    let way = input
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325, |sum: u64, byte| (sum ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3));
    let json = compare_with_json(request, &limits, way >> 32).unwrap_or_else(|error| panic!("{error}"));
    if let (Some(pdp), Some(json)) = (&pdp, json)
        && Request::from_xml(request, &limits).is_ok()
        && Request::from_json(&json, &limits).is_ok()
    {
        assert_eq!(answer(pdp.respond_to_xml(request)), answer(pdp.respond_to_json(&json)));
    }
});
