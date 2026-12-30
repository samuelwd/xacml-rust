//! Tests that the client suite passes a strict client and finds each fault.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use authzen_rust_conformance::{
    client::{self, Client, Connect, Settings, Target},
    report::{Report, Verdict},
};
use serde_json::Value;

use crate::pep::{Fault, factory};

fn settings() -> Settings {
    Settings {
        timeout: Duration::from_millis(1500),
        ..Settings::default()
    }
}

fn run(fault: Option<Fault>) -> Report {
    client::run(factory(fault), &settings()).unwrap()
}

#[test]
fn a_strict_client_passes_everything() {
    let report = run(None);
    assert!(report.passed(true), "{report}");
    assert_eq!(report.having(Verdict::Skip).count(), 0, "{report}");
}

/// Fetching all pages takes longer than the suite waits for one request.
#[test]
fn a_client_with_a_page_limit_may_take_its_time() {
    let report = run(Some(Fault::SlowPages));
    assert!(report.passed(true), "{report}");
}

#[test]
fn a_strict_client_passes_without_tls() {
    let plain = Settings {
        tls: false,
        ..settings()
    };
    let report = client::run(factory(None), &plain).unwrap();
    assert!(report.passed(true), "{report}");
    let skipped: BTreeSet<_> = report.having(Verdict::Skip).map(|row| row.id).collect();
    assert_eq!(
        skipped,
        BTreeSet::from([
            "AR-CD12", "AR-CD19", "AR-CD26", "AR-CE27", "AR-CT01", "AR-CT02", "AR-CT03"
        ])
    );
}

/// A client that implements only the required methods.
struct Least;
struct Never;

impl Connect for Least {
    fn connect(&self, _: &Target) -> Result<Box<dyn Client>, String> {
        Ok(Box::new(Never))
    }
}

impl Client for Never {
    fn evaluate(&mut self, _: &Value) -> Result<bool, String> {
        Err("always".to_owned())
    }
}

#[test]
fn a_client_without_batch_search_and_metadata_is_not_run_on_them() {
    let report = client::run(Arc::new(Least), &settings()).unwrap();
    let row = |id| {
        report
            .rows
            .iter()
            .find(|row| row.id == id)
            .unwrap()
            .verdict()
    };
    assert_eq!(row("AR-CB02"), Verdict::Skip);
    assert_eq!(row("AR-CS02"), Verdict::Skip);
    assert_eq!(row("AR-CD01"), Verdict::Skip);
    assert_eq!(row("AR-CD20"), Verdict::Skip);
    // Rejecting every response is safe, but such a client doesn't conform.
    assert_eq!(row("AR-CE11"), Verdict::Pass);
    assert_eq!(row("AR-CE01"), Verdict::Fail);
}

/// Each fault, a case that must find it, and the result of that case: a failure
/// if the specification requires the behavior, or a warning if it recommends
/// it.
const FAULTS: &[(Fault, &str, Verdict)] = {
    use Fault::*;
    use Verdict::{Fail, Warn};
    &[
        (MissingPermits, "AR-CE10", Fail),
        (TruthyPermits, "AR-CE11", Fail),
        (AnyCase, "AR-CE12", Fail),
        (ErrorIsDeny, "AR-CE11", Warn),
        (AnyStatus, "AR-CE20", Fail),
        (AnyType, "AR-CE22", Fail),
        (AnyJson, "AR-CE14", Fail),
        (FirstJson, "AR-CE15", Fail),
        (LastDuplicateWins, "AR-CE13", Warn),
        (LastDuplicateWins, "AR-CB13", Warn),
        (LastDuplicateWins, "AR-CD18", Warn),
        (FollowsRedirects, "AR-CE23", Fail),
        (FollowsRedirects, "AR-CD15", Fail),
        (SendsSecretsOn, "AR-CE23", Fail),
        (NoLimit, "AR-CE25", Warn),
        (NoTimeout, "AR-CE26", Warn),
        (NoVerification, "AR-CE27", Fail),
        (NoVerification, "AR-CT01", Fail),
        (NoVerification, "AR-CT02", Fail),
        (GivesUpTls, "AR-CT03", Fail),
        (NoCredentials, "AR-CR01", Fail),
        (Gets, "AR-CR01", Fail),
        (DropsProperties, "AR-CR01", Fail),
        (PadsBatch, "AR-CB05", Fail),
        (TopLevelWins, "AR-CB09", Fail),
        (ReversesBatch, "AR-CB02", Fail),
        (AnyLength, "AR-CB05", Warn),
        (AnyLength, "AR-CB06", Fail),
        (IgnoresSemantic, "AR-CB03", Fail),
        (LimitForgotten, "AR-CS02", Fail),
        (FirstPageOnly, "AR-CS02", Fail),
        (PartIsWhole, "AR-CS13", Warn),
        (AnyEntity, "AR-CS11", Warn),
        (AnyStatus, "AR-CS16", Fail),
        (EndlessPages, "AR-CS14", Warn),
        (AnyIdentifier, "AR-CD10", Fail),
        (AppendsWellKnown, "AR-CD02", Fail),
        (DefaultEndpoint, "AR-CD01", Fail),
        (HttpEndpoint, "AR-CD12", Fail),
        (HttpEndpoint, "AR-CD19", Fail),
        (ReadsForged, "AR-CD16", Fail),
        (PlainFirst, "AR-CD20", Fail),
        (AnySignature, "AR-CD21", Fail),
        (AnyIssuer, "AR-CD22", Fail),
        (AnySignedPdp, "AR-CD23", Fail),
        (Nested, "AR-CD24", Warn),
        (AnyTime, "AR-CD25", Fail),
        (HttpEndpoint, "AR-CD26", Fail),
        (PlainWithoutExp, "AR-CD27", Fail),
        (FallsBack, "AR-CD21", Warn),
        (FallsBack, "AR-CD22", Warn),
        (Panics, "AR-CE01", Fail),
        (ExtraPermit, "AR-CB04", Fail),
        (LaterIdIsEmpty, "AR-CR02", Warn),
    ]
};

#[test]
fn every_fault_is_found() {
    let mut faults: Vec<Fault> = Vec::new();
    for (fault, _, _) in FAULTS {
        if !faults.contains(fault) {
            faults.push(*fault);
        }
    }
    let wrong = std::sync::Mutex::new(Vec::new());
    for some in faults.chunks(8) {
        std::thread::scope(|scope| {
            for fault in some {
                let wrong = &wrong;
                scope.spawn(move || {
                    let report = run(Some(*fault));
                    for (_, case, expected) in FAULTS.iter().filter(|(own, _, _)| own == fault) {
                        let row = report.rows.iter().find(|row| row.id == *case).unwrap();
                        if row.verdict() != *expected || report.passed(true) {
                            let line = format!("{fault:?} at {case}: {:?}", row.findings);
                            wrong.lock().unwrap().push(line);
                        }
                    }
                });
            }
        });
    }
    let wrong = wrong.into_inner().unwrap();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
