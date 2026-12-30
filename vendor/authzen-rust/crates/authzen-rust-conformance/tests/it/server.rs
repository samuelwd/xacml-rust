//! Tests that the server suite passes a correct server and finds each fault.

use std::collections::BTreeSet;

use authzen_rust_conformance::{
    report::{Origin, Report, Row, Verdict},
    server::{self, Area, Fixture, Settings},
    table::Table,
    tls::Authority,
};

use crate::pdp::{Fault, Pdp};

fn run(pdp: Pdp) -> Report {
    let mut settings = Settings::new(String::new());
    settings.identifier.clone_from(&pdp.identifier);
    settings.authorization.clone_from(&pdp.authorization);
    let listener = pdp.start(None);
    settings.base_url = listener.url();
    server::run(&settings).expect("the server answers")
}

fn ids(report: &Report, verdict: Verdict) -> BTreeSet<&'static str> {
    report.having(verdict).map(|row| row.id).collect()
}

#[test]
fn a_right_server_passes_everything() {
    let mut pdp = Pdp::new(None);
    pdp.authorization = Some("Bearer right".to_owned());
    let report = run(pdp);
    assert!(report.passed(true), "{report}");
    // The suite skips only this case, because this server doesn't sign
    // metadata.
    assert_eq!(
        ids(&report, Verdict::Skip),
        BTreeSet::from(["AR-M02"]),
        "{report}"
    );
    assert!(report.count(Origin::WorkingGroup, Verdict::Pass) > 60);
}

/// Section 8.2: a server may split the results of a search into pages even if
/// the request has no `page`.
#[test]
fn a_server_that_pages_by_itself_passes() {
    for size in [1, 10] {
        let mut pdp = Pdp::new(None);
        pdp.page_size = Some(size);
        let report = run(pdp);
        assert!(report.passed(true), "{size}: {report}");
    }
}

/// Section 8.3 defines no order for the results, and allows a result to be
/// returned twice.
#[test]
fn a_server_without_an_order_that_repeats_results_passes() {
    for size in [None, Some(5)] {
        let mut pdp = Pdp::new(None);
        pdp.page_size = size;
        pdp.untidy = true;
        let report = run(pdp);
        assert!(report.passed(true), "{size:?}: {report}");
    }
}

/// A server may reject `null` in place of a default, or deny the evaluation.
/// Checks that AR-B04 passes for both, and that its notes say which of the two
/// the server did.
#[test]
fn null_for_a_default_may_be_refused_or_denied_and_the_note_says_which() {
    for (denies, expected) in [
        (false, "subject: refused"),
        (true, "subject: the evaluation is denied"),
    ] {
        let mut pdp = Pdp::new(None);
        pdp.denies_null = denies;
        let report = run(pdp);
        let row = report.rows.iter().find(|row| row.id == "AR-B04").unwrap();
        assert_eq!(row.verdict(), Verdict::Pass, "{:?}", row.findings);
        let notes: Vec<_> = row
            .findings
            .iter()
            .map(|finding| finding.text.as_str())
            .collect();
        assert!(notes.contains(&expected), "{notes:?}");
        assert!(!notes.iter().any(|note| note.contains("default")));
    }
}

#[test]
fn over_tls_and_without_metadata() {
    let authority = Authority::new().unwrap();
    let mut pdp = Pdp::new(None);
    pdp.metadata = false;
    let listener = pdp.start(Some(authority.server()));
    let mut settings = Settings::new(listener.url());
    settings.ca_pem = Some(authority.pem().to_owned());
    let report = server::run(&settings).unwrap();
    // Section 9 recommends metadata, so the suite gives one warning. It tests
    // the other areas at the default paths.
    assert!(report.passed(false), "{report}");
    assert_eq!(ids(&report, Verdict::Warn), BTreeSet::from(["c-6-6"]));
    let skipped = BTreeSet::from(["AR-M01", "AR-M02", "AR-M03", "c-6-2", "c-6-3", "c-6-4"]);
    let left_out = |row: &&Row| skipped.contains(row.id);
    for row in report.rows.iter().filter(left_out) {
        assert_eq!(row.verdict(), Verdict::Skip, "{}", row.id);
        let why = row.skipped.as_deref().unwrap();
        assert_eq!(why, "the server has no metadata (status 404)");
    }
}

#[test]
fn the_working_groups_fixture_alone_is_enough_for_its_cases() {
    let mut pdp = Pdp::new(None);
    pdp.table = Table::certification();
    let mut settings = Settings::new(String::new());
    settings.identifier.clone_from(&pdp.identifier);
    settings.fixture = Fixture::Certification;
    let listener = pdp.start(None);
    settings.base_url = listener.url();
    let report = server::run(&settings).unwrap();
    assert!(report.passed(true), "{report}");
    assert_eq!(
        report.count(Origin::WorkingGroup, Verdict::Skip),
        0,
        "{report}"
    );
}

#[test]
fn no_server_is_no_pass() {
    assert!(server::run(&Settings::new("http://127.0.0.1:1")).is_err());
    assert!(server::run(&Settings::new("pdp.example.com")).is_err());
}

/// Checks that a server whose metadata has no search endpoint doesn't pass the
/// cases about searches: the suite can't run them.
#[test]
fn cases_about_searches_are_skipped_without_searches() {
    let mut pdp = Pdp::new(Some(Fault::NoSearchEndpoints));
    pdp.authorization = Some("Bearer right".to_owned());
    let report = run(pdp);
    let skipped = ids(&report, Verdict::Skip);
    for row in &report.rows {
        let search = ["AR-S", "AR-P", "c-4-"]
            .iter()
            .any(|start| row.id.starts_with(start));
        assert_eq!(
            search || row.id == "AR-M02",
            skipped.contains(row.id),
            "{}",
            row.id
        );
    }
}

/// Checks that AR-M04 tests the endpoints in a run with only the area
/// `Discovery`.
#[test]
fn the_version_is_tested_with_the_metadata_alone() {
    let pdp = Pdp::new(Some(Fault::NoVersion));
    let mut settings = Settings::new(String::new());
    settings.identifier.clone_from(&pdp.identifier);
    settings.areas = BTreeSet::from([Area::Discovery]);
    let listener = pdp.start(None);
    settings.base_url = listener.url();
    let report = server::run(&settings).unwrap();
    assert!(ids(&report, Verdict::Warn).contains("AR-M04"), "{report}");
}

/// Checks that the note of AR-E06 calls a response a deny only if it is one.
#[test]
fn a_failed_evaluation_is_called_a_deny_only_if_it_is_one() {
    let mut pdp = Pdp::new(Some(Fault::FailurePermits));
    pdp.authorization = Some("Bearer right".to_owned());
    let report = run(pdp);
    let row = report.rows.iter().find(|row| row.id == "AR-E06").unwrap();
    let texts: Vec<_> = row
        .findings
        .iter()
        .map(|finding| finding.text.as_str())
        .collect();
    assert_eq!(texts, ["a permit"]);
}

/// Each fault, a case that must find it, and the result of that case: a failure
/// if the specification requires the behavior, or a warning if it recommends
/// it.
const FAULTS: &[(Fault, &str, Verdict)] = {
    use Fault::*;
    use Verdict::{Fail, Warn};
    &[
        (AlwaysPermits, "c-2-2-2", Fail),
        (AlwaysDenies, "c-2-2-1", Fail),
        (StringDecision, "c-2-3-1", Fail),
        (ContextIsString, "c-2-3-2", Fail),
        (WrongContentType, "c-5-2", Fail),
        (CreatedStatus, "c-2-2-1", Fail),
        (MissingIsDeny, "c-2-4-1.subject", Fail),
        (Unprocessable, "c-2-4-1.subject", Fail),
        (AcceptsAnyType, "c-2-4-3", Fail),
        (AcceptsAnyType, "AR-T02", Fail),
        (NullIsMissing, "AR-F06", Fail),
        (NoRequestId, "c-2-5-1", Fail),
        (NoRequestIdOnRefusal, "AR-T06", Fail),
        (TrimsRequestId, "AR-T05", Fail),
        (AnswersGet, "AR-T04", Warn),
        (RefusesUnknown, "c-2-2-9", Fail),
        (AnyCase, "AR-J04", Fail),
        (LastDuplicateWins, "AR-J05", Warn),
        (IgnoresTrailing, "AR-J08", Fail),
        (IgnoresProperties, "c-2-2-6", Fail),
        (IgnoresContext, "AR-E04", Fail),
        (IgnoresType, "AR-E02", Fail),
        (FoldsIdentifiers, "AR-E03", Fail),
        (FailurePermits, "AR-E06", Fail),
        (FailureFailsBatch, "AR-B15", Warn),
        (MergesDefaults, "AR-B02", Fail),
        (KeepsDefaultContext, "AR-B03", Fail),
        (ReversesBatch, "c-3-3-2", Fail),
        (DropsLast, "c-3-3-1", Fail),
        (BatchForNone, "c-3-4-3", Fail),
        (TopLevelDecision, "c-3-3-4", Warn),
        (IgnoresSemantic, "c-3-5-2", Fail),
        (IncompleteItemIsDeny, "c-3-4-1", Fail),
        (StopsTooSoon, "AR-B13", Fail),
        (FiltersById, "c-4-2-3", Fail),
        (LeaksTypes, "c-4-2-1", Fail),
        (FindsTooMuch, "AR-S01", Fail),
        (FindsTooMuch, "AR-S05", Warn),
        (NoResultsMember, "c-4-2-1", Fail),
        (UnknownIsError, "c-4-6-2.subject", Fail),
        (NoToken, "c-4-5-4", Fail),
        (TokenAtEnd, "AR-P01", Fail),
        (NullToken, "c-4-5-3", Fail),
        (LoopsPages, "AR-P01", Fail),
        (IgnoresLimit, "AR-P01", Fail),
        (AnyToken, "AR-P02", Warn),
        (PageLast, "AR-P13", Warn),
        (WrongIdentifier, "c-6-3", Fail),
        (MetadataFails, "c-6-6", Fail),
        (MetadataFails, "c-6-2", Fail),
        (MetadataIsText, "c-6-2", Fail),
        (HttpEndpoint, "c-6-4", Fail),
        (EmptyCapabilities, "AR-M01", Fail),
        (NullMetadata, "AR-M01", Fail),
        (UnsignedMetadata, "AR-M02", Fail),
        (NoAuthentication, "AR-A01", Fail),
        (ForbiddenStatus, "AR-A02", Fail),
        (NoChallenge, "AR-A03", Warn),
        (RefusesNullProperty, "AR-E09", Warn),
        (RefusesPageMember, "AR-P12", Fail),
        (RefusesChunks, "AR-T09", Warn),
        (GoesOn, "AR-B13", Warn),
        (GoesOn, "AR-B14", Warn),
        (NoPageAtEnd, "AR-P01", Fail),
        (DiesOfGet, "AR-T04", Warn),
        (NullIsTwo, "AR-B04", Fail),
        (LosesBetweenPages, "AR-S02", Fail),
        (DropsStrangers, "AR-A05", Fail),
        (CreatedStatus, "AR-T07", Fail),
        (CreatedStatus, "AR-T10", Fail),
        (CreatedStatus, "AR-P13", Fail),
        (AlwaysDenies, "AR-T01", Fail),
        (AlwaysDenies, "AR-T11", Fail),
        (AlwaysDenies, "c-3-2-1", Fail),
        (AlwaysDenies, "c-5-2", Fail),
        (NoResultsMember, "c-5-2", Fail),
        (NoResultsMember, "AR-M03", Fail),
        (NameHidesEntity, "AR-J02", Fail),
        (EmptyTypeIsRecord, "AR-F13", Fail),
        (EmptyIdIsRecord2, "AR-F13", Fail),
        (LargeIsDeny, "AR-J14", Fail),
        (LargeIsDeny, "AR-J15", Fail),
        (CutsLongBatch, "AR-B11", Fail),
        (OwnContextIsDeny, "c-3-2-6", Fail),
        (UnknownFindsNothing, "c-5-5", Fail),
        (StrangerFindsAll, "AR-S02", Fail),
        (StrangerFindsAll, "AR-S03", Fail),
        (FiltersByAnyId, "AR-S09", Fail),
        (ActionNameInId, "AR-S03", Fail),
        (OddPageFindsNothing, "AR-P06", Fail),
        (OddPageFindsNothing, "AR-P10", Fail),
        (OddPageFindsNothing, "AR-P11", Fail),
        (OddPageFindsNothing, "AR-P12", Fail),
        (ZeroLimitLacksResults, "AR-P07", Fail),
        (SixtyOnePages, "AR-P01", Fail),
        (EmptyChallenge, "AR-A03", Warn),
        (NoEvaluationEndpoint, "c-2-2-1", Fail),
        (NoVersion, "AR-M04", Warn),
        (BrokenSignature, "AR-M02", Fail),
    ]
};

#[test]
fn every_fault_is_found() {
    let mut wrong = Vec::new();
    for (fault, case, expected) in FAULTS {
        let mut pdp = Pdp::new(Some(*fault));
        pdp.authorization = Some("Bearer right".to_owned());
        let report = run(pdp);
        let row = report.rows.iter().find(|row| row.id == *case).unwrap();
        if row.verdict() != *expected || report.passed(true) {
            wrong.push(format!("{fault:?} at {case}: {:?}", row.findings));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
