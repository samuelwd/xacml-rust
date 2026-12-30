//! Runs conformance cases in the format of the OASIS XACML 3.0 suite against
//! `xacml-rust`, and compares each answer with the expected one.
//!
//! The OASIS suite isn't in this repository. Set `XACML_SUITE` to its folder
//! to run it. `docs/conformance.md` lists the cases that are known to differ. A
//! run fails if a case differs and isn't in that list, or if a case in the list
//! no longer differs in the same way.

#![warn(missing_docs)]

mod answer;
#[cfg(feature = "json")]
mod json;
mod suite;

use std::collections::BTreeMap;
use std::path::Path;

pub use answer::Answer;
pub use suite::{Case, cases, pdp_from};
use xacml_rust::{Decision, IndividualRequest, Pdp, Request, Response};

/// The result of one case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The whole answer matches the expected one.
    Agrees,
    /// The policy was refused when it was loaded. The suite expects
    /// `Indeterminate`, and its special instructions for the case allow a
    /// refusal instead. The text is the error.
    RefusedAsAllowed(String),
    /// The answer doesn't match the expected one.
    Differs {
        /// The parts that differ, or `refused at load`.
        what: String,
        /// Those parts of the expected answer.
        expected: String,
        /// Those parts of the actual answer.
        found: String,
        /// Whether the library returns more `Permit` decisions than the suite
        /// expects. This always makes the run fail.
        over_permits: bool,
    },
}

/// What differs if a policy doesn't load.
const REFUSED: &str = "refused at load";

/// Runs one case with and without the library's indexes, and with each of its
/// two XML readers. With the feature `json`, also runs it as a JSON request. A
/// case with policy references runs with a `PolicyProvider` too.
///
/// # Errors
///
/// Returns a message if the case can't be read, or if any of these ways gives a
/// different answer from the others.
pub fn run(case: &Case) -> Result<Verdict, String> {
    let expected = Answer::read(&case.response)?;
    let pdp = match suite::pdp(case, None, false) {
        Ok(pdp) => pdp,
        Err(error) if case.has_special_instructions && expected.is_indeterminate() => {
            return Ok(Verdict::RefusedAsAllowed(error.to_string()));
        }
        Err(error) => {
            return Ok(Verdict::Differs {
                what: REFUSED.into(),
                expected: expected.decisions(),
                found: error.to_string(),
                over_permits: false,
            });
        }
    };
    let response = pdp.respond_to_xml(&case.request).map_err(|stopped| stopped.to_string())?;
    // Writes the response as XML and reads it again, which also tests the writer.
    let found = Answer::read(&response.to_xml().map_err(|error| error.to_string())?)?;
    let whole = Request::from_xml_whole(&case.request, pdp.request_limits());
    if whole.is_ok() != Request::from_xml(&case.request, pdp.request_limits()).is_ok() {
        return Err("the two readers do not agree on whether the request can be read".into());
    }
    for (index_from, plain_bags) in [(1, false), (1, true), (usize::MAX, false), (usize::MAX, true)] {
        let pdp = suite::pdp(case, Some(index_from), plain_bags).map_err(|error| error.to_string())?;
        let read_whole = whole.as_ref().ok().map(|request| pdp.respond(request));
        for response in [Some(pdp.respond_to_xml(&case.request)), read_whole].into_iter().flatten() {
            let response = response.map_err(|stopped| stopped.to_string())?;
            let parts = found.differences(&Answer::read(&response.to_xml().map_err(|error| error.to_string())?)?);
            if !parts.is_empty() {
                let parts = parts.join(", ");
                return Err(format!("indexed from {index_from}, plain bags {plain_bags}: it differs in {parts}"));
            }
        }
    }
    if let Ok(request) = &whole {
        check_observed(&pdp, request)?;
    }
    if !case.references.is_empty() {
        let repository = suite::Repository(case.references.clone());
        let pdp = pdp_from(case, repository).map_err(|error| error.to_string())?;
        let response = pdp.respond_to_xml(&case.request).map_err(|stopped| stopped.to_string())?;
        let parts = found.differences(&Answer::read(&response.to_xml().map_err(|error| error.to_string())?)?);
        if !parts.is_empty() {
            return Err(format!("with a policy provider: it differs in {}", parts.join(", ")));
        }
    }
    #[cfg(feature = "json")]
    json::check(case, &pdp, &response, &found)?;
    let parts = expected.differences(&found);
    if parts.is_empty() {
        return Ok(Verdict::Agrees);
    }
    Ok(Verdict::Differs {
        what: parts.join(", "),
        over_permits: found.over_permits(&expected),
        expected: expected.describe(&parts),
        found: found.describe(&parts),
    })
}

/// Checks that `respond_with` and `respond` agree and that the callback sees
/// each result once, in order. For separate results, compares the individual
/// request's attributes with those included in the result.
fn check_observed(pdp: &Pdp, request: &Request) -> Result<(), String> {
    let text = |response: &Response| response.to_xml().map_err(|error| error.to_string());
    // With `include_in_result`, each result lists the attributes that it is about.
    let mut request = request.clone();
    let attributes = request.groups.iter_mut().flat_map(|group| &mut group.attributes);
    attributes.for_each(|attribute| attribute.include_in_result = true);
    let mut seen = Vec::new();
    let observed = pdp.respond_with(&request, |outcome, requests| {
        let of_one = |one: &IndividualRequest<'_>| -> Vec<String> {
            one.attributes().map(|(category, attribute)| format!("{category} {attribute:?}")).collect()
        };
        seen.push((outcome.clone(), requests.iter().map(of_one).collect::<Vec<_>>()));
    });
    let (observed, plain) = match (observed, pdp.respond(&request)) {
        (Ok(observed), Ok(plain)) => (observed, plain),
        (Err(_), Err(_)) if seen.is_empty() => return Ok(()),
        _ => return Err("respond and respond_with differ in what stops them".into()),
    };
    if text(&observed)? != text(&plain)? {
        return Err("the response of respond_with differs".into());
    }
    let shown: Vec<_> = seen.iter().map(|(outcome, _)| outcome).collect();
    if format!("{shown:?}") != format!("{:?}", observed.results) {
        return Err("respond_with doesn't show each result once, in their order".into());
    }
    for (outcome, requests) in seen.iter().filter(|_| !request.combined_decision) {
        let groups = outcome.attributes.iter();
        let mut included: Vec<String> = groups
            .flat_map(|group| group.attributes.iter().map(|attribute| format!("{} {attribute:?}", group.category)))
            .collect();
        let [saw] = &requests[..] else { return Err("respond_with shows several requests for a result".into()) };
        let mut saw = saw.clone();
        included.sort_unstable();
        saw.sort_unstable();
        // A result for an error in the request itself has no attributes.
        if saw != included && !(included.is_empty() && outcome.decision == Decision::Indeterminate) {
            return Err(format!("respond_with shows {saw:?} for a result about {included:?}"));
        }
    }
    Ok(())
}

/// A row in the table of known differences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    /// The parts that differ, in the same form as in [`Verdict::Differs`].
    pub what: String,
    /// The reason.
    pub reason: String,
}

/// Reads the table of known differences in `docs/conformance.md`, which is
/// between two marker comments. The keys are the names of the cases.
///
/// # Errors
///
/// Returns a message if the table is missing or a row isn't complete.
pub fn known(document: &str) -> Result<BTreeMap<String, Known>, String> {
    let table = document
        .split_once("<!-- known differences -->")
        .and_then(|(_, rest)| rest.split_once("<!-- end -->"))
        .ok_or("the document has no table of known differences")?
        .0;
    let mut rows = BTreeMap::new();
    for line in table.lines().filter(|line| line.starts_with('|')).skip(2) {
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        let [id, what, reason] = cells[..] else { return Err(format!("a row without three cells: {line}")) };
        if reason.is_empty() {
            return Err(format!("{id} is listed with no reason"));
        }
        let row = Known { what: what.to_owned(), reason: reason.to_owned() };
        if rows.insert(id.to_owned(), row).is_some() {
            return Err(format!("{id} is listed twice"));
        }
    }
    Ok(rows)
}

/// The results of a folder of cases, compared with the known differences.
#[derive(Debug, Default)]
pub struct Report {
    /// The number of cases that ran.
    pub cases: usize,
    /// The number of cases whose whole answer matches.
    pub agree: usize,
    /// The cases with [`Verdict::RefusedAsAllowed`], each with its error.
    pub refused_as_allowed: Vec<(String, String)>,
    /// The cases that differ in the way that the table lists.
    pub known: Vec<(String, Verdict)>,
    /// The number of cases whose policies loaded and whose XML and JSON
    /// requests were both accepted or both rejected. Zero without `json`.
    pub in_json: usize,
    /// The reasons that the run fails, one line for each. Empty if it passes.
    pub failures: Vec<String>,
}

/// Runs every case in a folder.
///
/// # Errors
///
/// Returns a message if the cases can't be read or a case can't be run.
pub fn run_folder(folder: &Path, known: &BTreeMap<String, Known>) -> Result<Report, String> {
    let mut report = Report::default();
    for case in cases(folder)? {
        report.cases += 1;
        let id = case.id.clone();
        let verdict = run(&case).map_err(|error| format!("{id}: {error}"))?;
        #[cfg(feature = "json")]
        if !matches!(&verdict, Verdict::RefusedAsAllowed(_))
            && !matches!(&verdict, Verdict::Differs { what, .. } if what == REFUSED)
        {
            report.in_json += usize::from(json::has_equal(&case));
        }
        match (&verdict, known.get(&id)) {
            (Verdict::Agrees, None) => report.agree += 1,
            (Verdict::RefusedAsAllowed(error), None) => report.refused_as_allowed.push((id, error.clone())),
            (Verdict::Differs { over_permits: true, expected, found, .. }, _) => {
                let line = format!("{id} PERMITS where the suite does not: expected {expected}, found {found}");
                report.failures.push(line);
            }
            (Verdict::Differs { what, .. }, Some(known)) if known.what == *what => report.known.push((id, verdict)),
            (Verdict::Differs { what, expected, found, .. }, listed) => {
                let listed = listed.map(|known| format!(" (listed as: {})", known.what)).unwrap_or_default();
                report.failures.push(format!("{id} differs in {what}{listed}: expected {expected}, found {found}"));
            }
            (_, Some(_)) => report.failures.push(format!("{id} is listed as known to differ, and does not")),
        }
    }
    Ok(report)
}

/// The number of cases in the OASIS suite's main folder.
pub const SUITE_CASES: usize = 487;
/// The number of cases in the OASIS suite's folder for deprecated features.
pub const DEPRECATED_CASES: usize = 72;
/// The number of this project's own cases.
pub const OWN_CASES: usize = 8;

impl Report {
    /// Makes the run fail if a folder holds more or fewer cases than it should.
    fn expect(mut self, cases: usize) -> Self {
        if self.cases != cases {
            self.failures.push(format!("{} cases ran, and there must be {cases}", self.cases));
        }
        self
    }
}

/// Runs the OASIS suite. The first report is for its main cases, and the second
/// for its cases of deprecated features.
///
/// The run fails if either folder has the wrong number of cases or the table
/// of known differences names a missing case. `scripts/suite.sh` checks that
/// the files haven't been changed.
///
/// # Errors
///
/// Returns a message if the suite can't be read or a case can't be run.
pub fn run_suite(folder: &Path, known: &BTreeMap<String, Known>) -> Result<[Report; 2], String> {
    let mut current = run_folder(folder, known)?.expect(SUITE_CASES);
    let deprecated = run_folder(&folder.join("xacml3.0-deprecated"), known)?.expect(DEPRECATED_CASES);
    for id in known.keys() {
        // A listed case is in `known`, or in a failure that begins with it.
        let seen = [&current, &deprecated].iter().any(|report| {
            report.known.iter().any(|(seen, _)| seen == id)
                || report.failures.iter().any(|line| line.split(' ').next() == Some(id))
        });
        if !seen {
            current.failures.push(format!("{id} is listed, and the suite has no such case"));
        }
    }
    Ok([current, deprecated])
}

/// Runs this project's own cases, which have no known differences.
///
/// # Errors
///
/// Returns a message if the cases can't be read or a case can't be run.
pub fn run_own() -> Result<Report, String> {
    Ok(run_folder(own_cases(), &BTreeMap::new())?.expect(OWN_CASES))
}

/// Returns the folder with this project's own cases.
pub fn own_cases() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/own"))
}
