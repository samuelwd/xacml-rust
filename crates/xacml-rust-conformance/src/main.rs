//! Runs the OASIS suite and this project's own cases, and prints the counts
//! and every difference.
//!
//! Set `XACML_SUITE` to the folder of the suite. The exit code isn't 0 if a
//! case differs and `docs/conformance.md` doesn't list it, or if a listed case
//! no longer differs in the same way.

use std::path::Path;
use std::process::ExitCode;

use xacml_rust_conformance::{Report, Verdict, known, run_own, run_suite};

const KNOWN: &str = include_str!("../../../docs/conformance.md");

fn print(name: &str, report: &Report) {
    println!("{name}");
    println!("  cases:                      {}", report.cases);
    println!("  agree in every part:        {}", report.agree);
    println!("  refused at load, allowed:   {}", report.refused_as_allowed.len());
    println!("  known to differ:            {}", report.known.len());
    if cfg!(feature = "json") {
        println!("  the same in JSON:           {}", report.in_json);
    }
    println!("  failures:                   {}", report.failures.len());
    for (id, error) in &report.refused_as_allowed {
        println!("  allowed  {id}: {error}");
    }
    for (id, verdict) in &report.known {
        if let Verdict::Differs { what, expected, found, .. } = verdict {
            println!("  known    {id} ({what}): expected {expected}; found {found}");
        }
    }
    for failure in &report.failures {
        println!("  FAILURE  {failure}");
    }
}

fn run() -> Result<bool, String> {
    let folder = std::env::var_os("XACML_SUITE")
        .ok_or("XACML_SUITE is not set: it must name the folder of the OASIS XACML 3.0 conformance suite")?;
    let [current, deprecated] = run_suite(Path::new(&folder), &known(KNOWN)?)?;
    let own = run_own()?;
    print("OASIS XACML 3.0 conformance suite", &current);
    print("OASIS cases for what is planned for deprecation (core spec A.4)", &deprecated);
    print("Our own cases, not OASIS's (conformance/own)", &own);
    let reports = [current, deprecated, own];
    let failures: usize = reports.iter().map(|report| report.failures.len()).sum();
    let [current, deprecated, own] = reports.map(|report| report.cases);
    println!("The conformance suite ran: {current} cases, {deprecated} deprecated ones and {own} of our own.");
    println!(
        "{}",
        if failures == 0 { "It passed.".to_owned() } else { format!("It FAILED: {failures} failures, above.") }
    );
    Ok(failures == 0)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("the suite could not be run: {error}");
            ExitCode::from(2)
        }
    }
}
