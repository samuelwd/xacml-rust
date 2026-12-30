//! The results of a run: a row for each case, and a table of all rows.

use std::fmt;

use serde_json::{Value, json};

/// How binding a requirement is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Weight {
    /// The specification leaves the behavior open or contradicts itself. The
    /// finding says which behavior was seen.
    Note,
    /// The specification recommends the behavior (SHOULD, RECOMMENDED), or a
    /// standard that it builds on has the rule.
    Should,
    /// The specification requires the behavior.
    Must,
}

/// One difference between a response and what the specification says, or a note
/// about the response.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    /// How binding the requirement is.
    pub weight: Weight,
    /// What was seen, and what was expected.
    pub text: String,
}

/// The author of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The AuthZEN working group, in its certification scenario. The case is
    /// named after the section in the scenario.
    WorkingGroup,
    /// This project. The name begins with `AR-`.
    Own,
}

/// The result of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The implementation met every requirement and recommendation.
    Pass,
    /// The implementation didn't follow a recommendation.
    Warn,
    /// The implementation didn't meet a requirement.
    Fail,
    /// The case wasn't run. The row contains the reason.
    Skip,
}

/// One case and its findings.
#[derive(Clone, Debug)]
pub struct Row {
    /// The case's name.
    pub id: &'static str,
    /// The section of the specification. For a case of the working group, the
    /// section of its scenario.
    pub section: &'static str,
    /// What the case tests.
    pub title: &'static str,
    /// The differences and notes that the case found.
    pub findings: Vec<Finding>,
    /// Why the case wasn't run.
    pub skipped: Option<String>,
}

impl Row {
    /// Returns the author of the case.
    pub fn origin(&self) -> Origin {
        origin(self.id)
    }

    /// Returns the result of the case. A failure takes precedence over a
    /// warning, and a warning over a skip. Notes don't affect the result.
    pub fn verdict(&self) -> Verdict {
        match self.findings.iter().map(|finding| finding.weight).max() {
            Some(Weight::Must) => Verdict::Fail,
            Some(Weight::Should) => Verdict::Warn,
            _ if self.skipped.is_some() => Verdict::Skip,
            _ => Verdict::Pass,
        }
    }
}

pub(crate) fn origin(id: &str) -> Origin {
    if id.starts_with("AR-") {
        Origin::Own
    } else {
        Origin::WorkingGroup
    }
}

/// The rows of a run, in the order of the cases.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// A one-line description of what was tested.
    pub subject: String,
    /// One row for each case.
    pub rows: Vec<Row>,
}

impl Report {
    /// Returns the number of cases by `origin` that have this result.
    pub fn count(&self, origin: Origin, verdict: Verdict) -> usize {
        self.rows
            .iter()
            .filter(|row| row.origin() == origin && row.verdict() == verdict)
            .count()
    }

    /// Returns the cases that have this result.
    pub fn having(&self, verdict: Verdict) -> impl Iterator<Item = &Row> {
        self.rows.iter().filter(move |row| row.verdict() == verdict)
    }

    /// Returns whether no case failed and, if `strict` is `true`, no case has a
    /// warning. Skipped cases don't count.
    pub fn passed(&self, strict: bool) -> bool {
        self.rows.iter().all(|row| match row.verdict() {
            Verdict::Fail => false,
            Verdict::Warn => !strict,
            Verdict::Pass | Verdict::Skip => true,
        })
    }

    /// Returns the report as JSON, for use by other programs.
    pub fn to_json(&self) -> Value {
        let rows: Vec<Value> = self
            .rows
            .iter()
            .map(|row| {
                json!({
                    "id": row.id,
                    "section": row.section,
                    "title": row.title,
                    "result": word(row.verdict()),
                    "skipped": row.skipped,
                    "findings": row.findings.iter().map(|finding| json!({
                        "weight": weight(finding.weight),
                        "text": finding.text,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        json!({"subject": self.subject, "cases": rows})
    }
}

fn word(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Pass => "pass",
        Verdict::Warn => "warn",
        Verdict::Fail => "FAIL",
        Verdict::Skip => "skip",
    }
}

fn weight(weight: Weight) -> &'static str {
    match weight {
        Weight::Must => "must",
        Weight::Should => "should",
        Weight::Note => "note",
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}\n", self.subject)?;
        let wide = |pick: fn(&Row) -> &str| {
            self.rows
                .iter()
                .map(|row| pick(row).len())
                .max()
                .unwrap_or(0)
        };
        let (ids, sections) = (wide(|row| row.id), wide(|row| row.section));
        for row in &self.rows {
            writeln!(
                f,
                "{:4}  {:ids$}  {:sections$}  {}",
                word(row.verdict()),
                row.id,
                row.section,
                row.title
            )?;
            if let Some(why) = &row.skipped {
                writeln!(f, "        not run: {why}")?;
            }
            for finding in &row.findings {
                writeln!(f, "        {}: {}", weight(finding.weight), finding.text)?;
            }
        }
        writeln!(f)?;
        for (origin, name) in [
            (Origin::WorkingGroup, "The working group's cases"),
            (Origin::Own, "Our own cases (AR-)"),
        ] {
            let count = |verdict| self.count(origin, verdict);
            writeln!(
                f,
                "{name:25}  {} passed, {} warned, {} failed, {} not run",
                count(Verdict::Pass),
                count(Verdict::Warn),
                count(Verdict::Fail),
                count(Verdict::Skip)
            )?;
        }
        Ok(())
    }
}

/// Collects the findings of one case.
#[derive(Debug, Default)]
pub(crate) struct Check {
    pub(crate) findings: Vec<Finding>,
    pub(crate) skipped: Option<String>,
}

impl Check {
    pub(crate) fn say(&mut self, weight: Weight, text: impl Into<String>) {
        let finding = Finding {
            weight,
            text: text.into(),
        };
        if !self.findings.contains(&finding) {
            self.findings.push(finding);
        }
    }

    pub(crate) fn must(&mut self, held: bool, text: impl FnOnce() -> String) {
        if !held {
            self.say(Weight::Must, text());
        }
    }

    pub(crate) fn should(&mut self, held: bool, text: impl FnOnce() -> String) {
        if !held {
            self.say(Weight::Should, text());
        }
    }

    pub(crate) fn note(&mut self, text: impl Into<String>) {
        self.say(Weight::Note, text);
    }

    pub(crate) fn skip(&mut self, why: impl Into<String>) {
        self.skipped = Some(why.into());
    }
}

/// Returns the first 160 characters of a text on one line, for a finding.
pub(crate) fn brief(text: &str) -> String {
    let mut line: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(160)
        .collect();
    if text.chars().nth(160).is_some() {
        line.push_str("...");
    }
    line
}
