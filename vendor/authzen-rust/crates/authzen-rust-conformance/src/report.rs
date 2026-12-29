//! What a run found: a row for each case, and the table of them.

use std::fmt;

use serde_json::{Value, json};

/// How binding what a case asks for is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Weight {
    /// The text leaves it open, or contradicts itself: which reading was seen.
    Note,
    /// The text recommends it (SHOULD, RECOMMENDED), or another standard that
    /// it rests on has the rule.
    Should,
    /// The text requires it.
    Must,
}

/// One difference between the answer and what the text asks for.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    /// How binding it is.
    pub weight: Weight,
    /// What was seen, and what was expected.
    pub text: String,
}

/// Who wrote a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The AuthZEN working group, in its certification scenario. The case has
    /// the name of the scenario's section.
    WorkingGroup,
    /// Us. The name begins with `AR-`.
    Own,
}

/// What became of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Everything asked for was seen.
    Pass,
    /// Something recommended was not.
    Warn,
    /// Something required was not.
    Fail,
    /// It was not run; the row says why.
    Skip,
}

/// One case and what it found.
#[derive(Clone, Debug)]
pub struct Row {
    /// The case's name.
    pub id: &'static str,
    /// The section of the specification or, for a case of the working group,
    /// of its scenario.
    pub section: &'static str,
    /// What it asks for.
    pub title: &'static str,
    /// Differences, and notes.
    pub findings: Vec<Finding>,
    /// Why it was not run.
    pub skipped: Option<String>,
}

impl Row {
    /// Who wrote the case.
    pub fn origin(&self) -> Origin {
        origin(self.id)
    }

    /// What became of it.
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
    /// What was tested, in a line.
    pub subject: String,
    /// One for each case.
    pub rows: Vec<Row>,
}

impl Report {
    /// How many cases of `origin` ended so.
    pub fn count(&self, origin: Origin, verdict: Verdict) -> usize {
        self.rows
            .iter()
            .filter(|row| row.origin() == origin && row.verdict() == verdict)
            .count()
    }

    /// The cases that ended so.
    pub fn having(&self, verdict: Verdict) -> impl Iterator<Item = &Row> {
        self.rows.iter().filter(move |row| row.verdict() == verdict)
    }

    /// Whether nothing required is missing and, if `strict`, nothing
    /// recommended either. A case that was not run doesn't count against it.
    pub fn passed(&self, strict: bool) -> bool {
        self.rows.iter().all(|row| match row.verdict() {
            Verdict::Fail => false,
            Verdict::Warn => !strict,
            Verdict::Pass | Verdict::Skip => true,
        })
    }

    /// The same as JSON, for a program.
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

/// Collects one case's findings.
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

/// The start of a text, on one line, for a finding.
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
