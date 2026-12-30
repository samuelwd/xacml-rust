//! Tests that `requirements.md` and the cases agree.

use std::collections::{BTreeMap, BTreeSet};

use authzen_rust_conformance::{client, server};

const TEXT: &str = include_str!("../../requirements.md");

fn cases() -> Vec<server::Description> {
    let mut cases = server::descriptions();
    cases.extend(client::descriptions());
    cases
}

/// Returns the rows of the tables: each requirement's number, and the cases in
/// the last column.
fn rows() -> BTreeMap<String, BTreeSet<String>> {
    TEXT.lines()
        .filter_map(|line| line.strip_prefix("| ")?.strip_suffix(" |"))
        .map(|line| line.split(" | ").collect::<Vec<_>>())
        .filter(|cells| {
            cells[0].len() > 1
                && cells[0].starts_with(['R', 'N'])
                && cells[0][1..].bytes().all(|byte| byte.is_ascii_digit())
        })
        .map(|cells| {
            let last = cells.last().copied().unwrap_or_default();
            let named = last
                .split(['`', ' ', ','])
                .filter(|word| word.starts_with("AR-") || word.starts_with("c-"));
            (cells[0].to_owned(), named.map(str::to_owned).collect())
        })
        .collect()
}

#[test]
fn each_requirement_names_the_cases_that_name_it() {
    let rows = rows();
    let mut named: BTreeMap<String, BTreeSet<String>> = rows
        .keys()
        .map(|row| (row.clone(), BTreeSet::new()))
        .collect();
    for case in cases() {
        for one in case.requirements {
            let row = named
                .get_mut(*one)
                .unwrap_or_else(|| panic!("{} names {one}, which has no row", case.id));
            row.insert(case.id.to_owned());
        }
    }
    for (row, listed) in &rows {
        assert_eq!(listed, &named[row], "{row}");
    }
}

#[test]
fn requirements_are_numbered_through() {
    let rows = rows();
    for letter in ['R', 'N'] {
        let count = rows.keys().filter(|row| row.starts_with(letter)).count();
        assert!((1..=count).all(|at| rows.contains_key(&format!("{letter}{at}"))));
        assert!(count > 10);
    }
}

#[test]
fn a_requirement_without_a_case_says_why() {
    let numbered = |line: &&str| {
        let rest = line
            .strip_prefix("| R")
            .or_else(|| line.strip_prefix("| N"));
        rest.is_some_and(|rest| rest.starts_with(|first: char| first.is_ascii_digit()))
    };
    for line in TEXT.lines().filter(numbered) {
        let last = line
            .trim_end_matches(" |")
            .rsplit(" | ")
            .next()
            .unwrap_or_default();
        assert!(last.contains('`') || last.starts_with("None: "), "{line}");
    }
}

#[test]
fn the_table_beside_the_official_suite_names_cases() {
    let cases = cases();
    let named: Vec<&str> = TEXT
        .lines()
        .filter(|line| line.starts_with("| `"))
        .filter_map(|line| line.split('`').nth(1))
        .collect();
    assert!(named.len() > 100);
    for name in named {
        assert!(cases.iter().any(|case| case.id == name), "{name}");
    }
}

#[test]
fn names_are_used_once_and_say_who_wrote_the_case() {
    let cases = cases();
    let names: BTreeSet<_> = cases.iter().map(|case| case.id).collect();
    assert_eq!(names.len(), cases.len());
    assert!(
        names
            .iter()
            .all(|name| name.starts_with("AR-") || name.starts_with("c-"))
    );
}
