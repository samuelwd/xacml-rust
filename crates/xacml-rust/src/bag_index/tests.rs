//! Compares the optimized searches of a bag with a simple search that only uses
//! the type's `equal`.

use super::*;
use crate::apply::{Bag, compare_bags, intersection, union};
use crate::datatype::DataType;
use crate::error::Failure;
use crate::function::BagFunction;
use crate::generate::{Random, TEXTS, bag, value};

const SEED: u64 = 20_261_223;

/// The simple search, whose result the others must match.
fn position(value: &Value, bag: &[Value]) -> Option<usize> {
    bag.iter().position(|member| value.same(member))
}

fn holds(value: &Value, bag: &[Value]) -> bool {
    position(value, bag).is_some()
}

/// Equal values have equal hashes. The test values of each type must include
/// some that are equal, except for types without an `equal` function.
#[test]
fn what_is_the_same_hashes_the_same() {
    let keys = RandomState::new();
    for (data_type, texts) in *TEXTS {
        let values: Vec<Value> = texts.iter().map(|text| Value::parse(data_type, text).unwrap()).collect();
        let mut alike = 0;
        for (index, one) in values.iter().enumerate() {
            for other in &values[index + 1..] {
                assert_eq!(one.same(other), other.same(one), "{one:?} {other:?}");
                if one.same(other) {
                    alike += 1;
                    assert_eq!(keys.hash_one(Same(one)), keys.hash_one(Same(other)), "{one:?} {other:?}");
                }
            }
        }
        let has_equal = !matches!(data_type, DataType::IpAddress | DataType::DnsName);
        assert_eq!(alike > 0, has_equal, "{data_type:?}");
    }
}

#[test]
fn an_index_finds_what_reading_through_finds() {
    let mut random = Random(SEED);
    let (mut found, mut not_found) = (0, 0);
    for round in 0..4000 {
        let (data_type, texts) = TEXTS[round % TEXTS.len()];
        let bag = bag(&mut random, data_type, texts);
        let index = BagIndex::new(&bag);
        for _ in 0..20 {
            let wanted = value(&mut random, data_type, texts);
            let expected = position(&wanted, &bag);
            assert_eq!(index.position(&wanted, &bag), expected, "seed {SEED} round {round}: {wanted:?} in {bag:?}");
            *if expected.is_some() { &mut found } else { &mut not_found } += 1;
        }
    }
    assert!(found > 10_000 && not_found > 10_000, "{found} {not_found}");
}

/// Returns the expected steps of a search, from the bag, the value, and the
/// number of the search in its evaluation.
fn steps(wanted: &Value, bag: &[Value], search: usize) -> u64 {
    let each = 1 + wanted.weight() / 256;
    let steps = if search < usize::from(READ_FIRST) || !is_long(bag) {
        position(wanted, bag).map_or(bag.len(), |at| at + 1) * each
    } else {
        let made: usize = bag.iter().map(|member| 1 + member.size() / 16).sum();
        1 + wanted.weight() / 16 + if search == usize::from(READ_FIRST) { made } else { 0 }
    };
    steps as u64
}

/// Each search must give the expected result and cost the expected number of
/// steps, whether or not an earlier evaluation built an index.
#[test]
fn searches_count_the_same_whatever_was_kept() {
    let mut random = Random(SEED);
    for round in 0..1500 {
        let (data_type, texts) = TEXTS[round % TEXTS.len()];
        let bag = bag(&mut random, data_type, texts);
        let kept = Searched::default();
        for _ in 0..8 {
            let times = Cell::new(0);
            let search = Search { bag: &bag, kept: &kept, times: &times };
            for number in 0..random.below(12) {
                let wanted = value(&mut random, data_type, texts);
                let case = || format!("seed {SEED} round {round} search {number}: {wanted:?} in {bag:?}");
                let expected = steps(&wanted, &bag, number);
                let budget = Budget::new(1_000_000);
                assert_eq!(search.holds(&wanted, &budget), Ok(holds(&wanted, &bag)), "{}", case());
                assert_eq!(budget.used(), expected, "{}", case());
                if expected > 0 {
                    // With one step fewer, the search stops, regardless of what
                    // was kept.
                    let times = Cell::new(number as u8);
                    let short = Search { bag: &bag, kept: &kept, times: &times };
                    let stopped = short.holds(&wanted, &Budget::new(expected - 1));
                    assert!(stopped.is_err(), "{}", case());
                }
            }
        }
    }
}

#[test]
fn bags_compare_as_reading_through_has_it() {
    let mut random = Random(SEED);
    let budget = Budget::new(u64::MAX);
    let mut answers = [0; 6];
    for round in 0..3000 {
        let (data_type, texts) = TEXTS[round % TEXTS.len()];
        let mut first = bag(&mut random, data_type, texts);
        let mut second = bag(&mut random, data_type, texts);
        if random.one_in(3) {
            // Otherwise, a long bag would hardly ever be a subset of another.
            second.extend(first.iter().rev().cloned());
        }
        if random.one_in(6) {
            first.extend(second.iter().cloned());
        }
        let case = || format!("seed {SEED} round {round}: {first:?} and {second:?}");
        // A bag of the request also has the data kept from earlier searches.
        let kept: [_; 2] = std::array::from_fn(|_| (Searched::default(), Cell::new(random.below(8) as u8)));
        let request = [random.one_in(2), random.one_in(2)];
        let side = |at: usize, values| Bag { values, kept: request[at].then_some((&kept[at].0, &kept[at].1)) };
        let (one, other) = (side(0, &first), side(1, &second));
        let subset = |first: &[Value], second: &[Value]| first.iter().all(|value| holds(value, second));
        for (at, function, expected) in [
            (0, BagFunction::Subset, subset(&first, &second)),
            (2, BagFunction::SetEquals, subset(&first, &second) && subset(&second, &first)),
            (4, BagFunction::AtLeastOneMemberOf, first.iter().any(|value| holds(value, &second))),
        ] {
            assert_eq!(compare_bags(function, one, other, &budget), Ok(expected), "{function:?} {}", case());
            answers[at + usize::from(expected)] += 1;
        }
        // Compared as texts, because NaN doesn't equal itself.
        let same = |got: Result<Vec<Value>, Failure>, expected: Vec<Value>, what: &str| {
            assert_eq!(format!("{:?}", got.unwrap()), format!("{expected:?}"), "{what} {}", case());
        };
        let mut both: Vec<Value> = Vec::new();
        for value in &first {
            if holds(value, &second) && !holds(value, &both) {
                both.push(value.clone());
            }
        }
        same(intersection(&first, other, &budget), both, "intersection");
        let mut all: Vec<Value> = Vec::new();
        for value in first.iter().chain(&second) {
            if !holds(value, &all) {
                all.push(value.clone());
            }
        }
        same(union([Ok(&first[..]), Ok(&second[..])], &budget), all, "union");
    }
    assert!(answers.iter().all(|times| *times > 200), "{answers:?}");
}

/// Neither values that are never found nor many equal values may fill one place
/// of the index after another.
#[test]
fn many_of_a_kind_are_as_quick_as_one() {
    for text in ["NaN", "1"] {
        let bag = vec![Value::parse(DataType::Double, text).unwrap(); 20_000];
        let index = BagIndex::new(&bag);
        assert!(index.places.used() <= 1);
        assert_eq!(index.position(&bag[0], &bag), position(&bag[0], &bag[..1]));
    }
}
