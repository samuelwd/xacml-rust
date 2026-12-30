//! Finds a value in a bag, either by reading through the bag or with a hash
//! index. The index is made once the bag has been searched often enough to
//! justify its cost.
//!
//! The result is always the same as reading through the bag with
//! [`Value::same`], the type's `equal` function: the first value that is equal.
//! The hash only selects the places to check, and `same` still decides. Equal
//! values must have equal hashes, which [`Value::hash_same`] ensures.

use std::cell::Cell;
use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::budget::Budget;
use crate::error::BudgetExceeded;
use crate::places::Places;
use crate::value::Value;

/// For a bag shorter than this, reading through it is faster.
const INDEXED_FROM: usize = 32;
/// The number of searches in one evaluation that are counted as reading through
/// the bag. Later searches are counted as using an index.
const READ_FIRST: u8 = 4;
/// Making an index costs about as much as reading through the bag this many
/// times.
const WORTH_AN_INDEX: u32 = 16;

/// Returns whether the bag has at least `INDEXED_FROM` values and its length
/// fits in `u32`. Custom types are excluded because the engine can't hash them.
pub(crate) fn is_long(bag: &[Value]) -> bool {
    bag.len() >= INDEXED_FROM && u32::try_from(bag.len()).is_ok() && !matches!(bag[0], Value::Custom(_))
}

/// The place in the bag of each distinct value. The hash has its own random
/// key. Otherwise, a client, which chooses the values of a request, could
/// choose values that all have the same place in the index.
#[derive(Debug)]
pub(crate) struct BagIndex {
    keys: RandomState,
    places: Places,
    /// The number of steps to count for making the index.
    cost: usize,
}

impl BagIndex {
    pub fn new(bag: &[Value]) -> Self {
        let mut index = BagIndex { keys: RandomState::new(), places: Places::new(bag.len()), cost: 0 };
        for at in 0..bag.len() {
            index.add(bag, at);
        }
        index
    }

    /// Adds the value at a place in the bag, unless an equal value is already
    /// in the index.
    fn add(&mut self, bag: &[Value], at: usize) {
        let value = &bag[at];
        self.cost += 1 + value.size() / 16;
        // A value that isn't equal to itself, NaN, can never be found. Many of
        // them would fill one place after another.
        if !value.same(value) {
            return;
        }
        let hash = self.keys.hash_one(Same(value));
        if let Err(free) = self.look(value, hash, bag) {
            self.places.take(free, hash, at);
        }
    }

    /// Returns the place of the value in the bag, or else the free place in the
    /// index that it would take.
    #[inline]
    fn look(&self, value: &Value, hash: u64, bag: &[Value]) -> Result<usize, usize> {
        self.places.find(hash, |at| bag[at].same(value))
    }

    pub fn position(&self, value: &Value, bag: &[Value]) -> Option<usize> {
        self.look(value, self.keys.hash_one(Same(value)), bag).ok()
    }
}

/// Hashes a value consistently with its type's `equal`.
struct Same<'v>(&'v Value);

impl std::hash::Hash for Same<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash_same(state);
    }
}

/// The number of searches in a bag that count toward making an index, and the
/// index once one is made. This stays with the bag, so later evaluations of the
/// same request can use the index.
#[derive(Debug, Default)]
pub(crate) struct Searched {
    times: AtomicU32,
    index: OnceLock<Box<BagIndex>>,
}

/// A copy of a bag starts without a count and an index.
impl Clone for Searched {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// A bag, and the number of searches in it during this evaluation. The steps of
/// a search depend on that number, the bag, and the value, and never on whether
/// an earlier evaluation left an index. So the same request always stops at the
/// same step.
pub(crate) struct Search<'b> {
    pub bag: &'b [Value],
    pub kept: &'b Searched,
    pub times: &'b Cell<u8>,
}

impl Search<'_> {
    /// Returns whether the bag contains the value, according to the type's
    /// `equal`.
    pub fn holds(&self, value: &Value, budget: &Budget) -> Result<bool, BudgetExceeded> {
        if budget.plain_bags {
            return is_in(value, self.bag, budget);
        }
        let times = self.times.get();
        self.times.set(times.saturating_add(1));
        if times < READ_FIRST || !is_long(self.bag) {
            return read_through(value, self.bag, budget, |seen| self.position(value, seen));
        }
        let index = self.kept.index.get_or_init(|| BagIndex::new(self.bag).into());
        if times == READ_FIRST {
            budget.steps(index.cost)?;
        }
        budget.bytes(value.weight())?;
        Ok(index.position(value, self.bag).is_some())
    }

    /// Returns the first place of the value. `seen` is the bag, or the part of
    /// it that the budget allows to read.
    fn position(&self, value: &Value, seen: &[Value]) -> Option<usize> {
        if is_long(self.bag) && seen.len() == self.bag.len() {
            let make = || self.kept.times.fetch_add(1, Ordering::Relaxed) >= WORTH_AN_INDEX;
            if self.kept.index.get().is_some() || make() {
                return self.kept.index.get_or_init(|| BagIndex::new(self.bag).into()).position(value, self.bag);
            }
        }
        first(value, seen)
    }
}

/// Returns the first place of the value by reading through the bag.
fn first(value: &Value, bag: &[Value]) -> Option<usize> {
    match value {
        // The same as `same`, but checks the type of `value` only once.
        Value::String(text) => bag.iter().position(|member| matches!(member, Value::String(other) if other.same(text))),
        _ => bag.iter().position(|member| value.same(member)),
    }
}

/// Returns whether the bag contains the value. Counts one step for each member
/// up to the first equal one, and more if the value is long.
fn read_through(
    value: &Value,
    bag: &[Value],
    budget: &Budget,
    position: impl FnOnce(&[Value]) -> Option<usize>,
) -> Result<bool, BudgetExceeded> {
    let each = 1 + value.weight() / 256;
    // Reads only as many members as the remaining steps allow.
    let seen = usize::try_from(budget.left()).unwrap_or(usize::MAX) / each;
    let found = position(&bag[..seen.min(bag.len())]);
    budget.steps(found.map_or(bag.len(), |at| at + 1).saturating_mul(each))?;
    Ok(found.is_some())
}

/// Like [`Search::holds`], for a bag that is searched once.
pub(crate) fn is_in(value: &Value, bag: &[Value], budget: &Budget) -> Result<bool, BudgetExceeded> {
    read_through(value, bag, budget, |seen| match budget.plain_bags {
        true => seen.iter().position(|member| value.same(member)),
        false => first(value, seen),
    })
}

/// The number of steps for keeping one more value in a bag.
pub(crate) const KEPT: usize = 4;

/// A bag under construction that takes no duplicates.
#[derive(Default)]
pub(crate) struct Distinct {
    values: Vec<Value>,
    index: Option<BagIndex>,
}

impl Distinct {
    /// Adds the value unless the bag already has an equal one.
    pub fn add(&mut self, value: &Value, budget: &Budget) -> Result<(), BudgetExceeded> {
        let found = match &self.index {
            Some(index) => {
                budget.bytes(value.weight())?;
                index.position(value, &self.values).is_some()
            }
            None => is_in(value, &self.values, budget)?,
        };
        if found {
            return Ok(());
        }
        budget.steps(KEPT)?;
        self.values.push(value.clone());
        match &mut self.index {
            Some(index) => index.add(&self.values, self.values.len() - 1),
            None if self.values.len() == INDEXED_FROM && !budget.plain_bags && is_long(&self.values) => {
                let index = BagIndex::new(&self.values);
                budget.steps(index.cost)?;
                self.index = Some(index);
            }
            None => {}
        }
        Ok(())
    }

    pub fn into_values(self) -> Vec<Value> {
        self.values
    }
}

#[cfg(test)]
mod tests;
