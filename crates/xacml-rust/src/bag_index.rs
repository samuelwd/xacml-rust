//! Finding a value in a bag: by reading through it, or by a hash of its
//! values once it has been searched often enough to pay for one.
//!
//! The answer is always that of reading through with [`Value::same`], the
//! type's `equal` function: the first value that is the same. The hash only
//! says where to look, and `same` still decides. It must not tell apart two
//! values that are the same, which is what [`Value::hash_same`] sees to.

use std::cell::Cell;
use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::budget::Budget;
use crate::error::BudgetExceeded;
use crate::places::Places;
use crate::value::Value;

/// A bag shorter than this is quicker to read through.
const INDEXED_FROM: usize = 32;
/// So many searches in one evaluation are counted as reading through the bag.
/// From then on they are counted as looking into an index.
const READ_FIRST: u8 = 4;
/// Making an index costs about as much as reading through so many times.
const WORTH_AN_INDEX: u32 = 16;

/// Whether a bag is long enough for an index, and not too long for one. How to
/// hash a value of a custom type is not known, so a bag of them is never.
pub(crate) fn is_long(bag: &[Value]) -> bool {
    bag.len() >= INDEXED_FROM && u32::try_from(bag.len()).is_ok() && !matches!(bag[0], Value::Custom(_))
}

/// The place in the bag of each value that is unlike those before it. The
/// hash has a key of its own, as a caller chooses what is in a request and
/// could else choose values that all fall in one place.
#[derive(Debug)]
pub(crate) struct BagIndex {
    keys: RandomState,
    places: Places,
    /// The steps that making it counts for.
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

    /// Adds the value at a place in the bag, unless one like it is there.
    fn add(&mut self, bag: &[Value], at: usize) {
        let value = &bag[at];
        self.cost += 1 + value.size() / 16;
        // One that is not like itself, a NaN, can never be found. Many of them
        // would fill one place after another.
        if !value.same(value) {
            return;
        }
        let hash = self.keys.hash_one(Same(value));
        if let Err(free) = self.look(value, hash, bag) {
            self.places.take(free, hash, at);
        }
    }

    /// Where the value is in the bag, or else the free place it would take.
    #[inline]
    fn look(&self, value: &Value, hash: u64, bag: &[Value]) -> Result<usize, usize> {
        self.places.find(hash, |at| bag[at].same(value))
    }

    pub fn position(&self, value: &Value, bag: &[Value]) -> Option<usize> {
        self.look(value, self.keys.hash_one(Same(value)), bag).ok()
    }
}

/// A value that hashes as its type's `equal` compares.
struct Same<'v>(&'v Value);

impl std::hash::Hash for Same<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash_same(state);
    }
}

/// How often a bag was searched, and its index once that pays. It stays with
/// the bag, so a request that is asked about again has its index already.
#[derive(Debug, Default)]
pub(crate) struct Searched {
    times: AtomicU32,
    index: OnceLock<Box<BagIndex>>,
}

/// A copy of a bag starts anew.
impl Clone for Searched {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// A bag, and how often it was searched in this evaluation. The steps that a
/// search takes depend on that alone, and never on whether an earlier
/// evaluation left an index: the same request always stops at the same step.
pub(crate) struct Search<'b> {
    pub bag: &'b [Value],
    pub kept: &'b Searched,
    pub times: &'b Cell<u8>,
}

impl Search<'_> {
    /// Whether the bag holds the value, by the type's `equal`.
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

    /// The first place of the value. `seen` is the bag, or as much of it as
    /// the budget lets this read.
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

/// The first place of the value, by reading through.
fn first(value: &Value, bag: &[Value]) -> Option<usize> {
    match value {
        // As `same`, but looking only once at what kind of value this is.
        Value::String(text) => bag.iter().position(|member| matches!(member, Value::String(other) if other.same(text))),
        _ => bag.iter().position(|member| value.same(member)),
    }
}

/// Whether the bag holds the value, counting a step for each member up to
/// the one that is the same, and more when they are long.
fn read_through(
    value: &Value,
    bag: &[Value],
    budget: &Budget,
    position: impl FnOnce(&[Value]) -> Option<usize>,
) -> Result<bool, BudgetExceeded> {
    let each = 1 + value.weight() / 256;
    // No more of it than there are steps left for.
    let seen = usize::try_from(budget.left()).unwrap_or(usize::MAX) / each;
    let found = position(&bag[..seen.min(bag.len())]);
    budget.steps(found.map_or(bag.len(), |at| at + 1).saturating_mul(each))?;
    Ok(found.is_some())
}

/// As [`Search::holds`], for a bag that is searched once.
pub(crate) fn is_in(value: &Value, bag: &[Value], budget: &Budget) -> Result<bool, BudgetExceeded> {
    read_through(value, bag, budget, |seen| match budget.plain_bags {
        true => seen.iter().position(|member| value.same(member)),
        false => first(value, seen),
    })
}

/// The steps for keeping one more value in a bag.
pub(crate) const KEPT: usize = 4;

/// A bag in the making that takes no value twice.
#[derive(Default)]
pub(crate) struct Distinct {
    values: Vec<Value>,
    index: Option<BagIndex>,
}

impl Distinct {
    /// Adds the value unless one like it is there.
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
