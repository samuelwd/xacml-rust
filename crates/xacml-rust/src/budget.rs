//! The evaluation budget: a count of steps that only goes down.
//!
//! Steps are counted, not timed, so the same policy and request always stop
//! at the same place. Everything that loops takes from the budget within its
//! loop: rules, matches, bags, the pairs of a higher-order function, the
//! nodes an XPath visits and the bytes a string function builds.

use std::cell::Cell;

use crate::error::BudgetExceeded;

/// About how many bytes an element of a response has besides its text.
const ELEMENT: usize = 128;

#[derive(Debug)]
pub(crate) struct Budget {
    limit: u64,
    left: Cell<u64>,
    /// Bags are only ever read through: the plain way that the tests hold
    /// the quick ones to. It is here because every search has the budget.
    pub plain_bags: bool,
}

impl Budget {
    pub fn new(limit: u64) -> Self {
        Budget { limit, left: Cell::new(limit), plain_bags: false }
    }

    #[inline]
    pub fn step(&self) -> Result<(), BudgetExceeded> {
        self.steps(1)
    }

    #[inline]
    pub fn steps(&self, count: usize) -> Result<(), BudgetExceeded> {
        match self.left.get().checked_sub(count as u64) {
            Some(left) => {
                self.left.set(left);
                Ok(())
            }
            None => {
                self.left.set(0);
                Err(BudgetExceeded { limit: self.limit })
            }
        }
    }

    /// For work that only reads a text through: one step for each 16 bytes.
    #[inline]
    pub fn bytes(&self, count: usize) -> Result<(), BudgetExceeded> {
        self.steps(1 + count / 16)
    }

    /// For work that makes a text of another, or a value: one step for each 4
    /// bytes, as they are kept. A text that is not all ASCII has to be brought
    /// to Unicode's Normalization Form C, which takes some 10 ns for a byte.
    #[inline]
    pub fn text(&self, text: &str) -> Result<(), BudgetExceeded> {
        self.steps(1 + if text.is_ascii() { text.len() / 4 } else { text.len() })
    }

    /// For what goes into a response: an element with so many bytes of text. It
    /// is kept and written, and each of very many results may repeat it.
    pub fn written(&self, text: usize) -> Result<(), BudgetExceeded> {
        self.steps((ELEMENT + text) / 8)
    }

    pub fn left(&self) -> u64 {
        self.left.get()
    }

    pub fn used(&self) -> u64 {
        self.limit - self.left.get()
    }
}
