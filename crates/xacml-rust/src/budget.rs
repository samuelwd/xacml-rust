//! The evaluation budget: a number of steps that only decreases.
//!
//! Steps are counted, not timed, so the same policy and request always stop at
//! the same place. Every loop takes steps from the budget as it runs: for
//! rules, matches, bags, the pairs of a higher-order function, the nodes that
//! an XPath expression visits, and the bytes that a string function builds.

use std::cell::Cell;

use crate::error::BudgetExceeded;

/// The approximate number of bytes that an element of a response has besides
/// its text.
const ELEMENT: usize = 128;

#[derive(Debug)]
pub(crate) struct Budget {
    limit: u64,
    left: Cell<u64>,
    /// Whether bags are searched only by reading through them. The tests
    /// compare the optimized searches with this simple one. The flag is here
    /// because every search has access to the budget.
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

    /// Counts work that only reads through a text: one step, and one more for
    /// every 16 bytes.
    #[inline]
    pub fn bytes(&self, count: usize) -> Result<(), BudgetExceeded> {
        self.steps(1 + count / 16)
    }

    /// Counts work that makes a text or a value from another text: one step,
    /// and one more for every 4 bytes of an ASCII text, or for each byte of any
    /// other text. Text that isn't ASCII must be converted to Unicode
    /// Normalization Form C, which takes about 10 ns per byte.
    #[inline]
    pub fn text(&self, text: &str) -> Result<(), BudgetExceeded> {
        self.steps(1 + if text.is_ascii() { text.len() / 4 } else { text.len() })
    }

    /// Counts an element of a response with this many bytes of text: one step
    /// for every 8 bytes, including `ELEMENT` bytes for the element itself. The
    /// element is kept in memory and written, and each of many results may
    /// repeat it.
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
