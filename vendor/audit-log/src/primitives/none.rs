//! Placeholders for a build with none of the features `digests`, `fips`, and `fips-aws-lc`.
//! `lib.rs` refuses that build with a `compile_error!`. Without these placeholders, the compiler
//! would also report every use of the missing functions.

use std::convert::Infallible;

use super::Unready;

pub type Why = Infallible;

pub fn ready() -> Result<(), Unready> {
    unreachable!()
}

pub fn sha256(_: &[&[u8]]) -> Result<[u8; 32], Unready> {
    unreachable!()
}

#[derive(Clone)]
pub struct MacKey;

impl MacKey {
    pub fn new(_: &[u8]) -> Result<Option<Self>, Unready> {
        unreachable!()
    }

    pub fn mac(&self, _: &[u8]) -> Result<[u8; 32], Unready> {
        unreachable!()
    }
}

pub struct Scatter;

impl Scatter {
    pub fn new() -> Result<Self, Unready> {
        unreachable!()
    }

    pub fn number(&self, _: u64) -> u64 {
        unreachable!()
    }
}
