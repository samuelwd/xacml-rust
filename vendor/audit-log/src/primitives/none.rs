//! In place of an implementation in a build without `digests` and `fips`, which `lib.rs`
//! refuses: the error there is the only one then.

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
