//! The feature `digests`, by RustCrypto's crates.

use std::convert::Infallible;
use std::hash::{BuildHasher as _, RandomState};

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};

use super::Unready;

/// No operation here can fail.
pub type Why = Infallible;

/// Nothing has to be there before the first operation.
#[expect(clippy::unnecessary_wraps, reason = "the FIPS module can be missing")]
pub fn ready() -> Result<(), Unready> {
    Ok(())
}

/// SHA-256 of these parts, one after another.
#[expect(clippy::unnecessary_wraps, reason = "that of the FIPS module can fail")]
pub fn sha256(parts: &[&[u8]]) -> Result<[u8; 32], Unready> {
    let hash = parts
        .iter()
        .fold(Sha256::new(), |hash, part| hash.chain_update(part));
    Ok(hash.finalize().into())
}

/// A key for HMAC-SHA-256. It is cleared when it goes, by the features `zeroize`.
#[derive(Clone)]
pub struct MacKey(Hmac<Sha256>);

impl MacKey {
    /// `None` for a key that can't be one.
    #[expect(clippy::unnecessary_wraps, reason = "that of the FIPS module can fail")]
    pub fn new(key: &[u8]) -> Result<Option<Self>, Unready> {
        Ok(Hmac::new_from_slice(key).ok().map(MacKey))
    }

    #[expect(clippy::unnecessary_wraps, reason = "that of the FIPS module can fail")]
    pub fn mac(&self, message: &[u8]) -> Result<[u8; 32], Unready> {
        let mac = self.0.clone().chain_update(message);
        Ok(mac.finalize().into_bytes().into())
    }
}

/// Turns a counter into numbers that don't tell how far it is, by SipHash with a random
/// key from the system. That has no security function.
pub struct Scatter(RandomState);

impl Scatter {
    #[expect(clippy::unnecessary_wraps, reason = "that of the FIPS module can fail")]
    pub fn new() -> Result<Self, Unready> {
        Ok(Scatter(RandomState::new()))
    }

    pub fn number(&self, count: u64) -> u64 {
        self.0.hash_one(count)
    }
}
