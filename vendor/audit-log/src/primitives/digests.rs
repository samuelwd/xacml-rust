//! The implementation for the feature `digests`, with the RustCrypto crates.

use std::convert::Infallible;
use std::hash::{BuildHasher as _, RandomState};

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};

use super::Unready;

/// The reason of an [`Unready`]. It has no value, because no operation in this file can fail.
pub type Why = Infallible;

/// Always succeeds, because the RustCrypto crates need no setup.
#[expect(clippy::unnecessary_wraps, reason = "the FIPS module can be missing")]
pub fn ready() -> Result<(), Unready> {
    Ok(())
}

/// Returns the SHA-256 of the concatenated parts.
#[expect(clippy::unnecessary_wraps, reason = "that of the FIPS module can fail")]
pub fn sha256(parts: &[&[u8]]) -> Result<[u8; 32], Unready> {
    let hash = parts
        .iter()
        .fold(Sha256::new(), |hash, part| hash.chain_update(part));
    Ok(hash.finalize().into())
}

/// A key for HMAC-SHA-256. The `zeroize` features of `hmac` and `sha2` overwrite it when it
/// is dropped.
#[derive(Clone)]
pub struct MacKey(Hmac<Sha256>);

impl MacKey {
    /// Returns `Ok(None)` if `hmac` refuses the length of the key.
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

/// Maps a counter to numbers that don't reveal its value, with the standard library's
/// [`RandomState`]. The numbers have no security function.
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
