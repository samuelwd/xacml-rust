//! The implementation for the feature `fips-aws-lc`: SHA-256, HMAC-SHA-256, and random numbers
//! from the FIPS module of AWS-LC, through the crate `aws-lc-rs`. The module is part of the
//! program, so the host program doesn't load or configure it.
//!
//! `check` runs before each operation. It verifies that the linked AWS-LC is a FIPS build.
//!
//! The module has an indicator that shows whether an operation was approved, but `aws-lc-rs`
//! doesn't return it. This file therefore calls only approved operations. It refuses HMAC keys
//! of less than 112 bits itself, because the module accepts them and its indicator doesn't
//! depend on the length.
//!
//! `aws-lc-rs` panics if AWS-LC reports a failure of SHA-256 or HMAC. No input of the functions
//! in this file causes one. If a self-test of the module fails, AWS-LC ends the process.

use std::hash::Hasher as _;
// The only type in the standard library that computes SipHash with a given key.
#[expect(deprecated, reason = "`DefaultHasher` takes no key")]
use std::hash::SipHasher;

use aws_lc_rs::{digest, hmac, rand};
use zeroize::Zeroizing;

use super::Unready;

/// The reason why the module can't be used, as text for the operator of the host program.
pub type Why = String;

/// Checks that the module can be used for every operation in this file, and for TLS if a
/// feature needs it. It also computes the digest of an empty message, to test that the module
/// works.
pub fn ready() -> Result<(), Unready> {
    check()?;
    #[cfg(any(feature = "http", feature = "syslog-tls"))]
    super::tls::ready()?;
    sha256(&[]).map(|_| ())
}

/// Checks that the linked AWS-LC is a FIPS build.
fn check() -> Result<(), Unready> {
    #[cfg(test)]
    super::fault::count()?;
    aws_lc_rs::try_fips_mode()
        .map_err(|_| Unready("the linked AWS-LC isn't a build of its FIPS module".into()))
}

/// Returns the 32 bytes of a hash or MAC, and an error if there are more or fewer.
fn whole(bytes: &[u8]) -> Result<[u8; 32], Unready> {
    let whole = bytes.try_into();
    whole.map_err(|_| Unready("an operation gave a result of another length".into()))
}

/// Returns the SHA-256 of the concatenated parts.
pub fn sha256(parts: &[&[u8]]) -> Result<[u8; 32], Unready> {
    check()?;
    let mut context = digest::Context::new(&digest::SHA256);
    for part in parts {
        context.update(part);
    }
    whole(context.finish().as_ref())
}

/// The length of the shortest HMAC key that is accepted here: 112 bits (SP 800-131A). The module
/// also computes a MAC with a shorter key, and its indicator doesn't depend on the length.
const SHORTEST: usize = 14;

/// A key for HMAC-SHA-256. AWS-LC holds the state that it computed from the bytes, and
/// overwrites that state on drop.
#[derive(Clone)]
pub struct MacKey(hmac::Key);

impl MacKey {
    /// Returns `Ok(None)` if the key is shorter than `SHORTEST`. If the module can't be used,
    /// returns that error, whatever the key's length.
    pub fn new(key: &[u8]) -> Result<Option<Self>, Unready> {
        check()?;
        if key.len() < SHORTEST {
            return Ok(None);
        }
        Ok(Some(MacKey(hmac::Key::new(hmac::HMAC_SHA256, key))))
    }

    pub fn mac(&self, message: &[u8]) -> Result<[u8; 32], Unready> {
        check()?;
        whole(hmac::sign(&self.0, message).as_ref())
    }
}

/// Maps a counter to numbers that don't reveal its value, with SipHash and a random key from
/// the module.
///
/// The numbers have no security function, so `number` doesn't check the module. Records
/// therefore still get IDs after a check has failed.
#[expect(deprecated, reason = "`DefaultHasher` takes no key")]
pub struct Scatter(SipHasher);

impl Scatter {
    pub fn new() -> Result<Self, Unready> {
        check()?;
        let mut key = Zeroizing::new([0; 16]);
        rand::fill(&mut *key).map_err(|_| Unready("it gave no random numbers".into()))?;
        let [first, second] = [0, 8].map(|at| {
            let half = key[at..].first_chunk().copied().unwrap_or_default();
            u64::from_ne_bytes(half)
        });
        #[expect(deprecated, reason = "`DefaultHasher` takes no key")]
        Ok(Scatter(SipHasher::new_with_keys(first, second)))
    }

    pub fn number(&self, count: u64) -> u64 {
        let mut hasher = self.0.clone();
        hasher.write_u64(count);
        hasher.finish()
    }
}
