//! The only module that calls cryptography libraries, for SHA-256, HMAC-SHA-256, and random
//! numbers. The exception is TLS, in the features `http` and `syslog-tls`.
//!
//! Two implementations have the same functions: `digests` uses the RustCrypto crates, and
//! `fips` uses an OpenSSL FIPS module. Only the functions of `fips` can return an error.

#[cfg(all(feature = "digests", not(feature = "fips")))]
mod digests;
#[cfg(feature = "fips")]
mod fips;
#[cfg(all(test, feature = "fips", feature = "forward"))]
mod lost;
#[cfg(not(any(feature = "digests", feature = "fips")))]
mod none;

use std::fmt;
use std::io;

#[cfg(all(feature = "digests", not(feature = "fips")))]
use digests::Why;
#[cfg(all(feature = "digests", not(feature = "fips")))]
pub(crate) use digests::{MacKey, Scatter, ready, sha256};
#[cfg(feature = "fips")]
use fips::Why;
#[cfg(feature = "fips")]
pub(crate) use fips::{MacKey, Scatter, ready, sha256};
#[cfg(not(any(feature = "digests", feature = "fips")))]
use none::Why;
#[cfg(not(any(feature = "digests", feature = "fips")))]
pub(crate) use none::{MacKey, Scatter, ready, sha256};

/// The error that the FIPS module can't be used, with the reason.
#[derive(Debug, Clone)]
pub(crate) struct Unready(Why);

impl fmt::Display for Unready {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the OpenSSL FIPS module can't be used: {}", self.0)
    }
}

impl std::error::Error for Unready {}

#[cfg(feature = "http")]
impl Unready {
    /// Panics. For code that is only built with TLS, which excludes the feature `fips`, so an
    /// [`Unready`] can't exist there.
    pub fn never(self) -> ! {
        unreachable!("{self}")
    }
}

impl From<Unready> for io::Error {
    fn from(unready: Unready) -> Self {
        io::Error::other(unready)
    }
}

/// Returns the [`Unready`] in an `io::Error` if a file operation failed because of the FIPS
/// module, and `None` if it failed for another reason.
pub(crate) fn unready(error: &io::Error) -> Option<Unready> {
    error.get_ref()?.downcast_ref().cloned()
}

/// Returns a random number for the delay between retries, so that many senders don't retry
/// at the same time. It has no security function, so it comes from the standard library in
/// both builds.
pub(crate) fn jitter() -> u64 {
    use std::hash::{BuildHasher as _, RandomState};
    RandomState::new().hash_one(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::to_hex;

    fn mac(key: &[u8], message: &[u8]) -> String {
        to_hex(&MacKey::new(key).unwrap().unwrap().mac(message).unwrap())
    }

    #[test]
    fn digests_are_sha_256() {
        // The digest of an empty message, and NIST's published examples for FIPS 180-4.
        let long = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        for (message, digest) in [
            (
                "",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                "abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                long,
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ] {
            assert_eq!(to_hex(&sha256(&[message.as_bytes()]).unwrap()), digest);
            let (one, two) = message.split_at(message.len() / 2);
            let parts = [one.as_bytes(), b"", two.as_bytes()];
            assert_eq!(to_hex(&sha256(&parts).unwrap()), digest);
        }
    }

    #[test]
    fn macs_are_hmac_sha_256() {
        // RFC 4231, test cases 1, 3, 4, 6, and 7. The key of case 2 is too short for the FIPS
        // module, and case 5 truncates the MAC.
        let long = "This is a test using a larger than block-size key and a larger than \
                    block-size data. The key needs to be hashed before being used by the \
                    HMAC algorithm.";
        let counting: Vec<u8> = (1..=25).collect();
        for (key, message, tag) in [
            (
                &[0x0b; 20][..],
                &b"Hi There"[..],
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                &[0xaa; 20],
                &[0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                &counting,
                &[0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            (
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                &[0xaa; 131],
                long.as_bytes(),
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        ] {
            assert_eq!(mac(key, message), tag);
        }
    }

    /// Compares the implementation of this build with the RustCrypto crates, which are
    /// dependencies of the tests in both builds.
    #[test]
    fn both_implementations_agree() {
        use hmac::{KeyInit as _, Mac as _};
        use sha2::Digest as _;
        let bytes: Vec<u8> = (0_u32..70_000).map(|at| (at * 31 % 251) as u8).collect();
        let lengths = (0..200).chain([1_000, 4_096, 65_535, 70_000]);
        for length in lengths {
            let message = &bytes[..length];
            assert_eq!(
                sha256(&[message]).unwrap()[..],
                sha2::Sha256::digest(message)[..],
                "{length} bytes"
            );
            for key in [32, 64, 65, 200].map(|length| &bytes[7..7 + length]) {
                let mut other = hmac::Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
                other.update(message);
                assert_eq!(
                    MacKey::new(key).unwrap().unwrap().mac(message).unwrap()[..],
                    other.finalize().into_bytes()[..],
                    "{length} bytes"
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "fips")]
    fn the_module_takes_no_key_under_112_bits() {
        assert!(MacKey::new(&[1; 13]).unwrap().is_none());
        assert!(MacKey::new(&[1; 14]).unwrap().unwrap().mac(b"a").is_ok());
    }

    #[test]
    fn two_scatters_give_different_numbers() {
        let (one, two) = (Scatter::new().unwrap(), Scatter::new().unwrap());
        assert_eq!(one.number(7), one.number(7));
        assert_ne!(one.number(7), one.number(8));
        assert_ne!(one.number(7), two.number(7));
    }
}
