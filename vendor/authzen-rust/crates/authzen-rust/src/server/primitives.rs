//! Everything cryptographic that the server asks of others: SHA-256,
//! HMAC-SHA256, and random numbers. No other file of the server calls such a
//! library.
//!
//! What goes wrong in `update` is kept and returned by `finish` or `verify`.

#[cfg(feature = "fips")]
mod fips;
#[cfg(not(feature = "fips"))]
mod rustcrypto;

#[cfg(feature = "fips")]
pub(super) use fips::{Digest, Mac, random_key, ready};
#[cfg(not(feature = "fips"))]
pub(super) use rustcrypto::{Digest, Mac, random_key, ready};

/// Why no digest, MAC, or random number could be made, for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Failed(String);

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Failed {}

#[cfg(test)]
mod tests {
    use hmac::{KeyInit as _, Mac as _};
    use sha2::Digest as _;

    use super::*;

    fn digest(parts: &[&[u8]]) -> [u8; 32] {
        let mut digest = Digest::new().unwrap();
        parts.iter().for_each(|part| digest.update(part));
        digest.finish().unwrap()
    }

    fn mac(key: &[u8; 32], parts: &[&[u8]]) -> Mac {
        let mut mac = Mac::new(key).unwrap();
        parts.iter().for_each(|part| mac.update(part));
        mac
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// FIPS 180-4's examples: no byte, one block, two blocks, and a million
    /// letters.
    #[test]
    fn sha256_has_the_published_results() {
        for (message, expected) in [
            (
                String::new(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                "abc".to_string(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".to_string(),
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                "a".repeat(1_000_000),
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ] {
            assert_eq!(hex(&digest(&[message.as_bytes()])), expected);
        }
    }

    /// RFC 4231, with zeros after the key up to 32 bytes: HMAC adds the same
    /// ones itself, so the results are the published ones.
    #[test]
    fn hmac_has_the_published_results() {
        let key = |bytes: &[u8]| {
            let mut key = [0; 32];
            key[..bytes.len()].copy_from_slice(bytes);
            key
        };
        let counted: Vec<u8> = (1..=25).collect();
        for (key, message, expected) in [
            (
                key(&[0x0b; 20]),
                b"Hi There".to_vec(),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                key(b"Jefe"),
                b"what do ya want for nothing?".to_vec(),
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                key(&[0xaa; 20]),
                vec![0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                key(&counted),
                vec![0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
        ] {
            let made = mac(&key, &[&message]).finish().unwrap();
            assert_eq!(hex(&made), expected);
        }
    }

    /// The same messages, whole and in parts of many sizes, by the `RustCrypto`
    /// crates called directly. With `server-fips` those are the other
    /// implementation.
    #[test]
    fn both_implementations_agree_however_a_message_is_divided() {
        let message: Vec<u8> = (0..5000_u32).map(|i| (i * i % 251) as u8).collect();
        for length in [0, 1, 55, 56, 64, 1023, 1024, 1025, 2048, 5000] {
            let message = &message[..length];
            let key: [u8; 32] = std::array::from_fn(|i| (length + i) as u8);
            let mut other = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
            other.update(message);
            let macced: [u8; 32] = other.finalize().into_bytes().into();
            let digested: [u8; 32] = sha2::Sha256::digest(message).into();
            for size in [1, 7, 511, 1023, 1024, 1025, 5000] {
                let parts: Vec<_> = message.chunks(size).collect();
                assert_eq!(digest(&parts), digested, "{length} by {size}");
                assert_eq!(mac(&key, &parts).finish().unwrap(), macced);
                assert!(mac(&key, &parts).verify(&macced).unwrap());
            }
        }
    }

    #[test]
    fn no_other_mac_is_verified() {
        let made = mac(&[7; 32], &[b"message"]).finish().unwrap();
        let verify = |expected: &[u8]| mac(&[7; 32], &[b"message"]).verify(expected).unwrap();
        assert!(verify(&made));
        for bit in 0..256 {
            let mut changed = made;
            changed[bit / 8] ^= 1 << (bit % 8);
            assert!(!verify(&changed), "bit {bit}");
        }
        assert!(!verify(b""));
        assert!(!verify(&made[..31]));
        assert!(!verify(&[&made[..], b"\0"].concat()));
        assert!(!mac(&[8; 32], &[b"message"]).verify(&made).unwrap());
    }

    #[test]
    fn random_keys_differ() {
        let keys: std::collections::HashSet<_> = (0..100).map(|_| *random_key().unwrap()).collect();
        assert_eq!(keys.len(), 100);
        assert!(!keys.contains(&[0; 32]));
    }
}
