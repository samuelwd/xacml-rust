//! The cryptography of TLS, from AWS-LC through rustls.
//!
//! With the feature `fips-aws-lc`, rustls uses the FIPS module of AWS-LC, and `provider` offers
//! only what the module approves: TLS 1.3, and TLS 1.2 with the extended master secret, with
//! AES-GCM and with key exchange over P-256, P-384, or X25519MLKEM768. X25519 alone and
//! ChaCha20-Poly1305 are left out.

use rustls::ClientConfig;

use super::Unready;

#[cfg(feature = "fips-aws-lc")]
pub use approved::{provider, ready};

/// Returns the algorithms for TLS. Every TLS configuration of this crate is made with them,
/// including the one that ureq makes.
#[cfg(not(feature = "fips-aws-lc"))]
pub fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Returns an error if a build with `fips-aws-lc` can't use this configuration, because
/// something in it isn't approved. In other builds, every configuration can be used.
pub fn check(config: &ClientConfig) -> Result<(), Unready> {
    #[cfg(feature = "fips-aws-lc")]
    if !config.fips() {
        return Err(approved::refused());
    }
    let _ = config;
    Ok(())
}

#[cfg(feature = "fips-aws-lc")]
mod approved {
    use std::sync::{Arc, LazyLock};

    use rustls::crypto::{
        CryptoProvider, KeyProvider, WebPkiSupportedAlgorithms, default_fips_provider,
    };
    use rustls::pki_types::{
        AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm,
        alg_id,
    };
    use rustls::sign::SigningKey;
    use rustls::{Error, SignatureAlgorithm};

    use super::super::Unready;

    /// Returns the FIPS provider of rustls, changed to refuse RSA keys that the module doesn't
    /// approve.
    pub fn provider() -> CryptoProvider {
        CryptoProvider {
            signature_verification_algorithms: *VERIFIERS,
            key_provider: &Keys,
            ..default_fips_provider()
        }
    }

    /// Checks that rustls uses the FIPS module for everything in `provider`.
    pub fn ready() -> Result<(), Unready> {
        if provider().fips() {
            Ok(())
        } else {
            Err(refused())
        }
    }

    pub fn refused() -> Unready {
        Unready("the TLS configuration has something that isn't approved".into())
    }

    /// The signature algorithms of `default_fips_provider`, with a check of RSA keys. The lists
    /// are allocated once and never freed, because rustls accepts only `'static` lists.
    static VERIFIERS: LazyLock<WebPkiSupportedAlgorithms> = LazyLock::new(|| {
        let every = default_fips_provider().signature_verification_algorithms;
        let checked = |list: &[&'static dyn SignatureVerificationAlgorithm]| {
            let list = list.iter().map(|&algorithm| {
                if algorithm.public_key_alg_id() == alg_id::RSA_ENCRYPTION {
                    Box::leak(Box::new(EvenRsa(algorithm)))
                } else {
                    algorithm
                }
            });
            &*Box::leak(list.collect::<Box<[_]>>())
        };
        let mapping = every.mapping.iter();
        let mapping = mapping.map(|(scheme, list)| (*scheme, checked(list)));
        WebPkiSupportedAlgorithms {
            all: checked(every.all),
            mapping: Box::leak(mapping.collect::<Box<[_]>>()),
        }
    });

    /// Verifies an RSA signature if the key has an even number of bits, and refuses the signature
    /// otherwise. The module would verify it, but doesn't approve such keys. rustls itself
    /// refuses keys of less than 2,048 bits.
    #[derive(Debug)]
    struct EvenRsa(&'static dyn SignatureVerificationAlgorithm);

    impl SignatureVerificationAlgorithm for EvenRsa {
        fn verify_signature(
            &self,
            public_key: &[u8],
            message: &[u8],
            signature: &[u8],
        ) -> Result<(), InvalidSignature> {
            if is_even(public_key) {
                self.0.verify_signature(public_key, message, signature)
            } else {
                Err(InvalidSignature)
            }
        }

        fn public_key_alg_id(&self) -> AlgorithmIdentifier {
            self.0.public_key_alg_id()
        }

        fn signature_alg_id(&self) -> AlgorithmIdentifier {
            self.0.signature_alg_id()
        }

        fn fips(&self) -> bool {
            self.0.fips()
        }
    }

    /// Loads the private keys of client certificates. Refuses an RSA key with an odd number of
    /// bits, because the module would sign with the key without approving the signature. rustls
    /// itself refuses keys of less than 2,048 bits.
    #[derive(Debug)]
    struct Keys;

    impl KeyProvider for Keys {
        fn load_private_key(
            &self,
            key: PrivateKeyDer<'static>,
        ) -> Result<Arc<dyn SigningKey>, Error> {
            let key = default_fips_provider().key_provider.load_private_key(key)?;
            let is_approved = key.algorithm() != SignatureAlgorithm::RSA
                || key
                    .public_key()
                    .is_some_and(|info| key_of(&info).is_some_and(is_even));
            if is_approved {
                Ok(key)
            } else {
                let why = "an RSA key with an odd number of bits isn't approved";
                Err(Error::General(why.into()))
            }
        }

        fn fips(&self) -> bool {
            default_fips_provider().key_provider.fips()
        }
    }

    const INTEGER: u8 = 0x02;
    const BIT_STRING: u8 = 0x03;
    const SEQUENCE: u8 = 0x30;

    /// Returns the content of the DER value with this tag at the start of `der`, and the bytes
    /// after the value. Returns `None` if there is no such value.
    fn value(tag: u8, der: &[u8]) -> Option<(&[u8], &[u8])> {
        let (&found, der) = der.split_first()?;
        let (&length, der) = der.split_first()?;
        let (length, der) = match length {
            0..=0x7f => (usize::from(length), der),
            0x81..=0x84 => {
                let (bytes, der) = der.split_at_checked(usize::from(length & 0x7f))?;
                let length = bytes
                    .iter()
                    .fold(0, |all, byte| all << 8 | usize::from(*byte));
                (length, der)
            }
            _ => return None,
        };
        (found == tag).then(|| der.split_at_checked(length))?
    }

    /// Returns the public key in a `SubjectPublicKeyInfo` (RFC 5280, 4.1).
    fn key_of(info: &[u8]) -> Option<&[u8]> {
        let (info, _) = value(SEQUENCE, info)?;
        let (_, info) = value(SEQUENCE, info)?;
        let (bits, _) = value(BIT_STRING, info)?;
        bits.strip_prefix(&[0])
    }

    /// Returns whether the modulus of an `RSAPublicKey` (RFC 8017, A.1.1) has an even number of
    /// bits. Returns `false` if the bytes aren't such a key.
    fn is_even(key: &[u8]) -> bool {
        let modulus = value(SEQUENCE, key).and_then(|(key, _)| value(INTEGER, key));
        // DER has at most one zero byte before the first bit that is set.
        let first = modulus.and_then(|(modulus, _)| modulus.iter().find(|byte| **byte != 0));
        first.is_some_and(|byte| byte.leading_zeros() % 2 == 0)
    }

    #[cfg(test)]
    mod tests {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256, RSA_PSS_SHA256, RsaKeyPair};
        use rustls::crypto::{SupportedKxGroup, aws_lc_rs as every};
        use rustls::pki_types::pem::PemObject as _;
        use rustls::{ClientConfig, NamedGroup, RootCertStore};

        use super::super::check;
        use super::*;

        const RSA_1024: &str = include_str!("../../tests/fixtures/rsa/1024.pem");
        const RSA_2048: &str = include_str!("../../tests/fixtures/rsa/2048.pem");
        const RSA_2049: &str = include_str!("../../tests/fixtures/rsa/2049.pem");

        fn key(pem: &str) -> PrivateKeyDer<'static> {
            PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap()
        }

        fn config(provider: CryptoProvider) -> ClientConfig {
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth()
        }

        #[test]
        fn only_approved_algorithms_are_offered() {
            let provider = provider();
            assert!(provider.fips());
            let groups: Vec<_> = provider
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect();
            assert!(!groups.contains(&NamedGroup::X25519), "{groups:?}");
            assert!(groups.contains(&NamedGroup::secp256r1), "{groups:?}");
            let suites = format!("{:?}", provider.cipher_suites);
            assert!(
                suites.contains("AES_128_GCM") && !suites.contains("CHACHA20"),
                "{suites}"
            );
            // TLS 1.2 without the extended master secret is refused.
            assert!(config(provider).require_ems);
        }

        #[test]
        fn a_configuration_with_something_else_is_refused() {
            assert!(check(&config(provider())).is_ok());
            let x25519: &'static dyn SupportedKxGroup = every::kx_group::X25519;
            let refused = [
                CryptoProvider {
                    kx_groups: vec![x25519],
                    ..provider()
                },
                CryptoProvider {
                    cipher_suites: every::ALL_CIPHER_SUITES.to_vec(),
                    ..provider()
                },
            ];
            for provider in refused {
                let error = check(&config(provider)).unwrap_err().to_string();
                assert!(
                    error.starts_with("the AWS-LC FIPS module can't be used: "),
                    "{error}"
                );
            }
            let mut without = config(provider());
            without.require_ems = false;
            assert!(check(&without).is_err());
        }

        #[test]
        fn a_private_key_must_have_an_approved_size() {
            let load = |pem| provider().key_provider.load_private_key(key(pem));
            assert!(load(RSA_2048).is_ok());
            assert!(load(RSA_1024).is_err());
            // The provider of rustls accepts this key, so the error below comes from `Keys`.
            let rustls = default_fips_provider().key_provider;
            assert!(rustls.load_private_key(key(RSA_2049)).is_ok());
            let error = load(RSA_2049).unwrap_err().to_string();
            assert!(error.contains("odd number of bits"), "{error}");
        }

        #[test]
        fn a_signature_must_be_from_a_key_of_an_approved_size() {
            let verified = |provider: CryptoProvider, pem: &str| -> Vec<bool> {
                let key = RsaKeyPair::from_pkcs8(key(pem).secret_der()).unwrap();
                let made = |padding| {
                    let mut signature = vec![0; key.public_modulus_len()];
                    let random = SystemRandom::new();
                    key.sign(padding, &random, b"message", &mut signature)
                        .unwrap();
                    signature
                };
                let (pkcs1, pss) = (made(&RSA_PKCS1_SHA256), made(&RSA_PSS_SHA256));
                let algorithms = provider.signature_verification_algorithms;
                let schemes = algorithms.mapping.iter().flat_map(|(_, list)| *list);
                let every = algorithms.all.iter().chain(schemes);
                let rsa = every.filter(|one| one.public_key_alg_id() == alg_id::RSA_ENCRYPTION);
                rsa.map(|one| {
                    [&pkcs1, &pss].into_iter().any(|signature| {
                        let public = key.public_key().as_ref();
                        one.verify_signature(public, b"message", signature).is_ok()
                    })
                })
                .collect()
            };
            let good = verified(provider(), RSA_2048);
            assert!(good.contains(&true));
            assert_eq!(good, verified(default_fips_provider(), RSA_2048));
            // The provider of rustls verifies signatures of this key, so the provider in this
            // file is what refuses them.
            assert!(verified(default_fips_provider(), RSA_2049).contains(&true));
            assert!(!verified(provider(), RSA_2049).contains(&true));
        }

        #[test]
        fn the_bits_of_a_modulus() {
            let rsa = |modulus: &[u8]| {
                let mut der = vec![SEQUENCE, 0, INTEGER, u8::try_from(modulus.len()).unwrap()];
                der.extend(modulus);
                der.extend([INTEGER, 1, 3]);
                der[1] = u8::try_from(der.len() - 2).unwrap();
                der
            };
            for (modulus, even) in [
                (&[0, 0x80, 1][..], true),
                (&[0x40, 1], false),
                (&[0x20, 1], true),
                (&[1, 1], false),
                (&[0], false),
                (&[], false),
            ] {
                assert_eq!(is_even(&rsa(modulus)), even, "{modulus:?}");
            }
            let whole = rsa(&[0, 0x80, 1]);
            for end in 0..whole.len() {
                assert!(!is_even(&whole[..end]), "{end}");
            }
        }
    }
}
