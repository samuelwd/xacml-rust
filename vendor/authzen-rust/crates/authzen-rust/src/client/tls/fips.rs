//! TLS with the FIPS module of AWS-LC.
//!
//! rustls's FIPS provider offers only approved cipher suites and key exchanges, and
//! requires the extended master secret in TLS 1.2. The client has no settings for
//! them. rustls doesn't ask whether the module approves an RSA key, so this file
//! refuses the RSA keys that the module computes with but doesn't approve: those of
//! the PDP's certificate chain, and that of the client certificate.

use std::sync::{Arc, OnceLock};

use aws_lc_rs::rsa::PublicKey;
use aws_lc_rs::signature::{KeyPair, RsaKeyPair, RsaPublicKeyComponents};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, default_fips_provider};
use rustls::pki_types::pem::{self, PemObject, SectionKind};
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, PrivateKeyDer,
    SignatureVerificationAlgorithm, alg_id,
};
use rustls::{ClientConfig, RootCertStore};
use rustls_platform_verifier::Verifier;

use super::super::Error;
use crate::aws_lc::approves_rsa;

/// A configuration for which [`ClientConfig::fips`] returned `true`.
pub(in crate::client) struct Tls(ClientConfig);

/// The error for settings that rustls refuses.
fn refused(e: rustls::Error) -> Error {
    Error::configuration("the TLS settings can't be used").with_source(e)
}

impl Tls {
    /// Reads the PEM of the authorities and of the client certificate.
    /// `system_roots` tells whether to trust the authorities of the system too.
    pub(in crate::client) fn new(
        roots: &[Vec<u8>],
        system_roots: bool,
        identity: Option<&[u8]>,
    ) -> Result<Tls, Error> {
        let mut trusted = Vec::new();
        for pem in roots {
            let found: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem).collect();
            let found = found.map_err(|e| {
                Error::configuration("a root certificate isn't valid").with_source(e)
            })?;
            if found.is_empty() {
                return Err(Error::configuration("the PEM has no root certificate"));
            }
            trusted.extend(found);
        }
        let identity = identity.map(read_identity).transpose()?;

        let provider = Arc::new(CryptoProvider {
            signature_verification_algorithms: approved_algorithms(),
            ..default_fips_provider()
        });
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(refused)?;
        let config = if system_roots {
            let verifier = Verifier::new_with_extra_roots(trusted, provider).map_err(refused)?;
            config
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
        } else {
            let mut store = RootCertStore::empty();
            for root in trusted {
                store.add(root).map_err(refused)?;
            }
            config.with_root_certificates(store)
        };
        let mut config = match identity {
            Some((chain, key)) => config.with_client_auth_cert(chain, key).map_err(refused)?,
            None => config.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        if !config.fips() {
            return Err(Error::configuration(
                "the TLS settings aren't those of FIPS mode",
            ));
        }
        Ok(Tls(config))
    }

    /// Returns `http` with this configuration. `reqwest` then ignores its own TLS
    /// settings.
    pub(in crate::client) fn apply(&self, http: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        http.tls_backend_preconfigured(self.0.clone())
    }
}

type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// Reads the client certificate as `reqwest::Identity::from_pem` does: the PEM may
/// contain only certificates and private keys, in any order, and the last key
/// counts. Unlike `from_pem`, also returns an error for an RSA key that the module
/// doesn't approve.
fn read_identity(pem: &[u8]) -> Result<Identity, Error> {
    let invalid = || Error::configuration("the client certificate isn't valid");
    let (mut chain, mut key) = (Vec::new(), None);
    let mut rest = pem;
    while let Some((kind, der)) = pem::from_buf(&mut rest).map_err(|e| invalid().with_source(e))? {
        match kind {
            SectionKind::Certificate => chain.push(der.into()),
            SectionKind::PrivateKey => key = Some(PrivateKeyDer::Pkcs8(der.into())),
            SectionKind::RsaPrivateKey => key = Some(PrivateKeyDer::Pkcs1(der.into())),
            SectionKind::EcPrivateKey => key = Some(PrivateKeyDer::Sec1(der.into())),
            _ => return Err(invalid()),
        }
    }
    let key = key.filter(|_| !chain.is_empty()).ok_or_else(invalid)?;
    let rsa = match &key {
        PrivateKeyDer::Pkcs1(der) => RsaKeyPair::from_der(der.secret_pkcs1_der()).ok(),
        PrivateKeyDer::Pkcs8(der) => RsaKeyPair::from_pkcs8(der.secret_pkcs8_der()).ok(),
        _ => None,
    };
    let approved = |rsa: RsaKeyPair| {
        approves_rsa(&RsaPublicKeyComponents::<Vec<u8>>::from(rsa.public_key()).n)
    };
    if !rsa.is_none_or(approved) {
        return Err(Error::configuration(
            "the RSA key of the client certificate isn't approved in FIPS mode",
        ));
    }
    Ok((chain, key))
}

/// A signature algorithm of the FIPS provider that refuses RSA keys that the module
/// doesn't approve.
#[derive(Debug)]
struct Approved(&'static dyn SignatureVerificationAlgorithm);

impl SignatureVerificationAlgorithm for Approved {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if self.public_key_alg_id() == alg_id::RSA_ENCRYPTION {
            let key = PublicKey::from_der(public_key).map_err(|_| InvalidSignature)?;
            if !approves_rsa(&RsaPublicKeyComponents::<Vec<u8>>::from(&key).n) {
                return Err(InvalidSignature);
            }
        }
        self.0.verify_signature(public_key, message, signature)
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

/// Returns the signature algorithms of the FIPS provider, each in an [`Approved`].
/// rustls takes them as `'static` references, so they are made once and never freed.
fn approved_algorithms() -> WebPkiSupportedAlgorithms {
    type Algorithms = &'static [&'static dyn SignatureVerificationAlgorithm];
    fn wrap(algorithms: Algorithms) -> Algorithms {
        let wrap = |&algorithm| -> &'static dyn SignatureVerificationAlgorithm {
            Box::leak(Box::new(Approved(algorithm)))
        };
        algorithms.iter().map(wrap).collect::<Vec<_>>().leak()
    }
    static MADE: OnceLock<WebPkiSupportedAlgorithms> = OnceLock::new();
    *MADE.get_or_init(|| {
        let own = default_fips_provider().signature_verification_algorithms;
        let mapping = own.mapping.iter().map(|(scheme, all)| (*scheme, wrap(all)));
        WebPkiSupportedAlgorithms {
            all: wrap(own.all),
            mapping: mapping.collect::<Vec<_>>().leak(),
        }
    })
}
