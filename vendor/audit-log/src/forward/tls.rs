//! TLS from files that may be replaced while the application runs.

use std::fmt;
use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest as _, Sha256};

/// A credential, certificate, or key is no longer than this.
const LONGEST: u64 = 1 << 20;

pub(super) fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(LONGEST + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LONGEST {
        Err(io::ErrorKind::FileTooLarge.into())
    } else {
        Ok(bytes)
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct Tls {
    pub ca: Option<PathBuf>,
    pub identity: Option<(PathBuf, PathBuf)>,
}

/// A certificate with those of its issuers, and its private key as PEM.
pub(super) struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: Vec<u8>,
}

/// What the files hold now.
pub(super) struct Material {
    pub roots: Option<Vec<CertificateDer<'static>>>,
    pub identity: Option<Identity>,
    /// Tells whether anything changed.
    pub fingerprint: [u8; 32],
}

/// Why there's no TLS with these settings.
#[derive(Debug)]
pub(super) enum Unusable {
    Files,
    /// Nobody named a file, and the system has none.
    NoSystemRoots,
}

impl From<io::Error> for Unusable {
    fn from(_: io::Error) -> Self {
        Unusable::Files
    }
}

impl fmt::Display for Unusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Unusable::Files => "a certificate or key file can't be read or doesn't fit the others",
            Unusable::NoSystemRoots => {
                "the system has no CA certificates that can be read: name a file with `ca_file`"
            }
        })
    }
}

fn invalid(_: impl std::error::Error) -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn certificates(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let found: Vec<_> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(invalid)?;
    if found.is_empty() {
        Err(io::ErrorKind::InvalidData.into())
    } else {
        Ok(found)
    }
}

impl Tls {
    pub fn load(&self) -> io::Result<Material> {
        let mut hash = Sha256::new();
        let mut file = |path: &PathBuf| {
            let bytes = read(path)?;
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(&bytes);
            io::Result::Ok(bytes)
        };
        let roots = self
            .ca
            .as_ref()
            .map(|path| certificates(&file(path)?))
            .transpose()?;
        let identity = self.identity.as_ref().map(|(chain, key)| {
            io::Result::Ok(Identity {
                chain: certificates(&file(chain)?)?,
                key: file(key)?,
            })
        });
        let identity = identity.transpose()?;
        Ok(Material {
            roots,
            identity,
            fingerprint: hash.finalize().into(),
        })
    }
}

#[cfg(feature = "syslog-tls")]
impl Tls {
    pub fn config(&self) -> Result<ClientConfig, Unusable> {
        self.load()?.config()
    }
}

impl Material {
    /// The settings of rustls.
    pub fn config(&self) -> Result<ClientConfig, Unusable> {
        self.config_for(true)
    }

    /// Whether the files fit together, for a connection without TLS, which doesn't need the
    /// certificates of the system.
    pub fn check(&self) -> Result<(), Unusable> {
        self.config_for(false).map(|_| ())
    }

    fn config_for(&self, connects: bool) -> Result<ClientConfig, Unusable> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider));
        let builder = builder
            .with_safe_default_protocol_versions()
            .map_err(invalid)?;
        let builder = if let Some(roots) = &self.roots {
            let mut store = RootCertStore::empty();
            for root in roots {
                store.add(root.clone()).map_err(invalid)?;
            }
            builder.with_root_certificates(store)
        } else if !connects {
            builder.with_root_certificates(RootCertStore::empty())
        } else {
            // rustls calls any verifier but its own dangerous. This one asks the system.
            let verifier = rustls_platform_verifier::Verifier::new(provider)
                .map_err(|_| Unusable::NoSystemRoots)?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
        };
        Ok(match &self.identity {
            Some(Identity { chain, key }) => {
                let key = PrivateKeyDer::from_pem_slice(key).map_err(invalid)?;
                builder
                    .with_client_auth_cert(chain.clone(), key)
                    .map_err(invalid)?
            }
            None => builder.with_no_client_auth(),
        })
    }
}
