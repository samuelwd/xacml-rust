//! Who asks: a client certificate that the handshake has checked, or a bearer
//! token (RFC 6750). The admin listener asks for neither.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{Digest, SHA256, digest};
use hyper::HeaderMap;
use hyper::header::AUTHORIZATION;
use rustls::pki_types::CertificateDer;
use x509_cert::Certificate;
use x509_cert::der::Decode as _;
use x509_cert::der::oid::db::rfc5280::ID_KP_CLIENT_AUTH;
use x509_cert::ext::pkix::ExtendedKeyUsage;

use crate::files;
use crate::load::Failure;

/// A client that is authenticated.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Client {
    /// The subject of its certificate.
    Certificate(Arc<str>),
    /// The name that the token file gives its token.
    Token(Arc<str>),
}

impl Client {
    /// Names a certificate by its subject (RFC 4514), or by its SHA-256 if that
    /// is empty, as in one that has only alternative names.
    fn of_certificate(certificate: &CertificateDer<'_>, read: &Certificate) -> Self {
        let mut name = read.tbs_certificate().subject().to_string();
        if name.is_empty() {
            let hash = digest(&SHA256, certificate);
            name = hash.as_ref().iter().fold("sha256:".into(), |name, byte| name + &format!("{byte:02x}"));
        }
        Client::Certificate(name.into())
    }
}

impl fmt::Display for Client {
    /// Quoted, as a certificate can have any character in its subject.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Client::Certificate(subject) => write!(f, "certificate {subject:?}"),
            Client::Token(name) => write!(f, "token {name:?}"),
        }
    }
}

/// Now, in seconds since 1970, or `None` if the clock is before that.
pub(crate) fn seconds() -> Option<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|since| since.as_secs())
}

/// What a handshake has found of a client certificate. The connection can last
/// longer than that holds.
#[derive(Debug, Clone)]
pub(crate) struct Certified {
    pub client: Client,
    /// The last second in which all its certificates are valid.
    until: u64,
    /// The client CA's certificates that it was checked with, by their number.
    authority: u64,
}

impl Certified {
    /// Reads the certificates that a client sent, its own first, after a handshake
    /// that began at `start` has accepted them.
    pub fn read(chain: &[CertificateDer<'_>], authority: u64, start: u64) -> Result<Self, &'static str> {
        let read = |certificate: &CertificateDer<'_>| {
            Certificate::from_der(certificate).map_err(|_| "a client certificate can't be read")
        };
        let (own, others) = chain.split_first().ok_or("there's no client certificate")?;
        let certificate = read(own)?;
        // The verifier accepts one that says nothing of its use.
        let usage = certificate.tbs_certificate().get_extension::<ExtendedKeyUsage>().ok().flatten();
        if !usage.is_some_and(|(_, usage)| usage.0.contains(&ID_KP_CLIENT_AUTH)) {
            return Err("the client certificate isn't for client authentication");
        }
        let end =
            |certificate: &Certificate| certificate.tbs_certificate().validity().not_after.to_unix_duration().as_secs();
        let mut until = end(&certificate);
        for other in others {
            // One that had ended is no part of the chain that was accepted.
            until = Some(end(&read(other)?)).filter(|end| *end >= start).map_or(until, |end| until.min(end));
        }
        Ok(Certified { client: Client::of_certificate(own, &certificate), until, authority })
    }

    /// Whether a new handshake could still accept it.
    pub fn holds(&self, authority: u64) -> bool {
        self.authority == authority && seconds().is_some_and(|now| now <= self.until)
    }
}

/// The fewest characters of a token: 128 bits, if it's random and hexadecimal.
const SHORTEST: usize = 32;

/// The tokens that are valid. Of each there's a hash alone.
pub(crate) struct Tokens(Vec<(Arc<str>, Digest)>);

impl Tokens {
    /// Reads a file with a name and a token on each line. No error quotes it.
    pub fn read(path: &Path) -> Result<Self, Failure> {
        let text = files::read(path, files::LARGEST)?;
        let mut tokens: Vec<(Arc<str>, Digest)> = Vec::new();
        for (line, number) in text.lines().zip(1..) {
            let wrong = |what: &str| Failure::of(path, format_args!("line {number}: {what}"));
            let mut words = line.split_whitespace();
            let Some(name) = words.next().filter(|word| !word.starts_with('#')) else { continue };
            let (Some(token), None) = (words.next(), words.next()) else {
                return Err(wrong("a line must have a name and a token"));
            };
            if token.len() < SHORTEST {
                return Err(wrong("the token is shorter than 32 characters"));
            }
            // What `Authorization` can hold (RFC 6750, section 2.1).
            if !token.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/=".contains(&byte)) {
                return Err(wrong("the token has a character other than A-Z a-z 0-9 - . _ ~ + / ="));
            }
            let hash = digest(&SHA256, token.as_bytes());
            if tokens.iter().any(|(_, other)| other.as_ref() == hash.as_ref()) {
                return Err(wrong("the token is there twice"));
            }
            tokens.push((name.into(), hash));
        }
        if tokens.is_empty() { Err(Failure::of(path, "there's no token in it")) } else { Ok(Tokens(tokens)) }
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    fn client(&self, token: &[u8]) -> Option<Client> {
        let hash = digest(&SHA256, token);
        let mut found = None;
        // Each is compared, and each as a whole, so the time says nothing.
        for (name, own) in &self.0 {
            if verify_slices_are_equal(own.as_ref(), hash.as_ref()).is_ok() {
                found = Some(name);
            }
        }
        found.map(|name| Client::Token(Arc::clone(name)))
    }

    /// The client of a request, or `None` if it isn't authenticated. A client
    /// with a certificate needs no token, but one that it sends must be valid.
    pub fn authenticate(&self, headers: &HeaderMap, certificate: Option<&Client>) -> Option<Client> {
        let mut values = headers.get_all(AUTHORIZATION).iter();
        match (values.next(), values.next()) {
            (None, _) => certificate.cloned(),
            (Some(value), None) => {
                let (scheme, token) = value.as_bytes().split_at_checked(b"Bearer ".len())?;
                if scheme.eq_ignore_ascii_case(b"Bearer ") { self.client(token.trim_ascii()) } else { None }
            }
            (Some(_), Some(_)) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rcgen::{CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, KeyPair};

    use super::*;

    /// A certificate for client authentication that ends in so many seconds.
    fn ends_in(seconds: i64) -> CertificateDer<'static> {
        let now = SystemTime::now();
        let time = Duration::from_secs(seconds.unsigned_abs());
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.not_after = if seconds < 0 { now - time } else { now + time }.into();
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap().der().clone()
    }

    #[test]
    fn a_client_has_a_name_on_one_line() {
        let certificate = ends_in(1000);
        let read = |certificate: &CertificateDer<'_>| Certified::read(std::slice::from_ref(certificate), 1, 0);
        // One without a subject.
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let nameless = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        let name = read(nameless.der()).unwrap().client.to_string();
        let hash = name.strip_prefix("certificate \"sha256:").and_then(|rest| rest.strip_suffix('"'));
        assert_eq!(hash.map(str::len), Some(64), "{name}");
        assert!(!read(&certificate).unwrap().client.to_string().contains("sha256"));
        let quoted = Client::Certificate("CN=a\"\nclient=b".into()).to_string();
        assert_eq!(quoted, r#"certificate "CN=a\"\nclient=b""#);
    }

    #[test]
    fn the_first_certificate_to_end_counts() {
        let now = seconds().unwrap();
        let until = |ends: &[i64]| {
            let chain: Vec<_> = ends.iter().map(|end| ends_in(*end)).collect();
            Certified::read(&chain, 1, now).unwrap().until.saturating_sub(now)
        };
        for (ends, first) in [(&[1000][..], 1000), (&[1000, 500, 800], 500), (&[1000, 2000], 1000), (&[1000, -9], 1000)]
        {
            assert!((first..first + 5).contains(&until(ends)), "{ends:?}: {}", until(ends));
        }
        // Its own counts in any case.
        assert_eq!(until(&[-9, 1000]), 0);
        let one = Certified::read(&[ends_in(1000)], 1, now).unwrap();
        assert!(one.holds(1) && !one.holds(2));
        assert!(!Certified::read(&[ends_in(-9)], 1, now).unwrap().holds(1));
        assert!(Certified::read(&[ends_in(1000), b"none"[..].into()], 1, now).is_err());
        assert!(Certified::read(&[], 1, now).is_err());
    }
}
