//! Verification of `signed_metadata` (sections 9.1.3 and 9.2.3).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::crypto::{CryptoProvider, aws_lc};
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyOperations, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};

use super::Error;
use crate::json;
use crate::read::{self, Path};

/// The issuer that you trust for `signed_metadata`, and its public keys.
///
/// Get the keys in a way that you trust, not from the PDP itself. They should
/// sign nothing but metadata.
///
/// The JWT is accepted if:
///
/// - it names the PDP in `policy_decision_point`, and has an
///   `access_evaluation_endpoint`
/// - its `typ` is `JWT`, `application/jwt`, or missing. Any other names
///   another kind of token, such as `at+jwt` for an access token
/// - its algorithm is `ES256`, `ES384`, `EdDSA` with Ed25519, or `RS` or `PS`
///   with SHA-256, SHA-384, or SHA-512, and fits the key
/// - its signature is valid
/// - `iss` is exactly the issuer
/// - it has an `exp`, unless you
///   [accept one without](Self::accept_metadata_that_never_expires)
/// - `exp` and `nbf` allow it, with a minute of tolerance
/// - it has no `signed_metadata` of its own, and no `crit` header
///
/// A JWT with a MAC is refused, because whoever can verify it can also make
/// it.
///
/// Only the claims of the JWT count. An endpoint or a capability that is only
/// in the plain metadata is ignored.
#[derive(Clone)]
pub struct SignedMetadataKeys {
    issuer: String,
    keys: Vec<Key>,
    never_expires: bool,
}

#[derive(Clone)]
struct Key {
    id: Option<String>,
    algorithms: Vec<Algorithm>,
    key: DecodingKey,
}

impl fmt::Debug for SignedMetadataKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedMetadataKeys")
            .field("issuer", &self.issuer)
            .field("keys", &self.keys.len())
            .field("never_expires", &self.never_expires)
            .finish()
    }
}

impl SignedMetadataKeys {
    /// Reads the keys from a JWK Set ([RFC 7517]). Keys for encryption and
    /// keys of other kinds are left out.
    ///
    /// The first call installs AWS-LC as the `CryptoProvider` of
    /// `jsonwebtoken` for the whole process, unless there is one. If your
    /// program uses `jsonwebtoken` 12 with another provider, install yours
    /// before this call, because a second one is an error there.
    ///
    /// [RFC 7517]: https://www.rfc-editor.org/rfc/rfc7517
    pub fn from_jwks(issuer: impl Into<String>, jwks: &[u8]) -> Result<SignedMetadataKeys, Error> {
        let failed = |why: String| Error::configuration(format!("the JWK Set: {why}"));
        // Without this, the library panics if another crate turns on its
        // second provider. An error means that the program has chosen one.
        if CryptoProvider::try_get_default().is_none() {
            let _ = CryptoProvider::install_default(&aws_lc::DEFAULT_PROVIDER);
        }
        let jwks = json::parse(jwks, json::DEFAULT_MAX_DEPTH, json::DEFAULT_MAX_VALUES)
            .map_err(|e| failed(e.to_string()))?;
        let jwks: JwkSet =
            serde_json::from_value(jwks).map_err(|_| failed("it isn't valid".into()))?;
        let mut keys = Vec::new();
        for jwk in &jwks.keys {
            let algorithms = algorithms(jwk);
            if !algorithms.is_empty() {
                let key =
                    DecodingKey::from_jwk(jwk).map_err(|_| failed("a key isn't valid".into()))?;
                keys.push(Key {
                    id: jwk.common.key_id.clone(),
                    algorithms,
                    key,
                });
            }
        }
        let issuer = issuer.into();
        if keys.is_empty() || issuer.is_empty() {
            return Err(failed("it needs an issuer and a key for signatures".into()));
        }
        Ok(SignedMetadataKeys {
            issuer,
            keys,
            never_expires: false,
        })
    }

    /// Accepts a JWT without `exp`, which the specification permits
    /// ([section 9.1.3]).
    ///
    /// Such a JWT is valid for ever, also after the issuer has signed another.
    /// Whoever can change the metadata, for example in a cache or on a proxy,
    /// can put an old one in its place, and send your requests to an endpoint
    /// that the PDP has given up. Ask the issuer for an `exp` first.
    ///
    /// [section 9.1.3]: https://openid.net/specs/authorization-api-1_0.html#section-9.1.3
    #[must_use]
    pub fn accept_metadata_that_never_expires(mut self) -> SignedMetadataKeys {
        self.never_expires = true;
        self
    }

    /// The claims of a JWT that passes every check.
    pub(super) fn verify(&self, jwt: &str) -> Result<Map<String, Value>, Error> {
        let refused = |why: &str| Error::metadata(format!("signed_metadata: {why}"));
        let header = jsonwebtoken::decode_header(jwt).map_err(|_| refused("it isn't a JWT"))?;
        if header.crit.is_some() {
            return Err(refused("it has a crit header"));
        }
        let other = |typ: &String| {
            !typ.eq_ignore_ascii_case("JWT") && !typ.eq_ignore_ascii_case("application/jwt")
        };
        if header.typ.as_ref().is_some_and(other) {
            return Err(refused("its typ is that of another kind of token"));
        }
        // With a key ID, only the keys that have it, or have none.
        let fits = |key: &&Key| {
            let id = header.kid.is_none() || key.id.is_none() || header.kid == key.id;
            id && key.algorithms.contains(&header.alg)
        };
        let mut validation = Validation::new(header.alg);
        validation.set_required_spec_claims(&["iss"]);
        validation.set_issuer(&[&self.issuer]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        // The specification gives `aud` no meaning here.
        validation.validate_aud = false;
        let verified =
            |key: &Key| jsonwebtoken::decode::<Value>(jwt, &key.key, &validation).is_ok();
        if !self.keys.iter().filter(fits).any(verified) {
            return Err(refused(
                "no trusted key verifies it, or its issuer or times aren't valid",
            ));
        }
        // The signature is valid. The claims are read again strictly.
        let payload = jwt.split('.').nth(1).unwrap_or_default();
        let payload = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| refused("it isn't a JWT"))?;
        let claims = json::parse(&payload, json::DEFAULT_MAX_DEPTH, json::DEFAULT_MAX_VALUES)
            .and_then(|claims| read::object(claims, Path::Root));
        let claims = claims.map_err(|_| refused("its claims aren't valid"))?;
        // The library also takes a list with the issuer in it.
        if claims.get("iss").and_then(Value::as_str) != Some(&self.issuer) {
            return Err(refused("its issuer isn't the trusted one"));
        }
        // The specification doesn't require it. Without it, an old JWT would
        // hide that there is a new one.
        if !self.never_expires && claims.get("exp").and_then(Value::as_f64).is_none() {
            return Err(refused("it has no exp, so it would never expire"));
        }
        if claims
            .get("signed_metadata")
            .is_some_and(|inner| !inner.is_null())
        {
            return Err(refused("it has signed_metadata inside"));
        }
        Ok(claims)
    }
}

/// The algorithms that a key may be used with: the one it names, or all that
/// fit it.
fn algorithms(jwk: &Jwk) -> Vec<Algorithm> {
    use Algorithm::*;
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|usage| *usage != PublicKeyUse::Signature)
    {
        return Vec::new();
    }
    if let Some(operations) = &jwk.common.key_operations
        && !operations.contains(&KeyOperations::Verify)
    {
        return Vec::new();
    }
    let mut algorithms = match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => vec![RS256, RS384, RS512, PS256, PS384, PS512],
        AlgorithmParameters::EllipticCurve(key) => match key.curve {
            EllipticCurve::P256 => vec![ES256],
            EllipticCurve::P384 => vec![ES384],
            _ => Vec::new(),
        },
        AlgorithmParameters::OctetKeyPair(key) if key.curve == EllipticCurve::Ed25519 => {
            vec![EdDSA]
        }
        _ => Vec::new(),
    };
    if let Some(named) = &jwk.common.key_algorithm {
        algorithms.retain(|algorithm| format!("{algorithm:?}") == named.to_string());
    }
    algorithms
}
