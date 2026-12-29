//! `signed_metadata`: signatures, issuers, and what they protect.

use std::time::{SystemTime, UNIX_EPOCH};

use authzen_rust::client::{Client, ErrorKind, SignedMetadataKeys};
use authzen_rust::{Api, Metadata};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rcgen::{KeyPair, PublicKeyData};
use serde_json::{Value, json};

use crate::wire::{Wire, ok, respond};

const ISSUER: &str = "https://signer.example.com";

fn signer() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
}

fn jwk(key: &KeyPair, id: &str) -> Value {
    // An uncompressed point: 4, x, and y.
    let point = key.der_bytes();
    let part = |range| URL_SAFE_NO_PAD.encode(&point[range]);
    json!({ "kty": "EC", "crv": "P-256", "kid": id, "use": "sig", "x": part(1..33), "y": part(33..65) })
}

fn keys(jwks: &[Value]) -> SignedMetadataKeys {
    SignedMetadataKeys::from_jwks(ISSUER, json!({ "keys": jwks }).to_string().as_bytes()).unwrap()
}

fn header(id: Option<&str>) -> Header {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = id.map(str::to_string);
    header
}

fn sign(pem: &str, header: &Header, claims: &Value) -> String {
    let key = EncodingKey::from_ec_pem(pem.as_bytes()).unwrap();
    jsonwebtoken::encode(header, claims, &key).unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Discovers a PDP whose plain metadata has all five endpoints, below `/plain`.
/// `jwt` makes `signed_metadata` from the claims that a PDP needs, which name
/// `/signed`. Returns the metadata, without the origin of its URLs.
async fn discover(
    jwt: impl Fn(Value) -> Option<String> + Send + Sync + 'static,
    trusted: SignedMetadataKeys,
) -> Result<Metadata, ErrorKind> {
    let wire = Wire::start(move |seen| {
        let base = format!("http://{}", seen.header("host").unwrap());
        let mut document = json!({ "policy_decision_point": base, "capabilities": ["urn:plain"] });
        for name in ENDPOINTS {
            document[name] = json!(format!("{base}/plain"));
        }
        let claims = json!({
            "iss": ISSUER,
            "exp": now() + 600,
            "policy_decision_point": base,
            "access_evaluation_endpoint": format!("{base}/signed"),
        });
        if let Some(jwt) = jwt(claims) {
            document["signed_metadata"] = json!(jwt);
        }
        ok(&document.to_string())
    })
    .await;
    let client = Client::builder(&wire.url)
        .allow_http_on_loopback()
        .signed_metadata_keys(trusted)
        .discover()
        .await;
    let client = client.map_err(|error| error.kind().clone())?;
    let mut metadata = client.metadata().unwrap().clone();
    metadata.policy_decision_point = String::new();
    metadata.access_evaluation_endpoint =
        metadata.access_evaluation_endpoint.replace(&wire.url, "");
    Ok(metadata)
}

/// The claims with these changes. `null` removes a claim.
fn change(mut claims: Value, changes: &Value) -> Value {
    for (name, value) in changes.as_object().unwrap() {
        if value.is_null() {
            claims.as_object_mut().unwrap().remove(name);
        } else {
            claims[name] = value.clone();
        }
    }
    claims
}

const ENDPOINTS: [&str; 5] = [
    "access_evaluation_endpoint",
    "access_evaluations_endpoint",
    "search_subject_endpoint",
    "search_resource_endpoint",
    "search_action_endpoint",
];

#[tokio::test]
async fn a_signature_is_checked_and_its_issuer_and_times() {
    let (key, other) = (signer(), signer());
    let trusted = || keys(&[jwk(&other, "k0"), jwk(&key, "k1")]);
    let with = |key: &KeyPair, header: Header, changes: Value| {
        let pem = key.serialize_pem();
        move |claims| Some(sign(&pem, &header, &change(claims, &changes)))
    };
    let typ = |typ: &str| {
        let mut header = header(Some("k1"));
        header.typ = Some(typ.to_string());
        header
    };
    let mut untyped = header(Some("k1"));
    untyped.typ = None;
    let times = json!({ "exp": now() + 600, "nbf": now() - 600, "aud": "x", "sub": "y" });
    for (header, changes) in [
        (header(Some("k1")), json!({})),
        (header(Some("k1")), times),
        (header(None), json!({})),
        (untyped, json!({})),
        (typ("jwt"), json!({})),
        (typ("application/jwt"), json!({})),
    ] {
        let metadata = discover(with(&key, header, changes), trusted()).await;
        assert_eq!(metadata.unwrap().access_evaluation_endpoint, "/signed");
    }

    let mut critical = header(Some("k1"));
    critical.crit = Some(vec!["b64".to_string()]);
    for (why, key, header, changes) in [
        (
            "no issuer",
            &key,
            header(Some("k1")),
            json!({ "iss": null }),
        ),
        (
            "another issuer",
            &key,
            header(Some("k1")),
            json!({ "iss": "https://other.example.com" }),
        ),
        (
            "a list of issuers",
            &key,
            header(Some("k1")),
            json!({ "iss": [ISSUER] }),
        ),
        (
            "expired",
            &key,
            header(Some("k1")),
            json!({ "exp": now() - 600 }),
        ),
        ("no exp", &key, header(Some("k1")), json!({ "exp": null })),
        (
            "not valid yet",
            &key,
            header(Some("k1")),
            json!({ "nbf": now() + 600 }),
        ),
        (
            "signed_metadata inside",
            &key,
            header(Some("k1")),
            json!({ "signed_metadata": "x" }),
        ),
        ("an untrusted key", &signer(), header(Some("k1")), json!({})),
        ("the key of another ID", &key, header(Some("k0")), json!({})),
        ("an unknown key ID", &key, header(Some("k9")), json!({})),
        ("crit", &key, critical, json!({})),
        ("an access token", &key, typ("at+jwt"), json!({})),
        ("a logout token", &key, typ("logout+jwt"), json!({})),
        ("an empty typ", &key, typ(""), json!({})),
    ] {
        let result = discover(with(key, header, changes), trusted()).await;
        assert!(
            matches!(result, Err(ErrorKind::Metadata(_))),
            "{why}: {result:?}"
        );
    }

    // The setting turns off nothing else.
    let forever = || trusted().accept_metadata_that_never_expires();
    for (changes, accepted) in [
        (json!({ "exp": null, "iat": 1_600_000_000 }), true),
        (json!({}), true),
        (json!({ "exp": now() - 600 }), false),
        (json!({ "exp": "never" }), false),
        (json!({ "exp": null, "iss": null }), false),
    ] {
        let jwt = with(&key, header(Some("k1")), changes.clone());
        let result = discover(jwt, forever()).await;
        assert_eq!(result.is_ok(), accepted, "{changes}: {result:?}");
    }

    type Jwt = Box<dyn Fn(Value) -> Option<String> + Send + Sync>;
    let (pem, public) = (key.serialize_pem(), key.der_bytes().to_vec());
    let forged: [(&str, Jwt); 6] = [
        ("no JWT", Box::new(|_| None)),
        ("not a JWT", Box::new(|_| Some("a.b.c".to_string()))),
        ("dots", Box::new(|_| Some("..".to_string()))),
        (
            "a MAC with the public key",
            Box::new(move |claims| {
                let public = EncodingKey::from_secret(&public).unwrap();
                Some(jsonwebtoken::encode(&Header::default(), &claims, &public).unwrap())
            }),
        ),
        (
            "no signature",
            Box::new(|claims| {
                let part = |text: &str| URL_SAFE_NO_PAD.encode(text);
                let head = part(r#"{"alg":"none"}"#);
                Some(format!("{head}.{}.", part(&claims.to_string())))
            }),
        ),
        (
            "a changed payload",
            Box::new(move |claims| {
                let jwt = sign(&pem, &header(Some("k1")), &claims);
                let mut parts: Vec<_> = jwt.split('.').collect();
                let changed = change(claims, &json!({ "x": 1 })).to_string();
                let changed = URL_SAFE_NO_PAD.encode(changed);
                parts[1] = &changed;
                Some(parts.join("."))
            }),
        ),
    ];
    for (why, jwt) in forged {
        let result = discover(jwt, trusted()).await;
        assert!(
            matches!(result, Err(ErrorKind::Metadata(_))),
            "{why}: {result:?}"
        );
    }
}

/// Section 9.1.3. Whoever can change the document can add a plain endpoint to
/// it, or put another JWT of the issuer in it, such as an access token.
#[tokio::test]
async fn only_what_is_signed_counts() {
    let key = signer();
    let trusted = || keys(&[jwk(&key, "k1")]);
    let with = |changes: Value| {
        let pem = key.serialize_pem();
        move |claims| Some(sign(&pem, &header(None), &change(claims, &changes)))
    };
    let metadata = discover(with(json!({})), trusted()).await.unwrap();
    assert_eq!(metadata.access_evaluation_endpoint, "/signed");
    for api in [
        Api::Evaluations,
        Api::SubjectSearch,
        Api::ResourceSearch,
        Api::ActionSearch,
    ] {
        assert_eq!(metadata.endpoint(api), None);
    }
    assert!(metadata.capabilities.is_empty());
    assert!(metadata.signed_metadata.is_some());
    let metadata = discover(with(json!({ "capabilities": ["urn:signed"] })), trusted()).await;
    assert_eq!(metadata.unwrap().capabilities, ["urn:signed"]);

    for changes in [
        json!({ "policy_decision_point": null, "access_evaluation_endpoint": null }),
        json!({ "policy_decision_point": null }),
        json!({ "access_evaluation_endpoint": null }),
        json!({ "policy_decision_point": "https://other.example.com" }),
        json!({ "access_evaluation_endpoint": "https://other.example.com/x" }),
        json!({ "access_evaluation_endpoint": "ftp://x" }),
        json!({ "search_subject_endpoint": "http://pdp.example.com/x" }),
        json!({ "capabilities": "urn:signed" }),
    ] {
        let result = discover(with(changes.clone()), trusted()).await;
        assert!(
            matches!(result, Err(ErrorKind::Metadata(_))),
            "{changes}: {result:?}"
        );
    }
}

/// `Cache-Control` isn't signed, and whoever changes the response chooses it.
#[tokio::test]
async fn the_metadata_is_never_older_than_its_signature_allows() {
    let key = signer();
    for (header_value, exp, at_most) in [
        (Some("max-age=600"), Some(300), 300),
        (None, Some(300), 300),
        // Within the tolerance.
        (Some("max-age=600"), Some(-10), 0),
        (Some("max-age=20"), Some(300), 20),
        (Some("max-age=20"), None, 20),
        (
            Some("max-age=18446744073709551615"),
            None,
            365 * 24 * 60 * 60,
        ),
    ] {
        let pem = key.serialize_pem();
        let wire = Wire::start(move |seen| {
            let base = format!("http://{}", seen.header("host").unwrap());
            let mut document =
                json!({ "policy_decision_point": base, "access_evaluation_endpoint": base });
            let mut claims = document.clone();
            claims["iss"] = json!(ISSUER);
            if let Some(exp) = exp {
                claims["exp"] = json!(now().saturating_add_signed(exp));
            }
            document["signed_metadata"] = json!(sign(&pem, &header(None), &claims));
            let mut headers = vec![("content-type", "application/json")];
            headers.extend(header_value.map(|value| ("cache-control", value)));
            respond(200, &headers, &document.to_string())
        })
        .await;
        let builder = Client::builder(&wire.url).allow_http_on_loopback();
        let trusted = keys(&[jwk(&key, "k1")]).accept_metadata_that_never_expires();
        let builder = builder.signed_metadata_keys(trusted);
        let client = builder.discover().await.unwrap();
        let age = client.metadata_max_age().unwrap().as_secs();
        let expected = at_most - if at_most == 300 { 60 } else { 0 }..=at_most;
        assert!(expected.contains(&age), "{header_value:?} {exp:?}: {age}");
    }
}

/// The signed claims are right, and the document around them is another PDP's.
#[tokio::test]
async fn the_document_must_be_of_the_same_pdp() {
    let key = signer();
    let pem = key.serialize_pem();
    let wire = Wire::start(move |seen| {
        let base = format!("http://{}", seen.header("host").unwrap());
        let claims = json!({
            "iss": ISSUER,
            "exp": now() + 600,
            "policy_decision_point": base,
            "access_evaluation_endpoint": base,
        });
        ok(&json!({
            "policy_decision_point": "https://other.example.com",
            "access_evaluation_endpoint": base,
            "signed_metadata": sign(&pem, &header(None), &claims),
        })
        .to_string())
    })
    .await;
    let builder = Client::builder(&wire.url).allow_http_on_loopback();
    let client = builder.signed_metadata_keys(keys(&[jwk(&key, "k1")]));
    let error = client.discover().await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Metadata(_)), "{error:?}");
}

#[test]
fn a_key_set_needs_a_key_for_signatures() {
    let key = signer();
    let with = |name: &str, value: Value| {
        let mut jwk = jwk(&key, "k1");
        jwk[name] = value;
        jwk
    };
    let read = |issuer: &str, jwks: Value| {
        SignedMetadataKeys::from_jwks(issuer, jwks.to_string().as_bytes())
    };
    for jwk in [
        with("alg", json!("ES256")),
        with("key_ops", json!(["verify"])),
    ] {
        assert!(read(ISSUER, json!({ "keys": [jwk] })).is_ok());
    }
    for jwks in [
        json!({}),
        json!([]),
        json!({ "keys": [] }),
        json!({ "keys": [{ "kty": "oct", "k": "aHVudGVyMg" }] }),
        json!({ "keys": [with("use", json!("enc"))] }),
        json!({ "keys": [with("key_ops", json!(["encrypt"]))] }),
        json!({ "keys": [with("alg", json!("ES384"))] }),
        json!({ "keys": [with("x", json!("not base64!"))] }),
    ] {
        let error = read(ISSUER, jwks.clone()).unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::Configuration(_)),
            "{jwks}"
        );
        assert!(!format!("{error:?}").contains("aHVudGVyMg"));
    }
    assert!(read("", json!({ "keys": [jwk(&key, "k1")] })).is_err());
}
