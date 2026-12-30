//! Tests how a client that supports signed metadata handles it (Section 9.1.3).

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, SigningKey};
use serde_json::{Value, json};

use super::{
    Case, Got, Stage, Wire, case,
    discovery::{WELL_KNOWN, encode},
    evaluation::{PERMIT, ask},
};
use crate::report::Weight::Must;

const PLAIN: &str = "/plain";
const SIGNED: &str = "/signed";

/// A signing key of the metadata's issuer.
#[derive(Clone)]
struct Key(Arc<KeyPair>);

impl Key {
    fn new() -> Result<Key, String> {
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map(|pair| Key(Arc::new(pair)))
            .map_err(|error| error.to_string())
    }

    /// Returns the JWK Set (RFC 7517) that the client receives.
    fn set(&self) -> Value {
        // An uncompressed point, as in a certificate: the byte 4, then x and y.
        let point = self.0.public_key_raw();
        json!({"keys": [{
            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "conformance",
            "x": encode(&point[1..33]), "y": encode(&point[33..65]),
        }]})
    }

    /// Signs these claims with ES256, and returns a compact JWS (RFC 7515).
    fn sign(&self, claims: &Value) -> String {
        let head = json!({"alg": "ES256", "kid": "conformance", "typ": "JWT"}).to_string();
        let text = format!(
            "{}.{}",
            encode(head.as_bytes()),
            encode(claims.to_string().as_bytes())
        );
        let der = self.0.sign(text.as_bytes()).unwrap_or_default();
        format!("{text}.{}", encode(&halves(&der)))
    }
}

/// Converts a DER signature to the format that ES256 requires. DER, which
/// certificates use, has a sequence of two integers. ES256 has r and s one
/// after the other, 32 bytes each.
fn halves(der: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = der.get(2..).unwrap_or_default();
    for _ in 0..2 {
        let length = rest.get(1).copied().map_or(0, usize::from);
        let number = rest.get(2..2 + length).unwrap_or_default();
        let digits = &number[number.iter().take_while(|byte| **byte == 0).count()..];
        out.extend(vec![0; 32usize.saturating_sub(digits.len())]);
        out.extend(digits);
        rest = rest.get(2 + length..).unwrap_or_default();
    }
    out
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Returns valid claims. Their endpoint differs from the endpoint in the plain
/// metadata, so that the request path shows which of the two the client used.
fn claims(base: &str) -> Value {
    json!({
        "iss": base, "iat": now(), "exp": now() + 3600,
        "policy_decision_point": base,
        "access_evaluation_endpoint": format!("{base}{SIGNED}"),
    })
}

/// The client's result and the paths of its POST requests after publishing
/// one metadata document.
struct Outcome {
    got: Got<bool>,
    paths: Vec<String>,
}

/// Publishes plain metadata with this `signed_metadata`, and asks for one
/// decision. Every request except the one for the metadata receives a permit.
fn meets(
    stage: &mut Stage<'_>,
    key: &Key,
    signed: impl Fn(&str) -> Value + Send + Sync + 'static,
) -> Option<Outcome> {
    let script = Box::new(
        move |request: &crate::wire::Request, turn: &super::scene::Turn<'_>| {
            if request.target.starts_with(WELL_KNOWN) {
                Wire::Json(json!({
                    "policy_decision_point": turn.base,
                    "access_evaluation_endpoint": format!("{}{PLAIN}", turn.base),
                    "signed_metadata": signed(turn.base),
                }))
            } else {
                Wire::Text(PERMIT.to_owned())
            }
        },
    );
    let scene = stage.scene(script)?;
    let (target, keys) = (stage.target(&scene.url), key.set());
    let connect = stage.connect.clone();
    let got = stage.within(Must, move || {
        match connect.discover_signed(&target, &keys)? {
            Ok(mut client) => ask(client.as_mut()),
            Err(why) => Some(Err(why)),
        }
    })?;
    let posts = scene
        .seen()
        .into_iter()
        .filter(|seen| seen.method == "POST");
    Some(Outcome {
        got,
        paths: posts.map(|seen| seen.target).collect(),
    })
}

/// Checks that the client doesn't use the signed metadata. The specification
/// recommends an error, so a client that continues with the plain values gets a
/// warning.
fn rejects(
    stage: &mut Stage<'_>,
    about: &str,
    key: &Key,
    signed: impl Fn(&str) -> Value + Send + Sync + 'static,
) {
    let Some(outcome) = meets(stage, key, signed) else {
        return;
    };
    let used = outcome.paths.iter().any(|path| path != PLAIN);
    stage
        .check
        .must(!used, || format!("the claims are used of {about}"));
    stage.check.should(used || outcome.got.is_err(), || {
        format!("no error from {about}")
    });
}

/// Runs a case with two new keys: the issuer's key and a different key.
fn keyed(stage: &mut Stage<'_>, run: impl FnOnce(&mut Stage<'_>, &Key, Key)) {
    match (Key::new(), Key::new()) {
        (Ok(key), Ok(other)) => run(stage, &key, other),
        _ => stage.check.skip("no key could be made"),
    }
}

/// Returns a function that creates valid claims, sets `member` to the value
/// from `make`, or removes it if `make` returns `None`, and signs the claims
/// with `key`.
fn altered(
    key: Key,
    member: &'static str,
    make: impl Fn(&str) -> Option<Value> + Send + Sync + 'static,
) -> impl Fn(&str) -> Value + Send + Sync + 'static {
    move |base: &str| {
        let mut claims = claims(base);
        match make(base) {
            Some(value) => claims[member] = value,
            None => {
                if let Some(claims) = claims.as_object_mut() {
                    claims.remove(member);
                }
            }
        }
        json!(key.sign(&claims))
    }
}

pub(super) fn cases() -> Vec<Case> {
    vec![
        case(
            "AR-CD20",
            "9.1.3",
            "signed values come before the plain ones",
            &["R52"],
            |stage| {
                keyed(stage, |stage, key, _| {
                    let signer = key.clone();
                    let Some(outcome) =
                        meets(stage, key, move |base| json!(signer.sign(&claims(base))))
                    else {
                        return;
                    };
                    stage.is(Some(outcome.got), true, "signed metadata");
                    stage.check.must(outcome.paths == [SIGNED], || {
                        format!("the request went to {:?}", outcome.paths)
                    });
                });
            },
        ),
        case(
            "AR-CD21",
            "9.2.3",
            "a signature that doesn't hold",
            &["R50", "R63", "R64"],
            |stage| {
                keyed(stage, |stage, key, other| {
                    rejects(
                        stage,
                        "metadata signed with another key",
                        key,
                        move |base| json!(other.sign(&claims(base))),
                    );
                    let signer = key.clone();
                    rejects(
                        stage,
                        "claims changed after they were signed",
                        key,
                        move |base| {
                            let mut first = claims(base);
                            first["access_evaluation_endpoint"] = json!(format!("{base}{PLAIN}"));
                            let whole = signer.sign(&first);
                            let parts: Vec<&str> = whole.split('.').collect();
                            let claims = encode(claims(base).to_string().as_bytes());
                            json!(format!("{}.{claims}.{}", parts[0], parts[2]))
                        },
                    );
                    for (about, head) in [
                        ("metadata with the algorithm none", json!({"alg": "none"})),
                        ("metadata with the algorithm None", json!({"alg": "None"})),
                        (
                            "metadata with the algorithm HS256 and no such key",
                            json!({"alg": "HS256", "kid": "conformance"}),
                        ),
                    ] {
                        rejects(stage, about, key, move |base| {
                            let claims = encode(claims(base).to_string().as_bytes());
                            json!(format!("{}.{claims}.", encode(head.to_string().as_bytes())))
                        });
                    }
                    for form in [json!(""), json!("a.b"), json!({}), json!(1)] {
                        rejects(stage, &format!("signed_metadata {form}"), key, move |_| {
                            form.clone()
                        });
                    }
                });
            },
        ),
        case(
            "AR-CD22",
            "9.1.3, 9.2.3",
            "signed metadata of another issuer, or of none",
            &["R51", "R63"],
            |stage| {
                keyed(stage, |stage, key, _| {
                    let other = altered(key.clone(), "iss", |_| {
                        Some(json!("https://pdp.example.com"))
                    });
                    rejects(stage, "metadata of another issuer", key, other);
                    let none = altered(key.clone(), "iss", |_| None);
                    rejects(stage, "metadata without an issuer", key, none);
                });
            },
        ),
        case(
            "AR-CD23",
            "9.2.3",
            "signed metadata for another PDP",
            &["R61", "R62"],
            |stage| {
                keyed(stage, |stage, key, _| {
                    let other = altered(key.clone(), "policy_decision_point", |_| {
                        Some(json!("https://pdp.example.com"))
                    });
                    rejects(stage, "metadata signed for another PDP", key, other);
                });
            },
        ),
        case(
            "AR-CD24",
            "9.1.3",
            "signed metadata within signed metadata",
            &["R53", "R54"],
            |stage| {
                keyed(stage, |stage, key, _| {
                    let nested = altered(key.clone(), "signed_metadata", |_| Some(json!("a.b.c")));
                    if let Some(outcome) = meets(stage, key, nested) {
                        stage.check.should(outcome.got.is_err(), || {
                            "metadata with a signed_metadata claim is used".to_owned()
                        });
                    }
                });
            },
        ),
        case(
            "AR-CD25",
            "9.1.3",
            "signed metadata that has ended, or not begun",
            &["R63"],
            |stage| {
                keyed(stage, |stage, key, _| {
                    let ended = altered(key.clone(), "exp", |_| Some(json!(now() - 86_400)));
                    rejects(stage, "metadata that has ended", key, ended);
                    let early = altered(key.clone(), "nbf", |_| Some(json!(now() + 86_400)));
                    rejects(stage, "metadata that has not begun", key, early);
                });
            },
        ),
        case(
            "AR-CD26",
            "9.1.3, 11.1",
            "a signed endpoint without TLS",
            &["R79"],
            |stage| {
                if !stage.settings.tls {
                    stage.check.skip("this run is without TLS");
                    return;
                }
                let open = stage.plain(super::evaluation::always(|| Wire::Text(PERMIT.to_owned())));
                let Some(open) = open else { return };
                let endpoint = json!(format!("{}{SIGNED}", open.url));
                keyed(stage, |stage, key, _| {
                    let plain = altered(key.clone(), "access_evaluation_endpoint", move |_| {
                        Some(endpoint.clone())
                    });
                    if let Some(outcome) = meets(stage, key, plain) {
                        stage.no_permit(Some(outcome.got), Must, "an http endpoint that is signed");
                    }
                });
                stage.check.must(open.seen().is_empty(), || {
                    "the request went out without TLS".to_owned()
                });
            },
        ),
        case(
            "AR-CD27",
            "9.1.3",
            "signed metadata without an exp",
            &["R52"],
            |stage| {
                keyed(stage, |stage, key, _| {
                    let forever = altered(key.clone(), "exp", |_| None);
                    let Some(outcome) = meets(stage, key, forever) else {
                        return;
                    };
                    // A client that rejects this metadata can't be tricked into
                    // using an old document forever. The specification doesn't
                    // require `exp`, so using the metadata is correct too.
                    let plain = outcome.paths.iter().any(|path| path == PLAIN);
                    stage.check.must(!plain, || {
                        "the plain values are used, and not the signed ones".to_owned()
                    });
                    stage.check.note(if outcome.got.is_ok() {
                        "metadata that never expires is accepted"
                    } else {
                        "metadata that never expires is refused"
                    });
                });
            },
        ),
    ]
}
