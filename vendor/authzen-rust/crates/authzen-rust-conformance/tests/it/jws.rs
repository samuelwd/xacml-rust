//! The parts of JWS (RFC 7515) that the test client needs: ES256 with one JWK
//! Set.

use rustls::pki_types::alg_id::{ECDSA_P256, ECDSA_SHA256};
use serde_json::{Map, Value};

type Got<T> = Result<T, String>;

/// Returns the claims without checking the signature.
pub fn claims(text: &Value) -> Got<Map<String, Value>> {
    let text = text.as_str().ok_or("no text")?;
    let claims = text.split('.').nth(1).ok_or("no claims")?;
    serde_json::from_slice(&decode(claims)?).map_err(|error| error.to_string())
}

/// Returns the claims if a key in the set signed them with ES256.
pub fn verified(text: &Value, keys: &Value) -> Got<Map<String, Value>> {
    let whole = text.as_str().ok_or("no text")?;
    let parts: Vec<&str> = whole.split('.').collect();
    let [head, body, signature] = parts[..] else {
        return Err("not three parts".to_owned());
    };
    let head: Value = serde_json::from_slice(&decode(head)?).map_err(|error| error.to_string())?;
    if head["alg"] != "ES256" {
        return Err(format!("the algorithm {}", head["alg"]));
    }
    let key = keys["keys"]
        .as_array()
        .and_then(|keys| keys.iter().find(|key| key["kid"] == head["kid"]))
        .ok_or("no such key")?;
    let half = |name: &str| decode(key[name].as_str().unwrap_or_default());
    let point = [vec![4], half("x")?, half("y")?].concat();
    let signature = decode(signature)?;
    if signature.len() != 64 {
        return Err("no ES256 signature".to_owned());
    }
    let der = [integer(&signature[..32]), integer(&signature[32..])].concat();
    let der = [vec![0x30, u8::try_from(der.len()).unwrap_or(0)], der].concat();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .signature_verification_algorithms
        .all
        .iter()
        .find(|one| one.public_key_alg_id() == ECDSA_P256 && one.signature_alg_id() == ECDSA_SHA256)
        .ok_or("no such algorithm")?
        .verify_signature(&point, format!("{}.{body}", parts[0]).as_bytes(), &der)
        .map_err(|_| "the signature doesn't hold".to_owned())?;
    claims(text)
}

/// Encodes an unsigned number as a DER integer.
fn integer(bytes: &[u8]) -> Vec<u8> {
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    let mut digits = bytes[zeros.min(bytes.len() - 1)..].to_vec();
    if digits[0] > 127 {
        digits.insert(0, 0);
    }
    [vec![2, u8::try_from(digits.len()).unwrap_or(0)], digits].concat()
}

fn decode(text: &str) -> Got<Vec<u8>> {
    let mut out = Vec::new();
    let (mut held, mut bits) = (0u32, 0);
    for letter in text.bytes() {
        let value = match letter {
            b'A'..=b'Z' => letter - b'A',
            b'a'..=b'z' => letter - b'a' + 26,
            b'0'..=b'9' => letter - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err("no base64url".to_owned()),
        };
        held = (held << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((held >> bits) & 255).unwrap_or(0));
            held &= (1 << bits) - 1;
        }
    }
    Ok(out)
}
