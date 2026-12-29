//! Names and values that no setting lets into a record.

/// What stands in the place of a secret.
pub(crate) const SECRET: &str = "[secret]";

/// Anywhere in a name, once its case and separators are gone.
const WITHIN: &[&str] = &[
    "accesskey",
    "apikey",
    "assertion",
    "bearer",
    "clientkey",
    "codeverifier",
    "connectsid",
    "connectionstring",
    "cookie",
    "credential",
    "encryptionkey",
    "hmackey",
    "jsonwebtoken",
    "mfacode",
    "otpcode",
    "passcode",
    "passphrase",
    "passwd",
    "password",
    "pincode",
    "privatekey",
    "pwd",
    "recoverycode",
    "samlart",
    "samlresponse",
    "secret",
    "sessid",
    "sessionid",
    "sessionkey",
    "sharedkey",
    "signingkey",
    "token",
    "verificationcode",
];

/// The whole name.
const WHOLE: &[&str] = &["auth", "authorization", "proxyauthorization", "sid"];

/// The whole name or its last word: `smtp_pass`, `userPin`.
const LAST: &[&str] = &[
    "cvc", "cvv", "jwe", "jws", "jwt", "otp", "pass", "pin", "totp",
];

/// The whole name of a member, but not of what a sentence tells: `signature: expired`.
const MEMBERS: &[&str] = &["seed", "session"];

/// The last word of a member's name, or of one before `=`: `X-Amz-Signature=`.
const SIGNATURES: &[&str] = &["sig", "signature"];

/// The last word of a name, which begins after a separator or with a capital.
fn last_word(name: &str) -> &str {
    let name = name.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
    let bytes = name.as_bytes();
    let begins = |at: &usize| {
        !bytes[at - 1].is_ascii_alphanumeric()
            || (bytes[*at].is_ascii_uppercase() && !bytes[at - 1].is_ascii_uppercase())
    };
    let start = (1..bytes.len()).rev().take(16).find(begins);
    // Not in the middle of a character, as an ASCII one is on one side.
    name.get(start.unwrap_or(0)..).unwrap_or(name)
}

/// Whether a member of this name holds a secret. `client-Secret`,
/// `clientSecret`, and `urn:example:client_secret` are the same to it.
pub(crate) fn name(text: &str) -> bool {
    told(text) || signature(text) || MEMBERS.iter().any(|name| text.eq_ignore_ascii_case(name))
}

fn signature(text: &str) -> bool {
    let last = last_word(text);
    SIGNATURES
        .iter()
        .any(|word| last.eq_ignore_ascii_case(word))
}

/// Whether what stands behind this name is a secret in any text.
fn told(text: &str) -> bool {
    // Longer than any name that people give, and a bound on the work.
    let plain: String = text
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(512)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let last = last_word(text);
    WHOLE.contains(&plain.as_str())
        || WITHIN.iter().any(|part| plain.contains(part))
        || LAST
            .iter()
            .any(|word| plain == **word || last.eq_ignore_ascii_case(word))
}

/// The beginnings of keys that their issuers made recognizable, each followed
/// by at least 16 more characters.
const PREFIXES: &[&str] = &[
    "AIza",
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "hvs.",
    "npm_",
    "pypi-",
    "rk_live_",
    "sk_live_",
    "sk-",
    "xapp-",
    "xoxa-",
    "xoxb-",
    "xoxp-",
    "xoxr-",
];

fn token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~+/=".contains(&byte)
}

fn word_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)
}

fn run(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes
        .iter()
        .position(|b| !token_char(*b))
        .unwrap_or(bytes.len())]
}

fn starts_with_any_case(bytes: &[u8], word: &str) -> bool {
    bytes
        .get(..word.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(word.as_bytes()))
}

/// Digits, padding, or a capital inside: not a word of a sentence.
fn encoded(run: &[u8]) -> bool {
    run.iter()
        .enumerate()
        .any(|(at, b)| b.is_ascii_digit() || *b == b'=' || (at > 0 && b.is_ascii_uppercase()))
}

/// Whether a text has a credential in it: a private key, a JSON Web Token, the
/// value of an `Authorization` header, a key with a known beginning, a URL with a
/// password, a URL with a signature or an authorization code, or `password=...` and the like.
pub(crate) fn value(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 4 {
        return false;
    }
    if text.contains("PRIVATE KEY") && text.contains("-----") {
        return true;
    }
    // Up to here there's no JSON Web Token, or a text of many beginnings of one would be
    // searched to its end for each.
    let mut no_token = 0;
    let mut signs = Signs { bytes, at: None };
    for at in 0..bytes.len() {
        let rest = &bytes[at..];
        let starts_word = at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
        let found = match rest[0] {
            b'e' if at >= no_token && rest.starts_with(b"eyJ") => {
                let token = run(rest);
                no_token = at + token.len();
                token.len() >= 20 && token.contains(&b'.')
            }
            b':' if rest.starts_with(b"://") => password_in_url(rest, at, &mut signs),
            b'=' | b':' => assignment(bytes, at),
            _ => false,
        };
        if found || (starts_word && (scheme(rest) || prefixed(rest))) {
            return true;
        }
    }
    false
}

/// Finds where the next `@` in a text is, or the end of a URL, whichever comes first.
struct Signs<'t> {
    bytes: &'t [u8],
    /// The last one that was found, so that no part is searched twice.
    at: Option<usize>,
}

impl Signs<'_> {
    fn is_at_sign_after(&mut self, from: usize) -> bool {
        if self.at.is_none_or(|at| at < from) {
            let end = |byte: &u8| b"@ \t\r\n\"'<>".contains(byte);
            let next = self.bytes[from..].iter().position(end);
            self.at = Some(next.map_or(self.bytes.len(), |next| from + next));
        }
        self.at.and_then(|at| self.bytes.get(at)) == Some(&b'@')
    }
}

fn scheme(rest: &[u8]) -> bool {
    let after = |word: &str| {
        let tail = rest
            .get(word.len()..)
            .filter(|_| starts_with_any_case(rest, word))?;
        let spaces = tail.iter().take_while(|b| b" \t".contains(b)).count();
        (spaces > 0)
            .then(|| run(&tail[spaces..]))
            .filter(|token| token.len() >= 8)
    };
    match rest[0] | 0x20 {
        b'b' => after("bearer").is_some() || after("basic").is_some_and(encoded),
        b'd' => {
            after("dpop").is_some_and(encoded)
                || after("digest").is_some_and(|run| run.ends_with(b"="))
        }
        b't' => after("token").is_some_and(|run| run.len() >= 16 && encoded(run)),
        b'a' => after("apikey").is_some_and(encoded),
        b's' => after("splunk").is_some_and(encoded),
        b'n' => after("negotiate").is_some_and(encoded),
        _ => false,
    }
}

fn prefixed(rest: &[u8]) -> bool {
    PREFIXES
        .iter()
        .any(|prefix| rest.starts_with(prefix.as_bytes()) && run(rest).len() >= prefix.len() + 16)
}

/// `://user:password@host`. A `/` in the password should be written `%2F`, and often
/// isn't: what follows the first `:` is a password then if it isn't a port.
fn password_in_url(rest: &[u8], at: usize, signs: &mut Signs<'_>) -> bool {
    let start = b"://".len();
    let end = rest[start..]
        .iter()
        .position(|b| b"/?# \t\r\n\"'<>".contains(b))
        .map_or(rest.len(), |end| start + end);
    let host = &rest[start..end];
    if let Some(at) = host.iter().rposition(|b| *b == b'@') {
        return host[..at].contains(&b':');
    }
    let skipped = if host.starts_with(b"[") {
        host.iter().position(|b| *b == b']').unwrap_or(0)
    } else {
        0
    };
    let colon = host[skipped..].iter().position(|b| *b == b':');
    let after = colon.map(|colon| &host[skipped + colon + 1..]);
    after.is_some_and(|after| !after.iter().all(u8::is_ascii_digit))
        && signs.is_at_sign_after(at + end)
}

/// `name=value`, `name: value`, `"name":"value"`. Not the parts of a URN: a
/// name after `:` counts only with a space or a quote on either side.
fn assignment(bytes: &[u8], at: usize) -> bool {
    let quote = |b: &u8| b"\"'\\".contains(b);
    let space = |b: &u8| b" \t".contains(b);
    let before = &bytes[..at];
    let word_end = before
        .iter()
        .rposition(|b| !space(b) && !quote(b))
        .map_or(0, |last| last + 1);
    let word_start = before[..word_end]
        .iter()
        .rposition(|b| !word_char(*b))
        .map_or(0, |last| last + 1);
    let word = &before[word_start..word_end];
    let in_urn = word_start > 0 && before[word_start - 1] == b':' && word_end == at;
    let value = bytes[at + 1..].iter().find(|b| !space(b) && !quote(b));
    if word.is_empty() || value.is_none() || (bytes[at] == b':' && in_urn) {
        return false;
    }
    let Ok(name) = std::str::from_utf8(word) else {
        return false;
    };
    let in_query = word_start > 0 && b"?&#".contains(&before[word_start - 1]);
    told(name)
        || (bytes[at] == b'='
            && (signature(name)
                || (in_query && name == "code" && run(&bytes[at + 1..]).len() >= 10)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for secret in [
            "password",
            "Password",
            "user_password",
            "new-password",
            "client.secret",
            "clientSecret",
            "access_token",
            "x-api-key",
            "apiKey",
            "Authorization",
            "Set-Cookie",
            "PIN",
            "pwd",
            "urn:example:attr:client_secret",
            "http://example.com/claims/id_token",
            "privateKey",
            "p a s s w o r d",
            "db_pwd",
            "smtp_pass",
            "smtpPass",
            "SMTP-PASS",
            "user.pin",
            "userPin",
            "SAMLResponse",
            "id_jwt",
            "connect.sid",
            "PHPSESSID",
            "JSESSIONID",
            "session",
            "X-Amz-Signature",
            "sig",
            "otp_code",
            "pin_code",
            "code_verifier",
            "SAMLart",
            "seed",
        ] {
            assert!(name(secret), "{secret}");
        }
        for plain in [
            "user",
            "role",
            "department",
            "authorization-model",
            "spinning",
            "keyboard",
            "key",
            "",
            "urn:oasis:names:tc:xacml:1.0:subject:subject-id",
            "authentication-time",
            "bypass",
            "passport",
            "compass",
            "pass_count",
            "shipping",
            "é_é",
            "session_count",
            "code",
            "design",
            "seeds",
        ] {
            assert!(!name(plain), "{plain}");
        }
    }

    #[test]
    fn values() {
        for secret in [
            "Bearer mF_9.B5f-4.1JqM",
            "authorization: bearer abcdefgh",
            "Basic dXNlcjpwYXNz",
            "DPoP Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU",
            "it was eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln here",
            "-----BEGIN PRIVATE KEY-----\nMIIE",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_0123456789abcdefghij",
            "https://bob:hunter2@example.com/x",
            "postgres://bob:p%40ss@db/x",
            "password=hunter2",
            "a=1&client_secret=x",
            r#"{"password":"x"}"#,
            r#"{\"password\": \"x\"}"#,
            "Password : x",
            "token:abc",
            "Cookie: a=b",
            "Bearer\tabcdefgh.12345",
            "password\t=\tx",
            "https://bob:pa/ss@example.com/",
            "https://bob:pa?ss@example.com/",
            "x://[::1]:pa/ss@example.com/",
            "Token 0123456789abcdef",
            r#"Digest username="a", response="6629fae49393a053""#,
            "/cb?code=SplxlOBeZQQYbYS6WxSbIA&state=1",
            "/cb?state=1&code=SplxlOBeZQQYbYS6WxSbIA",
            "https://a.example.com/c?sv=2025&sig=abcdef0123456789",
            "https://b.example.com/k?X-Amz-Signature=0123456789abcdef",
            "PHPSESSID=0123456789",
        ] {
            assert!(value(secret), "{secret}");
        }
        for plain in [
            "",
            "alice",
            "alice@example.com",
            "Basic authentication",
            "https://example.com/a:b@c",
            "https://example.com:8443/x",
            "https://example.com:8443/x@y",
            "http://[::1]:8443/x@y",
            "https://example.com:8443/x a@b",
            "urn:example:token:kind",
            "urn:example:password",
            "reads the password",
            "CN=billing,O=Example",
            "a = b",
            "2026-12-24T15:30:45Z",
            "eyJ",
            "task-force",
            "rule:permit",
            "signature: expired",
            "no session: closed",
            "/search?code=404",
            "the code=SplxlOBeZQQYbYS6WxSbIA",
            "token authentication",
            "digest authentication",
        ] {
            assert!(!value(plain), "{plain}");
        }
    }

    #[test]
    fn a_long_text_is_searched_in_one_pass() {
        // Up to the limit of a text, and more. Each took minutes when what follows was
        // searched again at each place.
        let size = 4 << 20;
        for part in [
            "eyJ",
            "a:",
            "=",
            "://a:b/",
            "://a:b/://",
            "x@",
            "basic ",
            "sk-",
            ":  ",
            "\"=",
        ] {
            let started = std::time::Instant::now();
            value(&part.repeat(size / part.len()));
            assert!(started.elapsed().as_secs() < 60, "{part}");
        }
        assert!(value(&format!("{}. ", "eyJ".repeat(1000))));
    }
}
