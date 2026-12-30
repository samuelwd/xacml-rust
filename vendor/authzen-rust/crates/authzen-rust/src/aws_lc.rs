//! The check of the FIPS module of AWS-LC, for the feature `fips-aws-lc`.
//!
//! The module is linked into the program, so it can't become unavailable while
//! the program runs, unlike the module of `server-fips`. If a self-test of the
//! module fails, the module ends the process.

/// Returns an error if `aws-lc-rs` doesn't use a module in FIPS mode. The text is
/// for the operator.
pub(crate) fn ready() -> Result<(), String> {
    let module = aws_lc_rs::try_fips_mode();
    #[cfg(test)]
    let module = module.and(if LOST.get() { Err("lost") } else { Ok(()) });
    module.map_err(|why| format!("the AWS-LC FIPS module can't be used: {why}"))
}

#[cfg(test)]
thread_local! {
    /// Makes `ready` fail on this thread, because a test can't unlink the module.
    pub(crate) static LOST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Returns whether the module approves signatures of an RSA key with this modulus,
/// a big-endian number: 2,048 bits or more, and an even number of bits. The module
/// also computes with other keys, and only its service indicator, which
/// `aws-lc-rs` doesn't show, tells that they aren't approved.
#[cfg(feature = "client")]
pub(crate) fn approves_rsa(modulus: &[u8]) -> bool {
    let zeros = modulus.iter().take_while(|byte| **byte == 0).count();
    let bits = match &modulus[zeros..] {
        [] => 0,
        [first, rest @ ..] => rest.len() * 8 + (8 - first.leading_zeros() as usize),
    };
    bits >= 2048 && bits % 2 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOST_TEXT: &str = "the AWS-LC FIPS module can't be used: lost";

    /// Calls `f` while `ready` fails.
    fn while_lost<T>(f: impl FnOnce() -> T) -> T {
        assert_eq!(ready(), Ok(()));
        LOST.set(true);
        let result = f();
        LOST.set(false);
        result
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn without_the_module_no_client_is_built() {
        use crate::client::{Client, Error, ErrorKind};
        let refused = |result: Result<_, Error>| {
            let error = result.unwrap_err();
            let expected = ErrorKind::Configuration(LOST_TEXT.to_string());
            assert_eq!(*error.kind(), expected);
        };
        // The error is about the module and not about the invalid identifier.
        for identifier in ["https://pdp.example.com", "no URL"] {
            let builder = || Client::builder(identifier);
            refused(while_lost(|| builder().build().map(drop)));
            LOST.set(true);
            refused(builder().discover().await.map(drop));
            LOST.set(false);
        }
        #[cfg(feature = "signed-metadata")]
        refused(while_lost(|| {
            crate::client::SignedMetadataKeys::from_jwks("x", b"{}").map(drop)
        }));
    }

    #[cfg(feature = "server-fips-aws-lc")]
    #[test]
    fn without_the_module_no_server_is_built() {
        use crate::server::{Call, Error, Pdp, PdpService};
        struct Permits;
        impl Pdp for Permits {
            type Caller = ();
            async fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
                Ok(())
            }
            async fn evaluate(
                &self,
                _: &Call<()>,
                _: &crate::EvaluationRequest,
            ) -> Result<crate::Decision, Error> {
                Ok(crate::Decision::permit())
            }
        }
        // The error is about the module and not about the invalid identifier.
        for builder in [
            || PdpService::builder(Permits),
            || PdpService::builder(Permits).page_token_key([7; 32]),
            || PdpService::builder(Permits).identifier("no URL"),
        ] {
            let error = while_lost(|| builder().build().err()).unwrap();
            assert_eq!(error.to_string(), LOST_TEXT);
        }
    }

    #[cfg(feature = "client")]
    #[test]
    fn an_rsa_key_needs_2048_bits_and_an_even_number_of_them() {
        for (first, bytes, approved) in [
            (0x80, 128, false),
            (0x40, 256, false),
            (0x7F, 256, false),
            (0x80, 256, true),
            (0xFF, 256, true),
            (0x01, 257, false),
            (0x02, 257, true),
            (0x80, 384, true),
            (0x01, 385, false),
        ] {
            let mut modulus = vec![1; bytes];
            modulus[0] = first;
            assert_eq!(approves_rsa(&modulus), approved, "{first:#x}, {bytes}");
            // Leading zeros don't count.
            modulus.splice(0..0, [0, 0]);
            assert_eq!(approves_rsa(&modulus), approved, "{first:#x}, {bytes}");
        }
        assert!(!approves_rsa(&[]) && !approves_rsa(&[0; 256]));
    }
}
