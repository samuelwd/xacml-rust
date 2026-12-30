//! The feature `fips-aws-lc`: all cryptography comes from AWS-LC's FIPS module, which
//! is part of the program. The module tests itself, and ends the process if a test fails.

#[cfg(all(feature = "crypto", feature = "fips-aws-lc"))]
compile_error!(
    "the feature `fips-aws-lc` takes the place of `crypto`: build xacml-rust-server with \
     `--no-default-features`"
);
#[cfg(not(any(feature = "crypto", feature = "fips-aws-lc")))]
compile_error!("xacml-rust-server needs one of the features `crypto` and `fips-aws-lc`");

#[cfg(feature = "fips-aws-lc")]
mod approved;
#[cfg(feature = "fips-aws-lc")]
pub(crate) use approved::provider as algorithms;

/// Returns the algorithms for TLS.
#[cfg(not(feature = "fips-aws-lc"))]
pub(crate) fn algorithms() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Whether this is a FIPS build.
pub(crate) const ON: bool = cfg!(feature = "fips-aws-lc");

/// Checks in a FIPS build that the program contains the module.
pub(crate) fn check() -> Result<(), String> {
    match ON {
        true => aws_lc_rs::try_fips_mode().map_err(|why| format!("no FIPS module: {why}")),
        false => Ok(()),
    }
}
