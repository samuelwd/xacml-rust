//! Integration tests, one module for each subject.

mod types;

#[cfg(feature = "client")]
mod blocking;
#[cfg(feature = "client")]
mod client;
#[cfg(all(feature = "client", feature = "fips-aws-lc"))]
mod openssl;
#[cfg(all(
    feature = "client",
    any(feature = "server", feature = "server-fips-aws-lc")
))]
mod round_trip;
#[cfg(any(
    feature = "server",
    feature = "server-fips",
    feature = "server-fips-aws-lc"
))]
mod server;
#[cfg(feature = "signed-metadata")]
mod signed_metadata;
#[cfg(feature = "client")]
mod tls;
#[cfg(feature = "client")]
mod wire;
