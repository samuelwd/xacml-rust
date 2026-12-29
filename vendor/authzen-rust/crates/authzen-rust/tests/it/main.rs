//! Integration tests, one module for each subject.

mod types;

#[cfg(feature = "client")]
mod blocking;
#[cfg(feature = "client")]
mod client;
#[cfg(all(feature = "client", feature = "server"))]
mod round_trip;
#[cfg(feature = "server")]
mod server;
#[cfg(feature = "signed-metadata")]
mod signed_metadata;
#[cfg(feature = "client")]
mod tls;
#[cfg(feature = "client")]
mod wire;
