#!/bin/sh
# Runs every check. To run the OASIS conformance suite too, set XACML_SUITE to its
# folder. The last lines say whether it ran.
set -eu
cd "$(dirname "$0")/.."
if [ -n "${XACML_SUITE:-}" ]; then
  sh scripts/suite.sh "$XACML_SUITE"
fi
cargo fmt --all --check
# Without JSON. The server is excluded, because it enables the feature `json` of xacml-rust for the
# whole build.
cargo clippy --workspace --exclude xacml-rust-server --all-targets --locked -- -D warnings
cargo test --workspace --exclude xacml-rust-server --locked
# Everything with JSON. serde_json reads numbers differently if any crate in the
# build enables its feature `arbitrary_precision`, so the tests also run with it.
cargo clippy --workspace --all-targets --locked --features json -- -D warnings
cargo test --workspace --locked --features json
cargo test --workspace --locked --features json,serde_json/arbitrary_precision
# The library as its users build it, because the tests enable the feature `testing`.
cargo clippy --quiet --locked -p xacml-rust --lib -- -D warnings
cargo clippy --quiet --locked -p xacml-rust --lib --features json -- -D warnings
# The program as its users build it. The tests above only run it with the feature `testing`.
cargo clippy --quiet --locked -p xacml-rust --features cli --bin xacml-rust -- -D warnings
cargo clippy --quiet --locked -p xacml-rust --features cli,json --bin xacml-rust -- -D warnings
cargo run --quiet --locked -p xacml-rust --features cli -- check crates/xacml-rust/tests/data/team.xml
# The server as its users build it. The tests above also ran it with the feature `testing`.
cargo clippy --quiet --locked -p xacml-rust-server --bins -- -D warnings
# The dependencies in FIPS mode. The tests only run with a module.
sh scripts/check-fips.sh
# The fuzz targets are a separate workspace, which the commands above don't check.
cargo clippy --quiet --locked --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
if [ -n "${XACML_SUITE:-}" ]; then
  cargo run --quiet --locked -p xacml-rust-conformance --features json
else
  echo
  echo "The OASIS conformance suite was NOT run, because XACML_SUITE isn't set."
  echo "Every other check passed. See \"Run the suite\" in docs/conformance.md."
fi
