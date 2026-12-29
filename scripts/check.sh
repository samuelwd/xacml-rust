#!/bin/sh
# Every check. Set XACML_SUITE to the folder of the OASIS conformance suite to
# run it too. The last lines say whether it ran.
set -eu
cd "$(dirname "$0")/.."
if [ -n "${XACML_SUITE:-}" ]; then
  sh scripts/suite.sh "$XACML_SUITE"
fi
cargo fmt --all --check
# Without JSON, so without the server, which turns it on in every crate of a build.
cargo clippy --workspace --exclude xacml-rust-server --all-targets --locked -- -D warnings
cargo test --workspace --exclude xacml-rust-server --locked
# All with JSON. serde_json reads numbers in another way if any crate of a
# build turns on its feature `arbitrary_precision`, so also with that.
cargo clippy --workspace --all-targets --locked --features json -- -D warnings
cargo test --workspace --locked --features json
cargo test --workspace --locked --features json,serde_json/arbitrary_precision
# As its users build it: the tests turn on the feature `testing`.
cargo clippy --quiet --locked -p xacml-rust --lib -- -D warnings
cargo clippy --quiet --locked -p xacml-rust --lib --features json -- -D warnings
# The program too. The tests above run it, and here it's built without them.
cargo clippy --quiet --locked -p xacml-rust --features cli --bin xacml-rust -- -D warnings
cargo clippy --quiet --locked -p xacml-rust --features cli,json --bin xacml-rust -- -D warnings
cargo run --quiet --locked -p xacml-rust --features cli -- check crates/xacml-rust/tests/data/team.xml
# The server as it's built for use, for the same reason. The tests above ran it.
cargo clippy --quiet --locked -p xacml-rust-server --bins -- -D warnings
# The fuzz targets are a workspace of their own, which nothing above reads.
cargo clippy --quiet --locked --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
if [ -n "${XACML_SUITE:-}" ]; then
  cargo run --quiet --locked -p xacml-rust-conformance --features json
else
  echo
  echo "The OASIS conformance suite was NOT run, because XACML_SUITE isn't set."
  echo "Every other check passed. See \"Run the suite\" in docs/conformance.md."
fi
