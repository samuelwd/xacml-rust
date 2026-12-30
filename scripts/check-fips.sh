#!/bin/sh
# Checks xacml-rust-server with the feature `fips-aws-lc`:
#   scripts/check-fips.sh
#
# The check of the build's cryptography always runs. The tests only run if
# AWS_LC_FIPS_SYS_SYSTEM_DIR and AWS_LC_FIPS_SYS_SYSTEM_BINDINGS are set, as
# `scripts/build-aws-lc-fips.sh` prints them. They also need the program `openssl`.
set -eu
cd "$(dirname "$0")/.."

# Matches crates with cryptography or random numbers by exact name or by family prefix.
others='aws-lc.*|bssl.*|boring.*|openssl-src|ring|rustls.*|native-tls|untrusted|webpki.*|graviola|libsodium.*|sodium.*|mbedtls.*|wolfssl.*|libcrux.*|orion|blake.*|sha[0-9-].*|sha1.*|sha2.*|keccak|tiny-keccak|md-?[0-9].*|md5|ripemd|digest|crypto.*|hmac.*|hkdf|pbkdf2|argon2|scrypt|bcrypt|ctutils|cmov|subtle.*|constant_time_eq|signature|rsa|dsa|ecdsa.*|ed25519.*|ed448.*|curve25519.*|x25519.*|elliptic-curve|primeorder|p[0-9]{3}|k256|secp256k1.*|ml-dsa|ml-kem|slh-dsa|pqcrypto.*|aes.*|chacha20.*|poly1305|ghash|jsonwebtoken|jose.*|rand|rand[_-].*|getrandom|fastrand|oorandom|nanorand|ahash|uuid'
# Prints the crates of a build, for any platform, whose names match `others`.
cryptography() {
  crates=$(cargo tree --locked -p xacml-rust-server --no-default-features --features "$1" \
    -e normal,build --target all --prefix none -f '{p}')
  printf '%s\n' "$crates" | sed 's/ .*//' | sort -u | grep -Ex "$others" || true
}
# rustls also depends on `aws-lc-sys`, which is AWS-LC without FIPS. No code uses
# `aws-lc-sys`, as the check of the finished program below shows. `getrandom` is only for a
# build tool on Windows. `rustls` implements TLS with the module's cryptography. The rest
# check or store certificates, or compare bytes.
expected="aws-lc-fips-sys aws-lc-rs aws-lc-sys getrandom rustls rustls-native-certs \
rustls-pki-types rustls-platform-verifier rustls-platform-verifier-android rustls-webpki subtle \
untrusted webpki-root-certs "
found=$(cryptography fips-aws-lc | tr '\n' ' ')
[ "$found" = "$expected" ] ||
  { echo "the FIPS build should have $expected, not $found" >&2; exit 1; }
# The search has to find each of these crates in a build that contains them.
found=$(cryptography crypto)
for crate in aws-lc-rs aws-lc-sys digest hmac sha2; do
  printf '%s\n' "$found" | grep -qx "$crate" ||
    { echo "the search for other cryptography misses $crate" >&2; exit 1; }
done
echo "The FIPS build has no cryptography but the module's."

if [ -z "${AWS_LC_FIPS_SYS_SYSTEM_DIR:-}" ]; then
  echo "SKIPPED: the tests in FIPS mode. Set the two variables that scripts/build-aws-lc-fips.sh prints."
  exit 0
fi

# Checks that a finished program contains the FIPS module, and no function of
# AWS-LC without FIPS.
only_module() {
  names=$(nm "$1")
  printf '%s\n' "$names" | grep -q ' BORINGSSL_integrity_test$' ||
    { echo "$1 has no AWS-LC FIPS module" >&2; exit 1; }
  if printf '%s\n' "$names" | grep -q ' aws_lc_[0-9]'; then
    echo "$1 contains AWS-LC without FIPS" >&2
    exit 1
  fi
}

# A separate build folder, so that the FIPS build and the normal build don't invalidate each
# other's files.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}/fips-aws-lc"
build="-p xacml-rust-server --no-default-features --locked"
if said=$(cargo check $build --features fips-aws-lc,crypto --bins 2>&1); then
  echo "\`fips-aws-lc\` builds together with \`crypto\`" >&2
  exit 1
fi
printf '%s\n' "$said" | grep -q '^error: the features\{0,1\} `fips-aws-lc` ' ||
  { printf '%s\n' "$said" >&2; exit 1; }
cargo clippy $build --features fips-aws-lc --all-targets -- -D warnings
cargo test $build --features fips-aws-lc --no-fail-fast
only_module "$CARGO_TARGET_DIR/debug/xacml-rust-server"
# Tests the search itself: it must find AWS-LC without FIPS in a normal build.
(
  export CARGO_TARGET_DIR="$CARGO_TARGET_DIR/normal"
  cargo build -p xacml-rust-server --locked
  nm "$CARGO_TARGET_DIR/debug/xacml-rust-server" | grep -q ' aws_lc_[0-9]' ||
    { echo "the search with nm finds nothing in a normal build" >&2; exit 1; }
)
