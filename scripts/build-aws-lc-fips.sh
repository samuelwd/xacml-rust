#!/bin/sh
# Builds the version of AWS-LC's FIPS module that CMVP certificate 5596 names,
# for a build with the feature `fips-aws-lc`:
#   scripts/build-aws-lc-fips.sh <new folder>
#
# By default, the crate `aws-lc-fips-sys` compiles a later version. The source
# and the commands here are those of the module's security policy (section
# 11.1), which covers Amazon Linux 2023. On another system, the certificate
# doesn't cover the result, so use it only for tests. The script needs CMake,
# Go, Perl, a C and C++ compiler, curl, and unzip.
#
# The last lines of the output are the settings for `cargo build`.
set -eu
commit=1276fc7d9cd0f509000294e9657914c3a23e65d2
digest=33b5443d2213bfca45071b300daeb45decf13e3b46f726890b48d6267968f049
version='AWS-LC FIPS 4.0.0'
[ $# -eq 1 ] || { echo "usage: $0 <new folder>" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)

# The crate contains Rust declarations for the later version that it compiles.
# The names of the functions there have a prefix with that version. The later
# version only added functions, so the declarations also fit the version built
# here once the prefix is removed.
crate=$(cd "$root" && cargo metadata --locked --all-features --format-version 1 |
  tr ',' '\n' | sed -n 's|.*"manifest_path":"\(.*/aws-lc-fips-sys-[^/]*\)/Cargo.toml".*|\1|p' | head -n 1)
declarations=$crate/src/$(uname -m)_unknown_linux_gnu_crypto.rs
[ -f "$declarations" ] || { echo "can't find the declarations of aws-lc-fips-sys" >&2; exit 1; }

mkdir "$1"
folder=$(cd "$1" && pwd)

curl -sSfL -o "$folder/source.zip" "https://github.com/aws/aws-lc/archive/$commit.zip"
echo "$digest  $folder/source.zip" | sha256sum -c - >/dev/null
unzip -q "$folder/source.zip" -d "$folder"
mkdir "$folder/aws-lc-$commit/build"
cd "$folder/aws-lc-$commit/build"
{
  cmake .. -DFIPS=1 -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    "-DCMAKE_INSTALL_PREFIX=$folder/module" -DCMAKE_INSTALL_LIBDIR=lib &&
    make -j "$(nproc)" && make install
} >"$folder/build.log" 2>&1 || { tail -n 30 "$folder/build.log" >&2; exit 1; }
[ "$(./tool/bssl isfips)" = 1 ] || { echo "this isn't a FIPS build of AWS-LC" >&2; exit 1; }
grep -qa "$version" "$folder/module/lib/libcrypto.a" ||
  { echo "this isn't $version" >&2; exit 1; }

# The crate includes this file in another one, where Rust doesn't allow
# attributes that apply to a whole file.
sed -e '/^#!\[.*\]$/d' -e '/^#!\[/,/\]$/d' \
  -e 's/link_name = "\(\\u{1}\)\{0,1\}aws_lc_fips_[0-9]*_[0-9]*_[0-9]*_/link_name = "\1/' \
  "$declarations" >"$folder/bindings.rs"
if grep -q 'aws_lc_fips_[0-9]' "$folder/bindings.rs"; then
  echo "the declarations still name the version of the crate" >&2
  exit 1
fi
rm -rf "$folder/source.zip" "$folder/aws-lc-$commit"

echo "export AWS_LC_FIPS_SYS_SYSTEM_DIR=$folder/module"
echo "export AWS_LC_FIPS_SYS_SYSTEM_BINDINGS=$folder/bindings.rs"
