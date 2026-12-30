#!/bin/sh
# Writes the SBOM of an image, in SPDX format, and checks that it has the crates and glibc.
#   sh deploy/test/sbom.sh <image> <file>
set -eu
syft=anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
# Saves the image by its ID. By name, an image with several tags is saved with all of them, which
# syft refuses.
docker save --output "$work/image.tar" "$(docker image inspect --format '{{.Id}}' "$1")"
chmod -R a+rX "$work"
docker run --rm --network none --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --user 65532:65532 \
  -e HOME=/tmp -e SYFT_CHECK_FOR_APP_UPDATE=false -v "$work:/image:ro" "$syft" \
  scan docker-archive:/image/image.tar --output spdx-json > "$2"
for package in libc6 ca-certificates xacml-rust xacml-rust-server authzen-rust audit-log rustls aws-lc-sys hyper; do
  grep -q "\"name\": *\"$package\"" "$2" || { echo "FAILED: $package isn't in $2" >&2; exit 1; }
done
echo "ok: $2, $(grep -o '"SPDXID": *"SPDXRef-Package' "$2" | wc -l) packages"
