# Build from the root of the repository, for x86_64 or arm64:
#   docker build -f crates/xacml-rust-server/Dockerfile -t xacml-rust-server .
# With --platform for the other of the two, the program is cross-compiled, without emulation.
ARG RUST=rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67

# The image for the target platform. The build uses only its files, such as glibc, and runs nothing
# in it.
FROM $RUST AS target

FROM --platform=$BUILDPLATFORM $RUST AS build
# Writes the names and versions of the crates into the program, for SBOMs and vulnerability scanners.
RUN cargo install --locked cargo-auditable@0.7.8
ARG BUILDARCH TARGETARCH
RUN --mount=type=bind,from=target,target=/target <<RUN
set -eu
case "$TARGETARCH" in
  amd64) cpu=x86_64 package=gcc-x86-64-linux-gnu ;;
  arm64) cpu=aarch64 package=gcc-aarch64-linux-gnu ;;
  *) echo "No build for $TARGETARCH, only for amd64 and arm64" >&2; exit 1 ;;
esac
library=/usr/lib/$cpu-linux-gnu
if [ "$TARGETARCH" != "$BUILDARCH" ]; then
  apt-get update
  apt-get install -y --no-install-recommends "$package"
  rustup target add "$cpu-unknown-linux-gnu"
  mkdir -p "$library"
  ln -s "/target$library"/*.[ao] "$library/"
fi
# Links with glibc from the target image. The glibc packages for cross-compilers get no security
# updates.
cat > "$CARGO_HOME/config.toml" <<CONFIG
[build]
target = "$cpu-unknown-linux-gnu"
target-dir = "/build"
[target.$cpu-unknown-linux-gnu]
linker = "$cpu-linux-gnu-gcc"
rustflags = ["-C", "target-feature=+crt-static", "-C", "link-arg=-B$library"]
[env]
CFLAGS_${cpu}_unknown_linux_gnu = "-isystem /target/usr/include/$cpu-linux-gnu"
[profile.release]
strip = "symbols"
CONFIG
RUN
WORKDIR /src
COPY . .
# The linker warns that a static getaddrinfo needs glibc's files. It resolves names by DNS and
# /etc/hosts without them, which the audit log needs for its receivers.
RUN --mount=type=bind,from=target,target=/target <<RUN
set -eu
cargo auditable build --release --locked -p xacml-rust-server
mkdir -p /image/etc/ssl/certs /image/licenses /image/var/lib/dpkg/status.d
cp /build/*-unknown-linux-gnu/release/xacml-rust-server LICENSE NOTICE /image/
# The program contains glibc. Adds its license, and its version where scanners look for packages.
cp /target/usr/share/doc/libc6/copyright /image/licenses/glibc
cp /target/etc/os-release /image/etc/
dpkg-query --admindir /target/var/lib/dpkg --status libc6 > /image/var/lib/dpkg/status.d/libc6
# Public CA certificates, for audit log receivers whose certificates come from a public CA.
cp /target/etc/ssl/certs/ca-certificates.crt /image/etc/ssl/certs/
cp /target/usr/share/doc/ca-certificates/copyright /image/licenses/ca-certificates
dpkg-query --admindir /target/var/lib/dpkg --status ca-certificates > /image/var/lib/dpkg/status.d/ca-certificates
RUN

# The program is static, so it needs no base. There's nothing else to run in the image.
FROM scratch
COPY --from=build /image /
# The settings are in this file so that a mounted file can replace them. Settings in environment
# variables would take precedence over a file.
COPY --from=build /src/crates/xacml-rust-server/image.conf /etc/xacml-rust-server.conf
ENV XACML_SERVER_CONFIG=/etc/xacml-rust-server.conf
USER 65532:65532
EXPOSE 8080
# Checks that the server is live, not that it's ready. Some orchestrators replace an unhealthy
# container, and a new container wouldn't bring back an audit log receiver that is down.
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s CMD ["/xacml-rust-server", "--health-check", "live"]
ENTRYPOINT ["/xacml-rust-server"]
