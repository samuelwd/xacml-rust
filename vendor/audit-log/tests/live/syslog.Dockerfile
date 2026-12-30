# A syslog receiver from Debian's packages. rsyslog and syslog-ng can't be
# installed together.
FROM debian:trixie-slim
ARG PACKAGES
RUN apt-get update && apt-get install -y --no-install-recommends $PACKAGES
