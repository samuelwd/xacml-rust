# A receiver of syslog as Debian has it. The packages exclude each other.
FROM debian:trixie-slim
ARG PACKAGES
RUN apt-get update && apt-get install -y --no-install-recommends $PACKAGES
