#!/bin/sh
# Runs the speed comparison in docs/speed.md: first the Rust benchmark, then
# AuthzForce Core with the files that the benchmark wrote.
#
# Usage: sh tools/speed/run.sh <AuthzForce folder> [case] [seconds] [processors]
#
#   AuthzForce folder  The folder that contains lib/.
#   case               The name of a case, or "all" (the default).
#   seconds            The time for each measurement. The default is 1. Use 3 or
#                      more for figures that you want to keep.
#   processors         The processors that both programs use. The default is 0-3.
#
# The Java program runs in a Docker container with no network and 2 GB of
# memory. The container is removed when it ends. logback.xml in this folder
# turns off AuthzForce's debug messages, which would otherwise take most of the
# measured time.
set -eu
authzforce=${1:?name the folder that contains the lib/ of AuthzForce}
case=${2:-all}
seconds=${3:-1}
cpus=${4:-0-3}
root=$(cd "$(dirname "$0")/../.." && pwd)
bench="$root/.local/bench"
image=eclipse-temurin:21.0.8_9-jdk-noble
mkdir -p "$bench"
cd "$root"
cargo bench -q -p xacml-rust --bench evaluate --no-run
echo "load before: $(cat /proc/loadavg)"
BENCH_DIR="$bench" taskset -c "$cpus" cargo bench -q -p xacml-rust --bench evaluate -- "$case" "$seconds"
echo "load between: $(cat /proc/loadavg)"
if [ "$case" = all ]; then
  case="team-permit team-permit-prefixed team-deny bag-10000 bag-10000-prefixed policies-1000 teams-1000x1000 slow"
fi
for one in $case; do
  docker run --rm --network none --memory 2g --cpuset-cpus "$cpus" \
    -v "$authzforce:/af:ro" -v "$bench:/bench:ro" -v "$root/tools/speed:/driver:ro" \
    "$image" java -cp '/driver:/af/lib/*' /driver/SpeedDriver.java /bench "$one" "$seconds"
done
echo "load after: $(cat /proc/loadavg)"
