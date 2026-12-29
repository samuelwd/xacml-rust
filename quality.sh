#!/bin/sh
# Optional jobs, kept separate from the branch checks.
set -eu
cd "$(dirname "$0")"
mode=${1:-help}
if [ "$#" -gt 0 ]; then shift; fi
case "$mode" in
  coverage) exec cargo llvm-cov --locked --workspace "$@" ;;
  bench) exec cargo bench --locked --workspace "$@" ;;
  fuzz) target=${1:-decide}
        if [ "$#" -gt 0 ]; then shift; fi
        # What the fuzzer finds and keeps stays in fuzz/corpus, out of Git; the
        # cases of our own are where every target starts.
        mkdir -p "fuzz/corpus/$target"
        exec cargo +nightly fuzz run "$target" "fuzz/corpus/$target" fuzz/seeds \
          -- -max_total_time=60 -max_len=20000 -dict=fuzz/xacml.dict "$@" ;;
  deps) exec cargo tree --locked --duplicates "$@" ;;
  *) echo "usage: sh quality.sh coverage|bench|deps|fuzz [target] [options]" >&2; exit 2 ;;
esac
