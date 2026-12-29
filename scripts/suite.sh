#!/bin/sh
# Checks that a folder is the OASIS XACML 3.0 conformance suite that the
# results in docs/conformance.md are for, with every file as it was published.
#
# Usage: sh scripts/suite.sh <folder>
set -eu
expected=78bce1fee0d7f7054ba664b2abfe9983f3f865b41b7cae3e47b1a7228bae71ef
if [ ! -d "$1" ]; then
  echo "There is no folder $1, so there is no conformance suite to run." >&2
  exit 1
fi
cd "$1"
# The digest of the list of files, each with its own digest.
found=$(find . -type f | sed 's|^\./||' | LC_ALL=C sort | tr '\n' '\0' | xargs -0 sha256sum | sha256sum | cut -d ' ' -f 1)
if [ "$found" != "$expected" ]; then
  echo "The files in $1 aren't those of the conformance suite: some are missing, added, or changed." >&2
  echo "Expected $expected, found $found. See \"Run the suite\" in docs/conformance.md." >&2
  exit 1
fi
echo "The conformance suite is complete and unchanged."
