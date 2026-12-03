#!/usr/bin/env bash
# Install the official Renode portable release into DIRECTORY.
#
#   scripts/install-renode.sh DIRECTORY
#
# The portable release brings its own .NET runtime, so nothing has to be
# installed with apt. The archive is refused unless its SHA-256 matches
# the pinned value. Then the Python packages for 'renode-test' are
# installed into DIRECTORY/venv from the release's own requirements file.
# Linux x86_64 only (the release is built for it).
set -euo pipefail

VERSION=1.17.0
SHA256=4ba7c68b59e2447f188ef4b4b112fcccd2802582c460beedceb63b84e5605a5f
URL="https://github.com/renode/renode/releases/download/v$VERSION/renode-$VERSION.linux-portable.tar.gz"

[ "$#" -eq 1 ] || { printf 'usage: %s DIRECTORY\n' "$0" >&2; exit 1; }
DESTINATION="$1"

if [ "$(uname -m)" != x86_64 ]; then
    printf 'The Renode portable release is for x86_64 Linux, not %s.\n' "$(uname -m)" >&2
    exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
curl --proto '=https' --tlsv1.2 -sSfL -o "$WORK/renode.tar.gz" "$URL"
printf '%s  %s\n' "$SHA256" "$WORK/renode.tar.gz" | sha256sum --check --quiet

rm -rf "$DESTINATION"
mkdir -p "$DESTINATION"
tar -xzf "$WORK/renode.tar.gz" -C "$DESTINATION" --strip-components=1

python3 -m venv "$DESTINATION/venv"
"$DESTINATION/venv/bin/python" -m pip install --quiet -r "$DESTINATION/tests/requirements.txt"
"$DESTINATION/renode" --version | head -n 1
