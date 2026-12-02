#!/usr/bin/env bash
# Install the official minisign binary into DIRECTORY.
#
#   scripts/install-minisign.sh DIRECTORY
#
# Ubuntu 22.04 has no minisign package, so this downloads the upstream
# release and refuses it unless its SHA-256 matches the pinned value. The
# pinned file was checked against the author's published key
# (RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3) before the
# hash was recorded here. Supports x86_64 and aarch64 Linux.
set -euo pipefail

VERSION=0.12
SHA256=9a599b48ba6eb7b1e80f12f36b94ceca7c00b7a5173c95c3efc88d9822957e73
URL="https://github.com/jedisct1/minisign/releases/download/$VERSION/minisign-$VERSION-linux.tar.gz"

[ "$#" -eq 1 ] || { printf 'usage: %s DIRECTORY\n' "$0" >&2; exit 1; }
DESTINATION="$1"

case "$(uname -m)" in
    x86_64 | amd64) ARCH=x86_64 ;;
    aarch64 | arm64) ARCH=aarch64 ;;
    *) printf 'Unsupported machine: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
curl --proto '=https' --tlsv1.2 -sSfL -o "$WORK/minisign.tar.gz" "$URL"
printf '%s  %s\n' "$SHA256" "$WORK/minisign.tar.gz" | sha256sum --check --quiet
tar -xzf "$WORK/minisign.tar.gz" -C "$WORK" --warning=no-unknown-keyword \
    "minisign-linux/$ARCH/minisign"
mkdir -p "$DESTINATION"
install -m 0755 "$WORK/minisign-linux/$ARCH/minisign" "$DESTINATION/minisign"
"$DESTINATION/minisign" -v
