#!/usr/bin/env bash
# Install the formal verification tools into DIRECTORY (v0.17):
#
#   scripts/install-formal-tools.sh DIRECTORY
#
#   DIRECTORY/tla2tools.jar   TLA+ tools (TLC model checker), needs Java 11+
#   DIRECTORY/cbmc/usr/bin/   CBMC, unpacked from the upstream .deb for
#                             this Ubuntu release (no root needed)
#
# Each download is refused unless its SHA-256 matches the pinned value.
# Ubuntu 22.04 and 24.04 on x86_64 (upstream builds CBMC for those).
set -euo pipefail

TLA_VERSION=1.7.4
TLA_SHA256=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
CBMC_VERSION=6.10.0
CBMC_SHA256_2204=75421d8037afe2ff6bde4e31c054218b7eb88e19aa7590435ec44b57a39347bd
CBMC_SHA256_2404=d716c219c5318a54f5298f9d5f66766d599e2e37bede33224437a8ad487fc504

[ "$#" -eq 1 ] || { printf 'usage: %s DIRECTORY\n' "$0" >&2; exit 1; }
DESTINATION="$1"

# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}-${VERSION_ID:-}-$(uname -m)" in
    ubuntu-22.04-x86_64) CBMC_SHA256="$CBMC_SHA256_2204" ;;
    ubuntu-24.04-x86_64) CBMC_SHA256="$CBMC_SHA256_2404" ;;
    *)
        printf 'No pinned CBMC build for %s %s on %s.\n' "${ID:-?}" "${VERSION_ID:-?}" \
            "$(uname -m)" >&2
        exit 1
        ;;
esac

fetch() {
    curl --proto '=https' --tlsv1.2 -sSfL -o "$2" "$1"
    printf '%s  %s\n' "$3" "$2" | sha256sum --check --quiet
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
fetch "https://github.com/tlaplus/tlaplus/releases/download/v$TLA_VERSION/tla2tools.jar" \
    "$WORK/tla2tools.jar" "$TLA_SHA256"
fetch "https://github.com/diffblue/cbmc/releases/download/cbmc-$CBMC_VERSION/ubuntu-$VERSION_ID-cbmc-$CBMC_VERSION-Linux.deb" \
    "$WORK/cbmc.deb" "$CBMC_SHA256"

rm -rf "$DESTINATION"
mkdir -p "$DESTINATION"
mv "$WORK/tla2tools.jar" "$DESTINATION/"
dpkg-deb -x "$WORK/cbmc.deb" "$DESTINATION/cbmc"
"$DESTINATION/cbmc/usr/bin/cbmc" --version
# TLC exits with 1 after printing its help, so read the version from the text.
TLC_HELP="$(java -cp "$DESTINATION/tla2tools.jar" tlc2.TLC -h 2>&1 || true)"
grep -m 1 'Version' <<<"$TLC_HELP"
