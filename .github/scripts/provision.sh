#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

formulae="autoconf automake bison libtool gettext pkg-config cmake boost fmt utf8cpp nlohmann-json libarchive xxhash zstd lz4 lzo xz brotli openssl@3"
if [ "${BACKEND:-apple}" != idroid ] && command -v brew >/dev/null 2>&1; then
  missing=()
  for formula in $formulae; do
    brew list --versions "$formula" >/dev/null 2>&1 || missing+=("$formula")
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    brew install "${missing[@]}"
  fi
fi

fetch_archive() {
  local url="$1" destination="$2" strip="$3" member="${4:-}"
  local staging
  mkdir -p .cache
  staging="$(mktemp -d .cache/fetch.XXXXXX)"
  local extract=(tar -xzf - -C "$staging" --strip-components="$strip")
  [ -z "$member" ] || extract+=("$member")
  if ! curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors "$url" | "${extract[@]}"; then
    rm -rf "$staging"
    return 1
  fi
  rm -rf "$destination"
  mv "$staging" "$destination"
}

if [ ! -f .cache/range-v3/CMakeLists.txt ]; then
  fetch_archive \
    "https://github.com/ericniebler/range-v3/archive/5ba39112d2eafbb3c851a16a537f29b445022998.tar.gz" \
    .cache/range-v3 1
fi
if [ ! -f .cache/date_include/date/date.h ]; then
  fetch_archive \
    "https://github.com/HowardHinnant/date/archive/43d052df84ab7ed0abfde93c6cc0074da042bdc5.tar.gz" \
    .cache/date_include 2 "date-43d052df84ab7ed0abfde93c6cc0074da042bdc5/include/date/date.h"
fi
