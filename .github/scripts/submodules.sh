#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

update() {
  git submodule sync --recursive || return 1
  git -c protocol.version=2 submodule update --init --force --depth=1 --recursive
}

retry 5 5 update
git submodule foreach --recursive 'git config --local gc.auto 0'
