#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob
manifest="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/ci.json"

case "${1:-}" in
  verify)
    mapfile -t providers < <(jq -r '.providers[]' "$manifest")
    failed=0
    for provider in "${providers[@]}"; do
      dir="dist/dist-$provider"
      if [ ! -d "$dir" ]; then
        echo "::error::missing artifact dist-$provider"
        failed=1
        continue
      fi
      count=0
      for archive in "$dir"/*.tar.gz; do
        base="$(basename "$archive")"
        case "$base" in
          *-"$provider"-*.tar.gz) ;;
          *)
            echo "::error::artifact dist-$provider carries $base, which is not a $provider archive"
            failed=1
            continue
            ;;
        esac
        count=$((count + 1))
      done
      if [ "$count" -eq 0 ]; then
        echo "::error::artifact dist-$provider carries no $provider tar.gz archive"
        failed=1
      fi
    done
    for dir in dist/*/; do
      name="$(basename "$dir")"
      case "$name" in
        dist-onprem|dist-offprem|dist-vendor|dist-mergeable|dist-system) ;;
        *)
          echo "::error::unexpected distribution artifact $name"
          failed=1
          ;;
      esac
    done
    if [ "$failed" -ne 0 ]; then
      echo "::error::the release set is incomplete; refusing to publish"
      exit 1
    fi
    mkdir -p release
    for provider in "${providers[@]}"; do
      for archive in "dist/dist-$provider"/*-"$provider"-*.tar.gz; do
        mv "$archive" release/
      done
    done
    archives=(release/*.tar.gz)
    if [ "${#archives[@]}" -eq 0 ]; then
      echo "::error::no archives staged for the release"
      exit 1
    fi
    printf 'Staged %d archive(s):\n' "${#archives[@]}"
    printf '  %s\n' "${archives[@]}"
    ;;
  publish)
    version="$(sed -n 's/^[[:space:]]*\.version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' build.zig.zon)"
    [[ -n "$version" ]] || { echo "build.zig.zon carries no .version" >&2; exit 1; }
    tag="$version-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
    assets=(release/*.tar.gz)
    [[ "${#assets[@]}" -gt 0 ]] || { echo "no archives staged for the release" >&2; exit 1; }

    retry() {
      local attempts="$1" delay="$2"
      shift 2
      local i
      for ((i = 1; i <= attempts; i++)); do
        if "$@"; then
          return 0
        fi
        if ((i < attempts)); then
          echo "retrying in ${delay}s: $*" >&2
          sleep "$delay"
          delay=$((delay * 2))
        fi
      done
      return 1
    }

    release_exists() {
      local found
      found="$(gh api "repos/$GITHUB_REPOSITORY/releases?per_page=100" --paginate \
        --jq ".[] | select(.tag_name == \"$tag\") | .id")"
      [ -n "$found" ]
    }

    release_assets() {
      gh api "repos/$GITHUB_REPOSITORY/releases?per_page=100" --paginate \
        --jq ".[] | select(.tag_name == \"$tag\") | .assets[].name"
    }

    ensure_release() {
      if release_exists; then
        return 0
      fi
      gh release create "$tag" \
        --draft \
        --target "$GITHUB_SHA" \
        --title "$version-${GITHUB_SHA:0:7}" \
        --notes "Snapshot from $GITHUB_SHA (provenance: $ATTESTATION)." \
        --prerelease \
        --latest=false
    }

    created=false
    published=false
    cleanup() {
      local status=$?
      trap - EXIT
      if [[ "$created" == true && "$published" != true ]]; then
        if ! retry 5 3 gh release delete "$tag" --yes --cleanup-tag; then
          echo "::error::failed to delete the incomplete release $tag; delete it manually"
        fi
      fi
      exit "$status"
    }
    trap cleanup EXIT

    retry 5 2 ensure_release
    created=true

    for asset in "${assets[@]}"; do
      retry 5 2 gh release upload "$tag" "$asset" --clobber
    done

    expected="$(printf '%s\n' "${assets[@]}" | xargs -n1 basename | sort)"
    actual="$(retry 5 2 release_assets | sort)"
    if [[ "$actual" != "$expected" ]]; then
      echo "::error::release $tag asset set does not match the downloaded archives"
      diff <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2 || true
      exit 1
    fi

    retry 5 2 gh release edit "$tag" --draft=false --latest=false

    immutable="$(retry 5 2 gh release view "$tag" --json isImmutable --jq .isImmutable)"
    if [[ "$immutable" != true ]]; then
      echo "::error::release $tag is not immutable"
      exit 1
    fi
    published=true

    git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
      tag -f -a Stage -m "Staging $version (tag: $tag)." "$GITHUB_SHA"
    retry 5 2 git push --force origin refs/tags/Stage
    ;;
  *)
    echo "usage: release.sh verify|publish." >&2
    exit 2
    ;;
esac
