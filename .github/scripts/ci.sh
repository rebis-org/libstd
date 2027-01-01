#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
manifest="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/ci.json"

case "${1:-}" in
  classify)
    forced=false
    [ "${SCOPE:-}" = full ] && forced=true || true
    [ "${LABEL_FULL:-}" = true ] && forced=true || true
    if [ "${EVENT:-}" = push ] && [ "${GITHUB_REF:-}" = refs/heads/main ]; then forced=true; fi
    if [ "${EVENT:-}" = merge_group ]; then forced=true; fi
    changed="$(mktemp)"
    : > "$changed"
    if [ "$forced" != true ]; then
      case "${EVENT:-}" in
        pull_request)
          retry 5 2 git fetch --no-tags origin "+refs/heads/${BASE_REF:?}:refs/remotes/origin/${BASE_REF:?}"
          git diff --name-only "origin/$BASE_REF" HEAD > "$changed"
          ;;
        push)
          if [ -n "${BEFORE:-}" ] && git cat-file -e "${BEFORE}^{commit}" 2>/dev/null; then
            git diff --name-only "$BEFORE" HEAD > "$changed"
          else
            forced=true
          fi
          ;;
        workflow_dispatch)
          base=""
          if [ "${GITHUB_REF:-}" = refs/heads/main ]; then
            base="$(git rev-parse --verify -q "HEAD^" || true)"
          else
            retry 5 2 git fetch --no-tags origin "+refs/heads/main:refs/remotes/origin/main"
            base="$(git merge-base origin/main HEAD || true)"
          fi
          if [ -n "$base" ]; then
            git diff --name-only "$base" HEAD > "$changed"
          else
            forced=true
          fi
          ;;
        *) forced=true ;;
      esac
    fi
    tracked="$(mktemp)"
    git ls-files > "$tracked"
    zig run build/tool/select.zig -- --changed "$changed" --full "$forced" --github-output "${GITHUB_OUTPUT:?}"
    zig run build/tool/select.zig -- --check --tracked "$tracked"
    ;;
  plan)
    backend="${MACOS_BACKEND:-default}"
    if [ "$backend" = default ]; then
      backend="${MACOS_BACKEND_VAR:-idroid}"
    fi
    case "$backend" in
      idroid|apple) ;;
      *) echo "unknown macOS backend: '$backend'" >&2; exit 1 ;;
    esac
    echo "macOS backend: $backend" >&2
    matrix="$(jq -c --arg full "${FULL:-false}" --arg providers "${PROVIDERS:-false}" --arg runtime "${RUNTIME:-false}" --arg targets "${TARGETS:-false}" --arg suites "${SUITES:-}" --arg release "${RELEASE:-false}" --arg scope "${SCOPE:-}" --arg backend "$backend" '
      . as $root
      | def with_backend:
          if $backend == "idroid" and (.runner == "xcode-27" or .runner == "macos-26") then
            . + {runner: "ubuntu-24.04-arm", backend: "idroid"}
          else
            . + {backend: "apple"}
          end;
      ($root.providers | map({
          category: "providers",
          name: ("Provider distributions (" + . + ")"),
          runner: "xcode-27",
          profile: "providers",
          impl: "onprem",
          portable: false,
          dist_provider: .,
          variant: ("dist-" + .),
          reclaim: true,
          kind: "dist"
        })) as $distributions
      | ($root.jobs + $distributions | map(with_backend)) as $jobs
      | def wanted:
          if .category == "always" then true
          elif .category == "targets" then ($targets == "true")
          elif .category == "suite" then ($full == "true" or $suites != "")
          elif .category == "runtime" then ($runtime == "true")
          elif .category == "providers" then ($providers == "true" or $release == "true" or $scope == "publish")
          else error("unknown job category: " + .category)
          end;
        {include: [ $jobs[] | select(wanted) | . + {
          profile: (.profile // ""),
          backend: (.backend // ""),
          impl: (.impl // ""),
          leaf: (.leaf // ""),
          grammar: (.grammar // ""),
          portable: (.portable // false),
          variant: (.variant // ""),
          suite_set: (.suite_set // ""),
          strict: (.strict // false),
          canonical: (.canonical // false),
          sanitizer: (.sanitizer // ""),
          ubsan_shard: (.ubsan_shard // ""),
          dist_provider: (.dist_provider // ""),
          reclaim: (.reclaim // false),
          kind: .kind,
          apt: (if .apt == true then $root.apt_packages else "" end)
        } ] }
    ' "$manifest")"
    echo "matrix=$matrix" >> "${GITHUB_OUTPUT:?}"
    ;;
  job)
    if [ -z "${STDK_GIT_SHA:-}" ]; then
      STDK_GIT_SHA="$(git rev-parse --short=8 HEAD 2>/dev/null || echo nogit)"
      export STDK_GIT_SHA
    fi
    sdk_arg=""
    if [ "$(uname -s)" = "Darwin" ]; then sdk_arg="-Dsdk=$(xcrun --show-sdk-path)"; fi
    case "${KIND:-}" in
      layers)
        zig build render -Doptimize=debug ${sdk_arg:+"$sdk_arg"}
        zig build render -Doptimize=safe ${sdk_arg:+"$sdk_arg"}
        ;;
      modes)
        zig build -Doptimize=fast ${sdk_arg:+"$sdk_arg"}
        zig build -Doptimize=small ${sdk_arg:+"$sdk_arg"}
        zig build ${sdk_arg:+"$sdk_arg"}
        ;;
      targets)
        zig build targets -Doptimize=fast ${sdk_arg:+"$sdk_arg"}
        ;;
      oracle)
        case "${IMPL:-}" in
          onprem|offprem|mergeable|vendor|system) ;;
          *) echo "unknown primitive implementation: '${IMPL:-}'" >&2; exit 1 ;;
        esac
        args=("-Doptimize=safe" "-Dprimitives_impl=$IMPL" "-Dportable=${PORTABLE:-false}")
        [ -z "$sdk_arg" ] || args+=("$sdk_arg")
        [ -z "${LEAF:-}" ] || args+=("-Dleaf_impl=$LEAF")
        [ -z "${GRAMMAR:-}" ] || args+=("-Dgrammar_impl=$GRAMMAR")
        suites="${SUITES:-}"
        if [ "$suites" = all ]; then suites=""; fi
        if [ -n "${SUITE_SET:-}" ]; then suites="$SUITE_SET"; fi
        if [ -n "$suites" ]; then args+=("-Dsuites=$suites"); fi
        if [ "${STRICT:-false}" = true ]; then args+=("-Dstrict=true"); fi
        zig build oracles "${args[@]}"
        for summary in zig-out/oracles-summary*.txt; do
          if [ -f "$summary" ]; then cat "$summary"; fi
        done
        ;;
      ubsan)
        case "${UBSAN_SHARD:-}" in
          archive) shard="archive" ;;
          codecs) shard="lzma seven_zip tar xz zip zstd inflate" ;;
          kernel) shard="api bound checksum containers interop protocol provider transform" ;;
          *) echo "unknown ubsan shard: '${UBSAN_SHARD:-}'" >&2; exit 1 ;;
        esac
        layers=("-Dprimitives_impl=${IMPL:-onprem}")
        [ -z "$sdk_arg" ] || layers+=("$sdk_arg")
        [ -z "${LEAF:-}" ] || layers+=("-Dleaf_impl=$LEAF")
        [ -z "${GRAMMAR:-}" ] || layers+=("-Dgrammar_impl=$GRAMMAR")
        suites="${SUITES:-}"
        if [ "$suites" = all ]; then suites=""; fi
        for suite in $shard; do
          if [ -n "$suites" ]; then
            case ",$suites," in *",$suite,"*) ;; *) continue ;; esac
          fi
          zig build ubsan "-Dsuite=$suite" "${layers[@]}" --cache-dir ".zig-cache-ubsan-$UBSAN_SHARD"
        done
        ;;
      provider)
        zig fmt --check --ast-check build.zig build src main.zig
        if [ -z "${LEAF:-}" ]; then
          zig build fuzz ${sdk_arg:+"$sdk_arg"}
        fi
        impl="${IMPL:-onprem}"
        layers=()
        [ -z "${LEAF:-}" ] || layers+=("-Dleaf_impl=$LEAF")
        [ -z "${GRAMMAR:-}" ] || layers+=("-Dgrammar_impl=$GRAMMAR")
        if [ "${#layers[@]}" -eq 0 ]; then
          zig build render -Doptimize=safe "-Dprimitives_impl=$impl" ${sdk_arg:+"$sdk_arg"}
        else
          zig build render -Doptimize=safe "-Dprimitives_impl=$impl" "${layers[@]}" ${sdk_arg:+"$sdk_arg"}
        fi
        ;;
      dist)
        case "${DIST_PROVIDER:-}" in
          onprem|offprem|vendor|system|mergeable) ;;
          *) echo "unknown distribution provider: '${DIST_PROVIDER:-}'" >&2; exit 1 ;;
        esac
        zig build dist -Doptimize=safe -Ddist_provider="$DIST_PROVIDER" ${sdk_arg:+"$sdk_arg"}
        ;;
      system)
        zig build providers -Doptimize=safe ${sdk_arg:+"$sdk_arg"}
        zig build dist -Doptimize=safe -Ddist_provider=system ${sdk_arg:+"$sdk_arg"}
        ;;
      *)
        echo "unknown job kind: '${KIND:-}'" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "usage: ci.sh classify|plan|job." >&2
    exit 2
    ;;
esac
