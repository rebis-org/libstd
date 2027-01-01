#!/usr/bin/env bash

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
