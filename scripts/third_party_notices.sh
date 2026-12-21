#!/usr/bin/env bash
# scripts/third_party_notices.sh [out] — writes the licences of everything the
# release binaries contain: each Go module, the standard library and Cytoscape.js.
# GoReleaser runs it, so the file always matches go.mod and is not committed.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
out="${1:-THIRD_PARTY_NOTICES.txt}"
shopt -s nullglob nocaseglob

{
  echo "keyspan contains the third-party software below, under these licences."
  # The three systems do not link the same modules.
  modules="$(for os in linux darwin windows; do
    GOOS=$os CGO_ENABLED=0 go list -deps \
      -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/keyspan || exit 1
  done | sort -u)"
  while read -r path version dir; do
    licences=("$dir"/licen[cs]e* "$dir"/copying*)
    if [ "${#licences[@]}" -eq 0 ]; then
      echo "third_party_notices: $path has no licence file" >&2
      exit 1
    fi
    printf '\n== %s %s\n' "$path" "$version"
    for file in "${licences[@]}" "$dir"/notice* "$dir"/authors*; do
      printf '\n-- %s\n\n' "${file##*/}"
      cat "$file"
    done
  done <<< "$modules"

  printf '\n== Go standard library\n\n'
  cat "$(go env GOROOT)/LICENSE"

  printf '\n== Cytoscape.js\n\n'
  # Its own licence, then the notices of the parts bundled in it.
  sed '/\*\//q' internal/render/assets/cytoscape.min.js
  echo
  grep -Pzo '(?s)/\*!.*?\*/' internal/render/assets/cytoscape.min.js | tr '\0' '\n'
} > "$out"
