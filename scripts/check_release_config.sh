#!/usr/bin/env bash
# scripts/check_release_config.sh — validates goreleaser + release workflow.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

fail=0
[[ -f .goreleaser.yaml ]] || { echo "MISSING: .goreleaser.yaml" >&2; fail=1; }
[[ -f .github/workflows/release.yml ]] || { echo "MISSING: .github/workflows/release.yml" >&2; fail=1; }
[[ "$fail" -eq 0 ]] || { echo "release config check FAILED (missing file)" >&2; exit 1; }

for y in .goreleaser.yaml .github/workflows/release.yml; do
  python3 -c "import yaml; yaml.safe_load(open('$y'))" \
    || { echo "YAML parse error: $y" >&2; fail=1; }
done

g=.goreleaser.yaml
grep -qE '^version:\s*2' "$g"           || { echo "goreleaser: missing version: 2" >&2; fail=1; }
grep -qF 'CGO_ENABLED=0' "$g"           || { echo "goreleaser: missing CGO_ENABLED=0" >&2; fail=1; }
grep -qF -- '-trimpath' "$g"             || { echo "goreleaser: missing -trimpath" >&2; fail=1; }
grep -qF 'main.version=' "$g"           || { echo "goreleaser: missing version ldflag" >&2; fail=1; }
grep -qF 'sign-blob' "$g"               || { echo "goreleaser: missing cosign sign-blob" >&2; fail=1; }
grep -qF 'artifacts: checksum' "$g"     || { echo "goreleaser: missing checksum signing" >&2; fail=1; }
grep -qF 'cmd: syft' "$g"               || { echo "goreleaser: missing syft sbom" >&2; fail=1; }
for plat in linux darwin windows amd64 arm64; do
  grep -qF "$plat" "$g" || { echo "goreleaser: missing platform $plat" >&2; fail=1; }
done

# Archives must carry the licences of what the binary contains.
grep -qF 'scripts/third_party_notices.sh' "$g" || { echo "goreleaser: before.hooks does not write the third-party notices" >&2; fail=1; }
grep -qF -- '- THIRD_PARTY_NOTICES.txt' "$g"    || { echo "goreleaser: archives lack THIRD_PARTY_NOTICES.txt" >&2; fail=1; }
notices="$(mktemp)"
trap 'rm -f "$notices"' EXIT
if bash scripts/third_party_notices.sh "$notices"; then
  modules="$(for os in linux darwin windows; do
    GOOS=$os CGO_ENABLED=0 go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}' ./cmd/keyspan || exit 1
  done | sort -u)"
  while IFS= read -r want; do
    grep -qxF "== $want" "$notices" || { echo "notices: missing $want" >&2; fail=1; }
  done <<< "$modules"$'\n''Go standard library'$'\n''Cytoscape.js'
  # A module can hold more than one licence: modernc.org/sqlite has SQLite's too.
  for want in LICENSE-SQLITE 'The Cytoscape Consortium' 'Gaetan Renaudeau' 'The Go Authors'; do
    grep -qF "$want" "$notices" || { echo "notices: missing \"$want\"" >&2; fail=1; }
  done
else
  echo "third_party_notices.sh failed" >&2; fail=1
fi

r=.github/workflows/release.yml
grep -qF 'attest-build-provenance' "$r"  || { echo "release: missing build provenance attestation" >&2; fail=1; }
grep -qF 'subject-checksums' "$r"        || { echo "release: missing provenance subject-checksums" >&2; fail=1; }
grep -qF 'id-token: write' "$r"          || { echo "release: missing id-token: write" >&2; fail=1; }
grep -qF 'attestations: write' "$r"      || { echo "release: missing attestations: write" >&2; fail=1; }

if command -v goreleaser >/dev/null 2>&1; then
  goreleaser check || { echo "goreleaser check failed" >&2; fail=1; }
else
  echo "note: goreleaser not installed; skipped 'goreleaser check'"
fi

[[ "$fail" -eq 0 ]] || { echo "release config check FAILED" >&2; exit 1; }
echo "release config check passed"
