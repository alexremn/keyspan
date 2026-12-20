# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

keyspan is a Go CLI that answers "if I rotate this credential, what breaks, and who owns it?". It statically reads GitHub Actions workflows and Kubernetes/ESO manifests, ingests gitleaks/trufflehog reports, and stores a secret graph in SQLite.

## Commands

Run builds and tests in Docker. The action tests need `jq`, the check scripts need `python3-yaml`, and the `golang` image has neither:

```bash
docker run --rm -v "$PWD":/src -w /src golang:1.26 bash -c '
  git config --global --add safe.directory /src
  apt-get update -qq && apt-get install -y -qq jq python3-yaml >/dev/null
  go test -race ./...'
```

Replace the last line as needed:

```bash
go test -race -run TestSqliteURI ./internal/store   # single test
make build | make test | make cover                 # make cover prints total coverage
make run ARGS="blast-radius name:FOO"               # build, then run the CLI
bash scripts/reproduce_examples.sh                  # examples/outputs/ must reproduce byte-for-byte
for s in scripts/check_*.sh scripts/sanitize_sweep.sh; do bash "$s"; done
```

Lint: `docker run --rm -v "$PWD":/src -w /src golangci/golangci-lint:v2.15.0 golangci-lint run`

CI (`ci.yml`) runs on pull requests only, not on pushes to `main`. Beyond build, vet, race tests and lint, it fails on total coverage below 80%, a `go mod tidy` diff, or gosec findings. It does not run `scripts/`, so run those yourself after touching docs, release config, examples or renderers.

Pushing a `v*` tag publishes a release: GoReleaser, cosign, SBOMs, provenance and the Homebrew cask in `alexremn/homebrew-tap`.

## Architecture

`scan/ingest → normalize → correlate → store (SQLite) → graph query → render`. `docs/ARCHITECTURE.md` has the domain model, rule confidences and bands. What spans several files:

- **`internal/graph` is the shared vocabulary.** Scanners, rules, store and renderers exchange only `graph.Node`, `graph.Edge` and `graph.QueryResult`. Scanners never touch the store; `cmd/keyspan` does the wiring.
- **Correlation happens at write time.** `scan`, `ingest` and `recorrelate` each reload the whole graph, run `correlate.Correlate`, and replace every `correlates` edge. `blast-radius` and `export` only read. `--aggressive-names` is therefore a write-time flag that isn't persisted: the next `scan` or `ingest` without it recomputes without it.
- **IDs are hashes of a canonical key** (`graph.NodeID`, `graph.EdgeID`), and writes are upserts. Changing a key format orphans rows in existing DBs. The GHA and k8s scanners key a Secret by its `normalize.IdentityName` alone, so the same name on both surfaces is one node; ExternalSecret backend keys use `store:<key>`.
- **Two levels of name normalization.** `IdentityName` (lowercase and trim) decides node identity. `NameGrade` (also strips separators) is only for the fuzzy `name-match` rule. Don't use `NameGrade` for IDs.
- **Nothing is pruned.** Only `correlates` edges are ever deleted, so nodes and edges for removed files stay until the DB is recreated.
- **Rule order matters.** `correlate.Rules` goes from highest confidence to lowest, because the first rule to emit an `EdgeID` wins.
- **CODEOWNERS is parsed but not shown.** The GHA scanner stores path → owner edges, but nothing links them to consumers. Blast-radius shows only Kubernetes namespace owners until v1.1.

Extension points: a new surface is a `Scanner` added to `scan.Scanners`; a new report format is an `Ingester` plus a case in `cmd/keyspan/ingest.go`; a new output format is a `Renderer` plus a case in `render.New`.

Exit codes are a contract: `0` ok, `1` runtime error, `2` usage or multiple matches, `3` no match. Wrap `errUsage`, `errMultiMatch` or `errNoMatch` with `%w` and `exitCodeFor` maps them.

`action/` is a composite GitHub Action. `entrypoint.sh` parses the CLI's JSON output with `jq`, so a change to the JSON renderer's schema can break it. It finds secret names in the PR diff with its own `grep`s, separate from the Go scanners.

## Rules specific to this repo

- **Never persist, render or log a raw secret value.** Fingerprint it with the per-DB salt, then discard it. `internal/security/invariant_test.go` runs the pipeline and searches the DB, all renderers and the logs for a known value; extend it when you add an ingester, scanner or renderer.
- **Never merge Secret nodes on a guess.** Correlation is a confidence-scored edge with provenance.
- DB and `--out` files are created `0600`. File and line locations stay out of JSON, DOT and HTML output unless `--include-locations` is set.
- Correlation and store changes need positive, negative and confidence-boundary tests.
- The first line of every `.go` file is `// SPDX-License-Identifier: Apache-2.0`.
- Schema changes need a bump of `schemaVersion` in `internal/store/store.go`. There are no migrations: a version mismatch refuses to open the DB, and the user has to delete the file.
- `§N` references in comments point to a design spec that is not in the repo.
- Conventional commits. Behavior changes get an entry under `## [Unreleased]` in `CHANGELOG.md`.
