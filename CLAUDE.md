# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

keyspan is a Go CLI that answers "if I rotate this credential, what breaks, and who owns it?". It statically reads GitHub Actions workflows, Kubernetes/ESO manifests and Terraform (AWS Secrets Manager), ingests gitleaks/trufflehog reports, and stores a secret graph in SQLite.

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
bash scripts/reproduce_examples.sh                  # examples/outputs/ must reproduce byte-for-byte, IDs normalised
for s in scripts/check_*.sh scripts/sanitize_sweep.sh; do bash "$s"; done
```

Lint: `docker run --rm -v "$PWD":/src -w /src golangci/golangci-lint:v2.15.0 golangci-lint run`

CI (`ci.yml`) runs on pull requests only, not on pushes to `main`. Beyond build, vet, race tests and lint, it fails on total coverage below 80%, a `go mod tidy` diff, or gosec findings. It also runs every file in `scripts/`, and runs the Action from the checkout on `examples/repo` (it comments only when a pull request changes YAML there, or updates its earlier comment).

Pushing a `v*` tag publishes a release: GoReleaser, cosign, SBOMs, provenance and the Homebrew cask in `alexremn/homebrew-tap`.

## Architecture

`scan/ingest → normalize → correlate → store (SQLite) → graph query → render`. `docs/ARCHITECTURE.md` has the domain model, rule confidences and bands. What spans several files:

- **`internal/graph` is the shared vocabulary.** Scanners, rules, store and renderers exchange only `graph.Node`, `graph.Edge` and `graph.QueryResult`. Scanners never touch the store; `cmd/keyspan` does the wiring.
- **Correlation happens at write time.** `scan`, `ingest`, `forget` and `recorrelate` each reload the whole graph, run `correlate.Correlate`, and replace every `correlates` edge, in the same transaction as their writes. `blast-radius` and `export` only read. `--aggressive-names` is therefore a write-time flag that isn't persisted: the next `scan` or `ingest` without it recomputes without it.
- **IDs are hashes of a scoped canonical key** (`graph.NodeID`, `graph.EdgeID`): `gha:<repo>/<name>` (`gha:<repo>/<environment>/<name>` in a job with an environment), `k8s:<repo>/<ns>/<name>`, `store:<repo>/<store scope>/<key>`, `tf:<repo>/<folder>/<address>`, and consumers likewise; the full table is in `docs/ARCHITECTURE.md`. `<repo>` is the scanned folder's label (its base name or `--name`), so the same name in two repos, namespaces or stores, or on GHA and k8s, is two nodes that `name-match` links at 0.55. Key parts are escaped (`%`, `/`, `#`); a finding's location is keyed through the per-DB salt, so finding IDs differ per DB, and ID ties rank a scanned secret before a finding's (`graph.RanksBefore`). Changing a key format changes every ID; it needs a `schemaVersion` bump.
- **Two levels of name normalization.** `IdentityName` (lowercase and trim) is the name part of a key. `NameGrade` (also strips separators) is only for the fuzzy `name-match` rule. Don't use `NameGrade` for IDs.
- **Each command replaces its sources.** Every row belongs to a source (`scan:<abs path>`, `ingest:<tool>:<abs path>` or, with `ingest --name`, `ingest:<tool>:name:<name>`). `scan` and `ingest` replace all rows of their sources (`forget` deletes sources) and recompute the correlations in one transaction, so the nodes of a removed file go away on the next scan of its folder, and a failed command writes nothing.
- **Rule order matters.** `correlate.Rules` goes from highest confidence to lowest, because the first rule to emit an `EdgeID` wins. `fingerprint-match` and `name-match` link a group as a star (each member to the lowest ID), so a path between two members runs through the hub.
- **`ConsumerHit.Chain` is the whole path:** the `correlates` edges from the start secret in order, then the structural edge last (`chain[-1]` in JSON).
- **One backend key of a Kubernetes Secret never leads to its other keys.** `BlastRadius` has the rule, so its search keeps a place per secret and `stage`. It relies on `reference-chain` edges running from the key (`Src`) to the Secret (`Dst`), on `graph.IsBackendKey`, and on `isBetterHub` keeping a key from being the hub of a name group. Answers must not change with the repo's label, which changes every ID.
- **CODEOWNERS is a pass over the scanners' output, not a scanner.** `scan.CodeOwners` reads each consumer's files from its edges' locations and adds `owned_by` edges, so a scanner whose edges lack a `Location` gets no owners. The rule's pattern stays out of the evidence, as it can be a file path.

Extension points: a new surface is a `Scanner` added to `scan.Scanners`; a new report format is an `Ingester` plus a case in `cmd/keyspan/ingest.go`; a new output format is a `Renderer` plus a case in `render.New`.

Exit codes are a contract: `0` ok, `1` runtime error, `2` usage or multiple matches, `3` no match. Wrap `errUsage`, `errMultiMatch` or `errNoMatch` with `%w` and `exitCodeFor` maps them.

`action/` is a composite GitHub Action. `entrypoint.sh` scans the changed YAML files into a temp DB with the same `--name "$GITHUB_REPOSITORY"` as the full scan, takes their IDs from `list --format json`, queries each by `id:<id>` against the full DB, and reads locations from `.chain[-1]`. So it depends on the `id` in `list` JSON, the blast-radius JSON shape, and both DBs giving equal IDs.

## Rules specific to this repo

- **Never persist, render or log a raw secret value.** Fingerprint it with the per-DB salt, then discard it. `internal/security/invariant_test.go` runs the pipeline and searches the DB, all renderers and the logs for a known value; extend it when you add an ingester, scanner or renderer.
- **Never merge Secret nodes on a guess.** Correlation is a confidence-scored edge with provenance.
- DB and `--out` files are created `0600`. File and line locations stay out of JSON, DOT and HTML output unless `--include-locations` is set.
- Correlation and store changes need positive, negative and confidence-boundary tests.
- The first line of every `.go` file is `// SPDX-License-Identifier: Apache-2.0`.
- Schema changes need a bump of `schemaVersion` in `internal/store/store.go`. There are no migrations: a version mismatch refuses to open the DB, and the user has to delete the file.
- `§N` references in comments point to a design spec that is not in the repo.
- Conventional commits. Behavior changes get an entry under `## [Unreleased]` in `CHANGELOG.md`.
