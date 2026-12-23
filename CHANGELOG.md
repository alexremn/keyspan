# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.8.3] - 2026-12-23

### Security

- `keyspan` breaks up runner commands in the file, secret and other names in its reports,
  warnings and errors. GitHub's runner runs `##[command]` anywhere in a line of the log,
  and `::command::` at the start of one. `blast-radius` prints the name of the secret
  there, and an error or a warning prints a file name there if it has a line break. This
  concerns workflows that run `keyspan` directly and do not turn commands off, which the
  README asked for: a pull request could add annotations to their log, for example.
  - In text `##[` is now `#\x23[`, and `::` at the start of a line is `\x3a:`.
  - In JSON `##[` is `#\u0023[`, which is the same value. A tool that decodes it, such as
    `jq -r`, still needs commands turned off.
  - In DOT `##[` is `#&#35;[`, which Graphviz draws as before.

## [1.8.2] - 2026-12-23

### Fixed

- `scan` follows a symbolic link that is the path to scan, to a folder or a file. Until
  now it read no manifests or Terraform there, unless the path ended in a slash. Links
  inside the folder are still not followed.
- `scan` of a symbolic link that leads nowhere fails. It gave a warning, and deleted what
  an earlier scan of that path had stored.

### Security

- The Action fails if its `path` is in the workspace but a symbolic link there leads out
  of it. A pull request can replace a folder with such a link, and names from other
  folders of the runner could then get into the log and the comment. A `path` that is
  one file fails too; it never gave a comment.

## [1.8.1] - 2026-12-23

### Security

- The Action keeps the runner from taking a file or secret name as a runner command. The
  runner runs `##[command]` anywhere in a line of the log, so a file called
  `##[add-path]x.yaml` made the job fail, and other commands could add annotations or
  hide text in the log. The Action now turns commands off while it prints such names.

## [1.8.0] - 2026-12-23

### Changed

- `scan` warns of a symbolic link that may lead to a folder, as it does not follow it.
  Until now it left out the manifests and Terraform in it without a word, also when the
  link was the path to scan, where a slash at its end makes `scan` read them. A link out
  of the scanned folder always counts, as its target is not looked up. Of over 5,000
  links the rest are ignored, with a warning. Links in
  `.terraform`, `.git` and `node_modules` give no warning. As after any skipped file, a
  policy that is a permissions boundary is then listed.

## [1.7.3] - 2026-12-22

### Fixed

- A policy that is a permissions boundary was left out, although the README says it is
  listed, when the file that may attach it is a symbolic link or is in a folder that
  cannot be read.
- A permissions boundary with `count` or `for_each` was listed as a reader when only its
  ARN went into the text of another policy, as in `templatefile` with
  `one(aws_iam_policy.p[*].arn)`.

## [1.7.2] - 2026-12-22

### Fixed

- A policy that is only a permissions boundary was listed as a reader when another
  module sets the boundary. One that is a boundary in its own module and used in
  another way too, such as attached in another module, was left out. A policy is now
  left out only when each use of it is known to be a boundary, so one that is also an
  output of the scanned root, or that is scanned with a file that is skipped, is
  listed now.
- The password of a database read through `data "aws_db_instance"` or
  `data "aws_rds_cluster"` had no readers.
- A database whose `manage_master_user_password` is false through a local, or is the
  text `"false"`, was listed with a password that does not exist.

## [1.7.1] - 2026-12-22

### Fixed

- `scan` took seconds for a small Terraform file with a list that names a module
  without an output many times, such as `module.x[*]`, beside many other names. It
  could also reach the limit on references there, and leave out readers with a warning.
- The documentation said that a role that may read every secret (`*`) is listed for
  each Terraform secret of the scan. It is listed for those in the same scanned folder.

## [1.7.0] - 2026-12-22

After you upgrade, scan again. The database does not need to be recreated.

### Added

- `scan` finds the password that RDS keeps in Secrets Manager for a database with
  `manage_master_user_password`, and the roles and ECS containers that read it.
- `blast-radius` lists the roles, users and groups whose policy lets them read every
  secret (`*`), for each Terraform secret in the same scanned folder. They are
  `[low 0.55]`, as Terraform does not show which account a role or a secret is in. Administrators
  (`Action: "*"`) are not listed.
- The roles and users that a secret's own policy names are listed as its readers.

### Changed

- The confidence of a consumer is the lowest of its links, its own included.

### Fixed

- An ECS task whose `container_definitions` are in `nonsensitive(...)` or
  `sensitive(...)` had no containers.

## [1.6.1] - 2026-12-22

### Fixed

- A CODEOWNERS rule whose pattern starts with two `**` segments, such as `**/**/x`,
  or is just `**/`, was ignored without a warning, as the library never matches it.
  `scan` now warns that the rule is skipped.

## [1.6.0] - 2026-12-22

After you upgrade, scan again. The database does not need to be recreated.

### Added

- `scan` follows AWS secrets through local Terraform modules: from the folder that
  creates one, through outputs and arguments, to the role or container that uses it.
  A module called from several places is listed once, for the secrets of all of them.
- A secret named in an ARN or in a `data` source is listed by that name, with its
  readers, and linked at 0.55 to equal names.

### Fixed

- An ECS container whose `secrets` list is not written out, such as
  `secrets = var.secrets`, had no secrets.

## [1.5.0] - 2026-12-22

After you upgrade, scan and ingest again. The database does not need to be
recreated.

### Added

- `scan` reads Terraform (`*.tf`): AWS Secrets Manager secrets, the IAM roles,
  users and groups whose policies may read them, and the ECS containers that get
  them. A secret whose name is readable is linked at 0.55 to the ExternalSecret
  key or workflow secret of that name, so `blast-radius` of a Kubernetes Secret
  now also shows who can read its value in AWS. It needs no AWS access. The README
  lists what is not seen.
- The Action's report shows Terraform readers of the secrets in the changed YAML
  files. It says when a pull request changes Terraform, which it does not analyse,
  and that the report is incomplete when a Terraform file was skipped.

### Fixed

- `blast-radius` listed workloads that do not use the secret as `[high 0.90]`. An
  ExternalSecret with keys `a` and `b` led from `a` to `b`, and on to every
  workload that uses only `b`. A secret that only shares the name of a key now
  stops there too.
- Uses of a Kubernetes Secret in `initContainers`, projected volumes, `ReplicaSet`
  and the items of a `kind: List` were not found.
- A Secret volume was credited to the pod's first container. It now belongs to the
  containers that mount it.
- An ExternalSecret without `target.name` was ignored. It now creates the Secret
  named after itself, as in ESO.
- Workflow steps that read a secret as `env.KEY || 'x'`, `env['KEY']` or in
  `if: env.KEY` were not listed.
- `ingest trufflehog` skipped every finding that was not from a `filesystem` scan,
  such as those of `trufflehog git`. A source without files, such as Slack, is
  shown by its name.
- `--fingerprint-inline` could link two Secrets by a public key or a certificate:
  `sshpublickey`, `ssh_pub_key`, or `ca.crt` or `known_hosts` as the only key.
- A command that ran while a scan was saving could read part of the old graph and
  part of the new one.
- Scans that created one new database at the same time could fail with `table meta
  already exists`.
- An unknown `--format` exited 1, and `export` ignored extra arguments. Both now
  exit 2.

### Changed

- `--min-confidence` must be from 0 to 1.
- `blast-radius`, `list`, `export`, `recorrelate` and `forget` fail (exit 1) when
  the database does not exist. They created an empty one and found nothing.
- A volume that takes a scan over 50,000 mounts of Kubernetes Secrets counts only
  for its first container. The scan warns, and the Action's comment then says that the
  report is incomplete.
- A scan stops at 200,000 uses of Kubernetes Secrets, with the same warning and
  comment. YAML aliases can repeat a use for a few bytes.
- A manifest or a Secret reference whose name is over 253 characters, which
  Kubernetes refuses, is ignored with a warning, and so is a backend key over 2048.
- A `--db` file that is not a keyspan database is refused unchanged. Its mode was
  set to `0600`, and keyspan's tables were added to another program's database.

## [1.4.1] - 2026-12-21

### Fixed

- `--fingerprint-inline` compared a random value of a Kubernetes Secret, so the
  same manifests gave different answers: two Secrets that shared only a username
  were linked at 0.95 in most scans, and two that shared a password in few. It now
  compares the value of the key that names the credential (`password`, `tls.key`,
  `api-token`), or the only value of a one-key Secret unless it is a username,
  host or URL. If you use the flag, scan again.
- Placeholders no longer link unrelated secrets at 0.95: empty values,
  `CHANGEME`, `<password>`, `••••`, `${VAR}` and `{{ ... }}` in manifests, and values that
  a report was masked with afterwards, such as `***`, `XXXXXXXX` or `[REDACTED]`.

## [1.4.0] - 2026-12-21

### Added

- `keyspan forget <label...>` removes scanned folders or ingested reports and
  everything they stored, all or none. An unknown label exits 3 and lists the
  known ones.
- `ingest --name NAME` stores a report under a name instead of its path. A later
  report of the same tool with that name replaces it, whatever its path, so fixed
  findings go away. A name held by a scanned folder or by another tool's report is
  refused. Reports ingested before without a name stay until you `forget` them.

### Security

- The names and locations that a scan or an ingest removes are now overwritten in
  the database file. Before, those of removed secrets, findings and consumers could
  still be read from `keyspan.db`; secret values were never stored. An existing
  file keeps them until the next `forget`, which rewrites it: before you share such
  a file, delete it and scan again. `SECURITY.md` lists what can still remain.

## [1.3.0] - 2026-12-21

### Breaking

- The database schema is now version 3. keyspan refuses to open a database
  written by an earlier version: delete the DB file, then scan and ingest again.
- A secret read by a job with a GitHub `environment` is now a secret of its own,
  linked to the same name elsewhere by `name-match` at 0.55. Before, all
  environments of a repository shared one node at 1.00, so rotating the staging
  value looked certain to break production.
- **Before you rotate a repository-wide secret, check the low matches too.** A job
  with an `environment` that does not define the secret itself may use the
  repository's. A workflow does not show this, so such a job is now `[low 0.55]`
  instead of `[high 1.00]`, and `--min-confidence 0.6` hides it.
- `blast-radius <name>` exits with code 2 and lists the candidates when the name
  is read in more than one environment, or both with and without one, unless only
  one is written in exactly that case. Pick one with `id:<id>`.

### Added

- The environment of a secret is shown in `list` (also as the JSON field
  `environment`), in `blast-radius` and `export` in every format, and in the
  heading of the GitHub Action's comment when `reveal-names` is on. Pin the
  Action as `alexremn/keyspan/action@v1.3.0` to get it.
- Release archives contain `THIRD_PARTY_NOTICES.txt`, the licences of everything
  in the binary.

### Fixed

- Node names in the HTML report are readable: they were white on a white page.
- The total in the GitHub Action's comment counts a consumer once, not once per
  secret it is listed under.
- A report too long for a GitHub comment is cut, and says how many secrets are
  not shown. Before, no comment was posted.
- A scan stops at 50,000 references to GitHub secrets, with a warning, so a small
  hostile workflow cannot fill the memory and the disk.
- The GitHub Action's comment says when it is incomplete: the scan stopped at
  that limit, or a changed workflow cannot be read, or uses secrets without naming
  them (`toJSON(secrets)`, or `secrets: inherit` to another repository). Before,
  such a pull request could get a check mark.

## [1.2.0] - 2026-12-21

Scan an existing database's folders again to get owners from CODEOWNERS; the
database does not need to be recreated.

### Added

- `blast-radius` and `export` show the CODEOWNERS owners of each workflow and
  manifest that uses a secret, in every format. Matching follows GitHub: the
  last matching rule wins, and a rule without owners means no owner. Lines that
  cannot be used are skipped with one warning, and a file over GitHub's 3 MB
  limit or 20,000 rules is ignored with a warning.
- The GitHub Action's comment has an `Owners` column when `reveal-names` is on.
  Public repositories never show it. Pin the Action as
  `alexremn/keyspan/action@v1.2.0` to get it.

### Changed

- CODEOWNERS patterns are no longer stored as `path:` nodes.

### Fixed

- CODEOWNERS is read in repositories without `.github/workflows`.
- Every container of a workload shows its namespace as an owner, not only the
  first.
- DOT and HTML connect owners to the consumers they own.

## [1.1.0] - 2026-12-21

### Breaking

- The database schema is now version 2. keyspan refuses to open a database
  written by an earlier version: delete the DB file and scan and ingest again.
- Every node ID changes, because node keys are now scoped by where the node
  lives (see Changed).
- Same-named secrets in different repositories, namespaces or secret stores are
  no longer merged into one node; they are linked by `name-match` at 0.55.
- A GitHub secret and a Kubernetes Secret with the same name are no longer one
  node at 1.00; they are separate nodes linked by `name-match` at 0.55, which
  the default `--min-confidence` of 0.50 still follows.
- A consumer's `chain` in `blast-radius --format json` (and the HTML payload) is
  now the whole path: the `correlates` edges from the queried secret in order,
  then the structural edge, which moves from `chain[0]` to `chain[-1]`.

### Added

- `keyspan list` shows every secret with its id and consumer count (`--format
  human|json`). Refs accept `id:<id>`, and the candidates printed for an ambiguous
  ref now start with `id:<id>` so they can be passed back in. `name:` and bare refs
  (`blast-radius token` finds `TOKEN`) ignore case unless an exact match exists.
- `blast-radius` shows why each consumer is listed. The human output prints a
  `linked by <rule> (<confidence>): <a> (<scope>) ~ <b> (<scope>)` line for each
  correlation hop from the queried secret, the scope being where each secret
  lives (surface, repository, namespace; a finding's tool), and DOT and HTML
  draw those links as dashed lines without arrows. Ties between equally
  confident paths are broken by node ID, then edge ID, with a scanned secret
  before a finding's, so the output is the same on every run against one
  database, and the same in every database when no finding's secret is in a
  tie.

### Changed

- A `fingerprint-match` edge's `matched_tokens` in JSON is an empty array, as it
  held fingerprints. The GitHub Action reads locations from `chain[-1]`.
- Finding locations stay out of output unless `--include-locations` is set: JSON
  and HTML drop a finding's `file` and `line` attrs, and finding evidence no
  longer names the file and line. The human blast-radius output escapes control
  characters and non-ASCII in names, evidence and locations.
- The database now records which folder or report each row came from, so
  scanning a folder again removes the rows for files deleted since, and
  ingesting the same report again replaces its findings. Each scanned folder is
  stored under its base name; two different folders with one name are refused
  (exit 2) unless one is given its own with `scan --name`. `scan --name <name>`
  on a folder that moved takes the name over: what the old path stored is
  deleted in the same transaction. A `scan` or `ingest` that fails leaves the
  database as it was. Known limit: a report ingested from a new path each time
  is a new source, so its findings add up until the DB file is recreated.
- Secrets are scoped by where they live: a GitHub secret by its repository, a
  Kubernetes Secret by its repository and namespace, and a backend key by its
  repository and secret store. A manifest without `metadata.namespace` no
  longer counts as `default` and gets no namespace owner. Workflow and
  CODEOWNERS consumers are scoped by repository too. `list --format json` now
  fills `repo`, `surface` and `namespace`, and `blast-radius` prints a `repo:`
  line per consumer when the consumers span several repositories. `list` rows
  and the candidates of an ambiguous ref now show the surface, repository and
  namespace after the name, quoting any value with a character outside
  printable ASCII. A finding's secret, which has no surface, shows the tool
  that reported it (`gitleaks`, `trufflehog`) instead, in `list` (human and
  JSON `surface`) and in the candidates. The GitHub Action scans under the repository's name
  (`github.repository`). Known limit: GitHub environment secrets are not yet
  told apart from each other or from a repository secret of the same name.

### Fixed

- Findings now lead to the secrets they name. A gitleaks finding's secret
  takes the name the value is assigned to in its match (`DATABASE_PASSWORD=...`,
  `"stripeSecretKey": "..."`), so it reaches the workflows and manifests that use
  that name through `name-match` at 0.55. Names that could be a credential, or
  that say only what kind of credential it is (`api_key`, `password`), are not
  used. `blast-radius finding:<id>` now starts from the secret the finding was
  detected as instead of the finding itself, and `name:` and bare refs prefer a
  scanned secret over a finding's secret of the same name.
- Redacted findings (`REDACTED`, or a value cut short with `...`) are no longer
  merged into one secret; each keeps its own, as do two findings on one line.
  Findings named after their rule, and every trufflehog finding, no longer link
  by name at all, neither to each other nor to scanned secrets; they still link
  by value. The `DATABASE_PASSWORD` finding in `examples/reports/gitleaks.json`
  is now redacted, and the sample output lists it as a consumer.
- `fingerprint-match` and `name-match` link each group of secrets to one member
  (a scanned secret before a finding's, then the lowest id) instead of linking
  every pair, so 1,000 findings of one
  value make 999 edges instead of 499,500. Every pair still joins at the
  rule's confidence.
- `scan` now also finds GitHub Actions secrets named in `env` blocks,
  container credentials, the `secrets:` of a reusable workflow call, and compound
  expressions such as `${{ secrets.A || secrets.B }}`. A secret used at job or
  workflow level is listed under a consumer for that job or workflow file. `scan`
  warns when the names are not visible: `toJSON(secrets)`, a computed lookup, or
  `secrets: inherit` to another repository's workflow.
- A file that cannot be parsed (a Helm template, a top-level YAML list, broken
  YAML) no longer aborts `scan`. It is skipped with a warning on stderr that
  names the file and the reason, and the summary line counts the warnings.
  `.git` and `node_modules` are no longer walked.
- The GitHub Action works in other repositories. It builds keyspan from its own
  source, finds secrets in the changed YAML files with keyspan itself (uppercase
  names and `external-secrets.io` manifests now match), queries them against the
  whole graph, and updates a single PR comment, headed with the commit it
  reports on, instead of adding one per run. On public repositories, and whenever
  the event does not say the repository is private, it hides locations as well as
  names. When it cannot comment (a fork's read-only token) it warns and keeps the
  report in the job summary.
  Pin it as `alexremn/keyspan/action@v1.1.0`.
- `scan` warnings quote the file name, so a newline or carriage return in a
  name can no longer start a new line in a CI log (such as a GitHub workflow
  command).
- A symlink or other non-regular YAML file or CODEOWNERS no longer aborts or
  hangs `scan`, and a symlinked CODEOWNERS is no longer followed: each is skipped
  with the warning `not a regular file`. An unreadable workflow file is skipped
  with `cannot be read`, as manifests already were. A `.github/workflows` that is
  a file or a symlink is skipped with `not a directory`, and a CODEOWNERS with a
  line over 64 KiB with `not valid CODEOWNERS`. Workflows and CODEOWNERS are
  read only from inside the scanned folder: a `.github` or `docs` symlink that
  leads outside it is skipped with `cannot be read`.
- The error for a database with a different schema version now says to delete the
  DB file. It suggested a `--rebuild` flag that does not exist.
- A `/` or `#` in a scan name (`--name owner/repo`) or in a name read from a
  manifest can no longer make two secrets or consumers from different places
  one node: such characters are escaped in node keys.
- A finding's ID, and a redacted finding's secret ID, no longer hash the plain
  location the finding hides: the location is keyed through the database's
  salt, so an ID printed without `--include-locations` cannot be guessed back
  to its file and line. Finding IDs now differ from one database to another,
  as fingerprint-keyed secrets already did; `finding:<id>` refs stay valid
  within one database.
- `--out` now sets an existing regular file to `0600` before writing the
  report into it, as it already did for a new file; a file left `0644` stayed
  readable by other users. A device such as `/dev/null` keeps its mode.

## [1.0.7] - 2026-12-07

### Changed

- Dependency refresh: `modernc.org/sqlite` 1.61.0 → 1.64.0, with
  `modernc.org/libc` 1.80.1. No schema or behavior change.
- Release tooling: `sigstore/cosign-installer` 4.1.4 and
  `anchore/sbom-action` 0.24.4.

## [1.0.6] - 2026-10-26

### Fixed

- `--db` paths containing `%`, `?` or `#` now open the file as given. The SQLite
  DSN is a `file:` URI, so these characters were percent-decoded or cut off:
  SQLite could write the database to a different file, created with umask
  permissions instead of `0600`, and a `?` in the path could drop the WAL pragma.
  A path starting with `//` no longer fails with `invalid uri authority`.
- Homebrew cask: the macOS quarantine strip now uses GoReleaser's native
  `hooks.post.install_steps` (GoReleaser 2.19). Under 2.19 the previous
  `custom_block` rendered `postflight_steps` before `version`, which `brew style`
  rejects.

### Changed

- Dependency refresh: `modernc.org/sqlite` 1.58.0 → 1.61.0 (SQLite 3.54.1, with
  `modernc.org/libc` 1.79.0, `golang.org/x/sys` 0.49.0, `github.com/dustin/go-humanize`
  1.1.0, `github.com/ncruces/go-strftime` 1.1.0). The `go` directive is now `1.26.0`,
  as the driver requires. No schema or behavior change: the committed
  `examples/outputs/` reproduce byte-for-byte.
- Release workflow: `anchore/sbom-action` 0.24.3.

## [1.0.5] - 2026-09-15

### Changed

- Dependency refresh: `modernc.org/sqlite` 1.53.0 → 1.58.0 (with `modernc.org/libc`
  1.75.6 and `modernc.org/memory` 1.12.1), `github.com/mattn/go-isatty` 0.0.22 →
  0.0.24, `golang.org/x/sys` 0.47.0. No schema or behavior change: the committed
  `examples/outputs/` reproduce byte-for-byte and all six release targets build.
- CI/release workflows: `actions/setup-go` v7, `anchore/sbom-action` 0.24.2.

## [1.0.4] - 2026-06-25

### Changed

- GitHub Actions are referenced by semver tag instead of commit SHA so Dependabot
  can track them. Bumped `actions/checkout` v7, `actions/setup-go` v6,
  `golangci/golangci-lint-action` v9 (golangci-lint v2), `goreleaser/goreleaser-action` v7.
- `github.com/spf13/cobra` 1.10.2, `github.com/mattn/go-isatty` 0.0.22,
  `modernc.org/sqlite` 1.53.0.

### Fixed

- Lint findings surfaced by golangci-lint v2 (gofmt alignment, unused parameter).

## [1.0.3] - 2026-06-21

### Fixed

- First release built from the now-public repository, so the build-provenance
  attestation succeeds. 1.0.2 introduced the attestation but failed to persist
  it while the repo was private (GitHub gates attestation storage to public
  user repos). `brew install alexremn/tap/keyspan`, `go install`, and release
  asset downloads also require the public repo.

## [1.0.2] - 2026-06-21

### Changed

- SLSA build provenance is now produced by GitHub's
  `actions/attest-build-provenance` instead of `slsa-github-generator`, whose
  v2.1.0 reusable workflow (the latest release) is broken on current runners and
  never attached a provenance asset (1.0.0 and 1.0.1 shipped without it). Verify
  with `gh attestation verify <archive> --repo alexremn/keyspan`. cosign-signed
  checksums and the syft SBOM are unchanged.

## [1.0.1] - 2026-06-21

### Fixed

- SLSA provenance (`multiple.intoto.jsonl`) now attaches to releases. v1.0.0
  shipped without it: the SLSA generator derived the provenance name but failed
  to propagate it to the upload-assets step, so the asset never uploaded. Fixed
  by pinning `provenance-name` in the release workflow.

## [1.0.0] - 2026-06-18

### Added

- Findings ingest for gitleaks and trufflehog reports (graph entry points).
- GitHub Actions scanner: `secrets.*` references, one `env:` indirection hop,
  CODEOWNERS ownership.
- Kubernetes / ESO scanner: `injects`/`mounts`/`pulls` edges, `ExternalSecret`
  pivot, multi-doc YAML.
- Correlation engine: `fingerprint-match` (0.95), `reference-chain` (0.90),
  `name-match` (0.55), confidence bands, `--min-confidence`, `--aggressive-names`.
- Renderers: human tree, JSON, DOT, self-contained HTML (vendored Cytoscape.js),
  redaction-safe defaults.
- GitHub Action: masked-by-default PR comment with a public-repo guard.
- SQLite storage with salted fingerprints, `0600` DB, schema versioning.
- Release pipeline: cosign-signed checksums, SLSA provenance, syft SBOM.
- Homebrew cask published to `alexremn/homebrew-tap` (`brew install alexremn/tap/keyspan`).
- Human renderer now surfaces Kubernetes namespace ownership (`owners:` line) per
  consumer when present. CODEOWNERS team/path ownership attribution is planned for
  v1.1.

[Unreleased]: https://github.com/alexremn/keyspan/compare/v1.8.3...HEAD
[1.8.3]: https://github.com/alexremn/keyspan/compare/v1.8.2...v1.8.3
[1.8.2]: https://github.com/alexremn/keyspan/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/alexremn/keyspan/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/alexremn/keyspan/compare/v1.7.3...v1.8.0
[1.7.3]: https://github.com/alexremn/keyspan/compare/v1.7.2...v1.7.3
[1.7.2]: https://github.com/alexremn/keyspan/compare/v1.7.1...v1.7.2
[1.7.1]: https://github.com/alexremn/keyspan/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/alexremn/keyspan/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/alexremn/keyspan/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/alexremn/keyspan/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/alexremn/keyspan/compare/v1.4.1...v1.5.0
[1.4.1]: https://github.com/alexremn/keyspan/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/alexremn/keyspan/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/alexremn/keyspan/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/alexremn/keyspan/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/alexremn/keyspan/compare/v1.0.7...v1.1.0
[1.0.7]: https://github.com/alexremn/keyspan/compare/v1.0.6...v1.0.7
[1.0.6]: https://github.com/alexremn/keyspan/compare/v1.0.5...v1.0.6
[1.0.5]: https://github.com/alexremn/keyspan/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/alexremn/keyspan/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/alexremn/keyspan/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/alexremn/keyspan/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/alexremn/keyspan/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/alexremn/keyspan/releases/tag/v1.0.0
