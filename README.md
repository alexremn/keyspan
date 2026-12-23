# keyspan

[![release](https://img.shields.io/github/v/release/alexremn/keyspan?sort=semver&color=blue)](https://github.com/alexremn/keyspan/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/alexremn/keyspan.svg)](https://pkg.go.dev/github.com/alexremn/keyspan)
[![License](https://img.shields.io/github/license/alexremn/keyspan)](LICENSE)

> If I rotate this credential, what breaks — and who owns it?

keyspan is an open-source **secret blast-radius graph**. It reads repos, CI
configs, Kubernetes/ESO manifests and Terraform for AWS, ingests
secret-detection findings (gitleaks/trufflehog) as graph entry points, and answers that one question fast,
with a **confidence score** and **structured provenance** on every cross-surface
edge.

Detection tools stop at "a secret leaked here." keyspan starts there and builds
the consumer map: which workflows reference it, which workloads mount it, which
IAM roles may read it, who owns them.

![keyspan ingesting a gitleaks report, scanning the example repo and answering blast-radius for DATABASE_PASSWORD, with an IAM role found through a Terraform module](docs/demo.gif)

## Threat-honest "read-only"

keyspan never mutates your secrets, infra, or cloud state and makes no
authenticated API calls in v1.0 — it only **reads** local files. It **does**
write local artifacts (a SQLite graph DB and report files). Those artifacts
enumerate secret names, consumers, and locations, so they are themselves
sensitive: keyspan stores salted **fingerprints, never raw values**, writes the
DB `0600`, and redacts locations by default. See [SECURITY.md](SECURITY.md).

## 60-second quickstart (reproducible from `examples/`)

```bash
go build -o keyspan ./cmd/keyspan

# 1. Ingest a gitleaks report as graph entry points
./keyspan ingest gitleaks examples/reports/gitleaks.json

# 2. Scan the demo repo (GitHub Actions, Kubernetes/ESO, Terraform)
./keyspan scan examples/repo

# 3. Correlate secrets across surfaces
./keyspan recorrelate

# 4. Ask the headline question
./keyspan blast-radius name:DATABASE_PASSWORD
```

Full walkthrough: [examples/README.md](examples/README.md).

## Sample output

```text
DATABASE_PASSWORD
  identity cluster: 5 correlated secrets
  ├─ gha:.github/workflows/ci.yml#build  [high 1.00]
  │    references — gha-reference — secrets.DATABASE_PASSWORD referenced in .github/workflows/ci.yml
  │    owners: @keyspan-demo/platform
  ├─ gha:.github/workflows/ci.yml#build.migrate  [high 1.00]
  │    references — gha-reference — secrets.DATABASE_PASSWORD referenced in .github/workflows/ci.yml
  │    owners: @keyspan-demo/platform
  ├─ generic-api-key  [low 0.55]
  │    linked by name-match (0.55): DATABASE_PASSWORD (gha repo) ~ database-password (k8s repo/prod)
  │    linked by name-match (0.55): database-password (k8s repo/prod) ~ DATABASE_PASSWORD (gitleaks)
  │    detected_as — detected_as — gitleaks rule "generic-api-key"
  ├─ infra/modules/backup/aws_iam_role.backup  [low 0.55]
  │    linked by name-match (0.55): DATABASE_PASSWORD (gha repo) ~ database-password (k8s repo/prod)
  │    linked by reference-chain (0.90): database-password (k8s repo/prod) ~ prod/database/password (store repo)
  │    linked by name-match (0.55): prod/database/password (store repo) ~ prod/database/password (terraform repo/infra)
  │    references — references — aws_iam_role_policy.backup, through module calls
  │    owners: @keyspan-demo/platform
  ├─ prod/Deployment/api [api]  [low 0.55]
  │    linked by name-match (0.55): DATABASE_PASSWORD (gha repo) ~ database-password (k8s repo/prod)
  │    mounts — mounts — volume.secret
  │    owners: @keyspan-demo/sre, prod
  ├─ prod/ExternalSecret/db-credentials  [low 0.55]
  │    linked by name-match (0.55): DATABASE_PASSWORD (gha repo) ~ database-password (k8s repo/prod)
  │    syncs — syncs — spec.target.name
  │    owners: @keyspan-demo/sre, prod
```

Each consumer reached through a correlation has a `linked by` line per hop,
with each secret's surface, repository and namespace or environment (or, for a finding, its
tool) in parentheses, so the `[low 0.55]` above reads as "the workflow's
`DATABASE_PASSWORD` has the same name as the Kubernetes Secret
`database-password` in `prod`". Secrets are scoped by where
they live (repository, namespace, secret store), so equal names in different
places are linked at 0.55, never merged.

A secret read by a job with a GitHub `environment` belongs to that environment:
rotating `DB_PASSWORD` in `staging` shows the `production` jobs that read the
same name only as `[low 0.55]`, as a workflow does not show which of them share a
value. For the same reason, a job that uses its environment only for approvals
and really reads the repository-wide secret is `[low 0.55]` too: before you
rotate a repository-wide secret, check the low matches, and do not hide them with
`--min-confidence`.

When a name is used in several places, `blast-radius DB_PASSWORD` exits
with code 2 and lists them; pick one with its `id:`. (A name written in exactly
that case wins over other spellings.) An environment set by an expression is
shown as `${{ inputs.env }} in deploy.yml`.

`owners:` lists the teams, users or e-mails that the scanned repository's
CODEOWNERS gives the consumer's file, and the consumer's Kubernetes namespace.
As on GitHub, the last matching rule wins and a rule without owners means no
owner. CODEOWNERS is looked for in the scanned folder only, so scan the root of
a repository. Findings from a report have no owners.

In Terraform, keyspan finds AWS Secrets Manager secrets, the IAM roles, users and
groups whose policies may read them, and the ECS containers that get them. The
password that RDS keeps for a database (`manage_master_user_password`) is a secret
too, listed as `aws_db_instance.main.master_user_secret`. One that is read through a
data source is listed apart, as `data.aws_db_instance.main.master_user_secret`. keyspan
follows the references between the files of a folder, and through the calls of modules
in the scanned folder (`source = "./..."` or `"../..."`). It needs no AWS access. A
secret is linked by name to the ExternalSecret key or workflow secret of the same
name when its `name` is written out, or built from locals and variables with
defaults; otherwise it is listed by its address, such as
`aws_secretsmanager_secret.db`. A default counts even when a `.tfvars` file, an
override file or the caller of a module can set another value, so check such a name.

A role that may read every secret (`Resource: "*"`) is listed for every Terraform
secret in the same scanned folder, subfolders included, as `[low 0.55]`, as the files
do not show whether it is in the same AWS account. `--min-confidence 0.6` hides these, and links by name with them. An
administrator, whose policy allows every action on everything, is not listed.

No reader in the list does not mean that nothing reads the secret. keyspan does not
see:

- administrators, AWS managed policies such as `SecretsManagerReadWrite`, and grants
  through an ARN with a pattern in the name, such as `app/*`;
- a role that may read every secret, for the secrets of another scanned folder, also in
  one command (`scan infra apps`): scan the folder above both instead;
- a `*` that the caller of a module hands to it as the resource;
- what a module from a registry or another repository does with a secret, or a local
  one that gets a whole other module (`s = module.s`);
- a `data` source whose name comes from the caller of the module, or is not known;
- in the secret's own policy, a role that is named by its ARN as text or comes from
  another module, an account or `*`;
- the passwords that Redshift and DocumentDB keep in Secrets Manager, or a database
  that a module from a registry makes or that is handed on whole (`db = aws_db_instance.main`);
- IAM Identity Center permission sets, and the log options of an ECS container;
- a policy or task made by `templatefile`, `file` or a function other than
  `jsonencode`, `concat`, `flatten`, `sensitive` and `nonsensitive`, or by a template with `%{ if }`.

A secret that is named in an ARN or a `data` source is listed by that name, and linked
to equal names like the others. An ARN that ends in `-*` counts as the name before
it: `secret:app-*` is listed as `app`, even if it is meant for `app-one` and `app-two`.

A policy that is only a permissions boundary is not listed, as it grants nothing. It is
listed when anything else in the scanned folder refers to it, when it is an output of a
module that nothing there calls, or when a file or folder was skipped with a warning, as
it may be attached there. An attachment that keyspan cannot see does not count: one in a
file or folder that it never reads (see below), or in other code that has the ARN or the
name of the policy as text. An output of the scanned root, or an argument of a module
from elsewhere, counts as a boundary when its name says so.

A role can also be listed for a secret it cannot read. A module that is called from
several places is listed once, for the secrets of all of them. A `Deny` and the
conditions of a policy are not weighed, both values of `a ? b : c` count, the
instances of a `count` or `for_each` block count as one, the `if` of a `for` is
ignored, and an entry of a value that is not written out in the same folder, such as
one of `merge` or in a loop over a variable, counts as all of its entries.

A file over 64 KB and what a folder has over 1 MB are skipped with a warning.
Terraform written as JSON (`.tf.json`), `.tofu` files, and the folders `.terraform`,
`.git` and `node_modules` are not read.

A symbolic link to Terraform or to Kubernetes manifests is not followed, unless it is
the path you give to `scan`. It gives a warning when it has the name of a file that
would be read, or may lead to a folder. Of over 5,000 links the rest are ignored, with a
warning. A link that spells a folder in another case, which works on macOS, gives none.

To see every secret and pick one exactly, use `list`; its `id:` refs work
anywhere a ref does:

```bash
./keyspan list
./keyspan blast-radius id:<id from list>
```

Each scanned folder is stored under its base name (`repo` above); scanning it
again replaces what it contributed, so deleted files drop out. Give two folders
with the same base name their own names with `scan --name`. When a folder moves
(a fresh clone in a new temporary directory, a renamed folder), `scan --name
<name> <new path>` moves the name to the new path and deletes what the old path
stored; without `--name`, a name another path holds is refused.

A report ingested from a new path each time is a new source, so the findings of
older reports stay, fixed ones included. Give it a name, and each report replaces
the last one with that tool and name, whatever its path. Remove what is no longer
needed with `forget`, such as reports ingested before without a name:

```bash
./keyspan ingest gitleaks --name ci /tmp/build-42/report.json
./keyspan forget ingest:gitleaks:/tmp/build-41/report.json   # an unknown label lists the known ones
```

Committed samples for all formats live in
[examples/outputs/](examples/outputs/) (`blast-radius.txt`, `.json`, `.html`).

## Install

### Homebrew

```bash
brew install alexremn/tap/keyspan
```

### go install

```bash
go install github.com/alexremn/keyspan/cmd/keyspan@latest
```

### Released binaries

Download the archive for your platform from the
[Releases](https://github.com/alexremn/keyspan/releases) page, then verify it
(below) before use.

## Verify a release (cosign + SLSA provenance)

Releases ship a `checksums.txt`, a cosign **keyless** bundle
`checksums.txt.sigstore.json`, and a syft SBOM per archive. Each archive also
carries **SLSA build provenance** attested via GitHub
([`actions/attest-build-provenance`](https://github.com/actions/attest-build-provenance)).

```bash
# 1. Verify the cosign signature on the checksum file (keyless / Sigstore).
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/alexremn/keyspan/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# 2. Verify your downloaded archive's checksum is listed.
sha256sum --check --ignore-missing checksums.txt

# 3. Verify SLSA build provenance for the archive (needs the gh CLI).
gh attestation verify keyspan_<version>_linux_amd64.tar.gz \
  --repo alexremn/keyspan
```

## CLI

```text
keyspan scan [--name NAME] <path...>   populate the graph from GHA, k8s and Terraform; a rescan replaces the path's rows
keyspan ingest [--name NAME] gitleaks <report.json>
keyspan ingest [--name NAME] trufflehog <report.json>
keyspan forget <label...>              remove scanned folders or ingested reports, all or none
keyspan recorrelate                    recompute correlation over the current graph
keyspan list [--format human|json]     list every secret with its id and consumer count
keyspan blast-radius <ref>             the headline query (name:<n> | fp:<h> | finding:<id> | id:<id>; name: and bare refs ignore case unless an exact match exists)
keyspan export --format dot|html|json [--out FILE]
keyspan version
```

Global flags: `--db PATH` (default `./keyspan.db`, mode `0600`),
`--min-confidence FLOAT` (default `0.50`), `--format human|json|dot|html`,
`--out FILE`, `--include-locations`, `--aggressive-names`,
`--fingerprint-inline` (compare a Kubernetes Secret's `password`, `token` or
other credential key, so two manifests holding the same value are linked; never
a username, host or placeholder such as `CHANGEME`).

`scan` and `ingest` create the database; the commands that read or change it need
an existing one.

Exit codes: `0` ok · `1` runtime error · `2` usage / multi-match · `3` no-match.

## GitHub Action

`alexremn/keyspan/action` comments a blast-radius report on a pull request for
the secrets used by the YAML files it changes. It builds keyspan from the action's
own source, scans your checkout, and queries every changed secret against the
whole graph. The supported trigger is `pull_request`. Use it on Linux runners with
Go installed: GitHub-hosted Ubuntu runners include it; elsewhere add
`actions/setup-go` before it. Copy
[`examples/keyspan-action.yml`](examples/keyspan-action.yml) into
`.github/workflows/`; it checks out with `fetch-depth: 0` so the diff can be
computed.

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Directory to scan. Changed files outside it are ignored. A path in the workspace is refused if a symbolic link leads out of the workspace. |
| `db` | `${{ runner.temp }}/keyspan.db` | Graph DB path. |
| `min-confidence` | `0.50` | Lowest correlation confidence to report. |
| `report` | | A gitleaks JSON report to ingest first. |
| `reveal-names` | `false` | Show secret, environment, consumer and owner names. |
| `include-locations` | `false` | Show the file (and line) of each reference. |

The action scans your checkout under the repository's name
(`github.repository`), then scans only the YAML files the pull request adds or
changes to learn which secrets they use, and queries each by `id:` against the
full graph, so links to files the pull request did not touch still count. Changed
Terraform files are part of the full scan only, and the report says so.

The job needs `contents: read` and `pull-requests: write`. The action updates its
own earlier comment and posts a new one only when the PR touches a secret. On a
public repository names and locations stay hidden whatever the inputs say. Pull
requests from forks get a read-only token, so the comment cannot be posted: the
step logs a warning and the report is still in the job summary.

GitHub's runner takes `##[command]` as a command anywhere in the log, also in a file or
secret name. `keyspan` breaks up such names in its reports, warnings and errors:
`##[error]x` becomes `#\x23[error]x`, in JSON `#\u0023[error]x` and in DOT
`#&#35;[error]x`, which both stand for the same name. At the start of a line
`::error::x` becomes `\x3a:error::x`. A tool that decodes the JSON, such as `jq -r`,
prints the name as it was. The action turns commands off while it prints names. In a
workflow that prints decoded names itself, do the same:

```bash
exec 2>&1 # the runner reads stderr on its own, so a warning could miss the token
token="$(openssl rand -hex 16)"
echo "::stop-commands::$token"
keyspan list --format json | jq -r '.[].name'
echo "::$token::"
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — pipeline, domain model, storage.
- [docs/ROADMAP.md](docs/ROADMAP.md) — what's next (AWS, GitLab, open-core).
- [SECURITY.md](SECURITY.md) — disclosure, sensitive artifacts, persistence honesty.

## License

[Apache-2.0](LICENSE).
