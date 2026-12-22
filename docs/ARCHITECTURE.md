# keyspan architecture

Distilled from the design spec. keyspan answers one question: *"if I rotate this
credential, what breaks — and who owns it?"* The conceptual node is the
secret/identity; edges connect the same credential across surfaces, each carrying
a confidence score and structured provenance.

## Pipeline

```
Scan/Ingest  →  Normalize  →  Correlate  →  Store(SQLite)  →  Query  →  Render
```

Each stage is a package with one responsibility and a typed boundary:

- **Scanners / Ingesters** (`internal/scan`) emit normalized `Node`/`Edge`
  records — decoupled from storage. New surface = one new scanner, zero core
  changes. Ingesters turn gitleaks/trufflehog findings into graph entry points
  (the wedge).
- **The Terraform scanner** (`internal/scan/terraform*.go`) parses `*.tf` with
  `hashicorp/hcl` and evaluates nothing: a folder is a module, and a policy or a
  task is linked to the secret its expression refers to in that folder, also
  through locals; `for`, `for_each` and `dynamic` are read once for each value
  that is written out. It reads the folders twice, as they do not fit in memory
  together: first it notes which secrets each call of a scanned folder hands to
  which variable, and which each output returns, by entry where an object is
  written out; then it links the readers, with a variable or an output standing
  for the secrets of all its callers. A secret known only by its name, from an
  ARN or a `data` source, is a node of its own, which `name-match` links. A
  policy counts when an `Allow` statement covers
  `secretsmanager:GetSecretValue`; it is read from an `aws_iam_policy_document`,
  `jsonencode` or JSON in a heredoc. The consumer is the role, user or group it
  is attached to, else the policy itself, or the document when it is handed to a
  module or an output. A permissions boundary grants nothing: a policy that is
  one in any module is left out, unless something else refers to it, such as an
  attachment, another resource or an output of a folder that no module outside it
  calls. It is listed when that is not known, as after a file or folder that was skipped, or
  when a boundary can be one of several policies. A statement with
  principals counts only in the policy of a secret, where the consumers are the
  roles and users of the folder that it names. A policy that allows an action of
  Secrets Manager on every secret (`*`) is linked to all Terraform secrets under
  the same scan root at 0.55, as neither account nor region is known;
  a link that is known from an exact grant stays as it is. The password that RDS
  manages for an `aws_db_instance` or `aws_rds_cluster` is a secret without a
  known name, which only `master_user_secret` refers to; that of a data source is a
  secret of its own once something reads it. Both
  values of a condition do. IAM conditions and `Deny` are not weighed against an
  `Allow`. The parser recurses, and a stack overflow would end the process, so a
  file nested over 200 levels, with over 2,000 operators or with brackets that
  do not match is skipped before it is parsed. So is a file over 64 KB, and what
  a folder has over 1 MB: a folder's files are in memory together, one folder at
  a time. A scan stops at 50,000 readers. Following references has a budget, as
  locals can name each other many times over: one for the scan, and one for each
  folder that grows with its size. When both are used up, the folder's other
  readers are ignored, and only names that are written out are known. A scan
  also stops at 50,000 secrets handed between modules. Each of these limits
  gives a warning. The search for boundaries has limits of its own, which give
  none: past them, boundaries are listed.
- **Code owners** (`scan.CodeOwners`) runs once per scanned root, after its
  scanners. It takes each consumer's files from the locations of its structural
  edges and adds an `owned_by` edge to every owner that the last matching
  CODEOWNERS rule names, so a new scanner gets owners without knowing about
  them. A consumer found in two files has the owners of both. Rules are parsed
  one line at a time with `github.com/hmarr/codeowners`; a line it cannot parse
  (such as a pattern with `[`, `:` or `$`), a rule for `/`, `**/` or a pattern
  that starts with two `**` segments, one with over 100 owners and one with a
  user name over 39 characters are skipped with a warning. A file over 3 MB or
  20,000 rules is ignored with a warning. CODEOWNERS is looked for in the
  scanned root only.
- **Normalizer** (`internal/normalize`) canonicalizes names (identity-grade) and
  computes salted fingerprints.
- **Correlator** (`internal/correlate`) runs independent rules, emitting
  confidence-scored `correlates` edges. Trust-critical and isolated.
- **Store** (`internal/store`) persists to SQLite — one current graph.
- **Query** (`internal/graph`) builds the identity cluster and traverses for
  blast-radius.
- **Renderers** (`internal/render`) consume a `QueryResult` — one interface,
  four formats (human/json/dot/html).

**Correlation timing:** scanners/ingesters write raw nodes + structural edges;
`correlates` edges are computed and persisted after each `scan`/`ingest`, so
`blast-radius` reads the stored graph without re-correlating. `recorrelate`
recomputes correlation over the current graph.

## Domain model

- **Node types:** `Secret`, `Consumer`, `Owner`, `Finding`. A node's id is
  `hex(SHA-256(type ∥ 0x00 ∥ canonicalKey))[:32]` — deterministic, so a rescan
  gives the same ids (finding ids per database, below). The canonical keys are scoped by where the node lives
  (`<repo>` is the scanned folder's label, below; `<name>` is the
  identity-grade name, lowercased and trimmed):

  | Node | Canonical key |
  |------|---------------|
  | GitHub secret | `gha:<repo>/<name>` |
  | GitHub secret read in an environment | `gha:<repo>/<environment>/<name>` |
  | GitHub consumer | `gha:<repo>/<path>[#<job>[.<step>]]` |
  | Kubernetes Secret | `k8s:<repo>/<namespace>/<name>` |
  | Kubernetes workload | `k8s:<repo>/<namespace>/<kind>/<name>#<container>` |
  | ExternalSecret | `k8s:<repo>/<namespace>/ExternalSecret/<name>` |
  | Terraform secret, IAM reader or ECS container | `tf:<repo>/<folder>/<address>` |
  | Password that RDS manages | `tf:<repo>/<folder>/<address>.master_user_secret` |
  | Terraform secret known by its name | `tf:<repo>/<folder>/name/<name>` |
  | Backend key | `store:<repo>/SecretStore/<namespace>/<store>/<key>` or `store:<repo>/<store kind>/<store>/<key>` |
  | Namespace owner | `ns:<namespace>` |
  | CODEOWNERS owner | `team:<owner>`, `user:<owner>` or `email:<owner>` |
  | Finding | `<tool>:<location key>` |
  | Finding's secret | `fp:<fingerprint>[#<name>]`; a redacted value `finding:<tool>:<location key>` |

  A finding's location key is `HMAC-SHA-256(db_salt, location)` (hex, 128-bit)
  over gitleaks `<gitleaks fingerprint>:<column>` or trufflehog
  `<file>:<line>:<detector>:<report line>` (the kind of source, such as `Slack`,
  for one without files), so its ID does not reveal the
  hidden file and line. Finding IDs, like fingerprints, differ per database;
  rescans of one database give the same ids.

  In `<repo>`, `<folder>`, `<environment>`, `<namespace>`, `<kind>`, `<name>`, `<container>`, `<store>` and
  `<store kind>`, `%`, `/` and `#` are written `%25`, `%2F` and `%23`, so a
  label such as `owner/repo` or an odd name in a manifest cannot make two keys
  equal; plain names are written as they are. A path that ends a key (`<path>`,
  `<key>`) is kept as written.

  A manifest without `metadata.namespace` keeps an empty namespace: the real
  one is decided at apply time, so none is assumed. Equal names in different
  scopes are different nodes, linked by `name-match` at 0.55.
- **Identity:** keyspan **does not physically merge** Secret nodes. The logical
  identity is the connected component of Secret nodes joined by `correlates`
  edges at/above the active confidence threshold. Merging would destroy the
  uncertainty of a confidence-scored guess and can't be undone.
- **GitHub environments:** a secret read by a job with an `environment` is a node
  of its own, with the environment in its `environment` attribute. `<environment>`
  is the name, lowercased and trimmed, as GitHub ignores its case. For a name set
  by an expression it is `<path>#<expression>`, plus `#<job>` when the expression
  reads `matrix`, `strategy` or `github.job` (or `github` other than as
  `github.<name>`): elsewhere an expression has one value per run in one file, and
  two files are never assumed to agree. The parts are escaped before they are
  joined, and the attribute then reads `<expression> in <file>[#<job>]`.
  `GITHUB_*` names never get an environment, as GitHub reserves them. A secret
  in a workflow-level `env` is read once in each environment of the workflow's
  jobs, as the runner evaluates it in every job; jobs that call a reusable
  workflow have no `env` and do not count. An environment
  text over about 500 characters is shortened and kept apart per job. A
  scan stops at 50,000 references to GitHub secrets or 200,000 uses of Kubernetes
  Secrets with a warning, and the Action's comment then says that it is
  incomplete.
- **Known limit:** a workflow does not show whether an environment defines a
  secret, so keyspan does not say which value a job gets: equal names in the
  environments and in the repository are linked by `name-match` at 0.55.
- **Fingerprints:** `HMAC-SHA-256(db_salt, value)`, hex, 128-bit. The raw value
  is discarded immediately. Never persisted, never logged. (See SECURITY.md for
  the honest residual-risk statement.)
- **Edges:** `detected_as`, `references`, `injects`, `mounts`, `pulls`, `syncs`,
  `owned_by` are structural (directed; conf 1.0, or 0.55 for a Terraform reader of
  every secret). `correlates` is heuristic
  (0.55–0.95, undirected). Each carries structured provenance.

## Correlation rules

| Rule | Joins on | Conf | Band |
|------|----------|------|------|
| `fingerprint-match` | shared value-fingerprint | 0.95 | High |
| `reference-chain` | ExternalSecret `syncs` → Secret ← workload `injects`/`mounts` | 0.90 | High |
| `name-match` | names match under name-grade normalization | 0.55 | Low |

`name-match` skips a finding named after its rule and a Terraform secret whose
name is not known offline, which is called by its address: every module can have an
`aws_secretsmanager_secret.this`.

A value gets no fingerprint when it is a placeholder: empty, cut short (`...`),
masked (`***`, `XXXX`), a template (`<password>`, `${VAR}`, `{{ ... }}`) or a
word such as `REDACTED` or `CHANGEME`. With `--fingerprint-inline`, a Kubernetes
Secret is fingerprinted by the value of its first key, by name, that ends in a
word for a secret (`password`, `PGPASSWORD`, `api-token`, `ssh-privatekey`), else
in `key` or `auth` unless it is a public, site or KMS key (`tls.key`, `APIKey`);
else by its only value, if it has one key that names no user or place (`host`,
`username`, `database-url`), public key or certificate (`ca.crt`,
`known_hosts`); else not at all. Known limit: a Secret has one
fingerprint, so only that value is compared, and adding a key that ranks first
changes which one.

`fingerprint-match` and `name-match` link a group as a star: each member to
the member that ranks first (the hub): a scanned secret (a backend key last, so that its
name link never has the id of its `reference-chain` edge) before a finding's,
whose id is salted per database, then the lowest id, so the widest-path search joins every
pair at the rule's confidence with n-1 edges instead of n(n-1)/2. A path between
two members that are not the hub passes through it, so a consumer can show two
hops of one rule (`A ~ hub`, `hub ~ B`). The rules run from the highest
confidence to the lowest and the first to emit an edge id keeps it.

`name-match` skips secrets that a finding named after its rule
(`name_source=rule`, and every trufflehog finding); a gitleaks finding whose
match assigns the value to a name (`DATABASE_PASSWORD=...`) is named after it
(`name_source=match`). The name must be 2-6 words ending in a credential word
(`password`, `token`, `key`, …) and must not be a generic one (`api_key`).
**Known limits:** a passphrase that looks like such a name, sitting directly
before another detected secret, would be stored as a name; and since the start
of gitleaks' `Match` is taken as a boundary, a digit-free credential tail that
gitleaks cut at `+`, `/`, `!` or a non-ASCII character could be too.

**Confidence bands (half-open):** High ≥ 0.85 · Medium [0.60, 0.85) · Low < 0.60.
`--min-confidence` is an inclusive display gate (default 0.50).

## Query — blast-radius

Given a starting Secret (resolved from a `name:`/`fp:`/`finding:`/`id:` ref; `id:<id>` is a secret node ID as printed by
`list`. `name:` and bare refs match exactly first, and fall back to a
case-insensitive match when there is no exact one; among the matches, a scanned
secret wins over a finding's. `finding:<id>` starts from the secret the finding
was detected as):

1. Build the identity cluster via **widest-path (maximin)** search over
   `correlates` edges — a max-heap on the bottleneck confidence of the best path;
   keep nodes whose path bottleneck ≥ `--min-confidence`. A Kubernetes Secret can
   be built from several backend keys, and rotating one says nothing about the
   others. A backend key is one that an ExternalSecret names or a Terraform
   secret (`graph.IsBackendKey`). So a path goes from a key to each Secret built from it, and then
   enters no backend key again. It goes from a Secret to its keys only while it
   still means that Secret: it has taken no
   `reference-chain` edge, and no key of the Secret is the start, or linked to the
   start by name or value, at least as strongly as the Secret is. Wherever a tie falls
   to the node id, a scanned secret ranks before a finding's, then the lower id
   wins: the heap expands equal bottlenecks in that order, a node keeps, among
   the equal ways to reach it seen before it is finalized, the one from the
   predecessor that ranks first, then the lowest edge id, and the cluster is
   listed in that order. The result never depends on load order, and a
   finding's per-database id never decides between scanned secrets.
2. Collect consumers by following incoming structural edges. A consumer's
   confidence is the lowest of the `correlates` hops and that edge; under
   `--min-confidence` it is left out. Of equally sure ways to a consumer, one that
   ends in a surer edge is shown, then the shortest, then the lowest ids.
3. Collect owners via outgoing `owned_by` edges: CODEOWNERS owners and the
   Kubernetes namespace. DOT and HTML draw them as dotted lines.
4. Attach provenance: a consumer's chain is the `correlates` edges from the
   start secret in path order, then the structural edge. In JSON (and the HTML
   payload) this is `chain`; the structural edge, with the consumer's file
   locations, is `chain[-1]`, and a direct consumer's chain has only it. The
   human output prints a `linked by <rule> (<confidence>): <a> (<scope>) ~ <b>
   (<scope>)` line per hop, the scope being the secret's surface (a finding's
   tool), repository and namespace; DOT and HTML draw the hops as dashed lines
   without arrows. A `fingerprint-match` edge's matched tokens are
   fingerprints, so no format renders them.
   Sort by path confidence, then name, then node ID.

## Storage

SQLite via `modernc.org/sqlite` (pure Go, static binary). One current graph.
Every node and edge belongs to a source:

| Source key | Label | Written by |
|------------|-------|------------|
| `scan:<absolute path>` | the folder's base name, or `--name` | `scan` |
| `ingest:<tool>:<absolute report path>` | the source key | `ingest` |
| `ingest:<tool>:name:<name>` | `<name>` | `ingest --name` |

Labels are unique: a second folder with a label already taken is refused
(exit 2) and nothing is written, unless `--name` gives that label, which deletes
the folder source that held it and its rows in the same transaction. A label an
`ingest:` source holds is never taken over, and `ingest --name` refuses (exit 2)
a label that a folder or another tool's report holds.
Without `--name`, a report written to a new path each time adds its findings to
those of the older ones. `forget <label...>` deletes sources and their rows, all
or none, recomputes the `correlates` edges and runs `VACUUM`, as `secure_delete`
leaves copies of source keys and IDs in index pages; an unknown label exits 3. The
`runs` table keeps the paths given to past commands, also after a `forget`. A `scan` or `ingest` replaces all of its
sources' rows and recomputes the `correlates` edges, which live in their own
table, in one transaction, so the nodes of a deleted file go away on the next
scan of its folder and a failed command leaves the DB as it was. `recorrelate`
only recomputes the `correlates` edges. When two sources hold the same id, the source whose
key sorts first wins on load, but a node without a fingerprint takes one from a
later source. Pragmas: WAL, `busy_timeout(5000)`, `foreign_keys(on)`,
`secure_delete(on)` (deleted rows are overwritten in the file),
`SetMaxOpenConns(1)`. File mode `0600`. `db_salt` (256-bit) lives in `meta`.
`PRAGMA user_version` is checked at open; mismatch refuses with a
hint to delete the DB file (no silent migration).

## Layout

```
cmd/keyspan/              main + cobra wiring
internal/scan/            scanners: findings, gha, k8s, terraform
internal/scan/testdata/   fixtures for scan tests (gha/, gitleaks/, trufflehog/)
internal/normalize/       identity + name-grade canonicalization, fingerprints
internal/correlate/       rules + engine
internal/graph/           node/edge model, widest-path traversal
internal/store/           SQLite schema, pragmas, read/write, versioning
internal/render/          human / json / dot / html (+ embedded cytoscape)
internal/security/        invariant tests
action/                   GitHub Action
action/testdata/          fixtures for action tests
examples/                 committed demo repo + reports + sample outputs
docs/                     this file + ROADMAP.md
```
