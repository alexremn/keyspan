# Security Policy

## Supported Versions

Only the latest tagged release receives security fixes.

| Version | Supported |
|---------|-----------|
| latest release | yes |
| older tags | no |

## Reporting a Vulnerability

Please report security issues **privately** via GitHub Security Advisories
("Report a vulnerability" on the repository's Security tab), or by email to
`security@doneright.dev` if advisories are unavailable.

Do **not** open a public issue for a vulnerability.

**Response SLA:**

- An answer as early as possible, **within a week** at the latest.
- Coordinated disclosure once a fix is available; we credit reporters who want it.

## Sensitive Artifacts

keyspan is "read-only" with respect to your secrets and infrastructure, but the
artifacts it **writes** are sensitive and must be handled as confidential:

- **`keyspan.db`** enumerates secret names, consumers, file locations, and
  fingerprints. It is written `0600`. **Never commit it** — the default
  `.gitignore` excludes `*.db`.
- Names and locations that a rescan or a re-ingest removes are overwritten in
  `keyspan.db`. The source's own path and the removed IDs, which are hashes of
  guessable names, can stay in unused space until the next `forget`, which
  rewrites the file. So can everything that v1.3.0 and earlier removed.
- `forget` does not clear the `runs` table, which keeps the paths given to past
  commands. Only deleting the file does.
- While a command has the database open, `keyspan.db-wal` is as sensitive as the
  database, and removed data can stay in either until the last one closes it.
- **Report files** (`--out`, exported HTML/JSON/DOT) can enumerate the same
  topology. Treat them as you would an inventory of your secrets.
- Locations (`File:Line`) are **omitted by default** in JSON/DOT/HTML output,
  and a finding's file and line in every format, human included; enabling
  `--include-locations` makes reports more sensitive. Workflow paths stay in
  consumer names, since they identify the consumer.
- A finding's ID, and the ID of a redacted finding's secret, is keyed by its
  location through the per-database salt (`HMAC-SHA-256(db_salt, location)`),
  so an ID printed without `--include-locations` cannot be hashed back to the
  file and line it hides. These IDs therefore differ from one database to the
  next.
- On public repositories, the GitHub Action always hides secret names and
  locations, whatever its inputs say, because a blast-radius comment can leak
  infra topology.

## Honest Persistence Statement

keyspan stores **fingerprints, not raw values**. A value-fingerprint is
`HMAC-SHA-256(db_salt, value)`, truncated to 128 bits; `db_salt` is a 256-bit
random value generated per database. The raw literal is discarded immediately
after the fingerprint is computed — it is never written to any table,
provenance field, or log. An automated invariant test
(`internal/security/invariant_test.go`) asserts that known secret values appear
in no DB byte, renderer output, or log line.

**Residual risk (stated, not hidden):** an attacker who obtains a specific
`keyspan.db` also obtains its salt, and can therefore brute-force the
fingerprint of a **low-entropy** secret. Mitigations: keyspan only fingerprints
values a detector already flagged as a secret (generally high-entropy), the DB
is `0600` and gitignore-guided, and inline manifest values are not fingerprinted
unless you pass `--fingerprint-inline`. Fingerprints exist to **correlate**, not
to be a vault. Treat `keyspan.db` as confidential.

## Names Taken from Finding Reports

A gitleaks finding's secret is named after the identifier its value is assigned
to in the finding's `Match` (`DATABASE_PASSWORD=...`), so the finding can link to
the workflows and manifests that use that name. That name is stored and shown,
so keyspan accepts it only when it is shaped like a name: 2 to 6 short words,
few digits, ending in a credential word (`password`, `token`, `key`, …), and
more than the kind of credential (`api_key` and `password` are rejected). Text that could itself be a credential
(an access key ID, a token, a URL with a password) is rejected, and trufflehog
findings are never named, because their reports carry no text around the value.

Known limits: a passphrase that looks like such a name and ends in a credential
word (`correct-horse-battery-pass`) is stored as a name if it sits directly
before another detected secret, as in `<passphrase>: <secret>`. And keyspan
treats the start of `Match` as a boundary, so if gitleaks cut a credential at
`+`, `/`, `!` or a non-ASCII character and the rest has no digit, that rest can
be stored as a name. Both need a credential right before another detected
secret in one `Match`.

## Names Taken from Workflows

keyspan stores and shows workflow files' own names as written: secrets, jobs,
steps and environments, including the text of an expression that sets an
environment. A credential written there as plain text is stored too, for example
in `environment: ${{ inputs.env || '<credential>' }}`. An environment's `url` is
never stored.

## Names Taken from Terraform

keyspan stores the `name` of an `aws_secretsmanager_secret` and of an ECS
container, the name of a secret in an ARN or a `data` source, and the names of
blocks and folders. All but the last can be built from locals and variable
defaults, which are then stored as part of the name, so do not build a name from a
variable whose default is a secret. A container name written as `sensitive(...)` is
not stored; one inside a list that is `sensitive(...)` as a whole is. Nothing else is stored: not
`secret_string`, a container's `environment`, a description or a policy's text.

## Names Taken from CODEOWNERS

An owner in CODEOWNERS is stored and shown as written when it has the form of a
GitHub user, team or e-mail address; patterns and comments are never stored. A
user name longer than GitHub's 39 characters, which most tokens are, makes
keyspan skip the rule. Known limit: a shorter credential written exactly as
`@name`, or one that is part of a team name or an e-mail address, cannot be told
from an owner and is stored.
