# keyspan roadmap

v1.0 is 100% static file analysis (no live cloud calls): gitleaks/trufflehog
ingest, GitHub Actions + Kubernetes/ESO surfaces, correlation, four renderers, a
GitHub Action. v1.1 made its answers complete and trustworthy on real
repositories.

## v1.1 — correctness (shipped)

- Scans no longer abort on a file they cannot parse, and find GitHub secrets in
  `env`, reusable-workflow `secrets:` and compound expressions.
- Secrets are scoped by repository, namespace and secret store; equal names in
  different places are linked at 0.55 instead of merged.
- A rescan replaces what a folder or report contributed, so deleted files drop
  out.
- Findings are named after the identifier their value is assigned to, so they
  reach the workflows and manifests that use that name.
- `blast-radius` shows the links behind each consumer; `list` and `id:` refs.
- The GitHub Action works in other repositories and keeps one comment per PR.

## v1.2 — owners (shipped)

- `blast-radius` shows the CODEOWNERS owners of every workflow and manifest that
  uses a secret.

## v1.3 — GitHub environments (shipped)

- Secrets read in different GitHub environments are told apart from each other
  and from a repository secret of the same name.

## v1.4 — old reports (shipped)

- `ingest --name` gives a report a name that outlives its path, and `forget`
  removes a source, so the findings of old reports stop adding up.

## v1.5 — Terraform (shipped)

- `scan` reads AWS Secrets Manager secrets from Terraform, and shows the IAM
  roles, users and groups that may read them and the ECS containers that get
  them, linked by name to ExternalSecret keys. No AWS access is needed.

## v1.6 — Terraform across modules (shipped)

- Secrets are followed through the calls and outputs of local modules, and through
  ARNs and `data` sources by name.

## v1.7 — more Terraform readers (shipped)

- The passwords that RDS keeps in Secrets Manager, the roles that may read every
  secret (`*`), and those that a secret's own policy names.

## Next — close the cloud gap

- **Name patterns** in Terraform grants, such as `app/*`.
- **AWS IAM + Secrets Manager scanner** (the long pole): read the live account;
  **AKIA** access-key-ID and ARN identity joins.
- **GitLab CI** scanner (`.gitlab-ci.yml` variables/`secrets:`).
- **SealedSecret**: a presence node only — keyspan can't decrypt it, so it adds
  no value edges, but it stops being invisible.

## Later

- Vault / OpenBao (static config reads first).
- GCP Secret Manager, Azure Key Vault.

## Open-core (hosted)

The OSS core stays Apache-2.0; the moat is the hosted product, not the license:

- **Continuous scanning** across many repos/clusters.
- **Scan-to-scan diff + alerting** — "a new consumer started using this secret",
  "this secret's blast radius grew." The `runs` table and stable node/edge ids
  are designed into v1.0 specifically to make snapshot history cheap to add.
- Managed multi-cloud connectors and a shared dashboard.
