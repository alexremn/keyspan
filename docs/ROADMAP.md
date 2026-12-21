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

## Next — close the cloud gap

- **CODEOWNERS ownership**: link CODEOWNERS team and path owners to the
  consumers they own and show them in blast-radius. The owners are parsed and
  stored, but only Kubernetes namespace owners are shown today.
- **GitHub environment secrets**: tell environment secrets apart from each other
  and from a repository secret of the same name.
- **`forget <label>`**: remove one source and its rows, so the findings of
  reports ingested from a new path each time stop adding up.
- **Other redaction placeholders**: treat placeholders other than `REDACTED`
  (such as `***`) as redacted, so such findings stop linking to each other by
  value.
- **AWS IAM + Secrets Manager scanner** (the long pole): join an ESO
  `remoteRef` backend key to the real AWS secret; **AKIA** access-key-ID and ARN
  identity joins.
- **GitLab CI** scanner (`.gitlab-ci.yml` variables/`secrets:`).
- **SealedSecret**: a presence node only — keyspan can't decrypt it, so it adds
  no value edges, but it stops being invisible.

## v1.2+

- Vault / OpenBao (static config reads first).
- GCP Secret Manager, Azure Key Vault.

## Open-core (hosted)

The OSS core stays Apache-2.0; the moat is the hosted product, not the license:

- **Continuous scanning** across many repos/clusters.
- **Scan-to-scan diff + alerting** — "a new consumer started using this secret",
  "this secret's blast radius grew." The `runs` table and stable node/edge ids
  are designed into v1.0 specifically to make snapshot history cheap to add.
- Managed multi-cloud connectors and a shared dashboard.
