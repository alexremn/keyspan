// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// scopeItem is one secret in `list --format json`.
type scopeItem struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Surface     string `json:"surface"`
	Repo        string `json:"repo"`
	Namespace   string `json:"namespace"`
	Environment string `json:"environment"`
}

// scopeConsumer is one consumer in `blast-radius --format json`.
type scopeConsumer struct {
	Node struct {
		Name  string            `json:"name"`
		Attrs map[string]string `json:"attrs"`
	} `json:"node"`
	Confidence float64 `json:"confidence"`
	Owners     []struct {
		Name string `json:"name"`
	} `json:"owners"`
}

// scopeRepo writes files (path relative to the repo -> content) into a new
// folder called name and returns its path.
func scopeRepo(t *testing.T, name string, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	for rel, content := range files {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	return dir
}

// scopeDB scans the given folders into a new DB and returns its path.
func scopeDB(t *testing.T, roots ...string) string {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "keyspan.db")
	if err := scanInto(t, dbPath, append([]string{"scan"}, roots...)...); err != nil {
		t.Fatalf("scan: %v", err)
	}
	return dbPath
}

// scopeJSON runs keyspan with --format json and decodes its output into v.
func scopeJSON(t *testing.T, dbPath string, v any, args ...string) {
	t.Helper()
	t.Cleanup(func() { flagDB, flagFormat, flagMinConfidence = "./keyspan.db", "human", 0.50 })
	root := newRootCmd()
	out := &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs(append([]string{"--db", dbPath, "--format", "json"}, args...))
	if err := executeRoot(root); err != nil {
		t.Fatalf("keyspan %v: %v", args, err)
	}
	if err := json.Unmarshal(out.Bytes(), v); err != nil {
		t.Fatalf("decode %v output: %v\n%s", args, err, out)
	}
}

// scopeSecrets lists the secrets called name.
func scopeSecrets(t *testing.T, dbPath, name string) []scopeItem {
	t.Helper()
	var all, out []scopeItem
	scopeJSON(t, dbPath, &all, "list")
	for _, it := range all {
		if it.Name == name {
			out = append(out, it)
		}
	}
	return out
}

// scopeSecretID returns the id of the one secret called name that match accepts.
func scopeSecretID(t *testing.T, dbPath, name string, match func(scopeItem) bool) string {
	t.Helper()
	var ids []string
	for _, it := range scopeSecrets(t, dbPath, name) {
		if match(it) {
			ids = append(ids, it.ID)
		}
	}
	if len(ids) != 1 {
		t.Fatalf("secrets called %q that match = %v, want one", name, ids)
	}
	return ids[0]
}

// scopeConsumers returns the consumers of a secret id at a min confidence.
func scopeConsumers(t *testing.T, dbPath, id, minConfidence string) []scopeConsumer {
	t.Helper()
	var res struct {
		Consumers []scopeConsumer `json:"consumers"`
	}
	scopeJSON(t, dbPath, &res, "--min-confidence", minConfidence, "blast-radius", "id:"+id)
	return res.Consumers
}

func deploymentIn(ns, secret string) string {
	return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: " + ns +
		"\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          env:\n" +
		"            - name: PW\n              valueFrom:\n                secretKeyRef:\n" +
		"                  name: " + secret + "\n                  key: pw\n"
}

func workflowUsing(secret string) string {
	return "on: push\njobs:\n  build:\n    runs-on: x\n    steps:\n      - name: deploy\n" +
		"        run: echo ${{ secrets." + secret + " }}\n"
}

func externalSecret(name, ns, storeKind, storeName string) string {
	return "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: " + name +
		"\n  namespace: " + ns + "\nspec:\n  secretStoreRef:\n    kind: " + storeKind + "\n    name: " + storeName +
		"\n  target:\n    name: db-password\n  data:\n    - secretKey: pw\n      remoteRef:\n        key: prod/db\n"
}

func TestSameSecretNameInTwoNamespacesIsNotMerged(t *testing.T) {
	// Arrange
	db := scopeDB(t, scopeRepo(t, "shop", map[string]string{
		"k8s/prod.yaml":    deploymentIn("prod", "db-password"),
		"k8s/staging.yaml": deploymentIn("staging", "db-password"),
	}))
	prod := scopeSecretID(t, db, "db-password", func(it scopeItem) bool { return it.Namespace == "prod" })

	// Act
	consumers := scopeConsumers(t, db, prod, "0.50")

	// Assert
	got := map[string]float64{}
	for _, c := range consumers {
		got[c.Node.Name] = c.Confidence
	}
	if len(consumers) != 2 || got["prod/Deployment/api [api]"] != 1.00 || got["staging/Deployment/api [api]"] != 0.55 {
		t.Errorf("consumers = %v, want prod 1.00 and staging 0.55", got)
	}
}

func TestSameWorkflowPathInTwoReposKeepsBothConsumers(t *testing.T) {
	// Arrange
	wf := map[string]string{".github/workflows/ci.yml": workflowUsing("TOKEN")}
	db := scopeDB(t, scopeRepo(t, "shop", wf), scopeRepo(t, "billing", wf))
	shop := scopeSecretID(t, db, "TOKEN", func(it scopeItem) bool { return it.Repo == "shop" })

	// Act
	consumers := scopeConsumers(t, db, shop, "0.50")

	// Assert
	got := map[string]float64{}
	for _, c := range consumers {
		got[c.Node.Attrs["repo"]] = c.Confidence
	}
	if len(consumers) != 2 || got["shop"] != 1.00 || got["billing"] != 0.55 {
		t.Errorf("consumers by repo = %v (%d consumers), want shop 1.00 and billing 0.55", got, len(consumers))
	}
}

func TestManifestWithoutNamespaceIsNotMergedAcrossRepos(t *testing.T) {
	// Arrange
	secret := map[string]string{"secret.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: creds\n"}

	// Act
	db := scopeDB(t, scopeRepo(t, "shop", secret), scopeRepo(t, "billing", secret))

	// Assert: one node per repo, each with an empty namespace.
	got := map[string]scopeItem{}
	for _, it := range scopeSecrets(t, db, "creds") {
		got[it.Repo] = it
	}
	for _, repo := range []string{"shop", "billing"} {
		if it, ok := got[repo]; !ok || it.Surface != "k8s" || it.Namespace != "" {
			t.Errorf("repo %s: secret = %+v, want a k8s secret with no namespace", repo, it)
		}
	}
	if len(got) != 2 {
		t.Errorf("secrets = %v, want two", got)
	}
}

func TestSameBackendKeyInTwoStoresIsNotMerged(t *testing.T) {
	tests := []struct {
		name      string
		manifests []string
		want      int
	}{
		{"two cluster stores", []string{
			externalSecret("a", "prod", "ClusterSecretStore", "aws"),
			externalSecret("b", "prod", "ClusterSecretStore", "vault"),
		}, 2},
		{"one store name in two namespaces", []string{
			externalSecret("a", "prod", "SecretStore", "aws"),
			externalSecret("b", "staging", "SecretStore", "aws"),
		}, 2},
		{"one cluster store from two namespaces", []string{
			externalSecret("a", "prod", "ClusterSecretStore", "aws"),
			externalSecret("b", "staging", "ClusterSecretStore", "aws"),
		}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			files := map[string]string{}
			for i, m := range tt.manifests {
				files[filepath.Join("k8s", string(rune('a'+i))+".yaml")] = m
			}

			// Act
			db := scopeDB(t, scopeRepo(t, "shop", files))

			// Assert
			if got := scopeSecrets(t, db, "prod/db"); len(got) != tt.want {
				t.Errorf("backend secrets = %+v, want %d", got, tt.want)
			}
		})
	}
}

func TestReferenceChainLinksBackendKeyToWorkload(t *testing.T) {
	// Arrange
	db := scopeDB(t, scopeRepo(t, "shop", map[string]string{
		"k8s/deploy.yaml": deploymentIn("prod", "db-password"),
		"k8s/es.yaml":     externalSecret("db", "prod", "ClusterSecretStore", "aws"),
	}))
	backend := scopeSecretID(t, db, "prod/db", func(scopeItem) bool { return true })

	// Act
	consumers := scopeConsumers(t, db, backend, "0.50")

	// Assert
	for _, c := range consumers {
		if c.Node.Name == "prod/Deployment/api [api]" {
			if c.Confidence != 0.90 {
				t.Errorf("workload confidence = %v, want 0.90", c.Confidence)
			}
			return
		}
	}
	t.Errorf("consumers = %+v, want the prod workload", consumers)
}

func TestGitHubAndKubernetesSecretsLinkOnlyByName(t *testing.T) {
	tests := []struct {
		name          string
		k8sSecret     string
		minConfidence string
		want          map[string]float64
	}{
		{"same name links at 0.55", "db_password", "0.50", map[string]float64{"gha": 1.00, "k8s": 0.55}},
		{"link dropped above 0.55", "db_password", "0.56", map[string]float64{"gha": 1.00}},
		{"different names do not link", "api-token", "0.50", map[string]float64{"gha": 1.00}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			db := scopeDB(t, scopeRepo(t, "shop", map[string]string{
				".github/workflows/ci.yml": workflowUsing("db_password"),
				"k8s/deploy.yaml":          deploymentIn("prod", tt.k8sSecret),
			}))
			gha := scopeSecretID(t, db, "db_password", func(it scopeItem) bool { return it.Surface == "gha" })

			// Act
			consumers := scopeConsumers(t, db, gha, tt.minConfidence)

			// Assert
			got := map[string]float64{}
			for _, c := range consumers {
				got[c.Node.Attrs["surface"]] = c.Confidence
			}
			if len(got) != len(tt.want) || len(consumers) != len(tt.want) {
				t.Fatalf("consumers by surface = %v, want %v", got, tt.want)
			}
			for surface, conf := range tt.want {
				if got[surface] != conf {
					t.Errorf("%s consumer confidence = %v, want %v", surface, got[surface], conf)
				}
			}
		})
	}
}

func TestBackendKeyDoesNotReachWorkloadInAnotherNamespaceByChain(t *testing.T) {
	// Arrange: the ExternalSecret materialises db-password in staging; the
	// workload reads the db-password of prod.
	db := scopeDB(t, scopeRepo(t, "shop", map[string]string{
		"k8s/deploy.yaml": deploymentIn("prod", "db-password"),
		"k8s/es.yaml":     externalSecret("db", "staging", "ClusterSecretStore", "aws"),
	}))
	backend := scopeSecretID(t, db, "prod/db", func(scopeItem) bool { return true })

	// Act
	consumers := scopeConsumers(t, db, backend, "0.50")

	// Assert: reached through name-match at most, never through the 0.90 chain.
	for _, c := range consumers {
		if c.Node.Name == "prod/Deployment/api [api]" && c.Confidence > 0.55 {
			t.Errorf("prod workload confidence = %v, want at most 0.55", c.Confidence)
		}
	}
}

func TestManifestWithoutNamespaceHasNoNamespaceOwner(t *testing.T) {
	// Arrange
	db := scopeDB(t, scopeRepo(t, "shop", map[string]string{"deploy.yaml": deploymentIn("", "creds")}))
	creds := scopeSecretID(t, db, "creds", func(scopeItem) bool { return true })

	// Act
	consumers := scopeConsumers(t, db, creds, "0.50")

	// Assert
	if len(consumers) != 1 || consumers[0].Node.Name != "Deployment/api [api]" || len(consumers[0].Owners) != 0 {
		t.Errorf("consumers = %+v, want Deployment/api [api] with no owner", consumers)
	}
}

func TestSecretsInTwoNamespacesPrintDistinctLines(t *testing.T) {
	// Arrange
	db := scopeDB(t, scopeRepo(t, "shop", map[string]string{
		"k8s/prod.yaml":    deploymentIn("prod", "db-password"),
		"k8s/staging.yaml": deploymentIn("staging", "db-password"),
	}))
	prod := scopeSecretID(t, db, "db-password", func(it scopeItem) bool { return it.Namespace == "prod" })
	staging := scopeSecretID(t, db, "db-password", func(it scopeItem) bool { return it.Namespace == "staging" })
	resetFlags(t)

	// Act
	refOut, refErr := runCLI("--db", db, "blast-radius", "name:db-password")
	listOut, listErr := runCLI("--db", db, "--format", "human", "list")

	// Assert
	if exitCodeFor(refErr) != exitUsage || listErr != nil {
		t.Fatalf("blast-radius err = %v (want exit 2), list err = %v", refErr, listErr)
	}
	for _, want := range []string{
		"  id:" + prod + "  (secret) db-password  k8s shop/prod\n",
		"  id:" + staging + "  (secret) db-password  k8s shop/staging\n",
	} {
		if !strings.Contains(refOut, want) {
			t.Errorf("candidates miss %q:\n%s", want, refOut)
		}
	}
	want := "id:" + prod + "  db-password  k8s shop/prod  1 consumer(s)\n" +
		"id:" + staging + "  db-password  k8s shop/staging  1 consumer(s)\n"
	if prod > staging {
		want = "id:" + staging + "  db-password  k8s shop/staging  1 consumer(s)\n" +
			"id:" + prod + "  db-password  k8s shop/prod  1 consumer(s)\n"
	}
	if listOut != want {
		t.Errorf("list =\n%s\nwant:\n%s", listOut, want)
	}
}

func TestListQuotesNamesWithControlCharacters(t *testing.T) {
	// Arrange: YAML's \e is ESC, which could drive the terminal.
	db := scopeDB(t, scopeRepo(t, "shop", map[string]string{
		"deploy.yaml": deploymentIn(`"pr\e[2Jod"`, `"db\e[2Jpw"`),
	}))
	resetFlags(t)

	// Act
	out, err := runCLI("--db", db, "--format", "human", "list")

	// Assert
	want := `  "db\x1b[2Jpw"  k8s shop/"pr\x1b[2Jod"  1 consumer(s)` + "\n"
	if err != nil || strings.ContainsRune(out, 0x1b) || !strings.HasSuffix(out, want) {
		t.Errorf("list = %q, err = %v; want a row ending %q", out, err, want)
	}
}

func TestSlashInLabelOrNamespaceDoesNotJoinTwoSources(t *testing.T) {
	// Arrange: label acme + namespace prod/default reads like label acme/prod
	// + namespace default when the parts are joined with "/".
	db := filepath.Join(t.TempDir(), "keyspan.db")
	a := scopeRepo(t, "a", map[string]string{"k8s/a.yaml": deploymentIn("prod/default", "db")})
	b := scopeRepo(t, "b", map[string]string{"k8s/b.yaml": deploymentIn("default", "db")})
	for _, args := range [][]string{{"--name", "acme", a}, {"--name", "acme/prod", b}} {
		if err := scanInto(t, db, append([]string{"scan"}, args...)...); err != nil {
			t.Fatalf("scan %v: %v", args, err)
		}
	}

	// Act
	secrets := scopeSecrets(t, db, "db")

	// Assert
	if len(secrets) != 2 {
		t.Fatalf("secrets called db = %v, want two", secrets)
	}
	bID := scopeSecretID(t, db, "db", func(it scopeItem) bool { return it.Repo == "acme/prod" })
	for _, c := range scopeConsumers(t, db, bID, "0.60") {
		if c.Node.Name != "default/Deployment/api [api]" {
			t.Errorf("B's consumer %q, want only B's Deployment", c.Node.Name)
		}
	}
}

func TestFindingSecretsShowTheirTool(t *testing.T) {
	// Arrange: one redacted finding from each tool, both named after rule "aws".
	dir := t.TempDir()
	gl := filepath.Join(dir, "gitleaks.json")
	th := filepath.Join(dir, "trufflehog.jsonl")
	files := map[string]string{
		gl: `[{"RuleID":"aws","File":"a.env","StartLine":1,"Fingerprint":"a.env:aws:1","Secret":"REDACTED"}]`,
		th: `{"DetectorName":"aws","SourceMetadata":{"Data":{"Filesystem":{"file":"b.env","line":2}}}}` + "\n",
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db := filepath.Join(t.TempDir(), "keyspan.db")
	for _, args := range [][]string{{"gitleaks", gl}, {"trufflehog", th}} {
		if err := scanInto(t, db, append([]string{"ingest"}, args...)...); err != nil {
			t.Fatalf("ingest %v: %v", args, err)
		}
	}
	resetFlags(t)

	// Act
	refOut, refErr := runCLI("--db", db, "blast-radius", "name:aws")
	listOut, listErr := runCLI("--db", db, "--format", "human", "list")

	// Assert
	if exitCodeFor(refErr) != exitUsage || listErr != nil {
		t.Fatalf("blast-radius err = %v (want exit 2), list err = %v", refErr, listErr)
	}
	for _, tool := range []string{"gitleaks", "trufflehog"} {
		if !strings.Contains(refOut, "(secret) aws  "+tool+"\n") {
			t.Errorf("candidates miss the %s secret:\n%s", tool, refOut)
		}
		if !strings.Contains(listOut, "  aws  "+tool+"  0 consumer(s)\n") {
			t.Errorf("list misses the %s secret:\n%s", tool, listOut)
		}
	}
}

const environmentsWorkflow = `on: push
jobs:
  test:
    steps: [{name: d, run: "x ${{ secrets.DB_PASSWORD }}"}]
  staging:
    environment: staging
    steps: [{name: d, run: "x ${{ secrets.DB_PASSWORD }}"}]
  production:
    environment: {name: production}
    steps: [{name: d, run: "x ${{ secrets.DB_PASSWORD }}"}]
`

func TestEnvironmentsAreToldApart(t *testing.T) {
	resetFlags(t)
	db := scopeDB(t, scopeRepo(t, "app", map[string]string{".github/workflows/ci.yml": environmentsWorkflow}))

	// The name alone is ambiguous, and each candidate says where it lives.
	out, err := runCLI("--db", db, "blast-radius", "DB_PASSWORD")
	if got := exitCodeFor(err); got != exitUsage {
		t.Errorf("exit code = %d (%v), want %d", got, err, exitUsage)
	}
	for _, scope := range []string{"gha app", "gha app/staging", "gha app/production"} {
		if !strings.Contains(out, "DB_PASSWORD  "+scope+"\n") {
			t.Errorf("no candidate in %q:\n%s", scope, out)
		}
	}

	// From staging, the other environments are only a guess.
	id := scopeSecretID(t, db, "DB_PASSWORD", func(it scopeItem) bool { return it.Environment == "staging" })
	const file = "gha:.github/workflows/ci.yml#"
	tests := []struct {
		minConfidence string
		want          map[string]float64
	}{
		{"0.5", map[string]float64{file + "staging.d": 1, file + "test.d": 0.55, file + "production.d": 0.55}},
		{"0.6", map[string]float64{file + "staging.d": 1}},
	}
	for _, tt := range tests {
		got := map[string]float64{}
		for _, c := range scopeConsumers(t, db, id, tt.minConfidence) {
			got[c.Node.Name] = c.Confidence
		}
		if !maps.Equal(got, tt.want) {
			t.Errorf("--min-confidence %s: consumers = %v, want %v", tt.minConfidence, got, tt.want)
		}
	}
}

// Without its id, each candidate still says which one it is.
func TestCandidatesWithTheSameExpressionLookDifferent(t *testing.T) {
	resetFlags(t)
	const job = ": {environment: \"${{ inputs.env }}\", steps: [{run: \"x ${{ secrets.DB_PASSWORD }}\"}]}\n"
	db := scopeDB(t, scopeRepo(t, "app", map[string]string{
		".github/workflows/api.yml": "jobs:\n  deploy" + job,
		".github/workflows/web.yml": "jobs:\n  deploy" + job,
	}))

	out, err := runCLI("--db", db, "blast-radius", "DB_PASSWORD")
	if got := exitCodeFor(err); got != exitUsage {
		t.Errorf("exit code = %d (%v), want %d", got, err, exitUsage)
	}
	for _, scope := range []string{`gha app/"${{ inputs.env }} in api.yml"`, `gha app/"${{ inputs.env }} in web.yml"`} {
		if !strings.Contains(out, "DB_PASSWORD  "+scope+"\n") {
			t.Errorf("no candidate in %q:\n%s", scope, out)
		}
	}
}

// Two Secrets linked by value must share their credential, not a username.
func TestInlineSecretsLinkOnlyByCredential(t *testing.T) {
	secret := func(name, password string) string {
		return "apiVersion: v1\nkind: Secret\nmetadata: {name: " + name + ", namespace: " + name + "}\n" +
			"stringData: {username: admin, host: db, password: " + password + "}\n---\n" +
			"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: " + name + "-app, namespace: " + name + "}\n" +
			"spec: {template: {spec: {containers: [{name: c, envFrom: [{secretRef: {name: " + name + "}}]}]}}}\n"
	}
	tests := []struct {
		name, otherPassword string
		linked              bool
	}{{"same username only", "pw-2", false}, {"same password", "pw-1", true}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetFlags(t)
			t.Cleanup(func() { flagFingerprintInline = false })
			repo := scopeRepo(t, "app", map[string]string{"a.yaml": secret("billing", "pw-1"), "b.yaml": secret("search", tt.otherPassword)})
			for range 20 { // map order is random
				db := filepath.Join(t.TempDir(), "k.db")
				if err := scanInto(t, db, "--fingerprint-inline", "scan", repo); err != nil {
					t.Fatal(err)
				}
				out, err := runCLI("--db", db, "blast-radius", "name:billing")
				if err != nil {
					t.Fatal(err)
				}
				if got := strings.Contains(out, "fingerprint-match"); got != tt.linked {
					t.Fatalf("linked by value = %v, want %v:\n%s", got, tt.linked, out)
				}
			}
		})
	}
}

func TestRotatingOneBackendKeyLeavesOutWorkloadsOfItsNeighbours(t *testing.T) {
	// Arrange: one uses keys only-one and shared, two uses shared.
	external := func(name, keys string) string {
		return "---\nkind: ExternalSecret\nmetadata: {name: " + name + ", namespace: prod}\n" +
			"spec: {secretStoreRef: {name: aws, kind: ClusterSecretStore}, data: [" + keys + "]}\n---\n" +
			"kind: Deployment\nmetadata: {name: " + name + ", namespace: prod}\n" +
			"spec: {template: {spec: {containers: [{name: app, envFrom: [{secretRef: {name: " + name + "}}]}]}}}\n"
	}
	db := scopeDB(t, scopeRepo(t, "shop", map[string]string{"k8s/all.yaml": external("one", "{remoteRef: {key: only-one}}, {remoteRef: {key: shared}}") +
		external("two", "{remoteRef: {key: shared}}")}))
	const one, two = "prod/Deployment/one [app]", "prod/Deployment/two [app]"
	for key, want := range map[string]map[string]float64{"only-one": {one: 0.90}, "shared": {one: 0.90, two: 0.90}} {
		t.Run(key, func(t *testing.T) {
			// Act
			id := scopeSecretID(t, db, key, func(scopeItem) bool { return true })
			got := map[string]float64{}
			for _, c := range scopeConsumers(t, db, id, "0") {
				if c.Node.Name == one || c.Node.Name == two {
					got[c.Node.Name] = c.Confidence
				}
			}

			// Assert
			if !maps.Equal(got, want) {
				t.Errorf("workloads = %v, want %v", got, want)
			}
		})
	}
}

func TestAnswersDoNotDependOnTheRepoName(t *testing.T) {
	// Arrange: IDs, and so every tie, change with the label. The key db has the
	// name of the Secret built from it, and a workflow uses that name too.
	external := func(name, keys string) string {
		return "---\nkind: ExternalSecret\nmetadata: {name: " + name + ", namespace: prod}\n" +
			"spec: {secretStoreRef: {name: aws}, data: [" + keys + "]}\n---\n" +
			"kind: Deployment\nmetadata: {name: uses-" + name + ", namespace: prod}\n" +
			"spec: {template: {spec: {containers: [{name: app, envFrom: [{secretRef: {name: " + name + "}}]}]}}}\n"
	}
	files := map[string]string{
		"k8s/all.yaml": external("db", "{remoteRef: {key: db}}, {remoteRef: {key: other}}") +
			external("only-other", "{remoteRef: {key: other}}") +
			external("only-db", "{remoteRef: {key: db}}"),
		".github/workflows/w.yml": workflowUsing("DB"),
	}
	for i := range 6 {
		label := fmt.Sprintf("r%d", i)
		t.Run(label, func(t *testing.T) {
			db := scopeDB(t, scopeRepo(t, label, files))
			for _, start := range []struct {
				surface, name string
				want          map[string]float64
			}{
				{"store", "db", map[string]float64{"prod/Deployment/uses-db [app]": 0.90, "prod/Deployment/uses-only-db [app]": 0.90}},
				{"store", "other", map[string]float64{"prod/Deployment/uses-db [app]": 0.90, "prod/Deployment/uses-only-other [app]": 0.90}},
				{"gha", "DB", map[string]float64{"prod/Deployment/uses-db [app]": 0.55, "prod/Deployment/uses-only-db [app]": 0.55}},
				{"k8s", "db", map[string]float64{"prod/Deployment/uses-db [app]": 1, "prod/Deployment/uses-only-other [app]": 0.90, "prod/Deployment/uses-only-db [app]": 0.90}},
			} {
				// Act
				id := scopeSecretID(t, db, start.name, func(it scopeItem) bool { return it.Surface == start.surface })
				got := map[string]float64{}
				for _, c := range scopeConsumers(t, db, id, "0") {
					if strings.Contains(c.Node.Name, "Deployment") {
						got[c.Node.Name] = c.Confidence
					}
				}

				// Assert
				if !maps.Equal(got, start.want) {
					t.Errorf("from the %s secret: workloads = %v, want %v", start.surface, got, start.want)
				}
			}
		})
	}
}

func TestTerraformReadersOfABackendKey(t *testing.T) {
	// Arrange: ExternalSecret db is built from keys db and other. Terraform has a
	// secret for each, and a role that reads each.
	secret := func(address, name string) string {
		return "resource \"aws_secretsmanager_secret\" \"" + address + "\" {\n  name = \"" + name + "\"\n}\n" +
			"resource \"aws_iam_role_policy\" \"" + address + "\" {\n  role = aws_iam_role." + address + ".id\n" +
			"  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"secretsmanager:GetSecretValue\", Resource = aws_secretsmanager_secret." + address + ".arn }] })\n}\n"
	}
	db := scopeDB(t, scopeRepo(t, "app", map[string]string{
		"infra/main.tf": secret("this", "db") + secret("that", "other") + "resource \"aws_secretsmanager_secret\" \"later\" {}\n",
		"k8s/all.yaml": "kind: ExternalSecret\nmetadata: {name: db, namespace: prod}\n" +
			"spec: {secretStoreRef: {name: aws}, data: [{remoteRef: {key: db}}, {remoteRef: {key: other}}]}\n---\n" +
			"kind: Deployment\nmetadata: {name: web, namespace: prod}\n" +
			"spec: {template: {spec: {containers: [{name: app, envFrom: [{secretRef: {name: db}}]}]}}}\n",
	}))
	const web, this, that = "prod/Deployment/web [app]", "infra/aws_iam_role.this", "infra/aws_iam_role.that"
	for _, start := range []struct {
		surface, name string
		want          map[string]float64
	}{
		{"store", "db", map[string]float64{web: 0.90, this: 0.55}},
		{"store", "other", map[string]float64{web: 0.90, that: 0.55}},
		{"terraform", "db", map[string]float64{web: 0.55, this: 1}},
		{"terraform", "other", map[string]float64{web: 0.55, that: 1}},
		{"terraform", "aws_secretsmanager_secret.later", map[string]float64{}},
		{"k8s", "db", map[string]float64{web: 1, this: 0.55, that: 0.55}},
	} {
		t.Run(start.surface+" "+start.name, func(t *testing.T) {
			// Act
			id := scopeSecretID(t, db, start.name, func(it scopeItem) bool { return it.Surface == start.surface })
			got := map[string]float64{}
			for _, c := range scopeConsumers(t, db, id, "0") {
				if !strings.Contains(c.Node.Name, "ExternalSecret") {
					got[c.Node.Name] = c.Confidence
				}
			}

			// Assert
			if !maps.Equal(got, start.want) {
				t.Errorf("consumers = %v, want %v", got, start.want)
			}
		})
	}
}
