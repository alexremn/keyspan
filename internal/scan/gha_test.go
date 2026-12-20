// SPDX-License-Identifier: Apache-2.0

// internal/scan/gha_test.go
package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/normalize"
)

func ghaFindEdge(edges []graph.Edge, src, dst string, t graph.EdgeType) (graph.Edge, bool) {
	for _, e := range edges {
		if e.Src == src && e.Dst == dst && e.Type == t {
			return e, true
		}
	}
	return graph.Edge{}, false
}

func ghaNodeByID(nodes []graph.Node, id string) (graph.Node, bool) {
	for _, n := range nodes {
		if n.ID == id {
			return n, true
		}
	}
	return graph.Node{}, false
}

func TestGHAScannerName(t *testing.T) {
	s := newGHAScanner(ScanOptions{})
	if got := s.Name(); got != "gha" {
		t.Fatalf("Name() = %q, want %q", got, "gha")
	}
}

func TestGHAScannerDirectSecretReference(t *testing.T) {
	// Arrange
	s := newGHAScanner(ScanOptions{Repo: "r"})

	// Act
	nodes, edges, err := s.Scan(context.Background(), "testdata/gha/repo")
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	// Assert: consumer node for the deploy step exists, per FIXED canonicalKey form.
	relpath := ".github/workflows/ci.yml"
	consumerKey := "gha:r/" + relpath + "#build.deploy"
	consumerID := graph.NodeID(graph.NodeConsumer, consumerKey)
	consumer, ok := ghaNodeByID(nodes, consumerID)
	if !ok {
		t.Fatalf("consumer node %q (key %q) not found", consumerID, consumerKey)
	}
	if consumer.Type != graph.NodeConsumer {
		t.Fatalf("consumer.Type = %q, want %q", consumer.Type, graph.NodeConsumer)
	}

	// Secret node for DEPLOY_TOKEN, keyed by repo and identity-canonical name.
	secretName := normalize.IdentityName("DEPLOY_TOKEN")
	secretID := graph.NodeID(graph.NodeSecret, "gha:r/"+secretName)
	if _, ok := ghaNodeByID(nodes, secretID); !ok {
		t.Fatalf("secret node for DEPLOY_TOKEN (id %q) not found", secretID)
	}

	// references edge Consumer -> Secret, directed, confidence 1.0.
	e, ok := ghaFindEdge(edges, consumerID, secretID, graph.EdgeReferences)
	if !ok {
		t.Fatalf("references edge %s -> %s not found", consumerID, secretID)
	}
	if e.Direction != graph.Directed {
		t.Fatalf("edge.Direction = %q, want %q", e.Direction, graph.Directed)
	}
	if e.Confidence != 1.0 {
		t.Fatalf("edge.Confidence = %v, want 1.0", e.Confidence)
	}
	if e.Provenance.RuleID != "gha-reference" {
		t.Fatalf("provenance.RuleID = %q, want %q", e.Provenance.RuleID, "gha-reference")
	}
	if len(e.Provenance.Locations) == 0 {
		t.Fatalf("expected at least one provenance location")
	}
	if e.Provenance.Locations[0].File != relpath {
		t.Fatalf("location.File = %q, want %q", e.Provenance.Locations[0].File, relpath)
	}
	if e.Provenance.Locations[0].Surface != "gha" {
		t.Fatalf("location.Surface = %q, want %q", e.Provenance.Locations[0].Surface, "gha")
	}

	// Second secret in the same step.
	awsName := normalize.IdentityName("AWS_ACCESS_KEY_ID")
	awsID := graph.NodeID(graph.NodeSecret, "gha:r/"+awsName)
	if _, ok := ghaFindEdge(edges, consumerID, awsID, graph.EdgeReferences); !ok {
		t.Fatalf("references edge to AWS_ACCESS_KEY_ID not found")
	}
}

func TestGHAScannerStepWithoutSecretsHasNoEdge(t *testing.T) {
	// Arrange
	s := newGHAScanner(ScanOptions{Repo: "r"})

	// Act
	_, edges, err := s.Scan(context.Background(), "testdata/gha/repo")
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	// Assert: the "checkout" step references nothing, so its consumer has no references edge.
	checkoutKey := "gha:r/.github/workflows/ci.yml#build.checkout"
	checkoutID := graph.NodeID(graph.NodeConsumer, checkoutKey)
	for _, e := range edges {
		if e.Src == checkoutID && e.Type == graph.EdgeReferences {
			t.Fatalf("checkout step unexpectedly references a secret: %+v", e)
		}
	}
}

func TestGHAScannerEnvIndirectionOneHop(t *testing.T) {
	// Arrange
	s := newGHAScanner(ScanOptions{Repo: "r"})

	// Act
	_, edges, err := s.Scan(context.Background(), "testdata/gha/repo")
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	consumerKey := "gha:r/.github/workflows/env.yml#release.publish"
	consumerID := graph.NodeID(graph.NodeConsumer, consumerKey)

	// Step-scoped env: STEP_KEY = secrets.STEP_SECRET, used via ${{ env.STEP_KEY }}.
	stepSecretID := graph.NodeID(graph.NodeSecret, "gha:r/"+normalize.IdentityName("STEP_SECRET"))
	if _, ok := ghaFindEdge(edges, consumerID, stepSecretID, graph.EdgeReferences); !ok {
		t.Fatalf("expected references edge for env-indirect STEP_SECRET")
	}

	// Job-scoped env: JOB_KEY = secrets.JOB_SECRET, used via ${{ env.JOB_KEY }}.
	jobSecretID := graph.NodeID(graph.NodeSecret, "gha:r/"+normalize.IdentityName("JOB_SECRET"))
	if _, ok := ghaFindEdge(edges, consumerID, jobSecretID, graph.EdgeReferences); !ok {
		t.Fatalf("expected references edge for env-indirect JOB_SECRET")
	}

	// Workflow-scoped env: GLOBAL_TOKEN = secrets.GLOBAL_SECRET, used via ${{ env.GLOBAL_TOKEN }}.
	globalSecretID := graph.NodeID(graph.NodeSecret, "gha:r/"+normalize.IdentityName("GLOBAL_SECRET"))
	if _, ok := ghaFindEdge(edges, consumerID, globalSecretID, graph.EdgeReferences); !ok {
		t.Fatalf("expected references edge for env-indirect GLOBAL_SECRET")
	}

	// Provenance for indirect edges names the env key (one-hop evidence).
	e, _ := ghaFindEdge(edges, consumerID, stepSecretID, graph.EdgeReferences)
	if e.Provenance.RuleID != "gha-env-indirection" {
		t.Fatalf("provenance.RuleID = %q, want %q", e.Provenance.RuleID, "gha-env-indirection")
	}
}

func TestGHAScannerEnvIndirectionUnresolvedKeyNoEdge(t *testing.T) {
	// Arrange
	s := newGHAScanner(ScanOptions{Repo: "r"})

	// Act
	_, edges, err := s.Scan(context.Background(), "testdata/gha/repo")
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	// The "noenv" step uses ${{ env.UNDEFINED_KEY }} which maps to no secret -> no references edge.
	noenvID := graph.NodeID(graph.NodeConsumer, "gha:r/.github/workflows/env.yml#release.noenv")
	for _, e := range edges {
		if e.Src == noenvID && e.Type == graph.EdgeReferences {
			t.Fatalf("noenv step unexpectedly produced a references edge: %+v", e)
		}
	}
}

// ghaScanFiles scans a repo holding the given workflows (file name -> content)
// and returns the graph plus each warning as "file: reason".
func ghaScanFiles(t *testing.T, workflows map[string]string) ([]graph.Node, []graph.Edge, []string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, content := range workflows {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var warnings []string
	s := newGHAScanner(ScanOptions{Repo: "r", Warn: func(file, reason string) {
		warnings = append(warnings, file+": "+reason)
	}})
	nodes, edges, err := s.Scan(context.Background(), root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	return nodes, edges, warnings
}

// ghaConsumersOf returns the sorted names of the consumers that reference a secret.
func ghaConsumersOf(nodes []graph.Node, edges []graph.Edge, secret string) []string {
	secretID := graph.NodeID(graph.NodeSecret, "gha:r/"+normalize.IdentityName(secret))
	var out []string
	for _, e := range edges {
		if e.Dst != secretID || e.Type != graph.EdgeReferences {
			continue
		}
		if n, ok := ghaNodeByID(nodes, e.Src); ok {
			out = append(out, n.Name)
		}
	}
	slices.Sort(out)
	return out
}

func TestGHAScannerFindsSecretsInEveryScope(t *testing.T) {
	nodes, edges, warnings := ghaScanFiles(t, map[string]string{"ci.yml": `
on: push
env:
  WF_TOKEN: ${{ secrets.WF_TOKEN }}
jobs:
  j:
    runs-on: ubuntu-latest
    env:
      JOB_TOKEN: ${{ secrets.JOB_TOKEN }}
    container:
      image: registry.example.com/app
      credentials:
        username: bot
        password: ${{ secrets.REGISTRY_PW }}
    steps:
      - name: deploy
        env:
          STEP_TOKEN: ${{ secrets.STEP_TOKEN }}
        run: deploy.sh "$STEP_TOKEN"
  call:
    uses: ./.github/workflows/reusable.yml
    secrets:
      token: ${{ secrets.REUSABLE_TOKEN }}
`})

	want := map[string]string{
		"WF_TOKEN":       "gha:.github/workflows/ci.yml",          // workflow env
		"JOB_TOKEN":      "gha:.github/workflows/ci.yml#j",        // job env
		"REGISTRY_PW":    "gha:.github/workflows/ci.yml#j",        // container.credentials
		"REUSABLE_TOKEN": "gha:.github/workflows/ci.yml#call",     // job secrets:
		"STEP_TOKEN":     "gha:.github/workflows/ci.yml#j.deploy", // step env, read as $STEP_TOKEN
	}
	for secret, consumer := range want {
		if got := ghaConsumersOf(nodes, edges, secret); !slices.Equal(got, []string{consumer}) {
			t.Errorf("consumers of %s = %v, want [%s]", secret, got, consumer)
		}
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
}

func TestGHAScannerAddsScopeConsumersOnlyWhenTheyReferenceASecret(t *testing.T) {
	nodes, _, _ := ghaScanFiles(t, map[string]string{"ci.yml": `
env:
  LEVEL: debug
jobs:
  j:
    env:
      COUNT: 3
    steps:
      - name: deploy
        run: deploy.sh ${{ secrets.TOKEN }}
`})

	var consumers []string
	for _, n := range nodes {
		if n.Type == graph.NodeConsumer {
			consumers = append(consumers, n.Name)
		}
	}
	if want := []string{"gha:.github/workflows/ci.yml#j.deploy"}; !slices.Equal(consumers, want) {
		t.Fatalf("consumers = %v, want %v", consumers, want)
	}
}

func TestGHAScannerEnvKeyResolvesToEverySecretInItsExpression(t *testing.T) {
	nodes, edges, _ := ghaScanFiles(t, map[string]string{"ci.yml": `
jobs:
  j:
    env:
      TOKEN: ${{ secrets.PRIMARY || secrets.FALLBACK }}
    steps:
      - name: deploy
        run: deploy.sh ${{ env.TOKEN }}
`})

	job, deploy := "gha:.github/workflows/ci.yml#j", "gha:.github/workflows/ci.yml#j.deploy"
	for _, secret := range []string{"PRIMARY", "FALLBACK"} {
		if got := ghaConsumersOf(nodes, edges, secret); !slices.Equal(got, []string{job, deploy}) {
			t.Errorf("consumers of %s = %v, want [%s %s]", secret, got, job, deploy)
		}
	}
}

func TestGHAScannerStepThatRedeclaresAnEnvKeyKeepsTheSecret(t *testing.T) {
	for _, value := range []string{"${{ env.TOKEN }}", "${{ env.TOKEN || 'x' }}"} {
		t.Run(value, func(t *testing.T) {
			nodes, edges, _ := ghaScanFiles(t, map[string]string{"ci.yml": `
jobs:
  j:
    env:
      TOKEN: ${{ secrets.TOKEN }}
    steps:
      - name: deploy
        env:
          TOKEN: ` + value + `
        run: deploy.sh ${{ env.TOKEN }}
`})

			want := []string{"gha:.github/workflows/ci.yml#j", "gha:.github/workflows/ci.yml#j.deploy"}
			if got := ghaConsumersOf(nodes, edges, "TOKEN"); !slices.Equal(got, want) {
				t.Fatalf("consumers of TOKEN = %v, want %v", got, want)
			}
		})
	}
}

func TestGHAScannerStepKeyKeepsTheLabelAsWritten(t *testing.T) {
	nodes, edges, _ := ghaScanFiles(t, map[string]string{"ci.yml": `
jobs:
  j:
    steps:
      - name: 3.10
        run: test.sh ${{ secrets.TOKEN }}
`})

	want := []string{"gha:.github/workflows/ci.yml#j.3.10"}
	if got := ghaConsumersOf(nodes, edges, "TOKEN"); !slices.Equal(got, want) {
		t.Fatalf("consumers of TOKEN = %v, want %v", got, want)
	}
}

func TestGHAScannerWarnsWhenNamesAreNotVisible(t *testing.T) {
	cases := []struct {
		name, job string
		want      []string
	}{
		{
			"inherit to another repository",
			"{uses: org/repo/.github/workflows/x.yml@v1, secrets: inherit}",
			[]string{".github/workflows/ci.yml: passes every secret to another repository's workflow"},
		},
		{
			"whole secrets context",
			"{steps: [{run: 'echo ${{ toJSON(secrets) }}'}]}",
			[]string{".github/workflows/ci.yml: uses the whole secrets context"},
		},
		{
			"computed lookup",
			"{steps: [{run: 'echo ${{ secrets[matrix.name] }}'}]}",
			[]string{".github/workflows/ci.yml: uses the whole secrets context"},
		},
		{"inherit to a local workflow", "{uses: ./.github/workflows/x.yml, secrets: inherit}", nil},
		{"word in a string literal", `{steps: [{if: "${{ contains(github.ref, 'secrets') }}"}]}`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, warnings := ghaScanFiles(t, map[string]string{"ci.yml": "jobs:\n  j: " + tc.job + "\n"})
			if !slices.Equal(warnings, tc.want) {
				t.Fatalf("warnings = %q, want %q", warnings, tc.want)
			}
		})
	}
}

func TestGHAScannerToleratesOddShapes(t *testing.T) {
	nodes, edges, warnings := ghaScanFiles(t, map[string]string{
		"a-steps.yml":  "jobs:\n  j:\n    steps: [null, 3]\n",
		"b-env.yml":    "env: {1: 2}\njobs:\n  j:\n    env: {RETRIES: 3}\n    steps: [{env: {N: 1.5}, run: 7}]\n",
		"c-anchor.yml": "jobs: &loop\n  j: *loop\n",
		"d-shapes.yml": "env: text\njobs: {j: null, k: 3, l: {steps: text}}\n",
		"e-empty.yml":  "",
		"z-good.yml":   "jobs:\n  j:\n    steps:\n      - name: deploy\n        run: deploy.sh ${{ secrets.GOOD }}\n",
	})

	want := []string{"gha:.github/workflows/z-good.yml#j.deploy"}
	if got := ghaConsumersOf(nodes, edges, "GOOD"); !slices.Equal(got, want) {
		t.Errorf("consumers of GOOD = %v, want %v", got, want)
	}
	if want := []string{".github/workflows/c-anchor.yml: not valid YAML"}; !slices.Equal(warnings, want) {
		t.Errorf("warnings = %q, want %q", warnings, want)
	}
}
