// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/store"
)

func resetFlags(t *testing.T) {
	t.Cleanup(func() {
		flagDB = "./keyspan.db"
		flagFormat = "human"
		flagOut = ""
		flagExportRef = ""
	})
}

// listSeedDB stores secrets (name, id) plus one consumer per consumerOf entry
// (secret name -> number of consumers).
func listSeedDB(t *testing.T, secrets map[string]string, consumers map[string]int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keyspan.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	runID, err := st.BeginRun("test-seed", nil)
	if err != nil {
		t.Fatalf("BeginRun: %v", err)
	}
	var nodes []graph.Node
	var edges []graph.Edge
	for id, name := range secrets {
		nodes = append(nodes, graph.Node{ID: id, Type: graph.NodeSecret, Name: name, Attrs: map[string]string{}})
		for i := 0; i < consumers[name]; i++ {
			c := graph.Node{
				ID:    graph.NodeID(graph.NodeConsumer, name+string(rune('a'+i))),
				Type:  graph.NodeConsumer,
				Name:  "gha:" + name + string(rune('a'+i)),
				Attrs: map[string]string{},
			}
			e := graph.Edge{
				ID: graph.EdgeID(c.ID, id, graph.EdgeReferences), Src: c.ID, Dst: id,
				Type: graph.EdgeReferences, Direction: graph.Directed, Confidence: 1.0,
			}
			nodes = append(nodes, c)
			edges = append(edges, e)
		}
	}
	seedSource(t, st, runID, nodes, edges)
	return path
}

func runCLI(args ...string) (string, error) {
	var out bytes.Buffer
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := executeRoot(root)
	return out.String(), err
}

func TestListCommand(t *testing.T) {
	resetFlags(t)
	db := listSeedDB(t,
		map[string]string{"id-b": "BETA", "id-a2": "ALPHA", "id-a1": "ALPHA"},
		map[string]int{"BETA": 2})

	out, err := runCLI("--db", db, "list")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	want := "id:id-a1  ALPHA  0 consumer(s)\n" +
		"id:id-a2  ALPHA  0 consumer(s)\n" +
		"id:id-b  BETA  2 consumer(s)\n"
	if out != want {
		t.Fatalf("human output:\n%q\nwant:\n%q", out, want)
	}
}

func TestListJSONHasAllFieldsAndEmptyIsArray(t *testing.T) {
	resetFlags(t)
	db := listSeedDB(t, map[string]string{"id-b": "BETA"}, map[string]int{"BETA": 2})
	out, err := runCLI("--db", db, "list", "--format", "json")
	if err != nil {
		t.Fatalf("list json: %v", err)
	}
	var items []map[string]any
	if err := json.Unmarshal([]byte(out), &items); err != nil {
		t.Fatalf("unmarshal %q: %v", out, err)
	}
	want := map[string]any{"id": "id-b", "name": "BETA", "surface": "", "repo": "", "namespace": "", "environment": "", "consumers": float64(2)}
	if len(items) != 1 || len(items[0]) != len(want) {
		t.Fatalf("items = %v", items)
	}
	for k, v := range want {
		if items[0][k] != v {
			t.Fatalf("field %s = %v, want %v", k, items[0][k], v)
		}
	}

	empty := listSeedDB(t, nil, nil)
	out, err = runCLI("--db", empty, "list", "--format", "json")
	if err != nil || strings.TrimSpace(out) != "[]" {
		t.Fatalf("empty list: out=%q err=%v", out, err)
	}
}

func TestListRejectsOtherFormats(t *testing.T) {
	resetFlags(t)
	db := listSeedDB(t, nil, nil)
	_, err := runCLI("--db", db, "list", "--format", "dot")
	if err == nil || exitCodeFor(err) != exitUsage || !strings.Contains(err.Error(), "human|json") {
		t.Fatalf("err = %v, want usage error naming human|json", err)
	}
}

func TestMultiMatchCandidatesCanBeUsed(t *testing.T) {
	resetFlags(t)
	db := listSeedDB(t, map[string]string{"id-1": "DUP", "id-2": "DUP"}, nil)

	out, err := runCLI("--db", db, "blast-radius", "name:DUP")
	if exitCodeFor(err) != exitUsage {
		t.Fatalf("ambiguous ref: err=%v, want exit 2", err)
	}
	var ref string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.HasPrefix(f[0], "id:") {
			ref = f[0]
			break
		}
	}
	if ref == "" {
		t.Fatalf("no id: candidate in output:\n%s", out)
	}
	if _, err := runCLI("--db", db, "blast-radius", ref); err != nil {
		t.Fatalf("blast-radius %s: %v", ref, err)
	}
}

func TestListDoesNotShowTheScannedPath(t *testing.T) {
	// Arrange: a repo with a workflow and a manifest, scanned by absolute path.
	resetFlags(t)
	repo := writeScanFixtureRepo(t)
	pod := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: app\n      envFrom:\n        - secretRef:\n            name: k8s-good\n"
	if err := os.WriteFile(filepath.Join(repo, "pod.yaml"), []byte(pod), 0o600); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "keyspan.db")
	if err := scanInto(t, db, "scan", repo); err != nil {
		t.Fatalf("scan: %v", err)
	}

	for _, format := range []string{"human", "json"} {
		// Act
		out, err := runCLI("--db", db, "--format", format, "list")

		// Assert
		if err != nil || !strings.Contains(out, "DEPLOY_TOKEN") || strings.Contains(out, repo) {
			t.Errorf("list --format %s: err = %v, output = %q; want secrets without %q", format, err, out, repo)
		}
	}
}
