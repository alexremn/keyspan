// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/store"
)

// gitleaksRecord is one gitleaks finding at a.env:line, with its location id.
func gitleaksRecord(line int, secret, match string) string {
	return fmt.Sprintf(`{"RuleID":"generic-api-key","File":"a.env","StartLine":%d,"Fingerprint":%q,"Secret":%q,"Match":%q}`,
		line, fmt.Sprintf("c:a.env:generic-api-key:%d", line), secret, match)
}

// findingAt returns the ID of the one finding node in the DB at file:line.
func findingAt(t *testing.T, dbPath, file string, line int) string {
	t.Helper()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	g, err := st.LoadGraph()
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	var ids []string
	for _, n := range g.Nodes() {
		if n.Type == graph.NodeFinding && n.Attrs["file"] == file && n.Attrs["line"] == fmt.Sprint(line) {
			ids = append(ids, n.ID)
		}
	}
	if len(ids) != 1 {
		t.Fatalf("findings at %s:%d = %v, want one", file, line, ids)
	}
	return ids[0]
}

// writeGitleaksReport writes records as a gitleaks JSON array and returns its path.
func writeGitleaksReport(t *testing.T, records []string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gitleaks.json")
	if err := os.WriteFile(path, []byte("["+strings.Join(records, ",")+"]"), 0o600); err != nil {
		t.Fatalf("write report: %v", err)
	}
	return path
}

func TestFindingLinksToWorkflowSecret(t *testing.T) {
	tests := []struct {
		name, secret, match string
	}{
		{"redacted value", "REDACTED", "DATABASE_PASSWORD=REDACTED"},
		{"real value", "s3cr3t-value-xyz", "DATABASE_PASSWORD=s3cr3t-value-xyz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange: a fresh DB with a workflow using DATABASE_PASSWORD and a finding naming it.
			repo := scopeRepo(t, "shop", map[string]string{".github/workflows/ci.yml": workflowUsing("DATABASE_PASSWORD")})
			db := scopeDB(t, repo)
			record := gitleaksRecord(1, tt.secret, tt.match)
			if err := scanInto(t, db, "ingest", "gitleaks", writeGitleaksReport(t, []string{record})); err != nil {
				t.Fatalf("ingest: %v", err)
			}
			findingID := findingAt(t, db, "a.env", 1)

			// Act
			var res struct {
				Consumers []scopeConsumer `json:"consumers"`
			}
			scopeJSON(t, db, &res, "blast-radius", "finding:"+findingID)

			// Assert
			got := map[string]float64{}
			for _, c := range res.Consumers {
				got[c.Node.Name] = c.Confidence
			}
			if got["gha:.github/workflows/ci.yml#build.deploy"] != 0.55 {
				t.Errorf("consumers = %v, want the deploy step at 0.55", got)
			}
		})
	}
}

func TestUnrelatedFindingsAreNotLinked(t *testing.T) {
	// Arrange: 200 findings of one rule, each a different value with no name.
	var records []string
	for i := 1; i <= 200; i++ {
		record := gitleaksRecord(i, fmt.Sprintf("value-%03d-xyz", i), fmt.Sprintf("value-%03d-xyz", i))
		records = append(records, record)
	}
	db := filepath.Join(t.TempDir(), "keyspan.db")

	// Act
	if err := scanInto(t, db, "ingest", "gitleaks", writeGitleaksReport(t, records)); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	// Assert
	st, err := store.Open(db)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	g, err := st.LoadGraph()
	if err != nil {
		t.Fatalf("load graph: %v", err)
	}
	correlates := 0
	for _, e := range g.Edges() {
		if e.Type == graph.EdgeCorrelates {
			correlates++
		}
	}
	if correlates != 0 {
		t.Errorf("correlates edges = %d, want 0", correlates)
	}
}

// renderFinding runs blast-radius on the finding in the given format and
// returns the output; HTML is returned with its embedded payload decoded.
func renderFinding(t *testing.T, db, format, findingRef string, extra ...string) string {
	t.Helper()
	t.Cleanup(func() {
		flagDB, flagFormat, flagMinConfidence, flagIncludeLocations = "./keyspan.db", "human", 0.50, false
	})
	root := newRootCmd()
	out := &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs(append([]string{"--db", db, "--format", format, "blast-radius", findingRef}, extra...))
	if err := executeRoot(root); err != nil {
		t.Fatalf("blast-radius %s: %v", format, err)
	}
	s := out.String()
	if format != "html" {
		return s
	}
	m := regexp.MustCompile(`id="keyspan-data">([^<]*)<`).FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("html output has no keyspan-data payload")
	}
	payload, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	return s + string(payload)
}

func TestFindingLocationHiddenByDefault(t *testing.T) {
	// Arrange: a workflow using DATABASE_PASSWORD and a finding at config/app.env:7 naming it.
	repo := scopeRepo(t, "shop", map[string]string{".github/workflows/ci.yml": workflowUsing("DATABASE_PASSWORD")})
	db := scopeDB(t, repo)
	record := `{"RuleID":"generic-api-key","File":"config/app.env","StartLine":7,"Fingerprint":"c:config/app.env:generic-api-key:7","Secret":"REDACTED","Match":"DATABASE_PASSWORD=REDACTED"}`
	if err := scanInto(t, db, "ingest", "gitleaks", writeGitleaksReport(t, []string{record})); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	ref := "finding:" + findingAt(t, db, "config/app.env", 7)

	for _, format := range []string{"human", "json", "dot", "html"} {
		t.Run(format, func(t *testing.T) {
			// Act
			hidden := renderFinding(t, db, format, ref)
			shown := renderFinding(t, db, format, ref, "--include-locations")

			// Assert
			if strings.Contains(hidden, "app.env") {
				t.Errorf("location in default %s output:\n%s", format, hidden)
			}
			if !strings.Contains(shown, "app.env") {
				t.Errorf("location missing with --include-locations in %s output:\n%s", format, shown)
			}
		})
	}
}
