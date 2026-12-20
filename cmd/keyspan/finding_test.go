// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/store"
)

// gitleaksRecord is one gitleaks finding at a.env:line, with its location id.
func gitleaksRecord(line int, secret, match string) (record, locID string) {
	locID = fmt.Sprintf("c:a.env:generic-api-key:%d", line)
	record = fmt.Sprintf(`{"RuleID":"generic-api-key","File":"a.env","StartLine":%d,"Fingerprint":%q,"Secret":%q,"Match":%q}`,
		line, locID, secret, match)
	return record, locID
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
			record, locID := gitleaksRecord(1, tt.secret, tt.match)
			if err := scanInto(t, db, "ingest", "gitleaks", writeGitleaksReport(t, []string{record})); err != nil {
				t.Fatalf("ingest: %v", err)
			}
			findingID := graph.NodeID(graph.NodeFinding, "gitleaks:"+locID+":0")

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
		record, _ := gitleaksRecord(i, fmt.Sprintf("value-%03d-xyz", i), fmt.Sprintf("value-%03d-xyz", i))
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
