// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/normalize"
)

func TestScanTrufflehogBasicEmitsFindingSecretEdge(t *testing.T) {
	// Arrange
	ing := NewTrufflehogIngester([]byte("test-salt"))

	// Act
	nodes, edges, err := ing.Ingest(context.Background(), "testdata/trufflehog/basic.jsonl")
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	// Assert
	if ing.Name() != "trufflehog" {
		t.Fatalf("Name = %q, want trufflehog", ing.Name())
	}
	finding, ok := scanFindFinding(nodes)
	if !ok {
		t.Fatalf("no finding node emitted: %+v", nodes)
	}
	wantID := graph.NodeID(graph.NodeFinding, "trufflehog:"+normalize.Fingerprint([]byte("test-salt"), "config/prod.env:12:AWS:0"))
	if finding.ID != wantID {
		t.Fatalf("finding ID = %q, want %q", finding.ID, wantID)
	}
	if len(edges) != 1 || edges[0].Type != graph.EdgeDetectedAs {
		t.Fatalf("want 1 detected_as edge, got %+v", edges)
	}
}

func TestScanTrufflehogWithRawFingerprintsAndDiscards(t *testing.T) {
	// Arrange
	salt := []byte("test-salt")
	ing := NewTrufflehogIngester(salt)

	// Act
	nodes, edges, err := ing.Ingest(context.Background(), "testdata/trufflehog/with_raw.jsonl")
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	// Assert
	secret, ok := scanFindSecret(nodes)
	if !ok {
		t.Fatalf("no secret node emitted")
	}
	if secret.Fingerprint != normalize.Fingerprint(salt, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("fingerprint mismatch: %q", secret.Fingerprint)
	}
	blob, err := json.Marshal(struct {
		N []graph.Node
		E []graph.Edge
	}{nodes, edges})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if bytes.Contains(blob, []byte("AKIAIOSFODNN7EXAMPLE")) {
		t.Fatalf("raw secret value leaked into emitted nodes/edges")
	}
}

func TestScanTrufflehogMalformedLineSkipped(t *testing.T) {
	// Arrange
	ing := NewTrufflehogIngester([]byte("s"))

	// Act
	nodes, _, err := ing.Ingest(context.Background(), "testdata/trufflehog/malformed.jsonl")
	if err != nil {
		t.Fatalf("Ingest must tolerate malformed lines, got: %v", err)
	}

	// Assert: two valid lines survive
	count := 0
	for _, n := range nodes {
		if n.Type == graph.NodeFinding {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("want 2 findings after skipping malformed line, got %d", count)
	}
}

func TestTrufflehogFindingsOfEverySource(t *testing.T) {
	tests := []struct{ name, data, wantFile, wantLine string }{
		{"filesystem", `{"Filesystem":{"file":"a.env","line":3}}`, "a.env", "3"},
		{"git", `{"Git":{"commit":"abc","file":"b.env","email":"x","line":4}}`, "b.env", "4"},
		{"github", `{"Github":{"link":"https://example.com/c","file":"c.env","line":5}}`, "c.env", "5"},
		{"a link and no file", `{"Slack":{"channel_id":"C1","link":"https://example.com/m"}}`, "Slack", "0"},
		{"neither", `{"Postman":{"workspace_uuid":"w"}}`, "Postman", "0"},
		{"gcs", `{"GCS":{"bucket":"b","filename":"d/prod.env"}}`, "d/prod.env", "0"},
		{"artifactory", `{"Artifactory":{"repo":"r","path":"p/a.jar"}}`, "p/a.jar", "0"},
		{"no source", `{}`, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			report := filepath.Join(t.TempDir(), "r.jsonl")
			line := `{"DetectorName":"AWS","Raw":"v-1","SourceMetadata":{"Data":` + tt.data + `}}`
			if err := os.WriteFile(report, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}

			// Act
			nodes, _, err := NewTrufflehogIngester([]byte("s")).Ingest(context.Background(), report)
			if err != nil {
				t.Fatalf("Ingest: %v", err)
			}

			// Assert
			var file, at string
			for _, n := range nodes {
				if n.Type == graph.NodeFinding {
					file, at = n.Attrs["file"], n.Attrs["line"]
				}
			}
			if file != tt.wantFile || at != tt.wantLine {
				t.Errorf("finding at %q:%q, want %q:%q", file, at, tt.wantFile, tt.wantLine)
			}
		})
	}
}

func TestTrufflehogNeverKeepsALink(t *testing.T) {
	// Arrange: the raw value is in the link, URL-encoded.
	report := filepath.Join(t.TempDir(), "r.jsonl")
	line := `{"DetectorName":"URI","Raw":"hunter2/secret","SourceMetadata":{"Data":{"Jira":{"link":"https://u:hunter2%2Fsecret@example.com"}}}}`
	if err := os.WriteFile(report, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	// Act
	nodes, edges, err := NewTrufflehogIngester([]byte("s")).Ingest(context.Background(), report)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	// Assert
	out, err := json.Marshal([]any{nodes, edges})
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 || bytes.Contains(out, []byte("hunter2")) {
		t.Errorf("want 2 nodes without the link, got %s", out)
	}
}
