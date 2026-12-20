// SPDX-License-Identifier: Apache-2.0

package security_test

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"testing"

	"github.com/alexremn/keyspan/internal/correlate"
	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/render"
	"github.com/alexremn/keyspan/internal/scan"
	"github.com/alexremn/keyspan/internal/store"
)

// knownSecret is the RAW value present in every fixture (gitleaks report, k8s
// inline Secret). The §16 invariant: it must appear in NONE of the DB bytes,
// any renderer output, any node/edge JSON, or any captured log line.
const knownSecret = "AKIAIOSFODNN7EXAMPLE"

func TestSecurityInvariantNoRawSecretAnywhere(t *testing.T) {
	// Capture ALL standard-library log output for the duration of the run.
	var logBuf bytes.Buffer
	origOut := log.Writer()
	origFlags := log.Flags()
	log.SetOutput(&logBuf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	})

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "keyspan.db")
	root, err := filepath.Abs("testdata")
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	ctx := context.Background()
	correlateAll := func(g *graph.Graph) []graph.Edge {
		return correlate.Correlate(g, correlate.Options{AggressiveNames: false})
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	salt := st.Salt()

	// 1) Ingest the gitleaks finding (raw value -> fingerprint -> discarded).
	runID, err := st.BeginRun("ingest gitleaks", []string{"testdata/gitleaks.json"})
	if err != nil {
		t.Fatalf("BeginRun ingest: %v", err)
	}
	gl := scan.NewGitleaksIngester(salt)
	nodes, edges, err := gl.Ingest(ctx, filepath.Join(root, "gitleaks.json"))
	if err != nil {
		t.Fatalf("gitleaks ingest: %v", err)
	}
	ingestKey := "ingest:gitleaks:" + filepath.Join(root, "gitleaks.json")
	ingestRows := []store.SourceRows{{Source: store.Source{Key: ingestKey, Label: ingestKey}, Nodes: nodes, Edges: edges}}
	if _, err := st.ReplaceSources(runID, ingestRows, correlateAll); err != nil {
		t.Fatalf("ReplaceSources ingest: %v", err)
	}

	// 2) Scan k8s + gha surfaces (with inline fingerprinting on so the inline
	//    Secret value is hashed then discarded, same invariant path).
	runID2, err := st.BeginRun("scan", []string{root})
	if err != nil {
		t.Fatalf("BeginRun scan: %v", err)
	}
	var scanNodes []graph.Node
	var scanEdges []graph.Edge
	for _, sc := range scan.Scanners(scan.ScanOptions{FingerprintInline: true, Salt: salt}) {
		ns, es, err := sc.Scan(ctx, root)
		if err != nil {
			t.Fatalf("scanner %s: %v", sc.Name(), err)
		}
		scanNodes = append(scanNodes, ns...)
		scanEdges = append(scanEdges, es...)
	}
	// 3) Store the scan and the correlates edges computed over the result.
	scanRows := []store.SourceRows{{Source: store.Source{Key: "scan:" + root, Label: "testdata"}, Nodes: scanNodes, Edges: scanEdges}}
	if _, err := st.ReplaceSources(runID2, scanRows, correlateAll); err != nil {
		t.Fatalf("ReplaceSources scan: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	// 4) Reload and render ALL FOUR formats, with locations ON (the most
	//    revealing setting — the invariant must hold even then).
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()
	g2, err := st2.LoadGraph()
	if err != nil {
		t.Fatalf("LoadGraph reopen: %v", err)
	}

	// Resolve a secret that exists post-scan (the k8s Secret referenced via
	// secretKeyRef; node names are stored canonically). Its blast radius is
	// rendered so the invariant covers a real QueryResult, not an empty one.
	id, _, err := g2.ResolveRef("name:aws-creds")
	if err != nil {
		t.Fatalf("ResolveRef: %v", err)
	}
	result := g2.BlastRadius(id, 0.0)

	renderOutputs := map[string][]byte{}
	for _, format := range []string{"human", "json", "dot", "html"} {
		r, err := render.New(format)
		if err != nil {
			t.Fatalf("render.New(%q): %v", format, err)
		}
		var buf bytes.Buffer
		if err := r.Render(&buf, result, render.Options{IncludeLocations: true, Color: false}); err != nil {
			t.Fatalf("render %s: %v", format, err)
		}
		renderOutputs[format] = buf.Bytes()
	}

	needle := []byte(knownSecret)

	// Assert: raw secret and the scanned folder's absolute path absent from
	// every renderer output.
	for format, out := range renderOutputs {
		if bytes.Contains(out, needle) {
			t.Errorf("raw secret leaked into %s renderer output", format)
		}
		if bytes.Contains(out, []byte(root)) {
			t.Errorf("scanned folder path leaked into %s renderer output", format)
		}
	}

	// Assert: raw secret absent from the on-disk DB bytes.
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read DB file: %v", err)
	}
	if bytes.Contains(dbBytes, needle) {
		t.Errorf("raw secret leaked into the SQLite DB file bytes")
	}
	// Also check the WAL sidecar if present (writes may sit there pre-checkpoint).
	if walBytes, werr := os.ReadFile(dbPath + "-wal"); werr == nil {
		if bytes.Contains(walBytes, needle) {
			t.Errorf("raw secret leaked into the SQLite WAL file bytes")
		}
	}

	// Assert: raw secret absent from captured logs.
	if bytes.Contains(logBuf.Bytes(), needle) {
		t.Errorf("raw secret leaked into log output: %s", logBuf.String())
	}
}
