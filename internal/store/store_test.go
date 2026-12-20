// SPDX-License-Identifier: Apache-2.0

// internal/store/store_test.go
package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
)

func storeTempDB(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "keyspan.db")
}

func storeSecretNode(name, fp string) graph.Node {
	return graph.Node{
		ID:          graph.NodeID(graph.NodeSecret, name),
		Type:        graph.NodeSecret,
		Name:        name,
		Fingerprint: fp,
		Attrs:       map[string]string{"surface": "test"},
	}
}

func storeConsumerNode(key string) graph.Node {
	return graph.Node{
		ID:    graph.NodeID(graph.NodeConsumer, key),
		Type:  graph.NodeConsumer,
		Name:  key,
		Attrs: map[string]string{},
	}
}

var (
	srcA = Source{Key: "scan:/x/a/api", Label: "api"}
	srcB = Source{Key: "scan:/x/b/web", Label: "web"}
)

func storeRefEdge(consumer, secret graph.Node) graph.Edge {
	return graph.Edge{
		ID:         graph.EdgeID(consumer.ID, secret.ID, graph.EdgeReferences),
		Src:        consumer.ID,
		Dst:        secret.ID,
		Type:       graph.EdgeReferences,
		Direction:  graph.Directed,
		Confidence: 1.0,
		Provenance: graph.Provenance{RuleID: "structural", Evidence: []string{"references secrets.AWS_KEY"}},
	}
}

// storeOpenRun opens a fresh store and begins a run.
func storeOpenRun(t *testing.T) (*Store, int64) {
	t.Helper()
	s, err := Open(storeTempDB(t))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	runID, err := s.BeginRun("scan", []string{"x"})
	if err != nil {
		t.Fatalf("BeginRun: %v", err)
	}
	return s, runID
}

func storeLoad(t *testing.T, s *Store) *graph.Graph {
	t.Helper()
	g, err := s.LoadGraph()
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	return g
}

func TestStoreOpenCreatesFileWith0600(t *testing.T) {
	path := storeTempDB(t)
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat db: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("db perm = %o, want 600", perm)
	}
}

// The DSN is a SQLite URI, so '%', '?' and '#' in the path must not be decoded
// or cut, nor a leading "//" read as a host: SQLite has to open exactly the 0600
// file ensureFile prepared, with every pragma still applied.
func TestStoreOpenPathWithURIMetacharacters(t *testing.T) {
	for _, tc := range []struct{ lead, name string }{
		{"", "pct%41.db"},
		{"", "hash#frag.db"},
		{"", "q?mode=ro.db"},
		{"", "q?_pragma=foreign_keys(0)&x=.db"},
		{"/", "double-slash.db"},
	} {
		name := tc.name
		t.Run(tc.lead+name, func(t *testing.T) {
			dir := t.TempDir()
			path := tc.lead + filepath.Join(dir, name)
			s, err := Open(path)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if _, err := s.BeginRun("scan", nil); err != nil {
				t.Fatalf("BeginRun: %v", err)
			}

			var journal string
			var fk int
			if err := s.db.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil {
				t.Fatalf("journal_mode: %v", err)
			}
			if err := s.db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil {
				t.Fatalf("foreign_keys: %v", err)
			}
			if journal != "wal" || fk != 1 {
				t.Errorf("pragmas lost: journal_mode=%q foreign_keys=%d, want wal/1", journal, fk)
			}

			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("read dir: %v", err)
			}
			for _, e := range entries {
				if e.Name() != name && e.Name() != name+"-wal" && e.Name() != name+"-shm" {
					t.Errorf("sqlite wrote stray file %q, want only %q (+ -wal/-shm)", e.Name(), name)
				}
				info, err := e.Info()
				if err != nil {
					t.Fatalf("stat %s: %v", e.Name(), err)
				}
				if perm := info.Mode().Perm(); perm != 0o600 {
					t.Errorf("%s perm = %o, want 600", e.Name(), perm)
				}
			}

			// A stray file can land outside dir (a '#' in a parent dir cuts the
			// path there), so also prove the DB was written into path itself.
			if err := s.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat db: %v", err)
			}
			if info.Size() == 0 {
				t.Errorf("%s is empty: sqlite wrote the DB somewhere else", name)
			}
		})
	}
}

func TestSqliteURI(t *testing.T) {
	for in, want := range map[string]string{
		"./keyspan.db":  "file:./keyspan.db",
		`C:\data\k.db`:  `file:C:\data\k.db`,
		"/var/k.db":     "file:///var/k.db",
		"//srv/k.db":    "file:////srv/k.db",
		"/a%b?c#d&e.db": "file:///a%25b%3Fc%23d&e.db",
	} {
		if got := sqliteURI(in); got != want {
			t.Errorf("sqliteURI(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStoreSaltStableAcrossReopen(t *testing.T) {
	path := storeTempDB(t)
	s1, err := Open(path)
	if err != nil {
		t.Fatalf("open1: %v", err)
	}
	salt1 := append([]byte(nil), s1.Salt()...)
	if len(salt1) != 32 {
		t.Fatalf("salt len = %d, want 32", len(salt1))
	}
	s1.Close()

	s2, err := Open(path)
	if err != nil {
		t.Fatalf("open2: %v", err)
	}
	defer s2.Close()
	salt2 := s2.Salt()

	if string(salt1) != string(salt2) {
		t.Error("db salt must be stable across reopen")
	}
}

func TestStoreRoundTripNodesAndEdges(t *testing.T) {
	path := storeTempDB(t)
	s, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()

	runID, err := s.BeginRun("scan", []string{"./repo"})
	if err != nil {
		t.Fatalf("BeginRun: %v", err)
	}

	secret := storeSecretNode("aws_key", "fp123")
	consumer := storeConsumerNode("gha:ci.yml#build.deploy")
	edge := storeRefEdge(consumer, secret)
	if err := s.ReplaceSource(runID, srcA, []graph.Node{secret, consumer}, []graph.Edge{edge}); err != nil {
		t.Fatalf("ReplaceSource: %v", err)
	}

	g, err := s.LoadGraph()
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	got, ok := g.Node(secret.ID)
	if !ok {
		t.Fatal("secret not loaded")
	}
	if got.Fingerprint != "fp123" || got.Attrs["surface"] != "test" {
		t.Errorf("secret round-trip mismatch: %+v", got)
	}
	if len(g.Edges()) != 1 {
		t.Fatalf("edges loaded = %d, want 1", len(g.Edges()))
	}
	if g.Edges()[0].Provenance.RuleID != "structural" {
		t.Error("provenance did not round-trip")
	}
}

func TestStoreOrphanEdgeRejectedByFK(t *testing.T) {
	path := storeTempDB(t)
	s, _ := Open(path)
	defer s.Close()
	runID, _ := s.BeginRun("scan", []string{"x"})

	// Edge referencing nodes missing from its source must fail foreign-key
	// enforcement, and the whole call must write nothing.
	kept := storeSecretNode("kept", "")
	orphan := storeRefEdge(storeConsumerNode("ghost"), storeSecretNode("ghost", ""))
	if err := s.ReplaceSource(runID, srcA, []graph.Node{kept}, []graph.Edge{orphan}); err == nil {
		t.Fatal("expected FK violation for orphan edge, got nil")
	}
	if g := storeLoad(t, s); len(g.Nodes()) != 0 {
		t.Errorf("nodes = %d after a failed ReplaceSource, want 0", len(g.Nodes()))
	}
}

func TestStoreReplaceCorrelations(t *testing.T) {
	path := storeTempDB(t)
	s, _ := Open(path)
	defer s.Close()
	runID, _ := s.BeginRun("scan", []string{"x"})

	a := storeSecretNode("a", "")
	b := storeSecretNode("b", "")
	if err := s.ReplaceSource(runID, srcA, []graph.Node{a, b}, nil); err != nil {
		t.Fatalf("ReplaceSource: %v", err)
	}

	corr := graph.Edge{
		ID:         graph.EdgeID(a.ID, b.ID, graph.EdgeCorrelates),
		Src:        a.ID,
		Dst:        b.ID,
		Type:       graph.EdgeCorrelates,
		Direction:  graph.Undirected,
		Confidence: 0.55,
		Provenance: graph.Provenance{RuleID: "name-match"},
	}
	if err := s.ReplaceCorrelations(runID, []graph.Edge{corr}); err != nil {
		t.Fatalf("ReplaceCorrelations: %v", err)
	}

	// Replacing with an empty set must delete prior correlates only.
	if err := s.ReplaceCorrelations(runID, nil); err != nil {
		t.Fatalf("ReplaceCorrelations empty: %v", err)
	}
	g, _ := s.LoadGraph()
	for _, e := range g.Edges() {
		if e.Type == graph.EdgeCorrelates {
			t.Error("correlates edge should have been replaced/removed")
		}
	}
}

func TestStoreUserVersionMismatchErrors(t *testing.T) {
	path := storeTempDB(t)
	s, err := Open(path)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	s.Close()

	// Corrupt the schema version to simulate an incompatible DB.
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatalf("raw open: %v", err)
	}
	if _, err := db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatalf("bump version: %v", err)
	}
	db.Close()

	if _, err := Open(path); err == nil {
		t.Fatal("expected user_version mismatch error")
	} else if got := err.Error(); !strings.Contains(got, "delete the DB file") {
		t.Errorf("error %q should say to delete the DB file", got)
	}
}

func TestReplaceSourceRemovesOldRows(t *testing.T) {
	// Arrange: source A holds two secrets and a consumer; source B holds one secret.
	s, runID := storeOpenRun(t)
	kept, dropped := storeSecretNode("kept", ""), storeSecretNode("dropped", "")
	consumer := storeConsumerNode("gha:ci.yml#build.deploy")
	first := []graph.Node{kept, dropped, consumer}
	if err := s.ReplaceSource(runID, srcA, first, []graph.Edge{storeRefEdge(consumer, dropped)}); err != nil {
		t.Fatalf("ReplaceSource A: %v", err)
	}
	other := storeSecretNode("other", "")
	if err := s.ReplaceSource(runID, srcB, []graph.Node{other}, nil); err != nil {
		t.Fatalf("ReplaceSource B: %v", err)
	}

	// Act: replace A with only the kept secret.
	if err := s.ReplaceSource(runID, srcA, []graph.Node{kept}, nil); err != nil {
		t.Fatalf("ReplaceSource A again: %v", err)
	}

	// Assert
	g := storeLoad(t, s)
	for _, n := range []graph.Node{kept, other} {
		if _, ok := g.Node(n.ID); !ok {
			t.Errorf("node %s missing, want it kept", n.Name)
		}
	}
	for _, n := range []graph.Node{dropped, consumer} {
		if _, ok := g.Node(n.ID); ok {
			t.Errorf("node %s still present, want it removed", n.Name)
		}
	}
	if len(g.Edges()) != 0 {
		t.Errorf("edges = %d, want 0", len(g.Edges()))
	}
}

func TestReplaceSourceKeepsFingerprint(t *testing.T) {
	withFP := storeSecretNode("dup", "fp123")
	withoutFP := storeSecretNode("dup", "")
	withoutFP.Name = "dup-second"
	withoutFP.Attrs = map[string]string{"surface": "second"}
	for name, nodes := range map[string][]graph.Node{
		"fingerprint first": {withFP, withoutFP},
		"fingerprint last":  {withoutFP, withFP},
	} {
		t.Run(name, func(t *testing.T) {
			// Arrange
			s, runID := storeOpenRun(t)

			// Act
			if err := s.ReplaceSource(runID, srcA, nodes, nil); err != nil {
				t.Fatalf("ReplaceSource: %v", err)
			}

			// Assert: the first copy's name and attributes, and the fingerprint.
			g := storeLoad(t, s)
			got, ok := g.Node(withFP.ID)
			if !ok || len(g.Nodes()) != 1 {
				t.Fatalf("nodes = %d, want the one node", len(g.Nodes()))
			}
			if got.Fingerprint != "fp123" {
				t.Errorf("fingerprint = %q, want fp123", got.Fingerprint)
			}
			if got.Name != nodes[0].Name || got.Attrs["surface"] != nodes[0].Attrs["surface"] {
				t.Errorf("node = %+v, want the first copy's name and attrs", got)
			}
		})
	}
}

func TestReplaceSourceRejectsDuplicateLabel(t *testing.T) {
	// Arrange
	s, runID := storeOpenRun(t)
	stored := storeSecretNode("stored", "")
	if err := s.ReplaceSource(runID, srcA, []graph.Node{stored}, nil); err != nil {
		t.Fatalf("ReplaceSource A: %v", err)
	}
	sameLabel := Source{Key: "scan:/x/b/api", Label: srcA.Label}

	// Act
	err := s.ReplaceSource(runID, sameLabel, []graph.Node{storeSecretNode("new", "")}, nil)

	// Assert
	if !errors.Is(err, ErrLabelTaken) {
		t.Fatalf("err = %v, want ErrLabelTaken", err)
	}
	g := storeLoad(t, s)
	if _, ok := g.Node(stored.ID); !ok || len(g.Nodes()) != 1 {
		t.Errorf("nodes = %v, want only the stored node", g.Nodes())
	}
	if key, err := s.SourceKey(srcA.Label); err != nil || key != srcA.Key {
		t.Errorf("SourceKey = %q, %v; want %q", key, err, srcA.Key)
	}
}

func TestStoreRejectsVersionOneDatabase(t *testing.T) {
	// Arrange: a DB written by a build with schema version 1.
	path := storeTempDB(t)
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatalf("raw open: %v", err)
	}
	if _, err := db.Exec("PRAGMA user_version = 1"); err != nil {
		t.Fatalf("set version: %v", err)
	}
	db.Close()

	// Act
	_, err = Open(path)

	// Assert
	if err == nil || !strings.Contains(err.Error(), "delete the DB file") {
		t.Fatalf("err = %v, want it to say to delete the DB file", err)
	}
}
