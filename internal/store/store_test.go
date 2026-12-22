// SPDX-License-Identifier: Apache-2.0

// internal/store/store_test.go
package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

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

func storeReplace(s *Store, runID int64, src Source, nodes []graph.Node, edges []graph.Edge) error {
	_, err := s.ReplaceSources(runID, []SourceRows{{Source: src, Nodes: nodes, Edges: edges}}, noCorrelations)
	return err
}

func noCorrelations(*graph.Graph) []graph.Edge { return nil }

// storeLinkSecrets stands in for the correlator: it links every pair of secret
// nodes in the graph it is given.
func storeLinkSecrets(g *graph.Graph) []graph.Edge {
	var ids []string
	for _, n := range g.Nodes() {
		if n.Type == graph.NodeSecret {
			ids = append(ids, n.ID)
		}
	}
	sort.Strings(ids)
	var out []graph.Edge
	for i := range ids {
		for _, dst := range ids[i+1:] {
			out = append(out, graph.Edge{
				ID: graph.EdgeID(ids[i], dst, graph.EdgeCorrelates), Src: ids[i], Dst: dst,
				Type: graph.EdgeCorrelates, Direction: graph.Undirected, Confidence: 0.55,
				Provenance: graph.Provenance{RuleID: "test"},
			})
		}
	}
	return out
}

// storeSnapshot returns the loaded graph's nodes and edges, sorted by ID.
func storeSnapshot(t *testing.T, s *Store) ([]graph.Node, []graph.Edge) {
	t.Helper()
	g := storeLoad(t, s)
	nodes, edges := g.Nodes(), g.Edges()
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
	return nodes, edges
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
	if err := storeReplace(s, runID, srcA, []graph.Node{secret, consumer}, []graph.Edge{edge}); err != nil {
		t.Fatalf("write: %v", err)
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
	if err := storeReplace(s, runID, srcA, []graph.Node{kept}, []graph.Edge{orphan}); err == nil {
		t.Fatal("expected FK violation for orphan edge, got nil")
	}
	if g := storeLoad(t, s); len(g.Nodes()) != 0 {
		t.Errorf("nodes = %d after a failed write, want 0", len(g.Nodes()))
	}
}

func TestReplaceSourcesWithNoRowsReplacesCorrelations(t *testing.T) {
	// Arrange: two secrets, linked once.
	s, runID := storeOpenRun(t)
	if _, err := s.ReplaceSources(runID, []SourceRows{{Source: srcA, Nodes: []graph.Node{
		storeSecretNode("a", ""), storeSecretNode("b", ""),
	}}}, storeLinkSecrets); err != nil {
		t.Fatalf("ReplaceSources: %v", err)
	}

	// Act: replace only the correlations, with none.
	n, err := s.ReplaceSources(runID, nil, noCorrelations)

	// Assert
	if err != nil || n != 0 {
		t.Fatalf("ReplaceSources = %d, %v; want 0, nil", n, err)
	}
	for _, e := range storeLoad(t, s).Edges() {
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

func TestReplaceSourcesRemovesOldRows(t *testing.T) {
	// Arrange: source A holds two secrets and a consumer; source B holds one secret.
	s, runID := storeOpenRun(t)
	kept, dropped := storeSecretNode("kept", ""), storeSecretNode("dropped", "")
	consumer := storeConsumerNode("gha:ci.yml#build.deploy")
	first := []graph.Node{kept, dropped, consumer}
	if err := storeReplace(s, runID, srcA, first, []graph.Edge{storeRefEdge(consumer, dropped)}); err != nil {
		t.Fatalf("write A: %v", err)
	}
	other := storeSecretNode("other", "")
	if err := storeReplace(s, runID, srcB, []graph.Node{other}, nil); err != nil {
		t.Fatalf("write B: %v", err)
	}

	// Act: replace A with only the kept secret.
	if err := storeReplace(s, runID, srcA, []graph.Node{kept}, nil); err != nil {
		t.Fatalf("write A again: %v", err)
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

func TestReplaceSourcesKeepsFingerprint(t *testing.T) {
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
			if err := storeReplace(s, runID, srcA, nodes, nil); err != nil {
				t.Fatalf("write: %v", err)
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

func TestReplaceSourcesRejectsDuplicateLabel(t *testing.T) {
	// Arrange
	s, runID := storeOpenRun(t)
	stored := storeSecretNode("stored", "")
	if err := storeReplace(s, runID, srcA, []graph.Node{stored}, nil); err != nil {
		t.Fatalf("write A: %v", err)
	}
	sameLabel := Source{Key: "scan:/x/b/api", Label: srcA.Label}

	// Act
	err := storeReplace(s, runID, sameLabel, []graph.Node{storeSecretNode("new", "")}, nil)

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

func TestReplaceSourcesTakesOverTheReplacedLabel(t *testing.T) {
	// Arrange
	s, runID := storeOpenRun(t)
	old := storeSecretNode("old", "")
	if err := storeReplace(s, runID, srcA, []graph.Node{old}, nil); err != nil {
		t.Fatalf("write A: %v", err)
	}
	moved := Source{Key: "scan:/y/api", Label: srcA.Label}
	fresh := storeSecretNode("fresh", "")

	// Act
	_, err := s.ReplaceSources(runID, []SourceRows{{Source: moved, Replaces: srcA.Key, Nodes: []graph.Node{fresh}}}, noCorrelations)

	// Assert
	if err != nil {
		t.Fatalf("ReplaceSources: %v", err)
	}
	g := storeLoad(t, s)
	if _, ok := g.Node(fresh.ID); !ok || len(g.Nodes()) != 1 {
		t.Errorf("nodes = %v, want only the new source's node", g.Nodes())
	}
	if key, err := s.SourceKey(srcA.Label); err != nil || key != moved.Key {
		t.Errorf("SourceKey = %q, %v; want %q", key, err, moved.Key)
	}
}

func TestReplaceSourcesKeepsASourceThatNoLongerHoldsTheLabel(t *testing.T) {
	// Arrange: the old folder was renamed "other" after the takeover was planned.
	s, runID := storeOpenRun(t)
	live := storeSecretNode("live", "")
	renamed := Source{Key: srcA.Key, Label: "other"}
	if err := storeReplace(s, runID, renamed, []graph.Node{live}, nil); err != nil {
		t.Fatalf("write: %v", err)
	}
	moved := Source{Key: "scan:/y/api", Label: srcA.Label}

	// Act
	_, err := s.ReplaceSources(runID, []SourceRows{{Source: moved, Replaces: srcA.Key, Nodes: []graph.Node{storeSecretNode("new", "")}}}, noCorrelations)

	// Assert
	if !errors.Is(err, ErrLabelTaken) {
		t.Fatalf("err = %v, want ErrLabelTaken", err)
	}
	if _, ok := storeLoad(t, s).Node(live.ID); !ok {
		t.Error("the live source's node was deleted")
	}
	if key, err := s.SourceKey("other"); err != nil || key != srcA.Key {
		t.Errorf("SourceKey(other) = %q, %v; want %q", key, err, srcA.Key)
	}
}

func TestOpenRefusesOlderSchema(t *testing.T) {
	for _, version := range []string{"1", "2"} {
		t.Run(version, func(t *testing.T) {
			// Arrange: a DB written by a build with an older schema version.
			path := storeTempDB(t)
			db, err := sql.Open("sqlite", "file:"+path)
			if err != nil {
				t.Fatalf("raw open: %v", err)
			}
			if _, err := db.Exec("PRAGMA user_version = " + version); err != nil {
				t.Fatalf("set version: %v", err)
			}
			db.Close()

			// Act
			_, err = Open(path)

			// Assert
			if err == nil || !strings.Contains(err.Error(), "delete the DB file") {
				t.Fatalf("err = %v, want it to say to delete the DB file", err)
			}
		})
	}
}

func TestReplaceSourcesDropsCorrelationsToRemovedRows(t *testing.T) {
	// Arrange: two secrets in one source, linked.
	s, runID := storeOpenRun(t)
	kept, removed := storeSecretNode("kept", ""), storeSecretNode("removed", "")
	if _, err := s.ReplaceSources(runID, []SourceRows{{Source: srcA, Nodes: []graph.Node{kept, removed}}}, storeLinkSecrets); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Act: the source no longer holds the second secret.
	if _, err := s.ReplaceSources(runID, []SourceRows{{Source: srcA, Nodes: []graph.Node{kept}}}, storeLinkSecrets); err != nil {
		t.Fatalf("ReplaceSources: %v", err)
	}

	// Assert
	for _, e := range storeLoad(t, s).Edges() {
		if e.Src == removed.ID || e.Dst == removed.ID {
			t.Errorf("edge %s still links the removed node", e.ID)
		}
	}
}

func TestLoadGraphFirstSourceWins(t *testing.T) {
	// Arrange: both sources hold the same node and edge IDs; srcA's key sorts
	// first but is written last.
	s, runID := storeOpenRun(t)
	write := func(src Source, tag string) {
		secret := storeSecretNode("dup", "")
		secret.Name = "from-" + tag
		consumer := storeConsumerNode("gha:ci.yml#build.deploy")
		edge := storeRefEdge(consumer, secret)
		edge.Provenance.RuleID = tag
		if err := storeReplace(s, runID, src, []graph.Node{secret, consumer}, []graph.Edge{edge}); err != nil {
			t.Fatalf("write %s: %v", tag, err)
		}
	}
	write(srcB, "b")
	write(srcA, "a")

	// Act
	g := storeLoad(t, s)

	// Assert
	secret, _ := g.Node(storeSecretNode("dup", "").ID)
	if secret.Name != "from-a" {
		t.Errorf("node name = %q, want from-a", secret.Name)
	}
	if edges := g.Edges(); len(edges) != 1 || edges[0].Provenance.RuleID != "a" {
		t.Errorf("edges = %+v, want the one edge from source a", edges)
	}
}

func TestLoadGraphFillsFingerprintFromLaterSource(t *testing.T) {
	// srcA's key sorts first; only srcB's copy has a fingerprint.
	first := storeSecretNode("dup", "")
	later := storeSecretNode("dup", "fp123")
	later.Name = "dup-later"
	rowsA := SourceRows{Source: srcA, Nodes: []graph.Node{first}}
	rowsB := SourceRows{Source: srcB, Nodes: []graph.Node{later}}
	for name, rows := range map[string][]SourceRows{
		"first-sorting written first": {rowsA, rowsB},
		"first-sorting written last":  {rowsB, rowsA},
	} {
		t.Run(name, func(t *testing.T) {
			// Arrange
			s, runID := storeOpenRun(t)
			if _, err := s.ReplaceSources(runID, rows, noCorrelations); err != nil {
				t.Fatalf("ReplaceSources: %v", err)
			}

			// Act
			got, _ := storeLoad(t, s).Node(first.ID)

			// Assert
			if got.Fingerprint != "fp123" || got.Name != first.Name {
				t.Errorf("node = %+v, want name %q with fingerprint fp123", got, first.Name)
			}
		})
	}
}

func TestReplaceSourcesFailureLeavesDBUnchanged(t *testing.T) {
	// Arrange: one source with two linked secrets.
	s, runID := storeOpenRun(t)
	a, b := storeSecretNode("a", ""), storeSecretNode("b", "")
	if _, err := s.ReplaceSources(runID, []SourceRows{{Source: srcA, Nodes: []graph.Node{a, b}}}, storeLinkSecrets); err != nil {
		t.Fatalf("seed: %v", err)
	}
	nodesBefore, edgesBefore := storeSnapshot(t, s)

	// Act: the first source drops b; the second has an edge to a node it lacks.
	orphan := storeRefEdge(storeConsumerNode("ghost"), storeSecretNode("ghost", ""))
	_, err := s.ReplaceSources(runID, []SourceRows{
		{Source: srcA, Nodes: []graph.Node{a}},
		{Source: srcB, Nodes: []graph.Node{storeSecretNode("web", "")}, Edges: []graph.Edge{orphan}},
	}, storeLinkSecrets)

	// Assert
	if err == nil {
		t.Fatal("ReplaceSources succeeded, want the orphan edge rejected")
	}
	nodesAfter, edgesAfter := storeSnapshot(t, s)
	if !reflect.DeepEqual(nodesAfter, nodesBefore) || !reflect.DeepEqual(edgesAfter, edgesBefore) {
		t.Errorf("graph changed:\nbefore %+v %+v\nafter  %+v %+v", nodesBefore, edgesBefore, nodesAfter, edgesAfter)
	}
	if len(edgesAfter) != 1 || edgesAfter[0].Type != graph.EdgeCorrelates {
		t.Errorf("edges = %+v, want the one correlation kept", edgesAfter)
	}
	if key, _ := s.SourceKey(srcB.Label); key != "" {
		t.Errorf("source %q recorded after a failed write", srcB.Label)
	}
}

// Deleting a row in SQLite can leave its bytes in the file, and a user who
// shares the DB file would share the names a rescan had removed.
func TestReplacedRowsLeaveNoTraceInTheFile(t *testing.T) {
	// Arrange
	const marker = "ZZMARK"
	path := storeTempDB(t)
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	runID, err := s.BeginRun("scan", []string{"x"})
	if err != nil {
		t.Fatalf("BeginRun: %v", err)
	}
	var nodes []graph.Node
	for i := range 300 {
		nodes = append(nodes, storeSecretNode(fmt.Sprintf("%s-%d", marker, i), ""))
	}
	if err := storeReplace(s, runID, srcA, nodes, nil); err != nil {
		t.Fatalf("write: %v", err)
	}
	if n := len(storeLoad(t, s).Nodes()); n != len(nodes) {
		t.Fatalf("stored %d nodes, want %d", n, len(nodes))
	}

	// Act
	if err := storeReplace(s, runID, srcA, nil, nil); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Assert
	if n := storeFileCount(t, path, marker); n != 0 {
		t.Errorf("the file still holds %d copies of a deleted name", n)
	}
}

func TestForgetSourcesRemovesOnlyThatSource(t *testing.T) {
	// Arrange: both sources hold the shared node, and only B has its fingerprint.
	s, runID := storeOpenRun(t)
	shared, sharedFP := storeSecretNode("shared", ""), storeSecretNode("shared", "fp")
	onlyA, onlyB, consumer := storeSecretNode("only-a", ""), storeSecretNode("only-b", ""), storeConsumerNode("job")
	if _, err := s.ReplaceSources(runID, []SourceRows{
		{Source: srcA, Nodes: []graph.Node{shared, onlyA, consumer}, Edges: []graph.Edge{storeRefEdge(consumer, onlyA)}},
		{Source: srcB, Nodes: []graph.Node{sharedFP, onlyB}},
	}, storeLinkSecrets); err != nil {
		t.Fatalf("ReplaceSources: %v", err)
	}

	// Act: a label given twice is one source.
	n, err := s.ForgetSources(runID, []string{srcA.Label, srcA.Label}, storeLinkSecrets)

	// Assert
	if err != nil || n != 1 {
		t.Fatalf("ForgetSources = %d, %v; want 1 correlates edge", n, err)
	}
	nodes, edges := storeSnapshot(t, s)
	got := map[string]string{}
	for _, node := range nodes {
		got[node.Name] = node.Fingerprint
	}
	if want := map[string]string{"shared": "fp", "only-b": ""}; !reflect.DeepEqual(got, want) {
		t.Errorf("nodes = %v, want %v", got, want)
	}
	if len(edges) != 1 || edges[0].Type != graph.EdgeCorrelates {
		t.Errorf("edges = %v, want only the link between shared and only-b", edges)
	}
	if labels, err := s.Labels(); err != nil || !reflect.DeepEqual(labels, []string{srcB.Label}) {
		t.Errorf("Labels = %v, %v; want only %q", labels, err, srcB.Label)
	}
}

func TestForgetSourcesUnknownLabelChangesNothing(t *testing.T) {
	// Arrange
	s, runID := storeOpenRun(t)
	if _, err := s.ReplaceSources(runID, []SourceRows{{Source: srcA, Nodes: []graph.Node{
		storeSecretNode("a", ""), storeSecretNode("b", ""),
	}}}, storeLinkSecrets); err != nil {
		t.Fatalf("ReplaceSources: %v", err)
	}
	nodes, edges := storeSnapshot(t, s)

	// Act
	_, err := s.ForgetSources(runID, []string{srcA.Label, "unknown"}, storeLinkSecrets)

	// Assert
	if !errors.Is(err, ErrNoSource) {
		t.Fatalf("err = %v, want ErrNoSource", err)
	}
	if n, e := storeSnapshot(t, s); !reflect.DeepEqual(n, nodes) || !reflect.DeepEqual(e, edges) {
		t.Errorf("the graph changed: %v %v", n, e)
	}
}

// secure_delete does not clear the space SQLite frees when it splits an index
// page, so the path of a forgotten folder could stay in the file.
func TestForgetSourcesLeavesNoTraceInTheFile(t *testing.T) {
	// Arrange: sizes that leave copies of the path in the index pages.
	const marker = "/home/ZZMARK"
	path := storeTempDB(t)
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	runID, err := s.BeginRun("scan", []string{"."})
	if err != nil {
		t.Fatalf("BeginRun: %v", err)
	}
	var labels []string
	for i := range 9 {
		src := Source{Key: fmt.Sprintf("scan:/x/other-folder/%d", i), Label: fmt.Sprint(i)}
		if i%5 == 1 {
			src.Key = fmt.Sprintf("scan:%s/%d", marker, i)
			labels = append(labels, src.Label)
		}
		var nodes []graph.Node
		var edges []graph.Edge
		for j := range 60 + i*3 {
			secret, consumer := storeSecretNode(fmt.Sprintf("s-%d-%d", i, j), ""), storeConsumerNode(fmt.Sprintf("c-%d-%d", i, j))
			nodes = append(nodes, secret, consumer)
			edges = append(edges, storeRefEdge(consumer, secret))
		}
		if err := storeReplace(s, runID, src, nodes, edges); err != nil {
			t.Fatalf("write %s: %v", src.Key, err)
		}
	}

	// Act
	if _, err := s.ForgetSources(runID, labels, noCorrelations); err != nil {
		t.Fatalf("ForgetSources: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Assert
	if n := storeFileCount(t, path, marker); n != 0 {
		t.Errorf("the file still holds %d copies of a forgotten path", n)
	}
}

// storeFileCount counts text in the DB file at path and its -wal and -shm files.
func storeFileCount(t *testing.T, path, text string) (n int) {
	t.Helper()
	files, err := filepath.Glob(path + "*")
	if err != nil || len(files) == 0 {
		t.Fatalf("Glob = %v, %v", files, err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		n += bytes.Count(data, []byte(text))
	}
	return n
}

func TestOpenLeavesAnotherFileAlone(t *testing.T) {
	// Another program's database, optionally still open with its schema in the WAL.
	otherDB := func(pragmas string, stayOpen bool) func(*testing.T, string) {
		return func(t *testing.T, path string) {
			db, err := sql.Open("sqlite", sqliteURI(path))
			if err != nil {
				t.Fatal(err)
			}
			db.SetMaxOpenConns(1)
			if _, err := db.Exec(pragmas + "CREATE TABLE meta (id INTEGER); CREATE TABLE theirs (id INTEGER)"); err != nil {
				t.Fatal(err)
			}
			if stayOpen {
				t.Cleanup(func() { db.Close() })
			} else if err := db.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	tests := []struct {
		name   string
		create func(*testing.T, string)
	}{
		{"text", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("my notes"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"no version", otherDB("", false)},
		{"another version", otherDB("PRAGMA user_version=7;", false)},
		{"our version", otherDB(fmt.Sprintf("PRAGMA user_version=%d;", schemaVersion), false)},
		{"one byte", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"closed WAL", otherDB("PRAGMA journal_mode=WAL;", false)},
		{"schema in the WAL", otherDB("PRAGMA journal_mode=WAL;", true)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			path := filepath.Join(t.TempDir(), "other")
			tt.create(t, path)
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(path, link); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			filesBefore := storeDirNames(t, path)

			// Act
			if s, err := Open(link); err == nil {
				s.Close()
				t.Error("Open accepted a link to a file that is not a keyspan database")
			}
			s, err := Open(path)

			// Assert
			if err == nil {
				s.Close()
				t.Fatal("Open accepted a file that is not a keyspan database")
			}
			if !strings.Contains(err.Error(), "not a keyspan database") || strings.Contains(err.Error(), "delete") {
				t.Errorf("error = %q, want it to say what the file is not, and never to delete it", err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) || info.Mode().Perm() != 0o644 {
				t.Errorf("file changed: same content %v, mode %v", bytes.Equal(before, after), info.Mode().Perm())
			}
			if got := storeDirNames(t, path); !reflect.DeepEqual(got, filesBefore) {
				t.Errorf("files beside it = %v, want %v", got, filesBefore)
			}
		})
	}
}

func TestOpenRefusesAPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		s, err := Open(path)
		if err == nil {
			s.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Open accepted a pipe")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Open hangs on a pipe")
	}
}

func TestOpenUsesAnExistingEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.db")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestOpenRecoversANewDBWhoseSchemaIsInTheWAL(t *testing.T) {
	// Arrange: a copy taken before the first checkpoint, as after a crash.
	src := filepath.Join(t.TempDir(), "src.db")
	s, err := Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	crashed := filepath.Join(t.TempDir(), "crashed.db")
	for _, suffix := range []string{"", "-wal"} {
		content, err := os.ReadFile(src + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(crashed+suffix, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Act
	again, err := Open(crashed)

	// Assert
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer again.Close()
	if !bytes.Equal(again.Salt(), s.Salt()) {
		t.Error("the salt changed")
	}
}

// storeDirNames lists the folder path is in.
func storeDirNames(t *testing.T, path string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestConcurrentFirstOpensShareOneDB(t *testing.T) {
	for range 5 {
		// Arrange
		path := filepath.Join(t.TempDir(), "new.db")
		const openers = 6
		salts, errs := make([]string, openers), make([]error, openers)
		var wg sync.WaitGroup

		// Act
		for i := range openers {
			wg.Go(func() {
				s, err := Open(path)
				if err != nil {
					errs[i] = err
					return
				}
				salts[i] = string(s.Salt())
				errs[i] = s.Close()
			})
		}
		wg.Wait()

		// Assert
		for i := range openers {
			if errs[i] != nil {
				t.Fatalf("Open: %v", errs[i])
			}
			if salts[i] != salts[0] {
				t.Fatal("two openers got different salts")
			}
		}
	}
}

func TestOpenGivesASaltToADBWithoutOne(t *testing.T) {
	// An older version that was stopped while it created the DB leaves this.
	path := filepath.Join(t.TempDir(), "k.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("DELETE FROM meta"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		s, err := Open(path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if len(s.Salt()) != saltBytes {
			t.Errorf("salt has %d bytes, want %d", len(s.Salt()), saltBytes)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoadGraphIsNeverHalfWritten(t *testing.T) {
	// Arrange: a writer that swaps one linked pair of nodes for another.
	path := filepath.Join(t.TempDir(), "k.db")
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	reader, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	pair := func(i int) []SourceRows {
		a, b := fmt.Sprintf("a%d", i%2), fmt.Sprintf("b%d", i%2)
		return []SourceRows{{Source: Source{Key: "scan:x", Label: "x"},
			Nodes: []graph.Node{{ID: a, Type: graph.NodeConsumer}, {ID: b, Type: graph.NodeSecret}},
			Edges: []graph.Edge{{ID: a + b, Src: a, Dst: b, Type: graph.EdgeInjects}}}}
	}
	run, err := writer.BeginRun("scan", nil)
	if err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if _, err := writer.ReplaceSources(run, pair(i), func(*graph.Graph) []graph.Edge { return nil }); err != nil {
				done <- err
				return
			}
		}
	}()

	// Act and assert
	for range 500 {
		g, err := reader.LoadGraph()
		if err != nil {
			t.Errorf("LoadGraph: %v", err)
			break
		}
		for _, e := range g.Edges() {
			if _, ok := g.Node(e.Src); !ok {
				t.Fatalf("edge %s was read without its nodes", e.ID)
			}
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Errorf("writer: %v", err)
	}
}
