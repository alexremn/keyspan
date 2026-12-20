// SPDX-License-Identifier: Apache-2.0

// internal/correlate/fingerprint_test.go
package correlate

import (
	"fmt"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
)

func secretNode(t *testing.T, name, fp string) graph.Node {
	t.Helper()
	return graph.Node{
		ID:          graph.NodeID(graph.NodeSecret, name),
		Type:        graph.NodeSecret,
		Name:        name,
		Fingerprint: fp,
		Attrs:       map[string]string{},
	}
}

func TestCorrelateFingerprintMatchPositive(t *testing.T) {
	// Arrange
	g := graph.New()
	a := secretNode(t, "aws-key-a", "deadbeefdeadbeefdeadbeefdeadbeef")
	b := secretNode(t, "aws-key-b", "deadbeefdeadbeefdeadbeefdeadbeef")
	g.AddNode(a)
	g.AddNode(b)
	rule := fingerprintMatch{}

	// Act
	edges := rule.Apply(g)

	// Assert
	if rule.ID() != "fingerprint-match" {
		t.Fatalf("ID = %q, want fingerprint-match", rule.ID())
	}
	if len(edges) != 1 {
		t.Fatalf("got %d edges, want 1", len(edges))
	}
	e := edges[0]
	if e.Type != graph.EdgeCorrelates {
		t.Errorf("Type = %q, want correlates", e.Type)
	}
	if e.Direction != graph.Undirected {
		t.Errorf("Direction = %q, want undirected", e.Direction)
	}
	if e.Confidence != graph.ConfFingerprintMatch {
		t.Errorf("Confidence = %v, want %v", e.Confidence, graph.ConfFingerprintMatch)
	}
	if e.Provenance.RuleID != "fingerprint-match" {
		t.Errorf("Provenance.RuleID = %q, want fingerprint-match", e.Provenance.RuleID)
	}
	if len(e.Provenance.MatchedTokens) != 1 || e.Provenance.MatchedTokens[0] != "deadbeefdeadbeefdeadbeefdeadbeef" {
		t.Errorf("MatchedTokens = %v, want [fingerprint]", e.Provenance.MatchedTokens)
	}
	wantID := graph.EdgeID(a.ID, b.ID, graph.EdgeCorrelates)
	if e.Src == a.ID && e.Dst == b.ID {
		if e.ID != wantID {
			t.Errorf("ID = %q, want %q", e.ID, wantID)
		}
	}
}

func TestCorrelateFingerprintMatchNegative(t *testing.T) {
	// Arrange: different fingerprints + an empty-fingerprint node
	g := graph.New()
	g.AddNode(secretNode(t, "key-a", "deadbeefdeadbeefdeadbeefdeadbeef"))
	g.AddNode(secretNode(t, "key-b", "cafebabecafebabecafebabecafebabe"))
	g.AddNode(secretNode(t, "key-c", "")) // empty fp must never join
	rule := fingerprintMatch{}

	// Act
	edges := rule.Apply(g)

	// Assert
	if len(edges) != 0 {
		t.Fatalf("got %d edges, want 0", len(edges))
	}
}

func TestCorrelateFingerprintMatchEmptyShared(t *testing.T) {
	// Arrange: two nodes sharing an EMPTY fingerprint must NOT correlate
	g := graph.New()
	g.AddNode(secretNode(t, "empty-a", ""))
	g.AddNode(secretNode(t, "empty-b", ""))
	rule := fingerprintMatch{}

	// Act
	edges := rule.Apply(g)

	// Assert
	if len(edges) != 0 {
		t.Fatalf("empty fingerprints correlated: got %d edges, want 0", len(edges))
	}
}

// clusterAt reports whether every node in ids reaches every other at minConf.
func clusterAt(g *graph.Graph, ids []string, minConf float64) bool {
	for _, id := range ids {
		if len(g.BlastRadius(id, minConf).Cluster) != len(ids) {
			return false
		}
	}
	return true
}

// correlated builds a graph of nodes plus the edges Correlate computes for it.
func correlated(nodes []graph.Node) (*graph.Graph, []graph.Edge) {
	g := graph.New()
	for _, n := range nodes {
		g.AddNode(n)
	}
	edges := Correlate(g, Options{})
	for _, e := range edges {
		g.AddEdge(e)
	}
	return g, edges
}

func TestSameValueLinksAsStar(t *testing.T) {
	// Arrange: 200 differently named secrets with one value.
	var nodes []graph.Node
	var ids []string
	for i := 0; i < 200; i++ {
		n := secretNode(t, fmt.Sprintf("SECRET_%03d", i), "deadbeefdeadbeefdeadbeefdeadbeef")
		nodes = append(nodes, n)
		ids = append(ids, n.ID)
	}

	// Act
	g, edges := correlated(nodes)

	// Assert
	if len(edges) != 199 {
		t.Fatalf("edges = %d, want 199", len(edges))
	}
	if !clusterAt(g, ids, graph.ConfFingerprintMatch) {
		t.Errorf("not every pair is connected at %v", graph.ConfFingerprintMatch)
	}
	if n := len(g.BlastRadius(ids[0], 0.96).Cluster); n != 1 {
		t.Errorf("cluster at 0.96 = %d secrets, want only the start", n)
	}
}

func TestSameValuePairInNameGroupJoinsAtFingerprintConfidence(t *testing.T) {
	// Arrange: a and b share a name and a value; c shares only the value and has
	// the lowest id, so the fingerprint and name groups have different hubs.
	mk := func(id, name string) graph.Node {
		n := secretNode(t, name, "deadbeefdeadbeefdeadbeefdeadbeef")
		n.ID = id
		return n
	}
	a, b, c := mk("id-a", "DB_PASSWORD"), mk("id-b", "DB_PASSWORD"), mk("id-0", "OTHER_NAME")

	// Act
	g, _ := correlated([]graph.Node{a, b, c})

	// Assert
	if !clusterAt(g, []string{a.ID, b.ID, c.ID}, graph.ConfFingerprintMatch) {
		t.Errorf("a and b are not connected at %v", graph.ConfFingerprintMatch)
	}
}
