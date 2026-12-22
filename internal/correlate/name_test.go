// SPDX-License-Identifier: Apache-2.0

// internal/correlate/name_test.go
package correlate

import (
	"fmt"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
)

func TestCorrelateNameMatchDefaultGrade(t *testing.T) {
	// Arrange: names equal under default name-grade (lowercase + strip -_.)
	g := graph.New()
	a := secretNode(t, "AWS_ACCESS_KEY_ID", "")
	b := secretNode(t, "aws-access-key-id", "")
	g.AddNode(a)
	g.AddNode(b)
	rule := nameMatch{aggressive: false}

	// Act
	edges := rule.Apply(g)

	// Assert
	if rule.ID() != "name-match" {
		t.Fatalf("ID = %q, want name-match", rule.ID())
	}
	if len(edges) != 1 {
		t.Fatalf("got %d edges, want 1", len(edges))
	}
	e := edges[0]
	if e.Type != graph.EdgeCorrelates || e.Direction != graph.Undirected {
		t.Errorf("type/dir = %q/%q, want correlates/undirected", e.Type, e.Direction)
	}
	if e.Confidence != graph.ConfNameMatch {
		t.Errorf("Confidence = %v, want %v", e.Confidence, graph.ConfNameMatch)
	}
	if graph.BandOf(e.Confidence) != graph.BandLow {
		t.Errorf("band = %q, want low", graph.BandOf(e.Confidence))
	}
	if e.Provenance.RuleID != "name-match" {
		t.Errorf("RuleID = %q, want name-match", e.Provenance.RuleID)
	}
	if len(e.Provenance.MatchedTokens) != 2 {
		t.Errorf("MatchedTokens = %v, want both names", e.Provenance.MatchedTokens)
	}
}

func TestCorrelateNameMatchAggressiveOffKeepsDistinct(t *testing.T) {
	// Arrange: differ only by an enumerated prefix; with aggressive OFF they
	// must stay distinct (grade strips -_. but not prod_).
	g := graph.New()
	g.AddNode(secretNode(t, "prod_db_password", ""))
	g.AddNode(secretNode(t, "db_password", ""))
	rule := nameMatch{aggressive: false}

	// Act
	edges := rule.Apply(g)

	// Assert
	if len(edges) != 0 {
		t.Fatalf("aggressive-off correlated prefixed names: got %d, want 0", len(edges))
	}
}

func TestCorrelateNameMatchAggressiveOnJoins(t *testing.T) {
	// Arrange: same pair, aggressive ON strips prod_ prefix → match.
	g := graph.New()
	g.AddNode(secretNode(t, "prod_db_password", ""))
	g.AddNode(secretNode(t, "db_password", ""))
	rule := nameMatch{aggressive: true}

	// Act
	edges := rule.Apply(g)

	// Assert: still Low band even when aggressive.
	if len(edges) != 1 {
		t.Fatalf("aggressive-on did not join: got %d, want 1", len(edges))
	}
	if graph.BandOf(edges[0].Confidence) != graph.BandLow {
		t.Errorf("aggressive match band = %q, want low (capped 0.55)", graph.BandOf(edges[0].Confidence))
	}
}

func TestCorrelateNameMatchEmptyNameSkipped(t *testing.T) {
	// Arrange: a Secret keyed by fingerprint has an empty graded name; two such
	// nodes must NOT correlate by name.
	g := graph.New()
	g.AddNode(graph.Node{ID: "n1", Type: graph.NodeSecret, Name: "", Attrs: map[string]string{}})
	g.AddNode(graph.Node{ID: "n2", Type: graph.NodeSecret, Name: "  ", Attrs: map[string]string{}})
	rule := nameMatch{aggressive: false}

	// Act
	edges := rule.Apply(g)

	// Assert
	if len(edges) != 0 {
		t.Fatalf("empty graded names correlated: got %d, want 0", len(edges))
	}
}

func TestCorrelateNameMatchSkipsRuleNamedFindings(t *testing.T) {
	// Arrange: two findings named after their rule, and one named by its match.
	g := graph.New()
	for _, key := range []string{"a", "b"} {
		n := secretNode(t, "generic-api-key", "")
		n.ID = graph.NodeID(graph.NodeSecret, "finding:gitleaks:"+key)
		n.Attrs["name_source"] = "rule"
		g.AddNode(n)
	}
	named := secretNode(t, "generic_api_key", "")
	named.Attrs["name_source"] = "match"
	g.AddNode(named)

	// Act
	edges := nameMatch{}.Apply(g)

	// Assert
	if len(edges) != 0 {
		t.Fatalf("rule-named findings correlated: got %d edges, want 0", len(edges))
	}
}

func TestCorrelateNameMatchLinksGroupAsStar(t *testing.T) {
	// Arrange: five secrets with one name in different scopes.
	var nodes []graph.Node
	var ids []string
	for i := 0; i < 5; i++ {
		n := secretNode(t, "DATABASE_PASSWORD", "")
		n.ID = graph.NodeID(graph.NodeSecret, fmt.Sprintf("gha:repo%d/DATABASE_PASSWORD", i))
		nodes = append(nodes, n)
		ids = append(ids, n.ID)
	}

	// Act
	g, edges := correlated(nodes)

	// Assert: n-1 edges; every pair joins at exactly 0.55, not above.
	if len(edges) != 4 {
		t.Fatalf("edges = %d, want 4", len(edges))
	}
	if !clusterAt(g, ids, graph.ConfNameMatch) {
		t.Errorf("not every pair is connected at %v", graph.ConfNameMatch)
	}
	if len(g.BlastRadius(ids[0], 0.56).Cluster) != 1 {
		t.Errorf("pairs connected above %v", graph.ConfNameMatch)
	}
}

func TestNameMatchHubIsNotABackendKey(t *testing.T) {
	// A key as the hub would give its link to the Secret built from it the same
	// edge ID as reference-chain, which wins, and the name link would be lost.
	node := func(id, surface, source string) graph.Node {
		attrs := map[string]string{"surface": surface}
		if source != "" {
			attrs["name_source"] = source
		}
		return graph.Node{ID: id, Type: graph.NodeSecret, Name: "db", Attrs: attrs}
	}
	key, key2, secret, finding := node("1", "store", ""), node("2", "terraform", ""), node("3", "k8s", ""), node("0", "", "match")
	for _, tt := range []struct {
		name  string
		nodes []graph.Node
		want  string
	}{
		{"a secret before keys", []graph.Node{key, key2, secret, finding}, secret.ID},
		{"a key before findings", []graph.Node{finding, key2, key}, key.ID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := graph.New()
			for _, n := range tt.nodes {
				g.AddNode(n)
			}
			edges := nameMatch{}.Apply(g)
			if len(edges) != len(tt.nodes)-1 {
				t.Fatalf("got %d edges, want %d", len(edges), len(tt.nodes)-1)
			}
			for _, e := range edges {
				if e.Src != tt.want {
					t.Errorf("hub = %s, want %s", e.Src, tt.want)
				}
			}
		})
	}
}

func TestNameMatchSkipsASecretWithoutAName(t *testing.T) {
	// Every Terraform module can have a secret at the same address.
	node := func(id, name, unnamed string) graph.Node {
		attrs := map[string]string{"surface": "terraform"}
		if unnamed != "" {
			attrs["unnamed"] = unnamed
		}
		return graph.Node{ID: id, Type: graph.NodeSecret, Name: name, Attrs: attrs}
	}
	for _, tt := range []struct {
		name, unnamed string
		want          int
	}{{"addresses", "true", 0}, {"names", "", 1}} {
		t.Run(tt.name, func(t *testing.T) {
			g := graph.New()
			g.AddNode(node("1", "aws_secretsmanager_secret.this", tt.unnamed))
			g.AddNode(node("2", "aws_secretsmanager_secret.this", tt.unnamed))
			if edges := (nameMatch{}).Apply(g); len(edges) != tt.want {
				t.Errorf("got %d edges, want %d", len(edges), tt.want)
			}
		})
	}
}
