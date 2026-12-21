// SPDX-License-Identifier: Apache-2.0

// internal/correlate/fingerprint.go
package correlate

import "github.com/alexremn/keyspan/internal/graph"

// fingerprintMatch correlates Secret nodes that share a non-empty
// value-fingerprint, each to the one with the lowest ID. Fingerprints are
// salted HMAC hashes (never raw values), so MatchedTokens carries hashes only.
// Highest-confidence rule (0.95).
type fingerprintMatch struct{}

func (fingerprintMatch) ID() string { return graph.RuleFingerprintMatch }

func (r fingerprintMatch) Apply(g *graph.Graph) []graph.Edge {
	// Bucket Secret nodes by their non-empty fingerprint.
	byFP := map[string][]graph.Node{}
	for _, n := range g.Nodes() {
		if n.Type != graph.NodeSecret || n.Fingerprint == "" {
			continue
		}
		byFP[n.Fingerprint] = append(byFP[n.Fingerprint], n)
	}

	var edges []graph.Edge
	for fp, nodes := range byFP {
		edges = append(edges, linkToLowest(nodes, func(hub, n graph.Node) graph.Edge {
			return r.edge(hub, n, fp)
		})...)
	}
	return edges
}

func (r fingerprintMatch) edge(a, b graph.Node, fp string) graph.Edge {
	return graph.Edge{
		ID:         graph.EdgeID(a.ID, b.ID, graph.EdgeCorrelates),
		Src:        a.ID,
		Dst:        b.ID,
		Type:       graph.EdgeCorrelates,
		Direction:  graph.Undirected,
		Confidence: graph.ConfFingerprintMatch,
		Provenance: graph.Provenance{
			RuleID:        r.ID(),
			Evidence:      []string{"shared value-fingerprint"},
			MatchedTokens: []string{fp},
		},
	}
}
