// SPDX-License-Identifier: Apache-2.0

// internal/correlate/name.go
package correlate

import (
	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/normalize"
)

// nameMatch correlates Secret nodes whose names are equal under name-grade
// normalization (§6), each to the one with the lowest ID. Confidence is fixed
// Low (0.55); aggressive matches are still capped at that band. MatchedTokens
// carries the two raw names (names are references, not credential values).
type nameMatch struct {
	aggressive bool
}

func (nameMatch) ID() string { return graph.RuleNameMatch }

func (r nameMatch) Apply(g *graph.Graph) []graph.Edge {
	// Bucket Secret nodes by their graded name; skip nodes with an empty grade.
	byGrade := map[string][]graph.Node{}
	for _, n := range g.Nodes() {
		// A finding named after its rule says nothing about which secret it is.
		// Nor does the address of a Terraform secret whose name is not known.
		if n.Type != graph.NodeSecret || n.Attrs["name_source"] == "rule" || n.Attrs["unnamed"] != "" {
			continue
		}
		grade := normalize.NameGrade(n.Name, r.aggressive)
		if grade == "" {
			continue
		}
		byGrade[grade] = append(byGrade[grade], n)
	}

	var edges []graph.Edge
	for _, nodes := range byGrade {
		edges = append(edges, linkToLowest(nodes, r.edge)...)
	}
	return edges
}

func (r nameMatch) edge(a, b graph.Node) graph.Edge {
	return graph.Edge{
		ID:         graph.EdgeID(a.ID, b.ID, graph.EdgeCorrelates),
		Src:        a.ID,
		Dst:        b.ID,
		Type:       graph.EdgeCorrelates,
		Direction:  graph.Undirected,
		Confidence: graph.ConfNameMatch,
		Provenance: graph.Provenance{
			RuleID:        r.ID(),
			Evidence:      []string{"names match under name-grade normalization"},
			MatchedTokens: []string{a.Name, b.Name},
		},
	}
}
