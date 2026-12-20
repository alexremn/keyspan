// SPDX-License-Identifier: Apache-2.0

package render

import (
	"bytes"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
)

func humanFixtureResult() graph.QueryResult {
	start := graph.Node{ID: "s1", Type: graph.NodeSecret, Name: "AWS_ACCESS_KEY_ID"}
	consumer := graph.Node{ID: "c1", Type: graph.NodeConsumer, Name: "gha:ci.yml#build.deploy"}
	chain := []graph.Edge{{
		Type:       graph.EdgeReferences,
		Confidence: 1.0,
		Provenance: graph.Provenance{
			RuleID:    "references",
			Evidence:  []string{"workflow references secrets.AWS_ACCESS_KEY_ID"},
			Locations: []graph.Location{{File: ".github/workflows/ci.yml", Line: 20, Surface: "gha"}},
		},
	}}
	return graph.QueryResult{
		Start:   start,
		Cluster: []graph.Node{start},
		Consumers: []graph.ConsumerHit{{
			Node:       consumer,
			Confidence: 1.0,
			Band:       graph.BandHigh,
			Chain:      chain,
		}},
	}
}

func TestHumanRenderTreeShowsConsumerAndBand(t *testing.T) {
	// Arrange
	r := &humanRenderer{}
	var buf bytes.Buffer

	// Act
	if err := r.Render(&buf, humanFixtureResult(), Options{}); err != nil {
		t.Fatalf("Render: %v", err)
	}

	// Assert
	out := buf.String()
	if !strings.Contains(out, "AWS_ACCESS_KEY_ID") {
		t.Fatalf("expected start secret name in output:\n%s", out)
	}
	if !strings.Contains(out, "gha:ci.yml#build.deploy") {
		t.Fatalf("expected consumer name in output:\n%s", out)
	}
	if !strings.Contains(out, "high") {
		t.Fatalf("expected band 'high' in output:\n%s", out)
	}
	if !strings.Contains(out, "references") {
		t.Fatalf("expected one-line provenance ruleID in output:\n%s", out)
	}
}

func TestHumanRenderOmitsLocationsByDefault(t *testing.T) {
	// Arrange
	r := &humanRenderer{}
	var buf bytes.Buffer

	// Act
	if err := r.Render(&buf, humanFixtureResult(), Options{}); err != nil {
		t.Fatalf("Render: %v", err)
	}

	// Assert: redaction-safe default omits File:Line
	if strings.Contains(buf.String(), ".github/workflows/ci.yml") {
		t.Fatalf("locations must be omitted unless IncludeLocations is set:\n%s", buf.String())
	}
}

func TestHumanRenderShowsLocationsWhenRequested(t *testing.T) {
	// Arrange
	r := &humanRenderer{}
	var buf bytes.Buffer

	// Act
	if err := r.Render(&buf, humanFixtureResult(), Options{IncludeLocations: true}); err != nil {
		t.Fatalf("Render: %v", err)
	}

	// Assert
	out := buf.String()
	if !strings.Contains(out, ".github/workflows/ci.yml:20") {
		t.Fatalf("expected File:Line when IncludeLocations set:\n%s", out)
	}
}

func humanFixtureResultWithOwners() graph.QueryResult {
	start := graph.Node{ID: "s1", Type: graph.NodeSecret, Name: "AWS_ACCESS_KEY_ID"}
	consumer := graph.Node{ID: "c1", Type: graph.NodeConsumer, Name: "gha:ci.yml#build.deploy"}
	chain := []graph.Edge{{
		Type:       graph.EdgeReferences,
		Confidence: 1.0,
		Provenance: graph.Provenance{
			RuleID:   "references",
			Evidence: []string{"workflow references secrets.AWS_ACCESS_KEY_ID"},
		},
	}}
	owners := []graph.Node{
		{ID: "o1", Type: graph.NodeOwner, Name: "prod"},
		{ID: "o2", Type: graph.NodeOwner, Name: "staging"},
	}
	return graph.QueryResult{
		Start:   start,
		Cluster: []graph.Node{start},
		Consumers: []graph.ConsumerHit{{
			Node:       consumer,
			Confidence: 1.0,
			Band:       graph.BandHigh,
			Chain:      chain,
			Owners:     owners,
		}},
	}
}

func TestHumanRenderShowsOwnersWhenPresent(t *testing.T) {
	// Arrange
	r := &humanRenderer{}
	var buf bytes.Buffer

	// Act
	if err := r.Render(&buf, humanFixtureResultWithOwners(), Options{}); err != nil {
		t.Fatalf("Render: %v", err)
	}

	// Assert
	out := buf.String()
	if !strings.Contains(out, "owners: prod, staging") {
		t.Fatalf("expected 'owners: prod, staging' line in output:\n%s", out)
	}
}

func TestHumanRenderOmitsOwnersLineWhenEmpty(t *testing.T) {
	// Arrange: fixture has no Owners
	r := &humanRenderer{}
	var buf bytes.Buffer

	// Act
	if err := r.Render(&buf, humanFixtureResult(), Options{}); err != nil {
		t.Fatalf("Render: %v", err)
	}

	// Assert
	out := buf.String()
	if strings.Contains(out, "owners:") {
		t.Fatalf("expected no owners line when Owners is empty:\n%s", out)
	}
}

// humanResultInRepos returns a result with one consumer per repo given.
func humanResultInRepos(repos ...string) graph.QueryResult {
	start := graph.Node{ID: "s1", Type: graph.NodeSecret, Name: "TOKEN"}
	r := graph.QueryResult{Start: start, Cluster: []graph.Node{start}}
	for i, repo := range repos {
		r.Consumers = append(r.Consumers, graph.ConsumerHit{
			Node: graph.Node{
				ID: "c" + repo + string(rune('0'+i)), Type: graph.NodeConsumer,
				Name: "gha:.github/workflows/ci.yml#build.deploy", Attrs: map[string]string{"repo": repo},
			},
			Confidence: 1.0,
			Band:       graph.BandHigh,
		})
	}
	return r
}

func TestHumanRenderNamesReposWhenSeveral(t *testing.T) {
	tests := []struct {
		name  string
		repos []string
		want  []string
	}{
		{"one repo", []string{"shop", "shop"}, nil},
		{"two repos", []string{"shop", "billing"}, []string{"  │    repo: shop\n", "  │    repo: billing\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			var buf bytes.Buffer

			// Act
			if err := (&humanRenderer{}).Render(&buf, humanResultInRepos(tt.repos...), Options{}); err != nil {
				t.Fatalf("Render: %v", err)
			}

			// Assert
			out := buf.String()
			if got := strings.Count(out, "repo: "); got != len(tt.want) {
				t.Errorf("repo lines = %d, want %d:\n%s", got, len(tt.want), out)
			}
			for _, line := range tt.want {
				if !strings.Contains(out, line) {
					t.Errorf("missing %q:\n%s", line, out)
				}
			}
		})
	}
}

func TestHumanRenderEscapesControlCharsInNames(t *testing.T) {
	// Arrange: secret, consumer and owner names carrying an ESC byte.
	res := humanFixtureResult()
	res.Start.Name = "KEY\x1b[2J"
	res.Consumers[0].Node.Name = "gha:ci.yml#job\x1b[31m"
	res.Consumers[0].Owners = []graph.Node{{Type: graph.NodeOwner, Name: "@team\x1b]0;x"}}
	var buf bytes.Buffer

	// Act
	if err := (&humanRenderer{}).Render(&buf, res, Options{}); err != nil {
		t.Fatalf("Render: %v", err)
	}

	// Assert
	if strings.ContainsRune(buf.String(), 0x1b) {
		t.Errorf("ESC byte reached the output:\n%q", buf.String())
	}
}

func TestHumanRenderEscapesControlCharsInProvenance(t *testing.T) {
	// Arrange: rule id, evidence and location file carrying ESC bytes.
	res := humanFixtureResult()
	p := &res.Consumers[0].Chain[0].Provenance
	p.RuleID = "rule\x1b[2J"
	p.Evidence = []string{"secrets.X referenced in a\x1b[31m.yml"}
	p.Locations = []graph.Location{{File: "dir\x1b]0;x/ci.yml", Line: 3}}
	var buf bytes.Buffer

	// Act
	if err := (&humanRenderer{}).Render(&buf, res, Options{IncludeLocations: true}); err != nil {
		t.Fatalf("Render: %v", err)
	}

	// Assert
	if strings.ContainsRune(buf.String(), 0x1b) {
		t.Errorf("ESC byte reached the output:\n%q", buf.String())
	}
}

func TestHumanRenderKeepsPlainSpacesInNames(t *testing.T) {
	// Arrange
	res := humanFixtureResult()
	res.Consumers[0].Node.Name = "prod/Deployment/api [api]"
	var buf bytes.Buffer

	// Act
	if err := (&humanRenderer{}).Render(&buf, res, Options{}); err != nil {
		t.Fatalf("Render: %v", err)
	}

	// Assert
	if !strings.Contains(buf.String(), "├─ prod/Deployment/api [api]  [") {
		t.Errorf("name with spaces was altered:\n%s", buf.String())
	}
}
