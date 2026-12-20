// SPDX-License-Identifier: Apache-2.0

package render

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
)

const linkFingerprint = "f1f2f3f4f5f6f7f8f9f0f1f2f3f4f5f6"

// linkedResult has DATABASE_PASSWORD linked to database-password by the given
// rule, and two consumers that reach the start through that link.
func linkedResult(rule string, conf float64, tokens []string) graph.QueryResult {
	start := graph.Node{ID: "s1", Type: graph.NodeSecret, Name: "DATABASE_PASSWORD", Fingerprint: linkFingerprint}
	other := graph.Node{ID: "s2", Type: graph.NodeSecret, Name: "database-password", Fingerprint: linkFingerprint}
	link := graph.Edge{
		ID: "e-link", Src: other.ID, Dst: start.ID, Type: graph.EdgeCorrelates,
		Direction: graph.Undirected, Confidence: conf,
		Provenance: graph.Provenance{RuleID: rule, Evidence: []string{"evidence"}, MatchedTokens: tokens},
	}
	r := graph.QueryResult{Start: start, Cluster: []graph.Node{start, other}}
	for _, name := range []string{"prod/Deployment/api", "prod/Deployment/worker"} {
		c := graph.Node{ID: "c-" + name, Type: graph.NodeConsumer, Name: name}
		use := graph.Edge{
			ID: "e-" + name, Src: c.ID, Dst: other.ID, Type: graph.EdgeMounts, Direction: graph.Directed,
			Confidence: 1.0, Provenance: graph.Provenance{RuleID: "mounts", Evidence: []string{"volume.secret"}},
		}
		r.Consumers = append(r.Consumers, graph.ConsumerHit{
			Node: c, Confidence: conf, Band: graph.BandOf(conf), Chain: []graph.Edge{link, use},
		})
	}
	return r
}

func renderAs(t *testing.T, format string, r graph.QueryResult) string {
	t.Helper()
	rd, err := New(format)
	if err != nil {
		t.Fatalf("New(%q): %v", format, err)
	}
	var buf bytes.Buffer
	if err := rd.Render(&buf, r, Options{IncludeLocations: true}); err != nil {
		t.Fatalf("%s Render: %v", format, err)
	}
	return buf.String()
}

// htmlPayload returns the decoded JSON the HTML report embeds.
func htmlPayload(t *testing.T, page string) string {
	t.Helper()
	m := regexp.MustCompile(`id="keyspan-data">([A-Za-z0-9+/=]+)</script>`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no payload in HTML output")
	}
	decoded, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatalf("payload is not base64: %v", err)
	}
	return string(decoded)
}

func TestHumanRenderShowsLink(t *testing.T) {
	// Arrange
	r := linkedResult("name-match", 0.55, []string{"database-password", "DATABASE_PASSWORD"})

	// Act
	out := renderAs(t, "human", r)

	// Assert
	want := "  │    linked by name-match (0.55): DATABASE_PASSWORD ~ database-password\n"
	if strings.Count(out, want) != 2 {
		t.Errorf("want the link line once per consumer:\n%s", out)
	}
}

func TestHumanRenderEscapesNamesInLink(t *testing.T) {
	// Arrange
	r := linkedResult("name-match", 0.55, nil)
	r.Cluster[1].Name = "database-password\x1b[2J"

	// Act
	out := renderAs(t, "human", r)

	// Assert
	if strings.ContainsRune(out, 0x1b) || !strings.Contains(out, `~ database-password\x1b[2J`) {
		t.Errorf("link line not escaped:\n%q", out)
	}
}

func TestFingerprintNeverRendered(t *testing.T) {
	// Arrange
	r := linkedResult("fingerprint-match", 0.95, []string{linkFingerprint})

	for _, format := range []string{"human", "json", "dot", "html"} {
		t.Run(format, func(t *testing.T) {
			// Act
			out := renderAs(t, format, r)
			if format == "html" {
				out += htmlPayload(t, out)
			}

			// Assert
			if strings.Contains(out, linkFingerprint) {
				t.Errorf("fingerprint rendered in %s output", format)
			}
		})
	}
}

func TestRenderJSONSendsEmptyTokensForFingerprintMatch(t *testing.T) {
	// Arrange
	r := linkedResult("fingerprint-match", 0.95, []string{linkFingerprint})

	// Act
	out := renderAs(t, "json", r)

	// Assert
	if strings.Count(out, `"matched_tokens": []`) != 2 {
		t.Errorf("want an empty matched_tokens on each fingerprint-match edge:\n%s", out)
	}
}

func TestRenderDOTDrawsLinks(t *testing.T) {
	// Arrange
	r := linkedResult("name-match", 0.55, nil)

	// Act
	out := renderAs(t, "dot", r)

	// Assert
	link := `"s2" -> "s1" [label="name-match 0.55", dir=none, style=dashed];`
	if strings.Count(out, link) != 1 {
		t.Errorf("want the correlates edge drawn once as %s:\n%s", link, out)
	}
}
