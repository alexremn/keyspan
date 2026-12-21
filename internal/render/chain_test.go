// SPDX-License-Identifier: Apache-2.0

package render

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/correlate"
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

func TestHumanRenderScopesEachEndOfALink(t *testing.T) {
	// Arrange: same-named secrets in two repos, and a finding's secret.
	r := linkedResult("name-match", 0.55, nil)
	r.Start.Name, r.Start.Attrs = "NPM_TOKEN", map[string]string{"surface": "gha", "repo": "web"}
	r.Cluster = []graph.Node{r.Start, {ID: "s2", Type: graph.NodeSecret, Name: "NPM_TOKEN",
		Attrs: map[string]string{"surface": "k8s", "repo": "api", "namespace": "prod\x1b"}}}
	r.Consumers = r.Consumers[:1]
	finding := graph.Node{ID: "s3", Type: graph.NodeSecret, Name: "NPM_TOKEN", Attrs: map[string]string{"source": "gitleaks"}}
	r.Cluster = append(r.Cluster, finding)
	hop := r.Consumers[0].Chain[0]
	hop2 := graph.Edge{ID: "e-2", Src: "s2", Dst: "s3", Type: graph.EdgeCorrelates, Confidence: 0.55,
		Provenance: graph.Provenance{RuleID: "name-match"}}
	r.Consumers[0].Chain = []graph.Edge{hop, hop2, r.Consumers[0].Chain[1]}

	// Act
	out := renderAs(t, "human", r)

	// Assert
	for _, want := range []string{
		"linked by name-match (0.55): NPM_TOKEN (gha web) ~ NPM_TOKEN (k8s api/prod\\x1b)\n",
		"linked by name-match (0.55): NPM_TOKEN (k8s api/prod\\x1b) ~ NPM_TOKEN (gitleaks)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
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

func TestCorrelatedFingerprintMatchRendersNoTokens(t *testing.T) {
	// Arrange: two secrets with one fingerprint, linked by the real correlator.
	g := graph.New()
	for _, id := range []string{"s1", "s2"} {
		g.AddNode(graph.Node{ID: id, Type: graph.NodeSecret, Name: "TOKEN_" + id, Fingerprint: linkFingerprint})
	}
	g.AddNode(graph.Node{ID: "c1", Type: graph.NodeConsumer, Name: "job"})
	g.AddEdge(graph.Edge{ID: "e1", Src: "c1", Dst: "s2", Type: graph.EdgeReferences, Direction: graph.Directed, Confidence: 1.0})
	for _, e := range correlate.Correlate(g, correlate.Options{}) {
		g.AddEdge(e)
	}
	r := g.BlastRadius("s1", graph.DefaultMinConfidence)

	for _, format := range []string{"json", "html"} {
		t.Run(format, func(t *testing.T) {
			// Act
			out := renderAs(t, format, r)
			if format == "html" {
				out = htmlPayload(t, out)
			}

			// Assert
			fpEdge := `"rule_id":"fingerprint-match","evidence":["shared value-fingerprint"],"matched_tokens":[]`
			if strings.Contains(out, linkFingerprint) || !strings.Contains(compactJSON(t, out), fpEdge) {
				t.Errorf("want the fingerprint-match edge with empty matched_tokens:\n%s", out)
			}
		})
	}
}

// compactJSON removes the insignificant whitespace from a JSON document.
func compactJSON(t *testing.T, doc string) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(doc)); err != nil {
		t.Fatalf("compact: %v", err)
	}
	return buf.String()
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

// environmentResult is a start secret read in the given environment and a
// linked secret without one.
func environmentResult(environment string) graph.QueryResult {
	r := linkedResult(graph.RuleNameMatch, graph.ConfNameMatch, nil)
	r.Start.Attrs = map[string]string{"surface": "gha", "repo": "r", "environment": environment}
	for i := range r.Cluster {
		if r.Cluster[i].ID == r.Start.ID {
			r.Cluster[i] = r.Start
		}
	}
	return r
}

func TestHumanNamesTheEnvironment(t *testing.T) {
	name := environmentResult("").Start.Name
	tests := []struct{ environment, header, scope string }{
		{"production", name + " (environment production)\n", "(gha r/production)"},
		{"a\x1b[31m\nb", name + ` (environment a\x1b[31m\nb)` + "\n", `(gha r/a\x1b[31m\nb)`},
		{"", name + "\n", "(gha r)"},
	}
	for _, tt := range tests {
		t.Run(tt.environment, func(t *testing.T) {
			out := renderAs(t, "human", environmentResult(tt.environment))
			if !strings.HasPrefix(out, tt.header) {
				t.Errorf("first line is not %q:\n%s", tt.header, out)
			}
			if !strings.Contains(out, tt.scope) {
				t.Errorf("no link names the scope %q:\n%s", tt.scope, out)
			}
			if strings.Contains(out, "\x1b") {
				t.Errorf("a raw escape character reached the output: %q", out)
			}
		})
	}
}

func TestDOTLabelsNameTheEnvironment(t *testing.T) {
	name := environmentResult("").Start.Name
	tests := []struct{ environment, label string }{
		{"production", `[label="` + name + ` (production)"`},
		{"a\x1b[31m\n\"b", `[label="` + name + ` (a[31m\n\"b)"`},
		{"", `[label="` + name + `"`},
	}
	for _, tt := range tests {
		t.Run(tt.environment, func(t *testing.T) {
			if out := renderAs(t, "dot", environmentResult(tt.environment)); !strings.Contains(out, tt.label) {
				t.Errorf("no label %q:\n%s", tt.label, out)
			}
		})
	}
}

// The page builds its labels in the browser, so this pins the script and the
// payload field it reads.
func TestHTMLLabelsNameTheEnvironment(t *testing.T) {
	page := renderAs(t, "html", environmentResult("production"))
	if !strings.Contains(page, `n.attrs.environment ? n.name + ' (' + n.attrs.environment + ')' : n.name`) {
		t.Error("the page does not put the environment in a node's label")
	}
	if payload := htmlPayload(t, page); !strings.Contains(payload, `"environment":"production"`) {
		t.Errorf("the payload lacks the environment: %s", payload)
	}
}
