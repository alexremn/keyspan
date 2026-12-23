// SPDX-License-Identifier: Apache-2.0

package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
)

// commandResult has a runner command in every field that a scanned file can set.
func commandResult() graph.QueryResult {
	const cmd = "##[error]"
	attrs := func() map[string]string {
		return map[string]string{
			"surface": "k8s", "repo": cmd + "repo", "module": cmd + "module",
			"namespace": cmd + "namespace", "environment": cmd + "environment", "file": cmd + "file",
		}
	}
	start := graph.Node{ID: "s1", Type: graph.NodeSecret, Name: cmd + "start", Attrs: attrs()}
	other := graph.Node{ID: "s2", Type: graph.NodeSecret, Name: cmd + "other", Attrs: attrs()}
	hit := func(id, repo string) graph.ConsumerHit {
		return graph.ConsumerHit{
			Node:       graph.Node{ID: id, Type: graph.NodeConsumer, Name: cmd + "consumer", Attrs: map[string]string{"repo": repo}},
			Confidence: 0.55, Band: graph.BandMedium,
			Owners: []graph.Node{{ID: "o1", Type: graph.NodeOwner, Name: "@" + cmd + "owner"}},
			Chain: []graph.Edge{
				{ID: "e1", Src: "s1", Dst: "s2", Type: graph.EdgeCorrelates, Confidence: 0.55,
					Provenance: graph.Provenance{RuleID: "name-match", MatchedTokens: []string{cmd + "token"}}},
				{ID: "e-" + id, Src: id, Dst: "s2", Type: graph.EdgeReferences, Confidence: 1,
					Provenance: graph.Provenance{
						RuleID: "gha-reference", Evidence: []string{"secrets.X in " + cmd + "evidence"},
						Locations: []graph.Location{{File: cmd + "location", Line: 3}},
					}},
			},
		}
	}
	return graph.QueryResult{
		Start: start, Cluster: []graph.Node{start, other},
		Consumers: []graph.ConsumerHit{hit("c1", cmd+"one"), hit("c2", cmd+"two")},
	}
}

func TestNoFormatPrintsARunnerCommand(t *testing.T) {
	for _, format := range []string{"human", "json", "dot", "html"} {
		t.Run(format, func(t *testing.T) {
			if out := renderAs(t, format, commandResult()); strings.Contains(out, "##[") {
				t.Errorf("the runner takes this as a command:\n%s", linesWith(out, "##["))
			}
		})
	}
}

func linesWith(s, part string) string {
	var found []string
	for line := range strings.Lines(s) {
		if strings.Contains(line, part) {
			found = append(found, line)
		}
	}
	return strings.Join(found, "")
}

func TestHumanTitleDoesNotStartARunnerCommand(t *testing.T) {
	tests := []struct{ name, secret, want string }{
		{"at the start", "::error::x", `\x3a:error::x`},
		{"after spaces", "  ::error::x", `  \x3a:error::x`},
		{"after a tab", "\t::error::x", `\t::error::x`},
		{"one colon", ":error::x", ":error::x"},
		{"further on", "a ::error::x", "a ::error::x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			title, _, _ := strings.Cut(renderAs(t, "human", graph.QueryResult{Start: graph.Node{Name: tt.secret}}), "\n")
			if title != tt.want {
				t.Errorf("title of %q = %q, want %q", tt.secret, title, tt.want)
			}
		})
	}
}

func TestHumanBreaksUpARunnerCommandInANameWithOtherCharacters(t *testing.T) {
	res := humanFixtureResult()
	res.Consumers[0].Node.Name = "##[error]é"
	if out, want := renderAs(t, "human", res), `├─ #\x23[error]\u00e9  [`; !strings.Contains(out, want) {
		t.Errorf("no %q in:\n%s", want, out)
	}
}

func TestJSONKeepsTheValueOfANameThatHoldsARunnerCommand(t *testing.T) {
	for _, name := range []string{"##[error]x", "###[error]x", `\##[error]x`, "##[##[", `#\u0023[`} {
		out := renderAs(t, "json", graph.QueryResult{Start: graph.Node{Name: name}})
		var got jsonResult
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("%q: %v\n%s", name, err, out)
		}
		if got.Start.Name != name || strings.Contains(out, "##[") {
			t.Errorf("name %q became %q in:\n%s", name, got.Start.Name, out)
		}
	}
}

func TestDotEscapeBreaksUpRunnerCommands(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"command", "##[error]x", "#&#35;[error]x"},
		{"three signs", "###[error]x", "##&#35;[error]x"},
		{"a control character inside", "#\x01#[error]x", "#&#35;[error]x"},
		{"no command", "a.yml#job [x]", "a.yml#job [x]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dotEscape(tt.in); got != tt.want {
				t.Errorf("dotEscape(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestDisplayTextQuotesARunnerCommand(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"command", "##[error]x", `"#\x23[error]x"`},
		{"with a space", "##[error] x", `"#\x23[error] x"`},
		{"no command", "a##b[0]", "a##b[0]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := DisplayText(tt.in); got != tt.want {
				t.Errorf("DisplayText(%q) = %s, want %s", tt.in, got, tt.want)
			}
		})
	}
}
