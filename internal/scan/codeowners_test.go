// SPDX-License-Identifier: Apache-2.0

// internal/scan/codeowners_test.go
package scan

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/keyspan/internal/graph"
)

// usesSecretIn is a structural edge from consumer, found in file.
func usesSecretIn(consumer, file string) graph.Edge {
	return graph.Edge{
		ID:         graph.EdgeID(consumer, "secret-"+file, graph.EdgeReferences),
		Src:        consumer,
		Dst:        "secret-" + file,
		Type:       graph.EdgeReferences,
		Provenance: graph.Provenance{Locations: []graph.Location{{File: file}}},
	}
}

// codeOwnersIn runs CodeOwners on a new root whose .github/CODEOWNERS is content.
func codeOwnersIn(t *testing.T, content string, uses ...graph.Edge) (nodes []graph.Node, edges []graph.Edge, warnings []string) {
	t.Helper()
	root := t.TempDir()
	writeTree(t, root, map[string]string{".github/CODEOWNERS": content})
	opts := ScanOptions{Warn: func(file, reason string) { warnings = append(warnings, file+": "+reason) }}
	nodes, edges = CodeOwners(root, opts, uses)
	return nodes, edges, warnings
}

// ownerNames maps each consumer to the sorted names of the owners it links to.
func ownerNames(nodes []graph.Node, edges []graph.Edge) map[string][]string {
	names := map[string]string{}
	for _, n := range nodes {
		names[n.ID] = n.Name
	}
	owners := map[string][]string{}
	for _, e := range edges {
		owners[e.Src] = append(owners[e.Src], names[e.Dst])
	}
	for _, o := range owners {
		slices.Sort(o)
	}
	return owners
}

func TestCodeownersOwnerKind(t *testing.T) {
	// Arrange / Act / Assert
	cases := []struct {
		raw      string
		wantKind string
		wantID   string
	}{
		{"@org/ci-team", "team", "team:@org/ci-team"},
		{"@octocat", "user", "user:@octocat"},
		{"ci-bot@example.com", "email", "email:ci-bot@example.com"},
	}
	for _, tc := range cases {
		kind, key := ownerKindAndKey(tc.raw)
		if kind != tc.wantKind || key != tc.wantID {
			t.Fatalf("ownerKindAndKey(%q) = (%q,%q), want (%q,%q)", tc.raw, kind, key, tc.wantKind, tc.wantID)
		}
	}
}

func TestCodeOwnersFollowsGitHubMatching(t *testing.T) {
	// Arrange: the rules of GitHub's documented example, one file per case.
	const content = `# default owners
* @global
*.js @js #comment
/build/logs/ @logs
docs/* docs@example.com
apps/ @o/apps
/scripts/ @a @b
/apps/github
`
	want := map[string][]string{
		"x.txt":          {"@global"},
		"a/b.js":         {"@js"},
		"build/logs/a/b": {"@logs"},
		"docs/a.md":      {"docs@example.com"},
		"docs/b/c.md":    {"@global"},
		"z/apps/f":       {"@o/apps"},
		"scripts/r.sh":   {"@a", "@b"},
		"apps/githubx":   {"@o/apps"},
	}
	unowned := "apps/github/w.yml" // a rule without owners clears ownership
	uses := []graph.Edge{usesSecretIn(unowned, unowned)}
	for file := range want {
		uses = append(uses, usesSecretIn(file, file))
	}

	// Act
	nodes, edges, warnings := codeOwnersIn(t, content, uses...)

	// Assert
	if got := ownerNames(nodes, edges); !reflect.DeepEqual(got, want) {
		t.Errorf("owners = %v, want %v", got, want)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
}

func TestCodeOwnersUnionsTheFilesOfOneConsumer(t *testing.T) {
	// Arrange: one workload defined in two folders.
	uses := []graph.Edge{usesSecretIn("api", "a/x.yaml"), usesSecretIn("api", "b/x.yaml"), usesSecretIn("api", "b/y.yaml")}

	// Act
	nodes, edges, _ := codeOwnersIn(t, "/a/ @a\n/b/ @b\n", uses...)

	// Assert
	if got, want := ownerNames(nodes, edges), map[string][]string{"api": {"@a", "@b"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("owners = %v, want %v", got, want)
	}
}

func TestCodeOwnersSkipsOnlyTheLinesItCannotParse(t *testing.T) {
	// Arrange
	content := "* @global\n!/x @evil\n/y @bad-owner extra\n/k8s/ @sre\n"

	// Act
	nodes, edges, warnings := codeOwnersIn(t, content, usesSecretIn("x", "x"), usesSecretIn("d", "k8s/d.yaml"))

	// Assert
	if got, want := ownerNames(nodes, edges), map[string][]string{"x": {"@global"}, "d": {"@sre"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("owners = %v, want %v", got, want)
	}
	want := ".github/CODEOWNERS: 2 line(s) not understood, first at line 2; their rules are skipped"
	if strings.Join(warnings, "|") != want {
		t.Errorf("warnings = %v, want [%s]", warnings, want)
	}
}

func TestCodeOwnersSkipsRulesItCannotUse(t *testing.T) {
	// 39 characters is GitHub's limit for a user name; a longer one can be a token.
	longest := "@" + strings.Repeat("a", 39)
	tests := []struct {
		name, rule string
		want       string // owner of x when the rule is skipped, or the rule's own
		skipped    bool
	}{
		{"a bare slash crashes the library's matcher", "/ @x", "@global", true},
		{"a bare slash without owners", "/", "@global", true},
		{"every folder, which the library never matches", "**/ @x", "@global", true},
		{"every folder from the root", "/**/ @x", "@global", true},
		{"two leading double asterisks", "**/** @x", "@global", true},
		{"two leading double asterisks and a name", "/**/**/x @x", "@global", true},
		{"one double asterisk", "** @x", "@x", false},
		{"one leading double asterisk", "**/x @x", "@x", false},
		{"a name that starts with asterisks", "**/**x @x", "@x", false},
		{"over 100 owners", "* " + strings.Repeat("@x ", 101), "@global", true},
		{"100 owners", "* " + strings.Repeat("@x ", 100), "@x", false},
		{"a user name longer than GitHub allows", "* " + longest + "a", "@global", true},
		{"the longest user name GitHub allows", "* " + longest, longest, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Act
			nodes, edges, warnings := codeOwnersIn(t, "* @global\n"+tt.rule+"\n", usesSecretIn("x", "x"))

			// Assert
			if got := ownerNames(nodes, edges)["x"]; !slices.Equal(got, []string{tt.want}) {
				t.Errorf("owners = %v, want [%s]", got, tt.want)
			}
			want := ""
			if tt.skipped {
				want = ".github/CODEOWNERS: 1 line(s) not understood, first at line 2; their rules are skipped"
			}
			if got := strings.Join(warnings, "|"); got != want {
				t.Errorf("warnings = %q, want %q", got, want)
			}
		})
	}
}

func TestCodeOwnersReadsAFileWithAByteOrderMark(t *testing.T) {
	// Act
	nodes, edges, warnings := codeOwnersIn(t, "\ufeff* @global\n", usesSecretIn("x", "x"))

	// Assert
	if got := ownerNames(nodes, edges)["x"]; !slices.Equal(got, []string{"@global"}) || len(warnings) != 0 {
		t.Errorf("owners = %v, warnings = %v, want [@global] and none", got, warnings)
	}
}

func TestCodeOwnersIgnoresAFileWithTooManyRules(t *testing.T) {
	for rules, want := range map[int]string{20000: "", 20001: ".github/CODEOWNERS: over 20000 rules"} {
		// Act
		_, edges, warnings := codeOwnersIn(t, strings.Repeat("* @a\n", rules), usesSecretIn("x", "x"))

		// Assert
		if got := strings.Join(warnings, "|"); got != want || (len(edges) == 0) != (want != "") {
			t.Errorf("%d rules: %d edges, warnings %q, want warnings %q", rules, len(edges), got, want)
		}
	}
}

// Every step of a workflow is a consumer in one file, so a match per consumer
// would make a large CODEOWNERS take minutes.
func TestCodeOwnersMatchesEachFileOnce(t *testing.T) {
	// Arrange: rules that are slow to match, none of which matches.
	uses := make([]graph.Edge, 20000)
	for i := range uses {
		uses[i] = usesSecretIn(strconv.Itoa(i), "zzzzzzzzzzzzzzzz.yml")
	}
	content := strings.Repeat("*z*z*z*zq @a\n", 5000)

	// Act
	start := time.Now()
	codeOwnersIn(t, content, uses...)

	// Assert
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %s for one file, want well under 10s", took)
	}
}

func TestCodeOwnersIgnoresAFileOver3MB(t *testing.T) {
	// Arrange
	content := "* @global\n" + strings.Repeat("# padding\n", 3<<20/10)

	// Act
	nodes, edges, warnings := codeOwnersIn(t, content, usesSecretIn("x", "x"))

	// Assert
	if len(nodes) != 0 || len(edges) != 0 {
		t.Errorf("got %d nodes and %d edges, want none", len(nodes), len(edges))
	}
	if want := ".github/CODEOWNERS: over GitHub's 3 MB limit"; strings.Join(warnings, "|") != want {
		t.Errorf("warnings = %v, want [%s]", warnings, want)
	}
}

// A pattern can be a file's full path, so only the location may hold it.
func TestCodeOwnersEdgeHidesThePatternButLocatesTheRule(t *testing.T) {
	// Act
	nodes, edges, _ := codeOwnersIn(t, "* @global\n/k8s/prod/d.yaml @sre\n", usesSecretIn("d", "k8s/prod/d.yaml"))

	// Assert
	if len(nodes) != 1 || len(edges) != 1 {
		t.Fatalf("got nodes %+v and edges %+v, want one of each", nodes, edges)
	}
	ownerID := graph.NodeID(graph.NodeOwner, "user:@sre")
	wantNode := graph.Node{ID: ownerID, Type: graph.NodeOwner, Name: "@sre", Attrs: map[string]string{"kind": "user"}}
	if !reflect.DeepEqual(nodes[0], wantNode) {
		t.Errorf("node = %+v, want %+v", nodes[0], wantNode)
	}
	wantEdge := graph.Edge{
		ID:         graph.EdgeID("d", ownerID, graph.EdgeOwnedBy),
		Src:        "d",
		Dst:        ownerID,
		Type:       graph.EdgeOwnedBy,
		Direction:  graph.Directed,
		Confidence: 1.0,
		Provenance: graph.Provenance{
			RuleID:        "codeowners",
			Evidence:      []string{"@sre"},
			Locations:     []graph.Location{{File: ".github/CODEOWNERS", Line: 2, Surface: "codeowners"}},
			MatchedTokens: []string{"@sre"},
		},
	}
	if !reflect.DeepEqual(edges[0], wantEdge) {
		t.Errorf("edge = %+v, want %+v", edges[0], wantEdge)
	}
}

func TestCodeOwnersWithoutAFileIsNoOp(t *testing.T) {
	// Arrange
	opts := ScanOptions{Warn: func(file, reason string) { t.Errorf("warning %s: %s, want none", file, reason) }}

	// Act
	nodes, edges := CodeOwners(t.TempDir(), opts, []graph.Edge{usesSecretIn("x", "x")})

	// Assert
	if len(nodes) != 0 || len(edges) != 0 {
		t.Fatalf("expected empty result, got %d nodes / %d edges", len(nodes), len(edges))
	}
}

func TestCodeOwnersUsesGitHubsFileOrder(t *testing.T) {
	// Arrange: GitHub reads .github/, then the root, then docs/.
	root := t.TempDir()
	writeTree(t, root, map[string]string{"docs/CODEOWNERS": "* @docs\n", "CODEOWNERS": "* @root\n", ".github/CODEOWNERS": "* @github\n"})
	for _, want := range []struct{ file, owner string }{
		{".github/CODEOWNERS", "@github"}, {"CODEOWNERS", "@root"}, {"docs/CODEOWNERS", "@docs"},
	} {
		// Act
		nodes, edges := CodeOwners(root, ScanOptions{}, []graph.Edge{usesSecretIn("x", "x")})

		// Assert, then remove the file so the next one is found
		if got := ownerNames(nodes, edges)["x"]; !slices.Equal(got, []string{want.owner}) {
			t.Errorf("owners = %v, want %s from %s", got, want.owner, want.file)
		}
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(want.file))); err != nil {
			t.Fatal(err)
		}
	}
}
