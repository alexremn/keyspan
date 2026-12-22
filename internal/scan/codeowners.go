// SPDX-License-Identifier: Apache-2.0

// internal/scan/codeowners.go
package scan

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/hmarr/codeowners"

	"github.com/alexremn/keyspan/internal/graph"
)

const codeownersRuleID = "codeowners"

// codeownersLocations lists, in GitHub precedence order, where a CODEOWNERS file may live.
var codeownersLocations = []string{
	".github/CODEOWNERS",
	"CODEOWNERS",
	"docs/CODEOWNERS",
}

// Limits on an untrusted CODEOWNERS. The size and the user name length are
// GitHub's own: it ignores a larger file, and a longer name can only be a
// mistake, such as a pasted token. The other two are far above real files and
// bound the memory and time a small hostile one can take.
const (
	maxCodeownersSize  = 3 << 20
	maxCodeownersRules = 20000
	maxRuleOwners      = 100
	maxUserNameLen     = 39
)

// CodeOwners links each consumer in edges to the owners CODEOWNERS gives the
// files it was found in: the locations of its edges, relative to root. As on
// GitHub, the last matching rule wins and a rule without owners means no owner.
// It returns the owner nodes and owned_by edges, each once. edges are the ones
// the scanners emitted for root.
func CodeOwners(root string, opts ScanOptions, edges []graph.Edge) ([]graph.Node, []graph.Edge) {
	// Reads go through r so no symlink leads outside root; k8s reports a bad root.
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil
	}
	defer r.Close()
	relpath, rules := readCodeowners(r, opts)

	var nodes []graph.Node
	var owned []graph.Edge
	seen := map[string]bool{}
	ruleOf := map[string]*codeowners.Rule{} // by file: many consumers share one
	for _, e := range edges {
		for _, loc := range e.Provenance.Locations {
			rule, known := ruleOf[loc.File]
			if !known {
				rule, _ = rules.Match(loc.File) // v1.2.1 never returns an error
				ruleOf[loc.File] = rule
			}
			if rule == nil {
				continue
			}
			for _, owner := range rule.Owners {
				node := ownerNode(owner.String())
				edge := ownedByEdge(e.Src, node, graph.Location{File: relpath, Line: rule.LineNumber, Surface: "codeowners"})
				if !seen[node.ID] {
					seen[node.ID] = true
					nodes = append(nodes, node)
				}
				if !seen[edge.ID] {
					seen[edge.ID] = true
					owned = append(owned, edge)
				}
			}
		}
	}
	return nodes, owned
}

// readCodeowners returns the path and the rules of the CODEOWNERS in r. A file
// that is missing or, with a warning, cannot be used gives no rules.
func readCodeowners(r *os.Root, opts ScanOptions) (string, codeowners.Ruleset) {
	relpath, size, ok := findCodeowners(r, opts)
	if !ok {
		return "", nil
	}
	if size > maxCodeownersSize {
		opts.warn(relpath, "over GitHub's 3 MB limit")
		return "", nil
	}
	content, err := r.ReadFile(relpath)
	if err != nil {
		opts.warn(relpath, "cannot be read")
		return "", nil
	}
	return relpath, parseCodeowners(content, relpath, opts)
}

// parseCodeowners parses one line at a time, because the library rejects a whole
// file for one bad line while GitHub skips only that line. The skipped lines
// give one warning without the library's error, which quotes them.
func parseCodeowners(content []byte, relpath string, opts ScanOptions) codeowners.Ruleset {
	var rules codeowners.Ruleset
	var skipped, firstSkipped int
	lines := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(content, []byte("\ufeff"))))
	for n := 1; lines.Scan(); n++ {
		parsed, err := codeowners.ParseFile(strings.NewReader(lines.Text()))
		if err != nil || slices.ContainsFunc(parsed, unusableRule) {
			if skipped++; skipped == 1 {
				firstSkipped = n
			}
			continue
		}
		for _, rule := range parsed {
			rule.LineNumber = n
			rules = append(rules, rule)
		}
		if len(rules) > maxCodeownersRules {
			opts.warn(relpath, fmt.Sprintf("over %d rules", maxCodeownersRules))
			return nil
		}
	}
	if lines.Err() != nil {
		opts.warn(relpath, "not valid CODEOWNERS")
		return nil
	}
	if skipped > 0 {
		opts.warn(relpath, fmt.Sprintf("%d line(s) not understood, first at line %d; their rules are skipped", skipped, firstSkipped))
	}
	return rules
}

// unusableRule reports whether a rule that parsed must still be skipped: the
// library's Match panics on the pattern "/" and never matches one that starts with
// two "**" (hmarr/codeowners#58), and the limits above.
func unusableRule(rule codeowners.Rule) bool {
	pattern := strings.TrimPrefix(rule.RawPattern(), "/")
	return pattern == "" || pattern == "**/" || strings.HasPrefix(pattern+"/", "**/**/") ||
		len(rule.Owners) > maxRuleOwners ||
		slices.ContainsFunc(rule.Owners, func(o codeowners.Owner) bool {
			return o.Type == codeowners.UsernameOwner && len(o.Value) > maxUserNameLen
		})
}

// ownerNode is the Owner node of a CODEOWNERS owner: @user, @org/team or an e-mail.
func ownerNode(owner string) graph.Node {
	kind, key := ownerKindAndKey(owner)
	return graph.Node{
		ID:    graph.NodeID(graph.NodeOwner, key),
		Type:  graph.NodeOwner,
		Name:  owner,
		Attrs: map[string]string{"kind": kind},
	}
}

// ownedByEdge links a consumer to an owner named by the CODEOWNERS rule at rule.
// The rule's pattern is left out, as it can be a file's path: only the location,
// hidden unless asked for, leads to it.
func ownedByEdge(consumerID string, owner graph.Node, rule graph.Location) graph.Edge {
	return graph.Edge{
		ID:         graph.EdgeID(consumerID, owner.ID, graph.EdgeOwnedBy),
		Src:        consumerID,
		Dst:        owner.ID,
		Type:       graph.EdgeOwnedBy,
		Direction:  graph.Directed,
		Confidence: 1.0,
		Provenance: graph.Provenance{
			RuleID:        codeownersRuleID,
			Evidence:      []string{owner.Name},
			Locations:     []graph.Location{rule},
			MatchedTokens: []string{owner.Name},
		},
	}
}

// findCodeowners returns the relative path and size of the first CODEOWNERS in r that is
// a regular file. A symlink at the last element is not followed: like any other
// non-regular file it is skipped with a warning. A path that leads outside r
// warns that it cannot be read; a missing file or a directory is skipped silently.
func findCodeowners(r *os.Root, opts ScanOptions) (string, int64, bool) {
	for _, rel := range codeownersLocations {
		info, err := r.Lstat(rel)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			opts.warn(rel, "cannot be read")
			continue
		case info.IsDir():
			continue
		case !info.Mode().IsRegular():
			opts.warn(rel, "not a regular file")
			continue
		}
		return rel, info.Size(), true
	}
	return "", 0, false
}

// ownerKindAndKey classifies a CODEOWNERS owner token and returns its kind and canonicalKey.
func ownerKindAndKey(raw string) (kind, key string) {
	switch {
	case strings.Contains(raw, "/"):
		return "team", "team:" + raw
	case strings.HasPrefix(raw, "@"):
		return "user", "user:" + raw
	default:
		return "email", "email:" + raw
	}
}
