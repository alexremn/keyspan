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
	"strings"

	"github.com/alexremn/keyspan/internal/graph"
)

const codeownersRuleID = "codeowners"

// codeownersLocations lists, in GitHub precedence order, where a CODEOWNERS file may live.
var codeownersLocations = []string{
	".github/CODEOWNERS",
	"CODEOWNERS",
	"docs/CODEOWNERS",
}

type codeownersEntry struct {
	pattern string
	owners  []string
}

// scanCodeowners locates the first CODEOWNERS file in r and emits Owner nodes
// plus owned_by edges (resource pattern -> owner). Missing file is a no-op; a
// file that cannot be read or parsed is skipped with a warning.
func scanCodeowners(r *os.Root, opts ScanOptions) ([]graph.Node, []graph.Edge) {
	relpath, ok := findCodeowners(r, opts)
	if !ok {
		return nil, nil
	}
	content, err := r.ReadFile(relpath)
	if err != nil {
		opts.warn(relpath, "cannot be read")
		return nil, nil
	}
	entries, err := parseCodeowners(content)
	if err != nil {
		opts.warn(relpath, "not valid CODEOWNERS")
		return nil, nil
	}
	return codeownersGraph(entries, relpath, opts.Repo)
}

// codeownersGraph emits a resource node per pattern, keyed by the repo, an Owner
// node per owner and an owned_by edge between them, each once.
func codeownersGraph(entries []codeownersEntry, relpath, repo string) ([]graph.Node, []graph.Edge) {
	var nodes []graph.Node
	var edges []graph.Edge
	seenNode := map[string]bool{}
	seenEdge := map[string]bool{}

	for _, entry := range entries {
		resourceName := "path:" + entry.pattern
		resourceID := graph.NodeID(graph.NodeConsumer, "path:"+keyPart(repo)+"/"+entry.pattern)
		if !seenNode[resourceID] {
			seenNode[resourceID] = true
			nodes = append(nodes, graph.Node{
				ID:    resourceID,
				Type:  graph.NodeConsumer,
				Name:  resourceName,
				Attrs: map[string]string{"surface": "codeowners", "pattern": entry.pattern, "repo": repo},
			})
		}
		for _, raw := range entry.owners {
			kind, key := ownerKindAndKey(raw)
			ownerID := graph.NodeID(graph.NodeOwner, key)
			if !seenNode[ownerID] {
				seenNode[ownerID] = true
				nodes = append(nodes, graph.Node{
					ID:    ownerID,
					Type:  graph.NodeOwner,
					Name:  raw,
					Attrs: map[string]string{"kind": kind},
				})
			}
			edgeID := graph.EdgeID(resourceID, ownerID, graph.EdgeOwnedBy)
			if seenEdge[edgeID] {
				continue
			}
			seenEdge[edgeID] = true
			edges = append(edges, ownedByEdge(edgeID, resourceID, ownerID, raw, entry.pattern, relpath))
		}
	}
	return nodes, edges
}

// ownedByEdge is the owned_by edge from a CODEOWNERS pattern to one owner.
func ownedByEdge(edgeID, resourceID, ownerID, owner, pattern, relpath string) graph.Edge {
	return graph.Edge{
		ID:         edgeID,
		Src:        resourceID,
		Dst:        ownerID,
		Type:       graph.EdgeOwnedBy,
		Direction:  graph.Directed,
		Confidence: 1.0,
		Provenance: graph.Provenance{
			RuleID:        codeownersRuleID,
			Evidence:      []string{fmt.Sprintf("%s owns %s", owner, pattern)},
			Locations:     []graph.Location{{File: relpath, Surface: "codeowners"}},
			MatchedTokens: []string{pattern},
		},
	}
}

// findCodeowners returns the relative path of the first CODEOWNERS in r that is
// a regular file. A symlink at the last element is not followed: like any other
// non-regular file it is skipped with a warning. A path that leads outside r
// warns that it cannot be read; a missing file or a directory is skipped silently.
func findCodeowners(r *os.Root, opts ScanOptions) (string, bool) {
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
		return rel, true
	}
	return "", false
}

// parseCodeowners parses CODEOWNERS content into entries, skipping blanks/comments.
func parseCodeowners(content []byte) ([]codeownersEntry, error) {
	var entries []codeownersEntry
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		entries = append(entries, codeownersEntry{
			pattern: fields[0],
			owners:  fields[1:],
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return entries, nil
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
