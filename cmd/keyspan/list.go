// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/spf13/cobra"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/render"
	"github.com/alexremn/keyspan/internal/store"
)

// listItem is one secret in `list --format json`. The shape is an interface for
// the GitHub Action: all seven fields are always present.
type listItem struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Surface     string `json:"surface"`
	Repo        string `json:"repo"`
	Namespace   string `json:"namespace"`
	Environment string `json:"environment"`
	Consumers   int    `json:"consumers"`
	scope       string // where the secret lives, ready to print
}

func newListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List every secret with its id and consumer count",
		Long: "List every secret in the graph, sorted by name then id. Use --format " +
			"human|json. Pass an id as `blast-radius id:<id>`.",
		Args: wrapArgsUsage(cobra.NoArgs),
		RunE: runList,
	}
}

func runList(cmd *cobra.Command, _ []string) error {
	if flagFormat != "human" && flagFormat != "json" {
		return fmt.Errorf("%w: list supports --format human|json, not %q", errUsage, flagFormat)
	}
	st, err := store.Open(flagDB)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer st.Close()
	g, err := st.LoadGraph()
	if err != nil {
		return fmt.Errorf("load graph: %w", err)
	}
	items := listItems(g)

	w, closeFn, err := outputWriter(cmd)
	if err != nil {
		return err
	}
	defer closeFn()

	if flagFormat == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(items)
	}
	for _, it := range items {
		fmt.Fprintf(w, "id:%s  %s%s  %d consumer(s)\n",
			it.ID, render.DisplayText(it.Name), withScope(it.scope), it.Consumers)
	}
	return nil
}

// withScope is scope as a column after the name: two spaces, then scope, or
// nothing when scope is empty.
func withScope(scope string) string {
	if scope == "" {
		return ""
	}
	return "  " + scope
}

// listItems returns every secret node, sorted by name then id.
func listItems(g *graph.Graph) []listItem {
	items := []listItem{}
	for _, n := range g.Nodes() {
		if n.Type != graph.NodeSecret {
			continue
		}
		items = append(items, listItem{
			ID:          n.ID,
			Name:        n.Name,
			Surface:     render.Surface(n),
			Repo:        n.Attrs["repo"],
			Namespace:   n.Attrs["namespace"],
			Environment: n.Attrs["environment"],
			Consumers:   countConsumers(g, n.ID),
			scope:       render.ScopeText(n),
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Name != items[j].Name {
			return items[i].Name < items[j].Name
		}
		return items[i].ID < items[j].ID
	})
	return items
}

// countConsumers counts distinct consumer nodes with an edge into the secret.
func countConsumers(g *graph.Graph, secretID string) int {
	seen := map[string]bool{}
	for _, e := range g.InEdges(secretID) {
		if n, ok := g.Node(e.Src); ok && n.Type == graph.NodeConsumer {
			seen[n.ID] = true
		}
	}
	return len(seen)
}
