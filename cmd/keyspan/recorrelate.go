// SPDX-License-Identifier: Apache-2.0

// cmd/keyspan/recorrelate.go
package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/alexremn/keyspan/internal/correlate"
	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/store"
)

// newRecorrelateCmd recomputes correlates edges over the current stored graph
// and replaces them in place (e.g. after tuning rules or toggling
// --aggressive-names). It does not re-scan or re-ingest.
func newRecorrelateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "recorrelate",
		Short: "Recompute correlates edges over the current graph",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := store.Open(flagDB)
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}
			defer s.Close()

			runID, err := s.BeginRun("recorrelate", nil)
			if err != nil {
				return fmt.Errorf("begin run: %w", err)
			}

			corr, err := s.ReplaceSources(runID, nil, correlateAll)
			if err != nil {
				return fmt.Errorf("replace correlations: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "recorrelated: %d correlates edges\n", corr)
			return nil
		},
	}
}

// correlateAll computes the correlates edges of g with the current
// --aggressive-names setting.
func correlateAll(g *graph.Graph) []graph.Edge {
	return correlate.Correlate(g, correlate.Options{AggressiveNames: flagAggressiveNames})
}
