// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/scan"
	"github.com/alexremn/keyspan/internal/store"
)

func newIngestCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ingest <tool> <report>",
		Short: "Ingest a secret-detection report (gitleaks|trufflehog) as graph entry points",
		Long: `ingest stores the findings of <report> and replaces what an earlier ingest of
the same path stored. A report written to a new path each time is a new source,
so its findings add up. With --name, the path does not matter: a report replaces
the last one ingested with the same tool and name.`,
		Args: wrapArgsUsage(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			tool, reportPath := args[0], args[1]
			name, err := cmd.Flags().GetString("name")
			if err != nil {
				return fmt.Errorf("read --name: %w", err)
			}

			st, err := store.Open(flagDB)
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}
			defer st.Close()

			var ing scan.Ingester
			switch tool {
			case "gitleaks":
				ing = scan.NewGitleaksIngester(st.Salt())
			case "trufflehog":
				ing = scan.NewTrufflehogIngester(st.Salt())
			default:
				return fmt.Errorf("%w: unknown ingest tool %q (want gitleaks|trufflehog)", errUsage, tool)
			}

			nodes, edges, err := ing.Ingest(cmd.Context(), reportPath)
			if err != nil {
				return fmt.Errorf("ingest %s: %w", tool, err)
			}
			abs, err := filepath.Abs(reportPath)
			if err != nil {
				return fmt.Errorf("resolve %q: %w", reportPath, err)
			}
			key := "ingest:" + tool + ":" + abs
			src := store.Source{Key: key, Label: key}
			if name != "" {
				src = store.Source{Key: "ingest:" + tool + ":name:" + name, Label: name}
				if err := checkReportLabel(st, src); err != nil {
					return err
				}
			}
			runID, err := st.BeginRun("ingest "+tool, []string{reportPath})
			if err != nil {
				return fmt.Errorf("begin run: %w", err)
			}
			return finishIngest(cmd, st, runID, tool, src, nodes, edges)
		},
	}
	cmd.Flags().String("name", "", "name to store <report> under, whatever its path (default: its tool and path)")
	return cmd
}

// checkReportLabel refuses src's label if another source holds it: a scanned
// folder, or a report of another tool, whose findings this one must not delete.
func checkReportLabel(s *store.Store, src store.Source) error {
	key, err := s.SourceKey(src.Label)
	if err != nil {
		return err
	}
	if key != "" && key != src.Key {
		return fmt.Errorf("%w: %q is the name of %q; choose another --name", errUsage, src.Label, key)
	}
	return nil
}

// finishIngest replaces what an earlier ingest of the same report stored with
// the ingester output, and recomputes correlations in the same transaction so a
// later blast-radius reads a fully-correlated graph without re-running anything.
func finishIngest(cmd *cobra.Command, s *store.Store, runID int64, tool string, src store.Source, nodes []graph.Node, edges []graph.Edge) error {
	rows := []store.SourceRows{{Source: src, Nodes: nodes, Edges: edges}}
	corr, err := s.ReplaceSources(runID, rows, correlateAll)
	if err != nil {
		return fmt.Errorf("store report: %w", err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "ingested %s: %d node(s), %d edge(s); %d correlates edges\n", tool, len(nodes), len(edges), corr)
	return nil
}
