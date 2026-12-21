// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/alexremn/keyspan/internal/scan"
	"github.com/alexremn/keyspan/internal/store"
)

func newIngestCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ingest <tool> <report>",
		Short: "Ingest a secret-detection report (gitleaks|trufflehog) as graph entry points",
		Long: `ingest stores the findings of <report> and replaces what an earlier ingest of
the same path stored. A report written to a new path each time is a new source,
so its findings add up, unless --name gives it a fixed name: the new report then
replaces the one of the same tool that held the name.`,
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
			key := ingestKeyPrefix(tool) + abs
			src := store.Source{Key: key, Label: key}
			var replaces string
			if name != "" {
				src.Label = name
				if replaces, err = claimReportLabel(st, tool, src); err != nil {
					return err
				}
			}
			runID, err := st.BeginRun("ingest "+tool, []string{reportPath})
			if err != nil {
				return fmt.Errorf("begin run: %w", err)
			}
			return finishIngest(cmd, st, runID, tool, store.SourceRows{Source: src, Replaces: replaces, Nodes: nodes, Edges: edges})
		},
	}
	cmd.Flags().String("name", "", "name to store <report> under, replacing the report that held it (default: its tool and path)")
	return cmd
}

// ingestKeyPrefix starts the store source key of a report of tool.
func ingestKeyPrefix(tool string) string { return "ingest:" + tool + ":" }

// claimReportLabel returns the key of the report src takes its label over from,
// or "" if the label is free or its own. A label held by a scanned folder or by
// a report of another tool is refused: one name for two tools would make each
// ingest delete the other's findings.
func claimReportLabel(s *store.Store, tool string, src store.Source) (string, error) {
	key, err := s.SourceKey(src.Label)
	switch {
	case err != nil:
		return "", err
	case key == "" || key == src.Key:
		return "", nil
	case !strings.HasPrefix(key, ingestKeyPrefix(tool)):
		return "", fmt.Errorf("%w: %q is the name of %q; choose another --name", errUsage, src.Label, key)
	}
	return key, nil
}

// finishIngest replaces what an earlier ingest of the same report stored with
// the ingester output, and recomputes correlations in the same transaction so a
// later blast-radius reads a fully-correlated graph without re-running anything.
func finishIngest(cmd *cobra.Command, s *store.Store, runID int64, tool string, rows store.SourceRows) error {
	corr, err := s.ReplaceSources(runID, []store.SourceRows{rows}, correlateAll)
	if err != nil {
		return fmt.Errorf("store report: %w", err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "ingested %s: %d node(s), %d edge(s); %d correlates edges\n", tool, len(rows.Nodes), len(rows.Edges), corr)
	return nil
}
