// SPDX-License-Identifier: Apache-2.0

// cmd/keyspan/scan.go
package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/alexremn/keyspan/internal/correlate"
	"github.com/alexremn/keyspan/internal/scan"
	"github.com/alexremn/keyspan/internal/store"
)

func newScanCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "scan <path...>",
		Short: "Populate the graph from GitHub Actions and Kubernetes/ESO surfaces",
		Long: `scan walks each <path> with every registered scanner and upserts the results into the keyspan graph.

Scanners run on each path:
  - GitHub Actions: discovers secrets.* references and env: indirections in .github/workflows/*.yml
  - Kubernetes/ESO: discovers injects/mounts/pulls edges and ExternalSecret pivots in k8s manifests

After scanning, correlation edges are computed and persisted so blast-radius queries are ready immediately.`,
		Args: wrapArgsUsage(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, args)
		},
	}
}

// runScan opens the store, runs every active scanner over each root, upserts the
// emitted nodes/edges under a single run, then correlates and persists edges.
// Signature is FIXED per CLI architecture.
func runScan(cmd *cobra.Command, roots []string) error {
	s, err := store.Open(flagDB)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer s.Close()

	runID, err := s.BeginRun("scan", roots)
	if err != nil {
		return fmt.Errorf("begin run: %w", err)
	}

	var warnings int
	opts := scan.ScanOptions{Salt: s.Salt(), FingerprintInline: flagFingerprintInline}
	for _, root := range roots {
		n, err := scanRoot(cmd, s, runID, root, opts)
		if err != nil {
			return err
		}
		warnings += n
	}

	g, err := s.LoadGraph()
	if err != nil {
		return fmt.Errorf("load graph: %w", err)
	}
	corr := correlate.Correlate(g, correlate.Options{AggressiveNames: flagAggressiveNames})
	if err := s.ReplaceCorrelations(runID, corr); err != nil {
		return fmt.Errorf("replace correlations: %w", err)
	}

	summary := fmt.Sprintf("scanned %d root(s); %d correlates edges", len(roots), len(corr))
	if warnings > 0 {
		summary += fmt.Sprintf("; %d warning(s)", warnings)
	}
	fmt.Fprintln(cmd.OutOrStdout(), summary)
	return nil
}

// scanRoot runs every scanner over one root, upserts what they emit under runID,
// and returns the number of distinct warnings. A workflow file is visited by both
// the GHA and the k8s scanner, so each (file, reason) pair is reported once. The
// file name is quoted, so a newline or CR in it cannot start a new line in a CI
// log, such as a GitHub workflow command.
func scanRoot(cmd *cobra.Command, s *store.Store, runID int64, root string, opts scan.ScanOptions) (int, error) {
	var warnings int
	reported := map[[2]string]bool{}
	opts.Warn = func(file, reason string) {
		key := [2]string{file, reason}
		if reported[key] {
			return
		}
		reported[key] = true
		warnings++
		fmt.Fprintf(cmd.ErrOrStderr(), "keyspan: warning: %q: %s\n", file, reason)
	}
	for _, scanner := range scan.Scanners(opts) {
		nodes, edges, err := scanner.Scan(cmd.Context(), root)
		if err != nil {
			return warnings, fmt.Errorf("%s scan %q: %w", scanner.Name(), root, err)
		}
		for _, n := range nodes {
			if err := s.UpsertNode(runID, n); err != nil {
				return warnings, fmt.Errorf("upsert node: %w", err)
			}
		}
		for _, e := range edges {
			if err := s.UpsertEdge(runID, e); err != nil {
				return warnings, fmt.Errorf("upsert edge: %w", err)
			}
		}
	}
	return warnings, nil
}
