// SPDX-License-Identifier: Apache-2.0

// cmd/keyspan/scan.go
package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/alexremn/keyspan/internal/correlate"
	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/scan"
	"github.com/alexremn/keyspan/internal/store"
)

// scanKeyPrefix starts the store source key of a scanned folder.
const scanKeyPrefix = "scan:"

func newScanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan <path...>",
		Short: "Populate the graph from GitHub Actions and Kubernetes/ESO surfaces",
		Long: `scan walks each <path> with every registered scanner and replaces what an
earlier scan of that path stored, so rows for deleted files go away. Each path is
stored under a name: its folder's base name, or --name. Two folders cannot share
a name in one DB.

Scanners run on each path:
  - GitHub Actions: discovers secrets.* references and env: indirections in .github/workflows/*.yml
  - Kubernetes/ESO: discovers injects/mounts/pulls edges and ExternalSecret pivots in k8s manifests

After scanning, correlation edges are computed and persisted so blast-radius queries are ready immediately.`,
		Args: wrapArgsUsage(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, args)
		},
	}
	cmd.Flags().String("name", "", "name to store a single <path> under (default: its folder's base name)")
	return cmd
}

// runScan names every root and checks the names are free, scans every root,
// then replaces each root's rows in the store under a single run, and finally
// correlates and persists edges. No graph row is written if a check or a scan
// fails, and a failed check leaves the DB unchanged.
// Signature is FIXED per CLI architecture.
func runScan(cmd *cobra.Command, roots []string) error {
	name, _ := cmd.Flags().GetString("name")
	srcs, err := scanSources(roots, name)
	if err != nil {
		return err
	}
	s, err := store.Open(flagDB)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer s.Close()
	if err := checkLabelsFree(s, srcs); err != nil {
		return err
	}
	runID, err := s.BeginRun("scan", roots)
	if err != nil {
		return fmt.Errorf("begin run: %w", err)
	}

	nodes, edges, warnings, err := scanRoots(cmd, roots, srcs, s.Salt())
	if err != nil {
		return err
	}
	for i, src := range srcs {
		if err := s.ReplaceSource(runID, src, nodes[i], edges[i]); err != nil {
			return fmt.Errorf("store %q: %w", roots[i], err)
		}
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

// scanRoots scans each root under its source's label and returns, per root,
// what the scanners emitted, plus the total number of warnings.
func scanRoots(cmd *cobra.Command, roots []string, srcs []store.Source, salt []byte) ([][]graph.Node, [][]graph.Edge, int, error) {
	var warnings int
	nodes, edges := make([][]graph.Node, len(roots)), make([][]graph.Edge, len(roots))
	for i, root := range roots {
		opts := scan.ScanOptions{Salt: salt, FingerprintInline: flagFingerprintInline, Repo: srcs[i].Label}
		ns, es, n, err := scanRoot(cmd, root, opts)
		if err != nil {
			return nil, nil, 0, err
		}
		nodes[i], edges[i] = ns, es
		warnings += n
	}
	return nodes, edges, warnings, nil
}

// scanSources gives each root its store source: the key is its cleaned absolute
// path, the label is name, else that path's base name. --name with several
// roots, or two folders with one label, is a usage error.
func scanSources(roots []string, name string) ([]store.Source, error) {
	if name != "" && len(roots) > 1 {
		return nil, fmt.Errorf("%w: --name takes a single <path>, got %d", errUsage, len(roots))
	}
	srcs := make([]store.Source, len(roots))
	byLabel := map[string]string{}
	for i, root := range roots {
		abs, err := filepath.Abs(root)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", root, err)
		}
		label := name
		if label == "" {
			label = filepath.Base(abs)
		}
		if prev, ok := byLabel[label]; ok && prev != abs {
			return nil, labelTakenError(label, prev, abs)
		}
		byLabel[label] = abs
		srcs[i] = store.Source{Key: scanKeyPrefix + abs, Label: label}
	}
	return srcs, nil
}

// checkLabelsFree fails if the DB already holds a label under another key.
func checkLabelsFree(s *store.Store, srcs []store.Source) error {
	for _, src := range srcs {
		key, err := s.SourceKey(src.Label)
		if err != nil {
			return err
		}
		if key != "" && key != src.Key {
			return labelTakenError(src.Label, strings.TrimPrefix(key, scanKeyPrefix), strings.TrimPrefix(src.Key, scanKeyPrefix))
		}
	}
	return nil
}

func labelTakenError(label, prev, path string) error {
	return fmt.Errorf("%w: %q was already scanned from %s; use --name to give %s its own name, or delete the DB file if the folder moved",
		errUsage, label, prev, path)
}

// scanRoot runs every scanner over one root and returns what they emit and the
// number of distinct warnings. A workflow file is visited by both the GHA and
// the k8s scanner, so each (file, reason) pair is reported once. The file name
// is quoted, so a newline or CR in it cannot start a new line in a CI log, such
// as a GitHub workflow command.
func scanRoot(cmd *cobra.Command, root string, opts scan.ScanOptions) ([]graph.Node, []graph.Edge, int, error) {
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
	var nodes []graph.Node
	var edges []graph.Edge
	for _, scanner := range scan.Scanners(opts) {
		ns, es, err := scanner.Scan(cmd.Context(), root)
		if err != nil {
			return nil, nil, warnings, fmt.Errorf("%s scan %q: %w", scanner.Name(), root, err)
		}
		nodes = append(nodes, ns...)
		edges = append(edges, es...)
	}
	return nodes, edges, warnings, nil
}
