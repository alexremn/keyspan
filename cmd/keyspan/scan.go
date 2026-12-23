// SPDX-License-Identifier: Apache-2.0

// cmd/keyspan/scan.go
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/scan"
	"github.com/alexremn/keyspan/internal/store"
)

// scanKeyPrefix starts the store source key of a scanned folder.
const scanKeyPrefix = "scan:"

func newScanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan <path...>",
		Short: "Populate the graph from GitHub Actions, Kubernetes/ESO and Terraform surfaces",
		Long: `scan walks each <path> with every registered scanner and replaces what an
earlier scan of that path stored, so rows for deleted files go away. Each path is
stored under a name: its folder's base name, or --name. Two folders cannot share
a name in one DB: a name another folder holds is refused, unless --name gives it,
which moves the name to this folder and deletes what the other folder stored.

Scanners run on each path:
  - GitHub Actions: discovers secrets.* references and env: indirections in .github/workflows/*.yml
  - Kubernetes/ESO: discovers injects/mounts/pulls edges and ExternalSecret pivots in k8s manifests
  - Terraform: discovers AWS Secrets Manager secrets in *.tf, and the IAM roles, users, groups and ECS tasks that read them

What they find is linked to its owners in <path>'s CODEOWNERS, so scan the root of a repository.

After scanning, correlation edges are computed and persisted so blast-radius queries are ready immediately.`,
		Args: wrapArgsUsage(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, args)
		},
	}
	cmd.Flags().String("name", "", "name to store a single <path> under (default: its folder's base name)")
	return cmd
}

// scanTarget is a root to scan, the store source its rows go to, and the key of
// a source whose label it takes over, if any.
type scanTarget struct {
	root     string
	src      store.Source
	replaces string
}

// runScan names every root and checks the names are free or taken over, scans every root,
// then replaces each root's rows and the correlates edges in one transaction
// under a single run. The graph is unchanged if a check, a scan or the write
// fails, and a failed check leaves the DB unchanged.
// Signature is FIXED per CLI architecture.
func runScan(cmd *cobra.Command, roots []string) error {
	name, err := cmd.Flags().GetString("name")
	if err != nil {
		return fmt.Errorf("read --name: %w", err)
	}
	targets, err := scanTargets(roots, name)
	if err != nil {
		return err
	}
	s, err := store.Open(flagDB)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer s.Close()
	if err := claimLabels(s, targets, name != ""); err != nil {
		return err
	}
	runID, err := s.BeginRun("scan", roots)
	if err != nil {
		return fmt.Errorf("begin run: %w", err)
	}

	rows, warnings, err := scanRoots(cmd, targets, s.Salt())
	if err != nil {
		return err
	}
	corr, err := s.ReplaceSources(runID, rows, correlateAll)
	if err != nil {
		return fmt.Errorf("store scan: %w", err)
	}

	summary := fmt.Sprintf("scanned %d root(s); %d correlates edges", len(targets), corr)
	if warnings > 0 {
		summary += fmt.Sprintf("; %d warning(s)", warnings)
	}
	fmt.Fprintln(cmd.OutOrStdout(), summary)
	return nil
}

// scanRoots scans each target under its source's label and returns the rows
// for each source, plus the total number of warnings.
func scanRoots(cmd *cobra.Command, targets []scanTarget, salt []byte) ([]store.SourceRows, int, error) {
	var warnings int
	rows := make([]store.SourceRows, len(targets))
	for i, t := range targets {
		opts := scan.ScanOptions{Salt: salt, FingerprintInline: flagFingerprintInline, Repo: t.src.Label}
		nodes, edges, n, err := scanRoot(cmd, t.root, opts)
		if err != nil {
			return nil, 0, err
		}
		rows[i] = store.SourceRows{Source: t.src, Replaces: t.replaces, Nodes: nodes, Edges: edges}
		warnings += n
	}
	return rows, warnings, nil
}

// scanTargets gives each root its store source: the key is its cleaned absolute
// path, the label is name, else that path's base name. A root whose key repeats
// an earlier one is dropped. --name with several roots, or two folders with one
// label, is a usage error.
func scanTargets(roots []string, name string) ([]scanTarget, error) {
	if name != "" && len(roots) > 1 {
		return nil, fmt.Errorf("%w: --name takes a single <path>, got %d", errUsage, len(roots))
	}
	var targets []scanTarget
	byLabel := map[string]string{}
	for _, root := range roots {
		abs, err := filepath.Abs(root)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", root, err)
		}
		label := name
		if label == "" {
			label = filepath.Base(abs)
		}
		if prev, ok := byLabel[label]; ok {
			if prev != abs {
				return nil, labelTakenError(label, prev, abs)
			}
			continue
		}
		byLabel[label] = abs
		targets = append(targets, scanTarget{root: root, src: store.Source{Key: scanKeyPrefix + abs, Label: label}})
	}
	return targets, nil
}

// claimLabels checks each target's label in the DB. A label another scanned
// folder holds is taken over when explicit (--name was given), else refused; a
// label an ingested report holds is always refused.
func claimLabels(s *store.Store, targets []scanTarget, explicit bool) error {
	for i, t := range targets {
		key, err := s.SourceKey(t.src.Label)
		if err != nil {
			return err
		}
		switch {
		case key == "" || key == t.src.Key:
		case !strings.HasPrefix(key, scanKeyPrefix):
			return fmt.Errorf("%w: %q is the name of an ingested report; choose another --name", errUsage, t.src.Label)
		case explicit:
			targets[i].replaces = key
		default:
			return fmt.Errorf("%w: %q was already scanned from %q; use --name %q to rescan it from %q, or another --name to keep both",
				errUsage, t.src.Label, strings.TrimPrefix(key, scanKeyPrefix), t.src.Label, strings.TrimPrefix(t.src.Key, scanKeyPrefix))
		}
	}
	return nil
}

func labelTakenError(label, prev, path string) error {
	return fmt.Errorf("%w: %q was already scanned from %q; scan %q on its own with --name to give it its own name",
		errUsage, label, prev, path)
}

// scanRoot runs every scanner over one root, links what they emit to its
// CODEOWNERS owners, and returns it all with the number of distinct warnings. A
// workflow file is visited by both the GHA and the k8s scanner, so each (file,
// reason) pair is reported once. The file name is quoted, so a newline or CR in
// it cannot start a new line in a CI log, such as a GitHub workflow command.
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
			// Its path is not quoted, and is not root's if root is a link.
			if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
				err = pathErr.Err
			}
			return nil, nil, warnings, fmt.Errorf("%s scan %q: %w", scanner.Name(), root, err)
		}
		nodes = append(nodes, ns...)
		edges = append(edges, es...)
	}
	owners, owned := scan.CodeOwners(root, opts, edges)
	return append(nodes, owners...), append(edges, owned...), warnings, nil
}
