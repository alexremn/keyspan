// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"slices"

	"github.com/spf13/cobra"

	"github.com/alexremn/keyspan/internal/store"
)

func newForgetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "forget <label...>",
		Short: "Remove scanned folders or ingested reports from the graph",
		Long: `forget removes everything the named scans and reports stored, and recomputes the
correlation edges. A label is the --name given to scan or ingest; without one, a
folder's is its base name and a report's is ingest:<tool>:<absolute path>. If a
label is unknown, nothing is removed and the known labels are listed.`,
		Args: wrapArgsUsage(cobra.MinimumNArgs(1)),
		RunE: runForget,
	}
}

// runForget checks every label before it begins a run, so a refused forget
// leaves the DB unchanged.
func runForget(cmd *cobra.Command, labels []string) error {
	s, err := store.Open(flagDB)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer s.Close()
	known, err := s.Labels()
	if err != nil {
		return err
	}
	forgotten := map[string]bool{}
	for _, label := range labels {
		if !slices.Contains(known, label) {
			listLabels(cmd, known)
			return fmt.Errorf("%w: no source is labelled %q", errNoMatch, label)
		}
		forgotten[label] = true
	}
	runID, err := s.BeginRun("forget", nil)
	if err != nil {
		return fmt.Errorf("begin run: %w", err)
	}
	corr, err := s.ForgetSources(runID, labels, correlateAll)
	if errors.Is(err, store.ErrNoSource) { // another process removed it since the check
		return fmt.Errorf("%w: %w", errNoMatch, err)
	}
	if err != nil {
		return fmt.Errorf("forget: %w", err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "forgot %d source(s); %d correlates edges\n", len(forgotten), corr)
	return nil
}

// listLabels prints labels quoted, so one with a newline cannot start a new
// line in a CI log.
func listLabels(cmd *cobra.Command, labels []string) {
	fmt.Fprintln(cmd.ErrOrStderr(), "known labels:")
	for _, label := range labels {
		fmt.Fprintf(cmd.ErrOrStderr(), "  %q\n", label)
	}
}
