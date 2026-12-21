// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/render"
	"github.com/alexremn/keyspan/internal/store"
)

// errNoMatch, errMultiMatch, and errUsage are the shared exit-code sentinels
// (§9): no-match → 3, multi-match/usage → 2. Every subcommand wraps these with
// fmt.Errorf("...: %w", errX); exitCodeFor centralizes the mapping (also used in
// tests and by the export command).
var (
	errNoMatch    = errors.New("no matching node")
	errMultiMatch = errors.New("multiple matching nodes")
	errUsage      = errors.New("usage error")
)

func exitCodeFor(err error) int {
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, errNoMatch):
		return exitNoMatch
	case errors.Is(err, errMultiMatch):
		return exitUsage
	case errors.Is(err, errUsage), errors.Is(err, store.ErrLabelTaken):
		return exitUsage
	default:
		return exitRuntime
	}
}

const blastRadiusLong = "Show what breaks if you rotate a credential, and who owns it.\n\n" +
	"<ref>: name:<n> (case-insensitive unless an exact match exists) | fp:<h> | " +
	"finding:<id> | id:<id> (a secret node id, as printed by list) | bare (name, then fp)"

func newBlastRadiusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "blast-radius <ref>",
		Short: "Show what breaks if you rotate a credential, and who owns it",
		Long:  blastRadiusLong,
		Args:  wrapArgsUsage(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			ref := args[0]
			st, err := store.Open(flagDB)
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}
			defer st.Close()

			g, err := st.LoadGraph()
			if err != nil {
				return fmt.Errorf("load graph: %w", err)
			}

			startID, candidates, err := g.ResolveRef(ref)
			if err != nil {
				if len(candidates) > 1 {
					listCandidates(cmd, candidates)
					return fmt.Errorf("%w: %q matched %d nodes", errMultiMatch, ref, len(candidates))
				}
				return fmt.Errorf("%w: %q", errNoMatch, ref)
			}

			result := g.BlastRadius(startID, flagMinConfidence)

			renderer, err := render.New(flagFormat)
			if err != nil {
				return err
			}
			w, closeFn, err := outputWriter(cmd)
			if err != nil {
				return err
			}
			defer closeFn()

			opts := render.Options{
				IncludeLocations: flagIncludeLocations,
				Color:            isTTY(os.Stdout),
			}
			return renderer.Render(w, result, opts)
		},
	}
	return cmd
}

func listCandidates(cmd *cobra.Command, candidates []graph.Node) {
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "ambiguous ref; candidates:")
	for _, n := range candidates {
		fmt.Fprintf(out, "  %s\n", candidateLine(n))
	}
}

// candidateLine formats an ambiguous-ref candidate, with its scope so
// same-named candidates differ. It starts with id:<id> so it can be copied as a ref.
func candidateLine(n graph.Node) string {
	return fmt.Sprintf("id:%s  (%s) %s%s", n.ID, n.Type, render.DisplayText(n.Name), withScope(render.ScopeText(n)))
}

// outputWriter returns the target for rendered output: a file when --out is set,
// otherwise the command's stdout. The returned closeFn is always safe to call.
func outputWriter(cmd *cobra.Command) (w interface {
	Write([]byte) (int, error)
}, closeFn func(), err error) {
	if strings.TrimSpace(flagOut) == "" {
		return cmd.OutOrStdout(), func() {}, nil
	}
	f, err := openOut(flagOut)
	if err != nil {
		return nil, nil, err
	}
	return f, func() { _ = f.Close() }, nil
}

// openOut opens path for a report, creating it 0600. An existing regular file
// keeps its mode on open, so it is tightened to 0600 too; a device such as
// /dev/null is left as it is.
func openOut(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open --out file: %w", err)
	}
	info, err := f.Stat()
	if err == nil && info.Mode().IsRegular() {
		err = f.Chmod(0o600)
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("tighten --out file: %w", err)
	}
	return f, nil
}
