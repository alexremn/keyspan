// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestUsageErrorsExitTwo asserts that cobra-level usage mistakes (missing
// required positional arg, unknown flag, unknown subcommand) are all mapped to
// exit code 2 by exitCodeFor, matching the §9 contract.
func TestUsageErrorsExitTwo(t *testing.T) {
	t.Cleanup(func() { flagDB = "./keyspan.db" })

	tests := []struct {
		name string
		args []string
	}{
		{
			name: "missing required arg for scan",
			args: []string{"scan"},
		},
		{
			name: "missing required arg for blast-radius",
			args: []string{"blast-radius"},
		},
		{
			name: "missing required arg for ingest",
			args: []string{"ingest"},
		},
		{
			name: "unknown flag",
			args: []string{"--no-such-flag"},
		},
		{
			name: "unknown subcommand",
			args: []string{"no-such-subcommand"},
		},
		{name: "unknown format", args: []string{"blast-radius", "X", "--format", "nope"}},
		{name: "confidence over 1", args: []string{"blast-radius", "X", "--min-confidence", "7"}},
		{name: "negative confidence", args: []string{"list", "--min-confidence", "-0.1"}},
		{name: "confidence not a number", args: []string{"list", "--min-confidence", "NaN"}},
		{name: "argument for recorrelate", args: []string{"recorrelate", "x"}},
		{name: "argument for export", args: []string{"export", "x", "--ref", "X"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() { flagDB, flagFormat, flagMinConfidence, flagExportRef = "./keyspan.db", "human", 0.50, "" })
			flagDB = filepath.Join(t.TempDir(), "keyspan.db")

			root := newRootCmd()
			root.SetOut(&bytes.Buffer{})
			root.SetErr(&bytes.Buffer{})
			root.SetArgs(tc.args)

			err := executeRoot(root)
			if err == nil {
				t.Fatalf("expected error for args %v, got nil", tc.args)
			}
			if got := exitCodeFor(err); got != exitUsage {
				t.Fatalf("exitCodeFor(%q) = %d, want %d (exitUsage); err = %v",
					tc.name, got, exitUsage, err)
			}
		})
	}
}

func TestCommandsThatReadDoNotCreateADatabase(t *testing.T) {
	for _, args := range [][]string{
		{"list"}, {"blast-radius", "X"}, {"export", "--ref", "X"}, {"recorrelate"}, {"forget", "x"},
	} {
		t.Run(args[0], func(t *testing.T) {
			resetFlags(t)
			db := filepath.Join(t.TempDir(), "typo.db")

			_, err := runCLI(append([]string{"--db", db}, args...)...)

			if got := exitCodeFor(err); got != exitRuntime {
				t.Errorf("exit code = %d (%v), want %d", got, err, exitRuntime)
			}
			if _, err := os.Stat(db); !os.IsNotExist(err) {
				t.Errorf("stat %s: %v, want no such file", db, err)
			}
		})
	}
}
