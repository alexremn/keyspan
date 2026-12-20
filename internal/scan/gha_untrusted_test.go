// SPDX-License-Identifier: Apache-2.0

// internal/scan/gha_untrusted_test.go
package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alexremn/keyspan/internal/graph"
)

// repoWithGoodWorkflow returns a root whose one workflow uses secrets.GOOD.
func repoWithGoodWorkflow(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	wf := "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ secrets.GOOD }}\n"
	if err := os.WriteFile(filepath.Join(dir, "ci.yml"), []byte(wf), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

// ghaScanPromptly runs the GHA scanner over root and fails the test if it
// errors or does not return within a few seconds.
func ghaScanPromptly(t *testing.T, root string) (names map[string]bool, warnings []string) {
	t.Helper()
	type result struct {
		nodes []graph.Node
		err   error
	}
	done := make(chan result, 1)
	s := newGHAScanner(ScanOptions{Warn: func(file, reason string) {
		warnings = append(warnings, file+": "+reason)
	}})
	go func() {
		nodes, _, err := s.Scan(context.Background(), root)
		done <- result{nodes, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("Scan() error = %v", r.err)
		}
		names = map[string]bool{}
		for _, n := range r.nodes {
			names[n.Name] = true
		}
		return names, warnings
	case <-time.After(5 * time.Second):
		t.Fatalf("Scan() did not return within 5s")
	}
	return nil, nil
}

func TestGHAScannerSkipsCodeownersThatIsNotARegularFile(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "CODEOWNERS"), []byte("* @evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(outside, "fifo")
	fifoErr := syscall.Mkfifo(fifo, 0o600)
	targets := map[string]string{
		"device":    "/dev/zero",
		"fifo":      fifo,
		"directory": "workflows",
		"dangling":  "nowhere",
		"outside":   filepath.Join(outside, "CODEOWNERS"),
	}
	for name, target := range targets {
		t.Run(name, func(t *testing.T) {
			if name == "fifo" && fifoErr != nil {
				t.Skipf("mkfifo unsupported: %v", fifoErr)
			}
			// Arrange
			root := repoWithGoodWorkflow(t)
			if err := os.Symlink(target, filepath.Join(root, ".github", "CODEOWNERS")); err != nil {
				t.Fatal(err)
			}

			// Act
			names, warnings := ghaScanPromptly(t, root)

			// Assert
			if want := ".github/CODEOWNERS: not a regular file"; strings.Join(warnings, "|") != want {
				t.Errorf("warnings = %v, want [%s]", warnings, want)
			}
			if !names["GOOD"] || names["@evil"] {
				t.Errorf("names = %v, want GOOD and no owner from the target", names)
			}
		})
	}
}

func TestGHAScannerSkipsCodeownersWithAnOverlongLine(t *testing.T) {
	// Arrange: one line longer than bufio.Scanner's 64 KiB limit.
	root := repoWithGoodWorkflow(t)
	content := "* @" + strings.Repeat("a", 70*1024) + "\n"
	if err := os.WriteFile(filepath.Join(root, ".github", "CODEOWNERS"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// Act
	names, warnings := ghaScanPromptly(t, root)

	// Assert
	if want := ".github/CODEOWNERS: not valid CODEOWNERS"; strings.Join(warnings, "|") != want {
		t.Errorf("warnings = %v, want [%s]", warnings, want)
	}
	if !names["GOOD"] {
		t.Errorf("names = %v, want GOOD", names)
	}
}
