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
	return promptly(t, func(opts ScanOptions) ([]graph.Node, error) {
		nodes, _, err := newGHAScanner(opts).Scan(context.Background(), root)
		return nodes, err
	})
}

// codeOwnersPromptly runs CodeOwners over root for one consumer, like ghaScanPromptly.
func codeOwnersPromptly(t *testing.T, root string) (names map[string]bool, warnings []string) {
	t.Helper()
	return promptly(t, func(opts ScanOptions) ([]graph.Node, error) {
		nodes, _ := CodeOwners(root, opts, []graph.Edge{usesSecretIn("x", "x")})
		return nodes, nil
	})
}

// promptly returns the names of the nodes run emits and its warnings, and fails
// the test if run errors or does not return within a few seconds.
func promptly(t *testing.T, run func(ScanOptions) ([]graph.Node, error)) (names map[string]bool, warnings []string) {
	t.Helper()
	type result struct {
		nodes []graph.Node
		err   error
	}
	done := make(chan result, 1)
	opts := ScanOptions{Warn: func(file, reason string) {
		warnings = append(warnings, file+": "+reason)
	}}
	go func() {
		nodes, err := run(opts)
		done <- result{nodes, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("scan error = %v", r.err)
		}
		names = map[string]bool{}
		for _, n := range r.nodes {
			names[n.Name] = true
		}
		return names, warnings
	case <-time.After(5 * time.Second):
		t.Fatalf("scan did not return within 5s")
	}
	return nil, nil
}

func TestCodeOwnersSkipsAFileThatIsNotARegularFile(t *testing.T) {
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
			names, warnings := codeOwnersPromptly(t, root)

			// Assert
			if want := ".github/CODEOWNERS: not a regular file"; strings.Join(warnings, "|") != want {
				t.Errorf("warnings = %v, want [%s]", warnings, want)
			}
			if names["@evil"] {
				t.Errorf("names = %v, want no owner from the target", names)
			}
		})
	}
}

func TestCodeOwnersSkipsAFileWithAnOverlongLine(t *testing.T) {
	// Arrange: one line longer than bufio.Scanner's 64 KiB limit.
	root := repoWithGoodWorkflow(t)
	content := "* @" + strings.Repeat("a", 70*1024) + "\n"
	if err := os.WriteFile(filepath.Join(root, ".github", "CODEOWNERS"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// Act
	_, warnings := codeOwnersPromptly(t, root)

	// Assert
	if want := ".github/CODEOWNERS: not valid CODEOWNERS"; strings.Join(warnings, "|") != want {
		t.Errorf("warnings = %v, want [%s]", warnings, want)
	}
}

// symlinkedFolderRepo returns a root whose folder link is a symlink to target.
func symlinkedFolderRepo(t *testing.T, link, target string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
		t.Fatal(err)
	}
	return root
}

// writeTree writes files (path relative to dir -> content), creating folders.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

const leakWorkflow = "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: echo ${{ secrets.LEAK }}\n"

func TestGHAScannerDoesNotReadGithubFolderOutsideTheRoot(t *testing.T) {
	// Arrange: .github points at a folder outside the scanned tree.
	outside := t.TempDir()
	writeTree(t, outside, map[string]string{"workflows/x.yml": leakWorkflow, "CODEOWNERS": "* @evil\n"})
	root := symlinkedFolderRepo(t, ".github", outside)

	// Act
	names, warnings := ghaScanPromptly(t, root)
	owners, ownerWarnings := codeOwnersPromptly(t, root)

	// Assert
	if names["LEAK"] || owners["@evil"] {
		t.Errorf("names = %v, owners = %v, want nothing from outside the root", names, owners)
	}
	if want := ".github/workflows: cannot be read"; strings.Join(warnings, "|") != want {
		t.Errorf("warnings = %v, want [%s]", warnings, want)
	}
	if want := ".github/CODEOWNERS: cannot be read"; strings.Join(ownerWarnings, "|") != want {
		t.Errorf("owner warnings = %v, want [%s]", ownerWarnings, want)
	}
}

func TestCodeOwnersDoesNotReadDocsFolderOutsideTheRoot(t *testing.T) {
	// Arrange: docs points at a folder outside the tree that holds a CODEOWNERS.
	outside := t.TempDir()
	writeTree(t, outside, map[string]string{"CODEOWNERS": "* @evil\n"})
	root := repoWithGoodWorkflow(t)
	if err := os.Symlink(outside, filepath.Join(root, "docs")); err != nil {
		t.Fatal(err)
	}

	// Act
	names, warnings := codeOwnersPromptly(t, root)

	// Assert
	if names["@evil"] {
		t.Errorf("names = %v, want no owner from outside the root", names)
	}
	if want := "docs/CODEOWNERS: cannot be read"; strings.Join(warnings, "|") != want {
		t.Errorf("warnings = %v, want [%s]", warnings, want)
	}
}

func TestGHAScannerFollowsGithubFolderLinkedInsideTheRoot(t *testing.T) {
	// Arrange: .github points at another folder in the same tree.
	root := symlinkedFolderRepo(t, ".github", "config/github")
	writeTree(t, root, map[string]string{
		"config/github/workflows/x.yml": strings.ReplaceAll(leakWorkflow, "LEAK", "GOOD"),
		"config/github/CODEOWNERS":      "* @org/team\n",
	})

	// Act
	names, warnings := ghaScanPromptly(t, root)
	owners, ownerWarnings := codeOwnersPromptly(t, root)

	// Assert
	if !names["GOOD"] || !owners["@org/team"] {
		t.Errorf("names = %v, owners = %v, want GOOD and @org/team", names, owners)
	}
	if len(warnings)+len(ownerWarnings) != 0 {
		t.Errorf("warnings = %v %v, want none", warnings, ownerWarnings)
	}
}
