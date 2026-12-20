// SPDX-License-Identifier: Apache-2.0

// cmd/keyspan/scan_test.go
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/store"
)

// writeScanFixtureRepo creates a tiny repo with one workflow that references a secret.
func writeScanFixtureRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	wfDir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	wf := "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - name: deploy\n        run: deploy.sh\n        with:\n          token: ${{ secrets.DEPLOY_TOKEN }}\n"
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte(wf), 0o600); err != nil {
		t.Fatalf("write workflow: %v", err)
	}
	co := "*  @org/platform\n"
	if err := os.WriteFile(filepath.Join(root, ".github", "CODEOWNERS"), []byte(co), 0o600); err != nil {
		t.Fatalf("write codeowners: %v", err)
	}
	return root
}

func TestScanCommandPopulatesGraph(t *testing.T) {
	// Arrange
	repo := writeScanFixtureRepo(t)
	dbPath := filepath.Join(t.TempDir(), "keyspan.db")
	t.Cleanup(func() { flagDB = "./keyspan.db" }) // restore global after --db flag mutates it

	root := newRootCmd()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs([]string{"--db", dbPath, "scan", repo})

	// Act
	if err := root.Execute(); err != nil {
		t.Fatalf("scan command error = %v (output: %s)", err, buf.String())
	}

	// Assert: the graph persisted to the DB has a Consumer and a Secret node.
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	g, err := st.LoadGraph()
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	var consumers, secrets int
	for _, n := range g.Nodes() {
		switch n.Type {
		case "consumer":
			consumers++
		case "secret":
			secrets++
		}
	}
	if consumers == 0 {
		t.Fatalf("expected consumer nodes in DB, got 0")
	}
	if secrets == 0 {
		t.Fatalf("expected secret nodes in DB, got 0")
	}
}

func TestScanCommandRequiresPath(t *testing.T) {
	// Arrange
	root := newRootCmd()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs([]string{"scan"})

	// Act
	err := root.Execute()

	// Assert: cobra Args validation rejects a missing path.
	if err == nil {
		t.Fatalf("expected error when no path given")
	}
	if !strings.Contains(err.Error(), "arg") {
		t.Fatalf("error = %q, want it to mention args", err.Error())
	}
}

func TestScanCommandReportsSkippedFiles(t *testing.T) {
	// Arrange
	repo := writeScanFixtureRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "bad.yaml"), []byte("a: [\n"), 0o600); err != nil {
		t.Fatalf("write bad.yaml: %v", err)
	}
	// A broken workflow is visited by both scanners but reported once.
	wfBad := filepath.Join(repo, ".github", "workflows", "broken.yml")
	if err := os.WriteFile(wfBad, []byte("a: [\n"), 0o600); err != nil {
		t.Fatalf("write broken.yml: %v", err)
	}
	dbPath := filepath.Join(t.TempDir(), "keyspan.db")
	t.Cleanup(func() { flagDB = "./keyspan.db" })
	root := newRootCmd()
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(errOut)
	root.SetArgs([]string{"--db", dbPath, "scan", repo})

	// Act
	err := executeRoot(root)

	// Assert
	if err != nil {
		t.Fatalf("scan error = %v", err)
	}
	if !strings.HasSuffix(out.String(), "; 2 warning(s)\n") {
		t.Fatalf("stdout = %q, want suffix %q", out.String(), "; 2 warning(s)\n")
	}
	if !strings.Contains(errOut.String(), `keyspan: warning: "bad.yaml": not valid YAML`) {
		t.Fatalf("stderr = %q, want bad.yaml warning", errOut.String())
	}
	if n := strings.Count(errOut.String(), `".github/workflows/broken.yml": not valid YAML`); n != 1 {
		t.Fatalf("broken.yml warned %d times, want 1; stderr = %q", n, errOut.String())
	}
}

func TestScanCommandMissingPathFails(t *testing.T) {
	// Arrange
	dbPath := filepath.Join(t.TempDir(), "keyspan.db")
	t.Cleanup(func() { flagDB = "./keyspan.db" })
	root := newRootCmd()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"--db", dbPath, "scan", filepath.Join(t.TempDir(), "nope")})

	// Act
	err := executeRoot(root)

	// Assert
	if err == nil {
		t.Fatalf("expected error for a missing path")
	}
	if got := exitCodeFor(err); got != 1 {
		t.Fatalf("exit code = %d, want 1 (err = %v)", got, err)
	}
}

// runScanCmd scans repo into a fresh DB and returns the open graph's secret
// names, stdout and stderr.
func runScanCmd(t *testing.T, repo string) (secrets map[string]bool, stdout, stderr string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "keyspan.db")
	t.Cleanup(func() { flagDB = "./keyspan.db" })
	root := newRootCmd()
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(errOut)
	root.SetArgs([]string{"--db", dbPath, "scan", repo})
	if err := executeRoot(root); err != nil {
		t.Fatalf("scan error = %v; stderr = %q", err, errOut.String())
	}
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	g, err := st.LoadGraph()
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	secrets = map[string]bool{}
	for _, n := range g.Nodes() {
		if n.Type == "secret" {
			secrets[n.Name] = true
		}
	}
	return secrets, out.String(), errOut.String()
}

func TestScanCommandQuotesFileNamesInWarnings(t *testing.T) {
	// Arrange: a file name that would start a GitHub workflow command.
	repo := writeScanFixtureRepo(t)
	name := "a\n::warning::x\n.yaml"
	if err := os.WriteFile(filepath.Join(repo, name), []byte(": : :\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Act
	_, _, stderr := runScanCmd(t, repo)

	// Assert
	lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], `"a\n::warning::x\n.yaml"`) {
		t.Fatalf("stderr = %q, want one warning line with the quoted name", stderr)
	}
	for _, line := range strings.FieldsFunc(stderr, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if strings.HasPrefix(line, "::") {
			t.Fatalf("stderr has a line starting with ::, %q", stderr)
		}
	}
}

func TestScanCommandSkipsSymlinksAndKeepsScanning(t *testing.T) {
	// Arrange: next to a good workflow and a good manifest, a dangling symlink
	// and a symlink to a directory in each folder.
	repo := writeScanFixtureRepo(t)
	pod := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: app\n      envFrom:\n        - secretRef:\n            name: k8s-good\n"
	if err := os.MkdirAll(filepath.Join(repo, "k8s", "sub"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "k8s", "pod.yaml"), []byte(pod), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	links := map[string]string{
		".github/workflows/dangling.yml": "nowhere.yml",
		".github/workflows/dir.yml":      "../../k8s/sub",
		"k8s/dangling.yaml":              "nowhere.yaml",
		"k8s/dir.yaml":                   "sub",
	}
	for link, target := range links {
		if err := os.Symlink(target, filepath.Join(repo, link)); err != nil {
			t.Fatalf("symlink: %v", err)
		}
	}

	// Act
	secrets, _, stderr := runScanCmd(t, repo)

	// Assert
	if !secrets["DEPLOY_TOKEN"] || !secrets["k8s-good"] {
		t.Errorf("secrets = %v, want DEPLOY_TOKEN and k8s-good", secrets)
	}
	for link := range links {
		want := `keyspan: warning: "` + link + `": not a regular file`
		if n := strings.Count(stderr, want); n != 1 {
			t.Errorf("%q warned %d times, want 1; stderr = %q", link, n, stderr)
		}
	}
}

func TestScanCommandWarnsWhenWorkflowsIsNotADirectory(t *testing.T) {
	pod := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: app\n      envFrom:\n        - secretRef:\n            name: k8s-good\n"
	wf := "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: echo ${{ secrets.LINKED }}\n"
	cases := map[string]func(repo string) error{
		"plain file": func(repo string) error {
			return os.WriteFile(filepath.Join(repo, ".github", "workflows"), []byte("x"), 0o600)
		},
		"symlink to a file": func(repo string) error {
			return os.Symlink("../k8s/pod.yaml", filepath.Join(repo, ".github", "workflows"))
		},
		"symlink to a directory": func(repo string) error {
			return os.Symlink("../ci", filepath.Join(repo, ".github", "workflows"))
		},
	}
	for name, makeWorkflows := range cases {
		t.Run(name, func(t *testing.T) {
			// Arrange
			repo := t.TempDir()
			for dir, files := range map[string]map[string]string{"k8s": {"pod.yaml": pod}, "ci": {"ci.yml": wf}, ".github": {}} {
				if err := os.MkdirAll(filepath.Join(repo, dir), 0o755); err != nil {
					t.Fatal(err)
				}
				for f, content := range files {
					if err := os.WriteFile(filepath.Join(repo, dir, f), []byte(content), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := makeWorkflows(repo); err != nil {
				t.Fatal(err)
			}

			// Act
			secrets, _, stderr := runScanCmd(t, repo)

			// Assert
			if !secrets["k8s-good"] || secrets["LINKED"] {
				t.Errorf("secrets = %v, want k8s-good and not LINKED", secrets)
			}
			if n := strings.Count(stderr, `keyspan: warning: ".github/workflows": not a directory`); n != 1 {
				t.Errorf("warned %d times, want 1; stderr = %q", n, stderr)
			}
		})
	}
}
