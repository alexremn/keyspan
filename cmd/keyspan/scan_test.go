// SPDX-License-Identifier: Apache-2.0

// cmd/keyspan/scan_test.go
package main

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
		"k8s/shared.tf":                  "../../shared.tf",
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
	if n := strings.Count(stderr, "keyspan: warning: "); n != len(links) {
		t.Errorf("%d warnings, want one per link; stderr = %q", n, stderr)
	}
}

func TestScanCommandWarnsOnceOfALinkThatMayLeadToAFolder(t *testing.T) {
	repo := writeScanFixtureRepo(t)
	if err := os.Symlink(t.TempDir(), filepath.Join(repo, "shared")); err != nil {
		t.Fatal(err)
	}

	_, _, stderr := runScanCmd(t, repo)

	if want := `keyspan: warning: "shared": a link that may lead to a folder is not followed` + "\n"; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
}

func TestScanCommandFollowsALinkGivenAsThePath(t *testing.T) {
	const pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: app\n      envFrom:\n        - secretRef:\n            name: k8s-good\n"
	const tf = "resource \"aws_secretsmanager_secret\" \"db\" {\n  name = \"tf-good\"\n}\n"
	const wf = "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: echo ${{ secrets.GHA_GOOD }}\n"
	tests := []struct {
		name, link, target string
		want               []string
		warning            string
	}{
		{"folder", "link", "repo", []string{"GHA_GOOD", "k8s-good", "tf-good"}, "shared"},
		{"link to a link", "link", "hop", []string{"GHA_GOOD", "k8s-good", "tf-good"}, "shared"},
		{"folder that a walk leaves out", "link", "repo/node_modules", []string{"k8s-good"}, ""},
		{"manifest", "x.yaml", "repo/k8s/pod.yaml", []string{"k8s-good"}, ""},
		{"manifest by the name of the link", "x.yaml", "repo/k8s/blob", []string{"k8s-good"}, ""},
		{"manifest by the name of the target", "link", "repo/k8s/pod.yaml", []string{"k8s-good"}, ""},
		{"Terraform", "x.tf", "repo/infra/main.tf", []string{"tf-good"}, ""},
		{"file that is not scanned", "link", "repo/notes.txt", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			dir := t.TempDir()
			for rel, content := range map[string]string{
				".github/workflows/ci.yml": wf, "k8s/pod.yaml": pod, "k8s/blob": pod,
				"infra/main.tf": tf, "node_modules/pod.yaml": pod, "notes.txt": "x",
			} {
				file := filepath.Join(dir, "repo", filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// A link in the folder is still not followed.
			for link, target := range map[string]string{"hop": "repo", "repo/shared": "../repo", tt.link: tt.target} {
				if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
					t.Fatal(err)
				}
			}

			// Act
			secrets, _, stderr := runScanCmd(t, filepath.Join(dir, tt.link))

			// Assert
			if got := slices.Sorted(maps.Keys(secrets)); !slices.Equal(got, tt.want) {
				t.Errorf("secrets = %q, want %q", got, tt.want)
			}
			want := ""
			if tt.warning != "" {
				want = `keyspan: warning: "` + tt.warning + `": a link that may lead to a folder is not followed` + "\n"
			}
			if stderr != want {
				t.Errorf("stderr = %q, want %q", stderr, want)
			}
		})
	}
}

func TestScanCommandKeepsWhatItStoredWhenTheLinkGivenAsThePathLeadsNowhere(t *testing.T) {
	for name, target := range map[string]string{"nothing": "gone", "itself": "link", "a runner command": "gone\n::error::x"} {
		t.Run(name, func(t *testing.T) {
			// Arrange
			repo := writeScanFixtureRepo(t)
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(repo, link); err != nil {
				t.Fatal(err)
			}
			dbPath := filepath.Join(t.TempDir(), "keyspan.db")
			t.Cleanup(func() { flagDB = "./keyspan.db" })
			scanLink := func() error {
				root := newRootCmd()
				root.SetOut(&bytes.Buffer{})
				root.SetErr(&bytes.Buffer{})
				root.SetArgs([]string{"--db", dbPath, "scan", link})
				return executeRoot(root)
			}
			if err := scanLink(); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}

			// Act
			err := scanLink()

			// Assert
			if err == nil || exitCodeFor(err) != 1 {
				t.Errorf("err = %v, want a runtime error", err)
			}
			if err != nil && strings.Contains(err.Error(), "\n") {
				t.Errorf("err = %q, want one line", err)
			}
			st, err := store.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			g, err := st.LoadGraph()
			if err != nil {
				t.Fatal(err)
			}
			if len(g.Nodes()) == 0 {
				t.Error("the rows of the first scan are gone")
			}
		})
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

// scanInto runs `keyspan --db dbPath args...` and returns its error.
func scanInto(t *testing.T, dbPath string, args ...string) error {
	t.Helper()
	t.Cleanup(func() { flagDB = "./keyspan.db" })
	root := newRootCmd()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs(append([]string{"--db", dbPath}, args...))
	return executeRoot(root)
}

func TestScanRemovesDeletedFiles(t *testing.T) {
	// Arrange: a repo with a workflow and a k8s manifest, scanned once.
	repo := writeScanFixtureRepo(t)
	pod := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: app\n      envFrom:\n        - secretRef:\n            name: k8s-good\n"
	manifest := filepath.Join(repo, "pod.yaml")
	if err := os.WriteFile(manifest, []byte(pod), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	dbPath := filepath.Join(t.TempDir(), "keyspan.db")
	if err := scanInto(t, dbPath, "scan", repo); err != nil {
		t.Fatalf("first scan: %v", err)
	}

	// Act: delete the manifest and scan again.
	if err := os.Remove(manifest); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := scanInto(t, dbPath, "scan", repo); err != nil {
		t.Fatalf("second scan: %v", err)
	}

	// Assert
	if err := scanInto(t, dbPath, "blast-radius", "name:k8s-good"); exitCodeFor(err) != exitNoMatch {
		t.Errorf("blast-radius k8s-good: err = %v, want exit 3", err)
	}
	if err := scanInto(t, dbPath, "blast-radius", "name:DEPLOY_TOKEN"); err != nil {
		t.Errorf("blast-radius DEPLOY_TOKEN: %v, want the workflow's secret kept", err)
	}
}

func TestScanNamesRepoAfterFolder(t *testing.T) {
	t.Run("dot is named after the folder", func(t *testing.T) {
		shop := filepath.Join(writeScanFixtureRepo(t), "shop")
		if err := os.Mkdir(shop, 0o755); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(t.TempDir(), "keyspan.db")
		t.Chdir(shop)

		if err := scanInto(t, dbPath, "scan", "."); err != nil {
			t.Fatalf("scan: %v", err)
		}

		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		defer st.Close()
		if key, err := st.SourceKey("shop"); err != nil || !strings.HasSuffix(key, "/shop") || !strings.HasPrefix(key, "scan:/") {
			t.Errorf("SourceKey(shop) = %q, %v; want scan:<absolute path to shop>", key, err)
		}
	})
	t.Run("name with two paths is a usage error", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "keyspan.db")
		err := scanInto(t, dbPath, "scan", "--name", "x", writeScanFixtureRepo(t), writeScanFixtureRepo(t))
		if exitCodeFor(err) != exitUsage {
			t.Errorf("err = %v, want exit 2", err)
		}
	})
	t.Run("two folders with one name write nothing", func(t *testing.T) {
		a, b := scanAPIDir(t), scanAPIDir(t)
		dbPath := filepath.Join(t.TempDir(), "keyspan.db")

		err := scanInto(t, dbPath, "scan", a, b)

		want := `"api" was already scanned from ` + strconv.Quote(a) + `; scan ` + strconv.Quote(b) + ` on its own with --name to give it its own name`
		if exitCodeFor(err) != exitUsage || !strings.Contains(err.Error(), want) {
			t.Fatalf("err = %v, want exit 2 with %q", err, want)
		}
		if n := scanNodeCount(t, dbPath); n != 0 {
			t.Errorf("nodes = %d, want 0", n)
		}
	})
	t.Run("a folder name with a newline is quoted in the error", func(t *testing.T) {
		a, b := filepath.Join(t.TempDir(), "x\ny"), filepath.Join(t.TempDir(), "x\ny")
		for _, dir := range []string{a, b} {
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}

		err := scanInto(t, filepath.Join(t.TempDir(), "keyspan.db"), "scan", a, b)

		if exitCodeFor(err) != exitUsage || strings.Contains(err.Error(), "\n") {
			t.Errorf("err = %q, want exit 2 with no raw newline", err)
		}
	})
	t.Run("a name taken in the DB writes nothing until --name", func(t *testing.T) {
		a, b := scanAPIDir(t), scanAPIDir(t)
		dbPath := filepath.Join(t.TempDir(), "keyspan.db")
		if err := scanInto(t, dbPath, "scan", a); err != nil {
			t.Fatalf("scan a: %v", err)
		}
		before := scanNodeCount(t, dbPath)
		if err := os.WriteFile(filepath.Join(b, ".github", "workflows", "extra.yml"), []byte("on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: echo ${{ secrets.EXTRA }}\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		err := scanInto(t, dbPath, "scan", b)

		want := `"api" was already scanned from ` + strconv.Quote(a) + `; use --name "api" to rescan it from ` + strconv.Quote(b)
		if exitCodeFor(err) != exitUsage || !strings.Contains(err.Error(), want) {
			t.Fatalf("err = %v, want exit 2 with %q", err, want)
		}
		if n := scanNodeCount(t, dbPath); n != before {
			t.Errorf("nodes = %d, want %d", n, before)
		}
		if err := scanInto(t, dbPath, "scan", "--name", "api-b", b); err != nil {
			t.Errorf("scan --name api-b: %v", err)
		}
	})
}

func TestScanNameTakesOverAMovedFolder(t *testing.T) {
	t.Run("a clone in a new temp dir replaces the old one", func(t *testing.T) {
		// Arrange: a first clone with a workflow the second clone lacks.
		a, b := scanAPIDir(t), scanAPIDir(t)
		dbPath := filepath.Join(t.TempDir(), "keyspan.db")
		writeExtraWorkflow(t, a)
		if err := scanInto(t, dbPath, "scan", "--name", "api", a); err != nil {
			t.Fatalf("scan a: %v", err)
		}

		// Act
		err := scanInto(t, dbPath, "scan", "--name", "api", b)

		// Assert
		if err != nil {
			t.Fatalf("scan --name api b: %v, want the label taken over", err)
		}
		if key := sourceKey(t, dbPath, "api"); key != scanKeyPrefix+b {
			t.Errorf("SourceKey(api) = %q, want %q", key, scanKeyPrefix+b)
		}
		if err := scanInto(t, dbPath, "blast-radius", "name:EXTRA"); exitCodeFor(err) != exitNoMatch {
			t.Errorf("blast-radius EXTRA: err = %v, want exit 3 (old clone's rows gone)", err)
		}
		if err := scanInto(t, dbPath, "blast-radius", "name:DEPLOY_TOKEN"); err != nil {
			t.Errorf("blast-radius DEPLOY_TOKEN: %v, want one match from the new clone", err)
		}
	})
	t.Run("a report's label is never taken over", func(t *testing.T) {
		// Arrange
		dbPath := filepath.Join(t.TempDir(), "keyspan.db")
		report, err := filepath.Abs("../../internal/scan/testdata/gitleaks/basic.json")
		if err != nil {
			t.Fatal(err)
		}
		if err := scanInto(t, dbPath, "ingest", "gitleaks", report); err != nil {
			t.Fatalf("ingest: %v", err)
		}
		label := "ingest:gitleaks:" + report
		before := scanNodeCount(t, dbPath)

		// Act
		err = scanInto(t, dbPath, "scan", "--name", label, scanAPIDir(t))

		// Assert
		if exitCodeFor(err) != exitUsage {
			t.Errorf("err = %v, want exit 2", err)
		}
		if key := sourceKey(t, dbPath, label); key != label {
			t.Errorf("SourceKey = %q, want the report's key %q", key, label)
		}
		if n := scanNodeCount(t, dbPath); n != before {
			t.Errorf("nodes = %d, want %d", n, before)
		}
	})
}

func writeExtraWorkflow(t *testing.T, repo string) {
	t.Helper()
	wf := "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: echo ${{ secrets.EXTRA }}\n"
	if err := os.WriteFile(filepath.Join(repo, ".github", "workflows", "extra.yml"), []byte(wf), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sourceKey(t *testing.T, dbPath, label string) string {
	t.Helper()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	key, err := st.SourceKey(label)
	if err != nil {
		t.Fatalf("SourceKey: %v", err)
	}
	return key
}

// scanAPIDir returns a fixture repo at <tmp>/api.
func scanAPIDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "api")
	if err := os.Rename(writeScanFixtureRepo(t), dir); err != nil {
		t.Fatalf("rename: %v", err)
	}
	return dir
}

func scanNodeCount(t *testing.T, dbPath string) int {
	t.Helper()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	g, err := st.LoadGraph()
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	return len(g.Nodes())
}

func TestScanSameRootTwiceScansItOnce(t *testing.T) {
	// Arrange: one unparsable file, so each scan of the folder warns once.
	repo := writeScanFixtureRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "bad.yaml"), []byte("a: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { flagDB = "./keyspan.db" })
	root := newRootCmd()
	out := &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"--db", filepath.Join(t.TempDir(), "keyspan.db"), "scan", repo, repo + "/."})

	// Act
	err := executeRoot(root)

	// Assert
	if err != nil || !strings.HasPrefix(out.String(), "scanned 1 root(s)") || !strings.HasSuffix(out.String(), "; 1 warning(s)\n") {
		t.Errorf("err = %v, stdout = %q; want one root scanned with one warning", err, out.String())
	}
}

func TestLabelTakenExitsTwo(t *testing.T) {
	if got := exitCodeFor(fmt.Errorf("store: %w", store.ErrLabelTaken)); got != exitUsage {
		t.Errorf("exitCodeFor(ErrLabelTaken) = %d, want %d", got, exitUsage)
	}
}

func TestBlastRadiusShowsCodeownersWithoutWorkflows(t *testing.T) {
	// Arrange: a manifests-only repo, so there is no .github/workflows.
	repo := scopeRepo(t, "infra", map[string]string{
		".github/CODEOWNERS": "* @o/platform\n/k8s/ @o/sre\n",
		"k8s/d.yaml":         deploymentIn("prod", "db"),
	})

	// Act
	out, err := runCLI("--db", scopeDB(t, repo), "blast-radius", "name:db")

	// Assert
	if err != nil {
		t.Fatalf("blast-radius: %v\n%s", err, out)
	}
	if !strings.Contains(out, "owners: @o/sre, prod\n") {
		t.Errorf("output lacks %q:\n%s", "owners: @o/sre, prod", out)
	}
}
