// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runMain runs keyspan as main does and returns what it writes.
func runMain(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	files := make([]*os.File, 2)
	for i, name := range []string{"stdout", "stderr"} {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		files[i] = f
	}
	oldArgs, oldOut, oldErr, oldLog := os.Args, os.Stdout, os.Stderr, log.Writer()
	defer func() {
		os.Args, os.Stdout, os.Stderr = oldArgs, oldOut, oldErr
		log.SetOutput(oldLog)
	}()
	os.Args, os.Stdout, os.Stderr = append([]string{"keyspan"}, args...), files[0], files[1]
	log.SetOutput(files[1]) // as log.Default() does with the real stderr

	code = run()

	var text [2]string
	for i, f := range files {
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		text[i] = string(b)
	}
	return code, text[0], text[1]
}

func TestNoCommandPrintsARunnerCommand(t *testing.T) {
	// Arrange: a folder whose file, secret and label names hold runner commands.
	resetFlags(t)
	dir := t.TempDir()
	db := filepath.Join(dir, "x.db")
	repo := filepath.Join(dir, "##[error]repo")
	write := func(path, text string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write(filepath.Join(repo, "##[error]bad.yaml"), "a: [\n")
	for _, ns := range []string{"a", "b"} {
		write(filepath.Join(repo, ns+".yaml"), "apiVersion: v1\nkind: Secret\nmetadata:\n  name: \"##[error]sec\"\n  namespace: "+ns+"\n")
	}
	gitleaks := write(filepath.Join(dir, "##[error]gitleaks.json"), "[{}]")
	trufflehog := write(filepath.Join(dir, "##[error]trufflehog.json"), "{}\nx\n")

	tests := []struct {
		name string
		args []string
		code int
		want string // on stdout or stderr
	}{
		{"scan warning", []string{"scan", repo}, exitOK, `keyspan: warning: "#\x23[error]bad.yaml": not valid YAML`},
		{"scan error", []string{"scan", filepath.Join(dir, "##[error]none")}, exitRuntime, `#\x23[error]none": no such file`},
		{"skipped gitleaks record", []string{"ingest", "gitleaks", gitleaks}, exitOK, `file=` + dir + `/#\x23[error]gitleaks.json`},
		{"skipped trufflehog record", []string{"ingest", "trufflehog", trufflehog}, exitOK, `file=` + dir + `/#\x23[error]trufflehog.json`},
		{"list", []string{"list"}, exitOK, `"#\x23[error]sec"  k8s "#\x23[error]repo"/a`},
		{"list as JSON", []string{"list", "--format", "json"}, exitOK, `"name": "#\u0023[error]sec"`},
		{"candidates of blast-radius", []string{"blast-radius", "name:##[error]sec"}, exitUsage, `(secret) "#\x23[error]sec"`},
		{"candidates of export", []string{"export", "--ref", "name:##[error]sec"}, exitUsage, `(secret) "#\x23[error]sec"`},
		{"no match", []string{"blast-radius", "name:##[error]none"}, exitNoMatch, `no matching node: "name:#\x23[error]none"`},
		{"known labels", []string{"forget", "none"}, exitNoMatch, `  "#\x23[error]repo"`},
		{"unknown command", []string{"##[error]x"}, exitUsage, `unknown command "#\x23[error]x"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Act
			flagFormat = "human"
			code, stdout, stderr := runMain(t, append([]string{"--db", db}, tt.args...)...)

			// Assert
			if code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			out := stdout + stderr
			if strings.Contains(out, "##[") {
				t.Errorf("the runner takes this as a command:\n%s", out)
			}
			if !strings.Contains(out, tt.want) {
				t.Errorf("no %s in:\n%s", tt.want, out)
			}
		})
	}

	lineBreaks := []struct {
		name string
		args []string
		want string
	}{
		{"skipped gitleaks record", []string{"ingest", "gitleaks", write(filepath.Join(dir, "a\n::error::x.json"), "[{}]")}, "\n\\x3a:error::x.json index=0"},
		{"skipped trufflehog record", []string{"ingest", "trufflehog", write(filepath.Join(dir, "b\r \u00a0::error::x.json"), "x")}, "\r \u00a0\\x3a:error::x.json index=0"},
		{"unknown flag", []string{"scan", "--x\n\t\v\u0085::error::y"}, "\n\t\v\u0085\\x3a:error::y"},
		{"missing database", []string{"list", "--db", filepath.Join(dir, "none\n\n::error::y")}, "\n\n\\x3a:error::y"},
	}
	for _, tt := range lineBreaks {
		t.Run("line break in a name, "+tt.name, func(t *testing.T) {
			flagFormat = "human"
			_, _, stderr := runMain(t, append([]string{"--db", db}, tt.args...)...)
			if !strings.Contains(stderr, tt.want) {
				t.Errorf("no %q in %q", tt.want, stderr)
			}
			for _, line := range strings.FieldsFunc(stderr, func(r rune) bool { return r == '\n' || r == '\r' }) {
				if strings.HasPrefix(strings.TrimSpace(line), "::") {
					t.Errorf("the runner takes this line as a command: %q", line)
				}
			}
		})
	}

	t.Run("JSON value is unchanged", func(t *testing.T) {
		_, stdout, _ := runMain(t, "--db", db, "list", "--format", "json")
		var items []listItem
		if err := json.Unmarshal([]byte(stdout), &items); err != nil {
			t.Fatal(err)
		}
		if len(items) != 2 || items[0].Name != "##[error]sec" || items[0].Repo != "##[error]repo" {
			t.Errorf("list = %+v", items)
		}
	})
}
