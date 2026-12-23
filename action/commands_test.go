// SPDX-License-Identifier: Apache-2.0

// action/commands_test.go
package action_test

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
)

var runnerCommand = regexp.MustCompile(`^\s*::([\w-]+).*?::(.*)|##\[([\w-]+)[^]]*\](.*)`)

// commandsRun returns the commands that the runner would run for the output of a
// step. As its ActionCommand.cs, it takes "::command::" at the start of a line and
// "##[command]" anywhere in it, and none between stop-commands and its token.
func commandsRun(output string) []string {
	var ran []string
	token := ""
	for _, line := range strings.FieldsFunc(output, func(r rune) bool { return r == '\n' || r == '\r' }) {
		m := runnerCommand.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		switch command, data := m[1]+m[3], m[2]+m[4]; {
		case token != "":
			if command == token {
				token = ""
			}
		case command == "stop-commands":
			token = data
		default:
			ran = append(ran, command)
		}
	}
	return ran
}

// podWithSecret is a manifest that uses a secret with the given name.
func podWithSecret(name string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: a\n      envFrom:\n        - secretRef:\n            name: \"" + name + "\"\n"
}

func TestEntrypointKeepsTheRunnerFromTakingNamesAsCommands(t *testing.T) {
	pr := newPR(t, nil, func(dir string) { writeFile(t, dir, "k8s/pod.yaml", podWithSecret("##[error]x")) })

	res, _ := runWithFakeGH(t, pr, `[]`, map[string]string{"KEYSPAN_REVEAL_NAMES": "true", "FAKE_GH_EXIT": "1"})

	mustSucceed(t, res)
	if !strings.Contains(res.output, "##[error]x") {
		t.Fatalf("the report does not show the secret's name:\n%s", res.output)
	}
	if got := commandsRun(res.output); !slices.Equal(got, []string{"warning"}) {
		t.Errorf("the runner runs %q, want only the warning of the Action; output:\n%s", got, res.output)
	}
}

// runScanStep runs the "Scan and ingest" step of action.yml on a folder, in an empty
// workspace, and returns what it prints, the log that it keeps and its error.
func runScanStep(t *testing.T, dir, report string) (output, log string, err error) {
	t.Helper()
	return runScanStepIn(t, t.TempDir(), dir, report)
}

func runScanStepIn(t *testing.T, workspace, dir, report string) (output, log string, err error) {
	t.Helper()
	var script string
	for _, s := range loadManifest(t).Runs.Steps {
		if s.Name == "Scan and ingest" {
			script = s.Run
		}
	}
	actionPath, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	cmd := exec.Command("bash", "-c", script)
	cmd.Dir = workspace
	cmd.Env = cleanEnv(map[string]string{
		"GITHUB_WORKSPACE":   workspace,
		"GITHUB_ACTION_PATH": actionPath,
		"KEYSPAN_BIN":        keyspanBin,
		"KEYSPAN_DB":         "keyspan.db", // in the workspace
		"LC_ALL":             "C.UTF-8",    // where bash can drop bytes that are not text
		"KEYSPAN_SCAN_LOG":   filepath.Join(tmp, "scan.log"),
		"KEYSPAN_PATH":       dir,
		"KEYSPAN_NAME":       "o/r",
		"KEYSPAN_REPORT":     report,
	})
	out, err := cmd.CombinedOutput()
	raw, _ := os.ReadFile(filepath.Join(tmp, "scan.log"))
	return string(out), string(raw), err
}

func TestScanStepKeepsTheRunnerFromTakingWhatItPrintsAsCommands(t *testing.T) {
	// The real CLI breaks up such names, so another one stands in for it.
	const name = "##[add-path]x.yaml"
	dir := t.TempDir()
	writeFile(t, dir, "keyspan", "#!/bin/sh\necho '"+name+"'\necho '"+name+"' >&2\n")
	if err := os.Chmod(filepath.Join(dir, "keyspan"), 0o700); err != nil {
		t.Fatal(err)
	}
	realBin := keyspanBin
	keyspanBin = filepath.Join(dir, "keyspan")
	t.Cleanup(func() { keyspanBin = realBin })

	output, log, err := runScanStep(t, dir, "")

	if err != nil || strings.Count(output, name) != 2 || strings.Count(log, name) != 2 {
		t.Fatalf("err = %v, want %q twice in the output and the log; output:\n%s", err, name, output)
	}
	if got := commandsRun(output); len(got) != 0 {
		t.Errorf("the runner runs %q, want nothing; output:\n%s", got, output)
	}
}

func TestCommandsAreOffInOneStreamUntilARandomToken(t *testing.T) {
	seen := map[string]bool{}
	for range 2 {
		cmd := exec.Command("bash", "-c", `set -euo pipefail; source ./commands.sh; echo '##[error]out'; printf '##[error]no newline' >&2`)

		out, err := cmd.Output() // stdout alone

		if got := commandsRun(string(out) + "::notice::next"); err != nil || strings.Count(string(out), "##[error]") != 2 || !slices.Equal(got, []string{"notice"}) {
			t.Errorf("err = %v, the runner runs %q; want both lines on stdout, and only what comes after; stdout:\n%s", err, got, out)
		}
		first, _, _ := strings.Cut(string(out), "\n")
		if token := strings.TrimPrefix(first, "::stop-commands::"); len(token) != 32 || seen[token] {
			t.Errorf("first line = %q, want a new token of 32 digits", first)
		}
		seen[strings.TrimPrefix(first, "::stop-commands::")] = true
	}
}

// The runner cancels a step by a signal to its shell alone, so the scan goes on.
func TestCommandsStayOffWhileACancelledStepStillPrints(t *testing.T) {
	cmd := exec.Command("bash", "-c", `set -euo pipefail; source ./commands.sh; { echo started; sleep 0.5; echo '##[error]late'; } | cat`)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(stdout)
	var out strings.Builder
	for !strings.Contains(out.String(), "started") {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		out.WriteString(line)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(&out, r); err != nil {
		t.Fatal(err)
	}

	var exitErr *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exitErr) || exitErr.ExitCode() != 143 {
		t.Errorf("err = %v, want exit code 143", err)
	}
	if got := commandsRun(out.String()); len(got) != 0 || !strings.Contains(out.String(), "late") {
		t.Errorf("the runner runs %q, want nothing, and the late line in the output:\n%s", got, out.String())
	}
}

func TestScanStepFailsWithTheScanAndLetsTheRunnerTakeCommandsAgain(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "##[error]missing")
	for name, args := range map[string][2]string{"scan": {missing, ""}, "ingest": {t.TempDir(), missing}} {
		t.Run(name, func(t *testing.T) {
			output, _, err := runScanStep(t, args[0], args[1])

			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || !strings.Contains(output, "missing") {
				t.Fatalf("err = %v, want the step to fail and say why; output:\n%s", err, output)
			}
			if got := commandsRun(output + "\n::notice::next"); !slices.Equal(got, []string{"notice"}) {
				t.Errorf("the runner runs %q, want only what comes after the step; output:\n%s", got, output)
			}
		})
	}
}

// A pull request can replace the folder that the workflow scans with a link.
func TestScanStepRefusesAPathThatALinkLeadsOutOfTheWorkspace(t *testing.T) {
	const scanned, refused, missing = "scanned 1 root(s)", "leads out of the workspace", "No such file or directory"
	tests := []struct{ name, path, want string }{
		{"link out", "out", refused},
		{"link out by its full path", "WORKSPACE/out", refused},
		{"link out with a slash", "out/", refused},
		{"link to the root of the machine", "root", refused},
		{"link to a folder whose name starts as the workspace", "beside", refused},
		{"folder through a link out", "out/k8s", refused},
		{"link inside", "in", scanned},
		{"link to the workspace", "all", scanned},
		{"folder", "k8s", scanned},
		{"workspace", ".", scanned},
		{"folder outside that the workflow names", "../other", scanned},
		{"folder outside by its full path", "TOP/other", scanned},
		// Bash changes these names, and what is left is a link out or the folder above.
		{"link to a folder named as a link out and a line break", "trick", scanned},
		{"link to nothing, named as the folder above and a line break", "up", missing},
		{"link to nothing, named as a link out and bytes that bash drops", "bytes", missing},
	}
	links := map[string]string{
		"out": "../other", "root": "/", "beside": "../work-2", "in": "k8s", "all": ".",
		"trick": "out\n", "up": "..\n", "bytes": "\x01x\xc3\x01", "\x01x\xc3": "../other",
	}
	for _, linked := range []bool{false, true} { // the workspace can be behind a link too
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s/linked=%v", tt.name, linked), func(t *testing.T) {
				top := t.TempDir()
				workspace := filepath.Join(top, "work")
				writeFile(t, top, "work/k8s/pod.yaml", podWithSecret("s"))
				writeFile(t, top, "work/out\n/x.txt", "")
				writeFile(t, top, "other/k8s/private.yaml", ": : :")
				writeFile(t, top, "work-2/private.yaml", ": : :")
				for link, target := range links {
					// macOS takes no name that is not text, and then has no such case.
					if err := os.Symlink(target, filepath.Join(workspace, link)); err != nil && !errors.Is(err, syscall.EILSEQ) {
						t.Fatal(err)
					}
				}
				if linked {
					if err := os.Symlink("work", filepath.Join(top, "linked")); err != nil {
						t.Fatal(err)
					}
					workspace = filepath.Join(top, "linked")
				}
				path := strings.NewReplacer("WORKSPACE", workspace, "TOP", top).Replace(tt.path)

				output, _, err := runScanStepIn(t, workspace, path, "")

				if !strings.Contains(output, tt.want) || (err == nil) != (tt.want == scanned) {
					t.Errorf("err = %v, want %q; output:\n%s", err, tt.want, output)
				}
				if !strings.Contains(tt.path, "other") && strings.Contains(output, "private") {
					t.Errorf("the output names a file from outside:\n%s", output)
				}
				if _, err := os.Stat(filepath.Join(workspace, "keyspan.db")); (err == nil) != (tt.want == scanned) {
					t.Errorf("the DB in the workspace: %v, want one only after a scan", err)
				}
			})
		}
	}
}

// The scan opens files by the text of the path, where a step back undoes the step
// before it, and not the link that it went through.
func TestScanStepScansThePathThatItChecked(t *testing.T) {
	top := t.TempDir()
	workspace := filepath.Join(top, "work")
	writeFile(t, top, "work/k8s/manifests/pod.yaml", podWithSecret("inside"))
	writeFile(t, top, "work/k8s/sub/x.txt", "")
	writeFile(t, top, "work/k8s/manifests/bad.yaml", ": : :")
	writeFile(t, top, "other/bad.yaml", podWithSecret("outside"))
	for link, target := range map[string]string{"deploy": "k8s/sub", "manifests": "../other"} {
		if err := os.Symlink(target, filepath.Join(workspace, link)); err != nil {
			t.Fatal(err)
		}
	}

	output, _, err := runScanStepIn(t, workspace, "deploy/../manifests", "")

	if err != nil || !strings.Contains(output, `"bad.yaml": not valid YAML`) {
		t.Errorf("err = %v, want the scan to read k8s/manifests, which has a bad file; output:\n%s", err, output)
	}
}

// The later steps open the DB by the path that the workflow gives.
func TestScanStepWritesTheDBThatTheNextStepOpens(t *testing.T) {
	workspace := t.TempDir()
	writeFile(t, workspace, "k8s/pod.yaml", podWithSecret("s"))
	if err := os.Symlink("real\n", filepath.Join(workspace, "keyspan.db")); err != nil {
		t.Fatal(err)
	}

	output, _, err := runScanStepIn(t, workspace, "k8s", "")

	if err != nil {
		t.Fatalf("err = %v; output:\n%s", err, output)
	}
	if info, err := os.Stat(filepath.Join(workspace, "keyspan.db")); err != nil || info.Size() == 0 {
		t.Errorf("keyspan.db leads to %v, err = %v; want the DB of the scan", info, err)
	}
}
