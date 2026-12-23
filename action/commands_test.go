// SPDX-License-Identifier: Apache-2.0

// action/commands_test.go
package action_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var runnerCommand = regexp.MustCompile(`^\s*::([\w-]+).*?::(.*)|##\[([\w-]+)[^]]*\](.*)`)

// commandsRun returns the commands that the runner would run for the output of a
// step. As its ActionCommand.cs, it takes "::command::" at the start of a line and
// "##[command]" anywhere in it, and none between stop-commands and its token.
func commandsRun(output string) []string {
	var ran []string
	token := ""
	for _, line := range strings.Split(output, "\n") {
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

// runScanStep runs the "Scan and ingest" step of action.yml on a folder, and
// returns what it prints, the log that it keeps and its error.
func runScanStep(t *testing.T, dir, report string) (output, log string, err error) {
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
	cmd.Env = cleanEnv(map[string]string{
		"GITHUB_ACTION_PATH": actionPath,
		"KEYSPAN_BIN":        keyspanBin,
		"KEYSPAN_DB":         filepath.Join(tmp, "keyspan.db"),
		"KEYSPAN_SCAN_LOG":   filepath.Join(tmp, "scan.log"),
		"KEYSPAN_PATH":       dir,
		"KEYSPAN_NAME":       "o/r",
		"KEYSPAN_REPORT":     report,
	})
	out, err := cmd.CombinedOutput()
	raw, _ := os.ReadFile(filepath.Join(tmp, "scan.log"))
	return string(out), string(raw), err
}

func TestScanStepKeepsTheRunnerFromTakingFileNamesAsCommands(t *testing.T) {
	const name = "##[add-path]x.yaml"
	dir := t.TempDir()
	if err := os.Symlink("nowhere", filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}

	output, log, err := runScanStep(t, dir, "")

	if err != nil || !strings.Contains(output, name) || !strings.Contains(log, name) {
		t.Fatalf("err = %v, want a warning about %q in the output and the log; output:\n%s", err, name, output)
	}
	if got := commandsRun(output); len(got) != 0 {
		t.Errorf("the runner runs %q, want nothing; output:\n%s", got, output)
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
