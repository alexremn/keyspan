// SPDX-License-Identifier: Apache-2.0

// action/action_yml_test.go
package action_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// actionManifest mirrors the parts of a composite action.yml we assert on.
type actionManifest struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	Inputs      map[string]struct {
		Description string `yaml:"description"`
		Required    bool   `yaml:"required"`
		Default     string `yaml:"default"`
	} `yaml:"inputs"`
	Runs struct {
		Using string `yaml:"using"`
		Steps []struct {
			Name  string            `yaml:"name"`
			Shell string            `yaml:"shell"`
			Run   string            `yaml:"run"`
			Env   map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"runs"`
}

func TestAction71ManifestIsCompositeWithRequiredInputs(t *testing.T) {
	// Arrange
	raw, err := os.ReadFile("action.yml")
	if err != nil {
		t.Fatalf("read action.yml: %v", err)
	}

	// Act
	var m actionManifest
	if err := yaml.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal action.yml: %v", err)
	}

	// Assert: composite runner.
	if m.Runs.Using != "composite" {
		t.Fatalf("runs.using = %q, want composite", m.Runs.Using)
	}

	// Assert: every documented input exists with the spec'd defaults.
	wantInputs := map[string]string{
		"path":              "", // no default; required-ish, defaulted to "."
		"db":                "", // checked below explicitly
		"min-confidence":    "0.50",
		"report":            "", // optional findings file
		"reveal-names":      "false",
		"include-locations": "false",
	}
	for name, wantDefault := range wantInputs {
		in, ok := m.Inputs[name]
		if !ok {
			t.Fatalf("missing input %q", name)
		}
		if wantDefault != "" && in.Default != wantDefault {
			t.Errorf("input %q default = %q, want %q", name, in.Default, wantDefault)
		}
		if in.Description == "" {
			t.Errorf("input %q has empty description", name)
		}
	}

	if got := m.Inputs["path"].Default; got != "." {
		t.Errorf("input path default = %q, want %q", got, ".")
	}
	if got := m.Inputs["db"].Default; got != "${{ runner.temp }}/keyspan.db" {
		t.Errorf("input db default = %q, want runner.temp keyspan.db", got)
	}

	// Assert: the security defaults are masked.
	if m.Inputs["reveal-names"].Default != "false" {
		t.Errorf("reveal-names must default to false")
	}
	if m.Inputs["include-locations"].Default != "false" {
		t.Errorf("include-locations must default to false")
	}

	// Assert: the step pipeline exists (build, scan, optional ingest, blast-radius).
	var steps []string
	for _, s := range m.Runs.Steps {
		steps = append(steps, s.Name)
		if s.Shell != "bash" {
			t.Errorf("step %q shell = %q, want bash", s.Name, s.Shell)
		}
	}
	wantSteps := []string{
		"Build keyspan",
		"Scan and ingest",
		"Blast radius PR comment",
	}
	if len(steps) != len(wantSteps) {
		t.Fatalf("steps = %v, want %v", steps, wantSteps)
	}
	for i, want := range wantSteps {
		if steps[i] != want {
			t.Errorf("step[%d] = %q, want %q", i, steps[i], want)
		}
	}

	// Assert: the final step invokes the entrypoint and threads inputs through env.
	final := m.Runs.Steps[len(m.Runs.Steps)-1]
	wantEnv := []string{
		"KEYSPAN_DB", "KEYSPAN_PATH", "KEYSPAN_MIN_CONFIDENCE",
		"KEYSPAN_REVEAL_NAMES", "KEYSPAN_INCLUDE_LOCATIONS", "KEYSPAN_REPORT",
	}
	for _, k := range wantEnv {
		if _, ok := final.Env[k]; !ok {
			t.Errorf("final step missing env %q", k)
		}
	}
}

func loadManifest(t *testing.T) actionManifest {
	t.Helper()
	raw, err := os.ReadFile("action.yml")
	if err != nil {
		t.Fatalf("read action.yml: %v", err)
	}
	var m actionManifest
	if err := yaml.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal action.yml: %v", err)
	}
	return m
}

func TestActionBuildsOutsideItsOwnRepo(t *testing.T) {
	// Arrange: the runner's checkout is an unrelated, empty directory.
	var script string
	for _, s := range loadManifest(t).Runs.Steps {
		if s.Name == "Build keyspan" {
			script = s.Run
		}
	}
	actionPath, err := filepath.Abs(".")
	if err != nil {
		t.Fatalf("abs action path: %v", err)
	}
	runnerTemp := t.TempDir()
	cmd := exec.Command("bash", "-c", script)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "GITHUB_ACTION_PATH="+actionPath, "RUNNER_TEMP="+runnerTemp)

	// Act
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build step failed: %v\n%s", err, out)
	}

	// Assert
	if out, err := exec.Command(filepath.Join(runnerTemp, "keyspan-bin", "keyspan"), "version").CombinedOutput(); err != nil {
		t.Fatalf("built keyspan does not run: %v\n%s", err, out)
	}
}

func TestActionPassesThePullRequestNumber(t *testing.T) {
	steps := loadManifest(t).Runs.Steps
	final := steps[len(steps)-1]

	if got := final.Env["KEYSPAN_PR_NUMBER"]; got != "${{ github.event.pull_request.number }}" {
		t.Errorf("KEYSPAN_PR_NUMBER = %q, want the pull request number", got)
	}
	if got := final.Env["GH_TOKEN"]; got != "${{ github.token }}" {
		t.Errorf("GH_TOKEN = %q, want github.token", got)
	}
}

func TestActionStepsRunTheBuiltBinary(t *testing.T) {
	for _, s := range loadManifest(t).Runs.Steps {
		if bin, ok := s.Env["KEYSPAN_BIN"]; ok && bin != "${{ runner.temp }}/keyspan-bin/keyspan" {
			t.Errorf("step %q KEYSPAN_BIN = %q, want the build output", s.Name, bin)
		}
	}
}

func TestActionPassesRepositoryPrivacy(t *testing.T) {
	steps := loadManifest(t).Runs.Steps
	final := steps[len(steps)-1]

	if got := final.Env["KEYSPAN_IS_PRIVATE"]; got != "${{ github.event.repository.private }}" {
		t.Errorf("KEYSPAN_IS_PRIVATE = %q, want github.event.repository.private", got)
	}
	if _, ok := final.Env["KEYSPAN_IS_PUBLIC"]; ok {
		t.Errorf("KEYSPAN_IS_PUBLIC is still passed; it fails open")
	}
}

func TestActionRunScriptsUseNoInlineExpressions(t *testing.T) {
	for _, s := range loadManifest(t).Runs.Steps {
		if strings.Contains(s.Run, "${{") {
			t.Errorf("step %q puts an expression in its script; pass it through env", s.Name)
		}
	}
}

// Both scans must store the repo under one name, or the IDs the entrypoint
// reads from its scan of the changed files miss the full DB.
func TestActionScansUnderTheRepositoryName(t *testing.T) {
	for _, s := range loadManifest(t).Runs.Steps {
		if s.Name == "Build keyspan" {
			continue
		}
		if got := s.Env["KEYSPAN_NAME"]; got != "${{ github.repository }}" {
			t.Errorf("step %q KEYSPAN_NAME = %q, want github.repository", s.Name, got)
		}
		if got := s.Env["KEYSPAN_SCAN_LOG"]; got != "${{ runner.temp }}/keyspan-scan.log" {
			t.Errorf("step %q KEYSPAN_SCAN_LOG = %q, want one file for both steps", s.Name, got)
		}
		if s.Name == "Scan and ingest" && !strings.Contains(s.Run, `2>&1 | tee "$KEYSPAN_SCAN_LOG"`) {
			t.Errorf("the scan's warnings do not reach KEYSPAN_SCAN_LOG")
		}
		if s.Name == "Scan and ingest" && !strings.Contains(s.Run, `scan --name "$KEYSPAN_NAME"`) {
			t.Errorf("scan step does not pass --name: %s", s.Run)
		}
	}
}
