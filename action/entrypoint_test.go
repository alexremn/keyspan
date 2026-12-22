// SPDX-License-Identifier: Apache-2.0

// action/entrypoint_test.go
package action_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// keyspanBin is the real CLI, built once for the whole package.
var keyspanBin string

func TestMain(m *testing.M) { os.Exit(runTests(m)) }

func runTests(m *testing.M) int {
	dir, err := os.MkdirTemp("", "keyspan-action-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)
	keyspanBin = filepath.Join(dir, "keyspan")
	if out, err := exec.Command("go", "build", "-o", keyspanBin, "../cmd/keyspan").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build keyspan: %v\n%s", err, out)
		return 1
	}
	return m.Run()
}

// prRepo is a git repository with a base commit and a head commit.
type prRepo struct{ dir, base, head string }

// newPR commits what base writes, then what head changes. Either may be nil.
func newPR(t *testing.T, base, head func(dir string)) prRepo {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	pr := prRepo{dir: dir}
	for _, step := range []func(string){base, head} {
		if step != nil {
			step(dir)
		}
		git(t, dir, "add", "-A")
		git(t, dir, "commit", "-q", "--allow-empty", "-m", "commit")
		pr.base, pr.head = pr.head, git(t, dir, "rev-parse", "HEAD")
	}
	return pr
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	args = append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	path := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

// prWithWorkflow is a PR that adds a workflow using AWS_ACCESS_KEY_ID.
func prWithWorkflow(t *testing.T) prRepo {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "changed", "deploy.yml"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return newPR(t, nil, func(dir string) {
		writeFile(t, dir, ".github/workflows/deploy.yml", string(raw))
	})
}

// unset, as an env override, removes the variable.
const unset = "\x00unset"

// result is what one entrypoint run produced.
type result struct {
	summary string // the report, from GITHUB_STEP_SUMMARY
	output  string // stdout and stderr
	code    int
}

// runEntrypoint scans the repo into a DB, as the "Scan and ingest" step does,
// then runs entrypoint.sh in the repo with env overriding the defaults.
func runEntrypoint(t *testing.T, pr prRepo, env map[string]string) result {
	t.Helper()
	tmp := t.TempDir()
	vars := map[string]string{
		"KEYSPAN_BIN":               keyspanBin,
		"KEYSPAN_DB":                filepath.Join(tmp, "keyspan.db"),
		"KEYSPAN_SCAN_LOG":          filepath.Join(tmp, "scan.log"),
		"KEYSPAN_PATH":              ".",
		"KEYSPAN_NAME":              "o/r",
		"KEYSPAN_MIN_CONFIDENCE":    "0.50",
		"KEYSPAN_REVEAL_NAMES":      "false",
		"KEYSPAN_INCLUDE_LOCATIONS": "false",
		"KEYSPAN_IS_PRIVATE":        "true",
		"KEYSPAN_BASE_SHA":          pr.base,
		"KEYSPAN_HEAD_SHA":          pr.head,
		"GITHUB_STEP_SUMMARY":       filepath.Join(tmp, "summary.md"),
	}
	for k, v := range env {
		vars[k] = v
		if v == unset {
			delete(vars, k)
		}
	}
	scan := exec.Command(vars["KEYSPAN_BIN"], "--db", vars["KEYSPAN_DB"], "scan", "--name", vars["KEYSPAN_NAME"], vars["KEYSPAN_PATH"])
	scan.Dir = pr.dir
	out, err := scan.CombinedOutput()
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, out)
	}
	writeFile(t, tmp, "scan.log", string(out))
	script, err := filepath.Abs("entrypoint.sh")
	if err != nil {
		t.Fatalf("abs script: %v", err)
	}
	cmd := exec.Command("bash", script)
	cmd.Dir = pr.dir
	cmd.Env = cleanEnv(vars)
	out, err = cmd.CombinedOutput()
	res := result{output: string(out)}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run entrypoint: %v", err)
	}
	md, _ := os.ReadFile(vars["GITHUB_STEP_SUMMARY"])
	res.summary = string(md)
	return res
}

// cleanEnv drops inherited GitHub and keyspan variables, so a test run inside
// GitHub Actions cannot post a comment, then adds vars.
func cleanEnv(vars map[string]string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GH_") && !strings.HasPrefix(kv, "GITHUB_") && !strings.HasPrefix(kv, "KEYSPAN_") {
			env = append(env, kv)
		}
	}
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	return env
}

func mustSucceed(t *testing.T, res result) {
	t.Helper()
	if res.code != 0 {
		t.Fatalf("exit code = %d, want 0; output:\n%s", res.code, res.output)
	}
}

func TestEntrypoint72MaskedByDefaultHidesNamesAndLocations(t *testing.T) {
	// Arrange + Act
	res := runEntrypoint(t, prWithWorkflow(t), nil)

	// Assert
	mustSucceed(t, res)
	for _, leak := range []string{"AWS_ACCESS_KEY_ID", "deploy.yml"} {
		if strings.Contains(res.summary, leak) {
			t.Errorf("masked comment leaked %q:\n%s", leak, res.summary)
		}
	}
	for _, want := range []string{"secret (masked)", "1 consumer(s)", "| gha | High |"} {
		if !strings.Contains(res.summary, want) {
			t.Errorf("masked comment missing %q:\n%s", want, res.summary)
		}
	}
}

func TestEntrypoint72RevealNamesShowsNamesWhenOptedIn(t *testing.T) {
	res := runEntrypoint(t, prWithWorkflow(t), map[string]string{"KEYSPAN_REVEAL_NAMES": "true"})

	mustSucceed(t, res)
	if !strings.Contains(res.summary, "`AWS_ACCESS_KEY_ID`") {
		t.Errorf("reveal-names=true should show the secret name:\n%s", res.summary)
	}
	if strings.Contains(res.summary, "Location") {
		t.Errorf("location column shown while include-locations=false:\n%s", res.summary)
	}
}

// prWithOwners is prWithWorkflow in a repo whose base commit has CODEOWNERS.
func prWithOwners(t *testing.T) prRepo {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "changed", "deploy.yml"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return newPR(t, func(dir string) {
		writeFile(t, dir, ".github/CODEOWNERS", "* @o/platform @sam\n")
	}, func(dir string) {
		writeFile(t, dir, ".github/workflows/deploy.yml", string(raw))
	})
}

func TestEntrypointRevealNamesShowsOwners(t *testing.T) {
	// Each owner is in its own code span, so the comment mentions nobody.
	tests := []struct {
		name string
		pr   prRepo
		want string
	}{
		{"with CODEOWNERS", prWithOwners(t), " | `@o/platform`, `@sam` |\n"},
		{"without CODEOWNERS", prWithWorkflow(t), " | - |\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runEntrypoint(t, tt.pr, map[string]string{"KEYSPAN_REVEAL_NAMES": "true"})

			mustSucceed(t, res)
			for _, want := range []string{"| Consumer | Band | Name | Owners |\n", tt.want} {
				if !strings.Contains(res.summary, want) {
					t.Errorf("report lacks %q:\n%s", want, res.summary)
				}
			}
		})
	}
}

func TestEntrypointHidesOwnersUnlessNamesAreRevealed(t *testing.T) {
	pr := prWithOwners(t)
	for name, env := range map[string]map[string]string{
		"default":     nil,
		"public repo": {"KEYSPAN_REVEAL_NAMES": "true", "KEYSPAN_IS_PRIVATE": "false"},
	} {
		t.Run(name, func(t *testing.T) {
			res := runEntrypoint(t, pr, env)

			mustSucceed(t, res)
			if !strings.Contains(res.summary, "1 consumer(s)") {
				t.Fatalf("report has no consumer:\n%s", res.summary)
			}
			for _, leak := range []string{"Owners", "@o/platform", "@sam"} {
				if strings.Contains(res.summary, leak) {
					t.Errorf("report shows %q:\n%s", leak, res.summary)
				}
			}
		})
	}
}

func TestEntrypoint72IncludeLocationsShowsLocationsWhenOptedIn(t *testing.T) {
	res := runEntrypoint(t, prWithWorkflow(t), map[string]string{
		"KEYSPAN_REVEAL_NAMES":      "true",
		"KEYSPAN_INCLUDE_LOCATIONS": "true",
	})

	mustSucceed(t, res)
	// The scanner records no line for a GHA reference, so only the file shows.
	if !strings.Contains(res.summary, "| `.github/workflows/deploy.yml` |") {
		t.Errorf("include-locations=true should show the file:\n%s", res.summary)
	}
}

func TestEntrypoint72PublicRepoRequiresExplicitOptIn(t *testing.T) {
	res := runEntrypoint(t, prWithWorkflow(t), map[string]string{
		"KEYSPAN_IS_PRIVATE":   "false",
		"KEYSPAN_REVEAL_NAMES": "true",
	})

	mustSucceed(t, res)
	if strings.Contains(res.summary, "AWS_ACCESS_KEY_ID") {
		t.Errorf("public repo must mask names even with reveal-names=true:\n%s", res.summary)
	}
	if !strings.Contains(res.summary, "public repository") {
		t.Errorf("expected a public-repo warning in the comment:\n%s", res.summary)
	}
}

func TestEntrypointPublicRepoHidesLocations(t *testing.T) {
	res := runEntrypoint(t, prWithWorkflow(t), map[string]string{
		"KEYSPAN_IS_PRIVATE":        "false",
		"KEYSPAN_INCLUDE_LOCATIONS": "true",
	})

	mustSucceed(t, res)
	if strings.Contains(res.summary, "Location") || strings.Contains(res.summary, "deploy.yml") {
		t.Errorf("public repo must hide locations:\n%s", res.summary)
	}
	if !strings.Contains(res.summary, "public repository") {
		t.Errorf("expected a public-repo warning in the comment:\n%s", res.summary)
	}
}

func TestEntrypoint72NoTouchedSecretsProducesCleanComment(t *testing.T) {
	pr := newPR(t, nil, func(dir string) { writeFile(t, dir, "README.md", "hello\n") })

	res := runEntrypoint(t, pr, nil)

	mustSucceed(t, res)
	if !strings.Contains(res.summary, "No secret surfaces touched") {
		t.Errorf("expected clean no-op comment:\n%s", res.summary)
	}
}

func TestEntrypointReportsUppercaseSecrets(t *testing.T) {
	res := runEntrypoint(t, prWithWorkflow(t), map[string]string{"KEYSPAN_REVEAL_NAMES": "true"})

	mustSucceed(t, res)
	for _, want := range []string{"AWS_ACCESS_KEY_ID", "1 consumer(s)"} {
		if !strings.Contains(res.summary, want) {
			t.Errorf("comment missing %q:\n%s", want, res.summary)
		}
	}
}

func TestEntrypointTreatsUnknownVisibilityAsPublic(t *testing.T) {
	for name, private := range map[string]string{"unset": unset, "empty": ""} {
		t.Run(name, func(t *testing.T) {
			res := runEntrypoint(t, prWithWorkflow(t), map[string]string{
				"KEYSPAN_IS_PRIVATE":   private,
				"KEYSPAN_REVEAL_NAMES": "true",
			})

			mustSucceed(t, res)
			if strings.Contains(res.summary, "AWS_ACCESS_KEY_ID") {
				t.Errorf("unknown visibility must mask names:\n%s", res.summary)
			}
		})
	}
}

func TestEntrypointCommentNamesTheHeadCommit(t *testing.T) {
	pr := prWithWorkflow(t)

	res := runEntrypoint(t, pr, nil)

	mustSucceed(t, res)
	if !strings.Contains(res.summary, "Report for "+pr.head[:12]) {
		t.Errorf("comment does not name head commit %s:\n%s", pr.head[:12], res.summary)
	}
}

func TestEntrypointCommentOmitsTheReportLineWithoutAHeadSHA(t *testing.T) {
	res := runEntrypoint(t, prWithWorkflow(t), map[string]string{"KEYSPAN_HEAD_SHA": unset})

	mustSucceed(t, res)
	if strings.Contains(res.summary, "Report for") {
		t.Errorf("comment has a Report for line without a head SHA:\n%s", res.summary)
	}
}

func TestEntrypointShowsTheLocationOfALinkedConsumer(t *testing.T) {
	// Arrange: the base deploys a workload mounting database-password; the PR
	// adds a workflow using DATABASE_PASSWORD, which name-match links to it.
	pr := newPR(t, func(dir string) {
		writeFile(t, dir, "k8s/deploy.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: api
          image: api
      volumes:
        - name: db
          secret:
            secretName: database-password
`)
	}, func(dir string) {
		writeFile(t, dir, ".github/workflows/ci.yml", `on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: ./migrate.sh
        env:
          PW: ${{ secrets.DATABASE_PASSWORD }}
`)
	})

	// Act
	res := runEntrypoint(t, pr, map[string]string{
		"KEYSPAN_REVEAL_NAMES":      "true",
		"KEYSPAN_INCLUDE_LOCATIONS": "true",
	})

	// Assert: the workload's row shows where it uses the secret.
	mustSucceed(t, res)
	if !strings.Contains(res.summary, "| `k8s/deploy.yaml` |") {
		t.Errorf("linked consumer's location missing:\n%s", res.summary)
	}
}

// The full scan sees both environments, the scan of the changed files only
// staging, so the report also shows that both give the secret one ID.
func TestEntrypointHeadingNamesTheEnvironment(t *testing.T) {
	workflow := func(environment string) string {
		return "on: push\njobs:\n  j:\n    environment: " + environment +
			"\n    steps: [{name: d, run: \"x ${{ secrets.DB_PASSWORD }}\"}]\n"
	}
	pr := newPR(t, func(dir string) {
		writeFile(t, dir, ".github/workflows/one.yml", workflow("production"))
	}, func(dir string) {
		writeFile(t, dir, ".github/workflows/two.yml", workflow("staging"))
	})
	tests := []struct {
		name, reveal, private, heading string
	}{
		{"revealed", "true", "true", "### Secret `DB_PASSWORD` (environment `staging`) — 2 consumer(s)\n"},
		{"masked", "false", "true", "### secret (masked) — 2 consumer(s)\n"},
		{"public", "true", "false", "### secret (masked) — 2 consumer(s)\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runEntrypoint(t, pr, map[string]string{"KEYSPAN_REVEAL_NAMES": tt.reveal, "KEYSPAN_IS_PRIVATE": tt.private})

			mustSucceed(t, res)
			if strings.Count(res.summary, "###") != 1 || !strings.Contains(res.summary, tt.heading) {
				t.Errorf("want the single heading %q:\n%s", tt.heading, res.summary)
			}
			if tt.name != "revealed" && strings.Contains(res.output+res.summary, "staging") {
				t.Errorf("the masked report names the environment:\n%s", res.output)
			}
		})
	}
}

func TestEntrypointHeadingKeepsAHostileEnvironmentInItsCodeSpan(t *testing.T) {
	pr := newPR(t, nil, func(dir string) {
		writeFile(t, dir, ".github/workflows/x.yml",
			"on: push\njobs:\n  j:\n    environment: \"a`|\\n# @org/team\"\n    steps: [{run: \"x ${{ secrets.S }}\"}]\n")
	})
	res := runEntrypoint(t, pr, map[string]string{"KEYSPAN_REVEAL_NAMES": "true"})

	mustSucceed(t, res)
	if want := "### Secret `S` (environment `a# @org/team`) — 1 consumer(s)\n"; !strings.Contains(res.summary, want) {
		t.Errorf("report lacks the heading %q:\n%s", want, res.summary)
	}
}

func TestEntrypointCountsAConsumerOnceAcrossSecrets(t *testing.T) {
	pr := newPR(t, nil, func(dir string) {
		writeFile(t, dir, ".github/workflows/x.yml", `on: push
jobs:
  test: {steps: [{run: "x ${{ secrets.S }}"}]}
  staging: {environment: staging, steps: [{run: "x ${{ secrets.S }}"}]}
  production: {environment: production, steps: [{run: "x ${{ secrets.S }}"}]}
`)
	})
	res := runEntrypoint(t, pr, nil)

	mustSucceed(t, res)
	if want := "_Total consumers across touched secrets: 3_"; !strings.Contains(res.summary, want) {
		t.Errorf("report lacks %q:\n%s", want, res.summary)
	}
}

// Over the scanner's limit of references, later files are not read. The report
// must say so, whether the flood is in the pull request or already in the repo.
func TestEntrypointSaysWhenTheScanStoppedEarly(t *testing.T) {
	var flood strings.Builder
	flood.WriteString("env: {X: \"")
	for i := range 10 {
		fmt.Fprintf(&flood, "${{ secrets.GITHUB_A%d }}", i)
	}
	flood.WriteString("\"}\njobs:\n")
	for i := range 5100 {
		fmt.Fprintf(&flood, "  j%d: {environment: e%d}\n", i, i)
	}
	add := func(name, content string) func(string) {
		return func(dir string) { writeFile(t, dir, ".github/workflows/"+name, content) }
	}
	const wanted = "on: push\njobs:\n  j: {steps: [{run: \"x ${{ secrets.REAL }}\"}]}\n"
	tests := map[string]prRepo{
		"flood in the pull request": newPR(t, nil, func(dir string) {
			add("a.yml", flood.String())(dir)
			add("z.yml", wanted)(dir)
		}),
		"flood in the repository": newPR(t, add("a.yml", flood.String()), add("z.yml", wanted)),
		// The report has the secret, but not its consumer in z.yml.
		"flood hides another consumer": newPR(t, func(dir string) {
			add("b.yml", flood.String())(dir)
			add("z.yml", wanted)(dir)
		}, add("a.yml", wanted)),
	}
	for name, pr := range tests {
		t.Run(name, func(t *testing.T) {
			res, calls := runWithFakeGH(t, pr, `[]`, nil)

			mustSucceed(t, res)
			if !strings.Contains(res.summary, "**This report is incomplete**") {
				t.Errorf("the report does not say that it is incomplete:\n%.600s", res.summary)
			}
			if strings.Contains(res.summary, ":white_check_mark:") {
				t.Errorf("an incomplete report has a check mark:\n%.600s", res.summary)
			}
			if n := countCalls(calls, "POST"); n != 1 {
				t.Errorf("POSTs = %d, want 1", n)
			}
		})
	}
}

// A workflow can use secrets without naming them, or be unreadable.
func TestEntrypointSaysWhenAChangedWorkflowHidesItsSecrets(t *testing.T) {
	const incomplete, clean = "**This report is incomplete**", ":white_check_mark:"
	tests := []struct{ name, file, content, want, not string }{
		{"whole context", ".github/workflows/x.yml", "jobs:\n  j: {steps: [{run: \"x ${{ toJSON(secrets) }}\"}]}\n", incomplete, clean},
		{"inherit", ".github/workflows/x.yml", "jobs:\n  j: {uses: o/other/.github/workflows/w.yml@v1, secrets: inherit}\n", incomplete, clean},
		{"invalid", ".github/workflows/x.yml", "jobs: [\n", incomplete, clean},
		// Helm templates are often not YAML; a notice on each would be noise.
		{"template", "chart/templates/x.yaml", "{{- if .Values.x }}\na: [\n", clean, incomplete},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runEntrypoint(t, newPR(t, nil, func(dir string) { writeFile(t, dir, tt.file, tt.content) }), nil)

			mustSucceed(t, res)
			if !strings.Contains(res.summary, tt.want) || strings.Contains(res.summary, tt.not) {
				t.Errorf("want %q and not %q:\n%s", tt.want, tt.not, res.summary)
			}
		})
	}
}

// Such files are not copied into the scan, so the report must not look complete.
func TestEntrypointSaysWhenItSkipsAChangedWorkflow(t *testing.T) {
	const content = "on: push\njobs:\n  j: {steps: [{run: \"x ${{ secrets.S }}\"}]}\n"
	tests := []struct {
		name, path string // path is KEYSPAN_PATH
		change     func(dir string)
		incomplete bool
	}{
		{"tab in the name", ".", func(dir string) { writeFile(t, dir, ".github/workflows/a\tb.yml", content) }, true},
		{"symlink", ".", func(dir string) {
			writeFile(t, dir, ".github/workflows/README.md", content)
			if err := os.Symlink("README.md", filepath.Join(dir, ".github/workflows/x.yml")); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"outside the scanned folder", "app", func(dir string) { writeFile(t, dir, ".github/workflows/a\tb.yml", content) }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pr := newPR(t, func(dir string) { writeFile(t, dir, "app/README.md", "x") }, tt.change)
			res := runEntrypoint(t, pr, map[string]string{"KEYSPAN_PATH": tt.path})

			mustSucceed(t, res)
			if got := strings.Contains(res.summary, "**This report is incomplete**"); got != tt.incomplete {
				t.Errorf("says it is incomplete = %v, want %v:\n%s", got, tt.incomplete, res.summary)
			}
			if got := strings.Contains(res.summary, ":white_check_mark:"); got == tt.incomplete {
				t.Errorf("has a check mark = %v:\n%s", got, res.summary)
			}
		})
	}
}

func TestEntrypointSaysWhatItDoesNotSeeOfTerraform(t *testing.T) {
	const (
		incomplete = "**This report is incomplete**"
		notCovered = "changes Terraform files"
		clean      = ":white_check_mark:"
	)
	manifest := deploymentUsing("db")
	tests := []struct {
		name             string
		base, head       map[string]string
		want, unexpected []string
		env              map[string]string
	}{
		{name: "Terraform changes outside the path", head: map[string]string{"main.tf": "locals {}\n", "app/a.txt": "a"}, want: []string{clean}, unexpected: []string{notCovered}, env: map[string]string{"KEYSPAN_PATH": "app"}},
		{"only Terraform changes", nil, map[string]string{"main.tf": "locals {}\n"}, []string{notCovered}, []string{clean, incomplete}, nil},
		{"a Terraform file goes away", map[string]string{"main.tf": "locals {}\n"}, nil, []string{notCovered}, []string{clean, incomplete}, nil},
		{"both change", nil, map[string]string{"main.tf": "locals {}\n", "app.yaml": manifest}, []string{notCovered, "1 consumer(s)"}, []string{clean, incomplete}, nil},
		{"a Terraform file is skipped", map[string]string{"main.tf": "resource {{{"}, map[string]string{"app.yaml": manifest}, []string{incomplete, "1 consumer(s)"}, []string{clean, notCovered}, nil},
		{"a Terraform file is skipped and no secret is touched", map[string]string{"main.tf": "resource {{{"}, map[string]string{"a.txt": "a"}, []string{clean}, []string{incomplete, notCovered}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			write := func(files map[string]string) func(string) {
				return func(dir string) {
					for name, content := range files {
						writeFile(t, dir, name, content)
					}
				}
			}

			head := write(tt.head)
			if tt.head == nil {
				head = func(dir string) { git(t, dir, "mv", "main.tf", "main.txt") }
			}

			res := runEntrypoint(t, newPR(t, write(tt.base), head), tt.env)

			mustSucceed(t, res)
			for _, s := range tt.want {
				if !strings.Contains(res.summary, s) {
					t.Errorf("the report misses %q:\n%s", s, res.summary)
				}
			}
			for _, s := range tt.unexpected {
				if strings.Contains(res.summary, s) {
					t.Errorf("the report has %q:\n%s", s, res.summary)
				}
			}
		})
	}
}
