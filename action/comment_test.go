// SPDX-License-Identifier: Apache-2.0

// action/comment_test.go
package action_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeGH stands in for the gh CLI. Each call appends "CALL" and then its
// arguments, one per line and cut at the first newline, to $FAKE_GH_LOG. A GET
// prints $FAKE_GH_COMMENTS through the --jq filter. FAKE_GH_EXIT makes every
// call fail as a forbidden request would.
const fakeGH = `#!/usr/bin/env bash
{ echo CALL; for a in "$@"; do printf '%s\n' "${a%%$'\n'*}"; done; } >> "$FAKE_GH_LOG"
if [ -n "${FAKE_GH_EXIT:-}" ]; then echo "HTTP 403: Resource not accessible by integration" >&2; exit "$FAKE_GH_EXIT"; fi
filter=""; method=GET; prev=""
for a in "$@"; do
  [ "$prev" = "--jq" ] && filter="$a"
  [ "$prev" = "--method" ] && method="$a"
  prev="$a"
done
if [ "$method" = GET ]; then jq -r "$filter" "$FAKE_GH_COMMENTS"; else echo '{}'; fi
`

const ghToken = "ghs_testtoken0123456789"

// runWithFakeGH runs the entrypoint for PR 7 of o/r with the given existing
// comments, and returns the result plus each gh call's arguments.
func runWithFakeGH(t *testing.T, pr prRepo, comments string, extra map[string]string) (result, [][]string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "gh.log")
	writeFile(t, dir, "comments.json", comments)
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(fakeGH), 0o755); err != nil {
		t.Fatalf("write fake gh: %v", err)
	}
	env := map[string]string{
		"PATH":              dir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_GH_LOG":       log,
		"FAKE_GH_COMMENTS":  filepath.Join(dir, "comments.json"),
		"GH_TOKEN":          ghToken,
		"GITHUB_REPOSITORY": "o/r",
		"KEYSPAN_PR_NUMBER": "7",
	}
	for k, v := range extra {
		env[k] = v
	}
	res := runEntrypoint(t, pr, env)
	raw, _ := os.ReadFile(log)
	var calls [][]string
	for _, call := range strings.Split(string(raw), "CALL\n")[1:] {
		calls = append(calls, strings.Split(strings.TrimSuffix(call, "\n"), "\n"))
	}
	return res, calls
}

// countCalls counts gh calls whose arguments include every one of want.
func countCalls(calls [][]string, want ...string) int {
	n := 0
	for _, args := range calls {
		if !slices.ContainsFunc(want, func(w string) bool { return !slices.Contains(args, w) }) {
			n++
		}
	}
	return n
}

func TestEntrypointCommentCreatesOnce(t *testing.T) {
	res, calls := runWithFakeGH(t, prWithWorkflow(t), `[]`, nil)

	mustSucceed(t, res)
	if n := countCalls(calls, "POST", "repos/o/r/issues/7/comments"); n != 1 {
		t.Errorf("POSTs to the PR = %d, want 1; calls: %q", n, calls)
	}
	if n := countCalls(calls, "PATCH"); n != 0 {
		t.Errorf("PATCHes = %d, want 0; calls: %q", n, calls)
	}
}

func TestEntrypointCommentUpdatesExisting(t *testing.T) {
	// Arrange: a human copied the marker, another bot comment has no marker;
	// only comment 42 is ours.
	comments := `[
	  {"id": 1, "user": {"login": "someone"}, "body": "<!-- keyspan -->\nspoof"},
	  {"id": 2, "user": {"login": "github-actions[bot]"}, "body": "build passed"},
	  {"id": 42, "user": {"login": "github-actions[bot]"}, "body": "<!-- keyspan -->\nold report"}
	]`

	res, calls := runWithFakeGH(t, prWithWorkflow(t), comments, nil)

	mustSucceed(t, res)
	if n := countCalls(calls, "PATCH", "repos/o/r/issues/comments/42"); n != 1 {
		t.Errorf("PATCHes of comment 42 = %d, want 1; calls: %q", n, calls)
	}
	if n := countCalls(calls, "POST"); n != 0 {
		t.Errorf("POSTs = %d, want 0; calls: %q", n, calls)
	}
	if n := countCalls(calls, "--paginate", "repos/o/r/issues/7/comments"); n < 1 {
		t.Errorf("no paginated GET of the PR comments; calls: %q", calls)
	}
}

func TestEntrypointCommentSkipsWhenNothingTouched(t *testing.T) {
	pr := newPR(t, nil, func(dir string) { writeFile(t, dir, "README.md", "hello\n") })

	res, calls := runWithFakeGH(t, pr, `[]`, nil)

	mustSucceed(t, res)
	if n := countCalls(calls, "POST"); n != 0 {
		t.Errorf("POSTs = %d, want 0; calls: %q", n, calls)
	}
}

func TestEntrypointCommentWarnsWhenForbidden(t *testing.T) {
	res, _ := runWithFakeGH(t, prWithWorkflow(t), `[]`, map[string]string{"FAKE_GH_EXIT": "1"})

	mustSucceed(t, res)
	if !strings.Contains(res.output, "::warning::") {
		t.Errorf("output has no ::warning:: line:\n%s", res.output)
	}
	if !strings.Contains(res.summary, "1 consumer(s)") {
		t.Errorf("step summary misses the report:\n%s", res.summary)
	}
	if strings.Contains(res.output+res.summary, ghToken) {
		t.Errorf("the token reached the output or the summary")
	}
}
