// SPDX-License-Identifier: Apache-2.0

package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// forgetReport is a gitleaks report with one finding on DEPLOY_TOKEN, the secret
// of writeScanFixtureRepo.
const forgetReport = `[{"RuleID":"generic-api-key","File":"a.env","StartLine":1,"Commit":"c","Match":"DEPLOY_TOKEN: REDACTED","Secret":"REDACTED","Fingerprint":"c:a.env:generic-api-key:1"}]`

// writeReport writes a report in a new folder, as a CI job would, and returns its path.
func writeReport(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// mustCLI runs keyspan on dbPath and returns its output.
func mustCLI(t *testing.T, dbPath string, args ...string) string {
	t.Helper()
	out, err := runCLI(append([]string{"--db", dbPath}, args...)...)
	if err != nil {
		t.Fatalf("keyspan %v: %v\n%s", args, err, out)
	}
	return out
}

func runCount(t *testing.T, dbPath string) (n int) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow("SELECT COUNT(*) FROM runs").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestForgetRemovesAnIngestedReport(t *testing.T) {
	// Arrange: the next report is clean but has another path, so the finding stays.
	resetFlags(t)
	db := filepath.Join(t.TempDir(), "k.db")
	mustCLI(t, db, "scan", "--name", "app", writeScanFixtureRepo(t))
	scanned := mustCLI(t, db, "list")
	first := writeReport(t, forgetReport)
	mustCLI(t, db, "ingest", "gitleaks", first)
	mustCLI(t, db, "ingest", "gitleaks", writeReport(t, "[]"))
	if out := mustCLI(t, db, "list"); !strings.Contains(out, "gitleaks") {
		t.Fatalf("no finding to forget:\n%s", out)
	}
	label := "ingest:gitleaks:" + first

	// Act: the same label twice is one source.
	out := mustCLI(t, db, "forget", label, label)

	// Assert
	if want := "forgot 1 source(s); 0 correlates edges\n"; out != want {
		t.Errorf("output = %q, want %q", out, want)
	}
	if got := mustCLI(t, db, "list"); got != scanned {
		t.Errorf("list after forget:\n%s\nwant what the scan alone gave:\n%s", got, scanned)
	}
}

func TestForgetAScanKeepsTheFindings(t *testing.T) {
	resetFlags(t)
	db := filepath.Join(t.TempDir(), "k.db")
	mustCLI(t, db, "scan", "--name", "app", writeScanFixtureRepo(t))
	mustCLI(t, db, "ingest", "gitleaks", writeReport(t, forgetReport))

	mustCLI(t, db, "forget", "app")

	out := mustCLI(t, db, "list")
	if strings.Contains(out, "gha app") || !strings.Contains(out, "gitleaks") {
		t.Errorf("want only the finding's secret:\n%s", out)
	}
	if out := mustCLI(t, db, "blast-radius", "name:DEPLOY_TOKEN"); strings.Contains(out, "ci.yml") {
		t.Errorf("a forgotten workflow is still a consumer:\n%s", out)
	}
}

func TestForgetUnknownLabelListsTheLabels(t *testing.T) {
	// Arrange: a label with a newline must not start a line of its own.
	resetFlags(t)
	db := filepath.Join(t.TempDir(), "k.db")
	mustCLI(t, db, "scan", "--name", "app", writeScanFixtureRepo(t))
	mustCLI(t, db, "scan", "--name", "b\n::error::x", writeScanFixtureRepo(t))
	before, runs := mustCLI(t, db, "list"), runCount(t, db)

	// Act
	out, err := runCLI("--db", db, "forget", "app", "nope")

	// Assert
	if exitCodeFor(err) != exitNoMatch {
		t.Errorf("err = %v, want exit %d", err, exitNoMatch)
	}
	if want := "known labels:\n  \"app\"\n  \"b\\n::error::x\"\n"; out != want {
		t.Errorf("output = %q, want %q", out, want)
	}
	if after := mustCLI(t, db, "list"); after != before {
		t.Errorf("list changed:\n%s\nwant:\n%s", after, before)
	}
	if n := runCount(t, db); n != runs {
		t.Errorf("runs = %d, want %d: a refused forget is not a run", n, runs)
	}
}

func TestForgetNeedsALabel(t *testing.T) {
	resetFlags(t)
	if _, err := runCLI("--db", filepath.Join(t.TempDir(), "k.db"), "forget"); exitCodeFor(err) != exitUsage {
		t.Errorf("err = %v, want exit %d", err, exitUsage)
	}
}
