// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCmdIngestGitleaksPopulatesDB(t *testing.T) {
	// Arrange
	t.Cleanup(func() { flagDB = "./keyspan.db" }) // restore global after --db flag mutates it
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "keyspan.db")
	root := newRootCmd()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs([]string{
		"--db", dbPath,
		"ingest", "gitleaks",
		"../../internal/scan/testdata/gitleaks/basic.json",
	})

	// Act
	if err := root.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	// Assert: command reports what it ingested
	out := buf.String()
	if !bytes.Contains([]byte(out), []byte("gitleaks")) {
		t.Fatalf("expected output to mention gitleaks, got %q", out)
	}
}

func TestCmdIngestUnknownToolUsageError(t *testing.T) {
	// Arrange
	t.Cleanup(func() { flagDB = "./keyspan.db" }) // restore global after --db flag mutates it
	dir := t.TempDir()
	root := newRootCmd()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{
		"--db", filepath.Join(dir, "keyspan.db"),
		"ingest", "nope", "x.json",
	})

	// Act
	err := root.Execute()

	// Assert
	if err == nil {
		t.Fatalf("expected error for unknown tool, got nil")
	}
}

func TestCmdIngestSameReportReplacesItsFindings(t *testing.T) {
	// Arrange: a report with two findings, ingested once.
	finding := func(rule string) string {
		return `{"RuleID":"` + rule + `","File":"a.env","StartLine":1,"Commit":"c","Fingerprint":"c:a.env:` + rule + `:1"}`
	}
	report := filepath.Join(t.TempDir(), "report.json")
	dbPath := filepath.Join(t.TempDir(), "keyspan.db")
	if err := os.WriteFile(report, []byte("["+finding("rule-kept")+","+finding("rule-fixed")+"]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := scanInto(t, dbPath, "ingest", "gitleaks", report); err != nil {
		t.Fatalf("first ingest: %v", err)
	}

	// Act: the next report no longer has the fixed finding.
	if err := os.WriteFile(report, []byte("["+finding("rule-kept")+"]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := scanInto(t, dbPath, "ingest", "gitleaks", report); err != nil {
		t.Fatalf("second ingest: %v", err)
	}

	// Assert
	if err := scanInto(t, dbPath, "blast-radius", "name:rule-fixed"); exitCodeFor(err) != exitNoMatch {
		t.Errorf("blast-radius rule-fixed: err = %v, want exit 3", err)
	}
	if err := scanInto(t, dbPath, "blast-radius", "name:rule-kept"); err != nil {
		t.Errorf("blast-radius rule-kept: %v", err)
	}
}

func TestIngestNameReplacesTheReportOfAnotherPath(t *testing.T) {
	resetFlags(t)
	db := filepath.Join(t.TempDir(), "k.db")
	mustCLI(t, db, "ingest", "gitleaks", "--name", "ci", writeReport(t, forgetReport))
	if out := mustCLI(t, db, "list"); !strings.Contains(out, "DEPLOY_TOKEN") {
		t.Fatalf("the first report's finding is missing:\n%s", out)
	}

	mustCLI(t, db, "ingest", "gitleaks", "--name", "ci", writeReport(t, "[]"))

	if out := mustCLI(t, db, "list"); strings.Contains(out, "DEPLOY_TOKEN") {
		t.Errorf("the fixed finding is still listed:\n%s", out)
	}
}

// A CI job often writes every report to one path.
func TestIngestNamesKeepReportsOfOnePathApart(t *testing.T) {
	resetFlags(t)
	db := filepath.Join(t.TempDir(), "k.db")
	report := writeReport(t, forgetReport)
	mustCLI(t, db, "ingest", "gitleaks", "--name", "api", report)
	if err := os.WriteFile(report, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}

	mustCLI(t, db, "ingest", "gitleaks", "--name", "web", report)
	mustCLI(t, db, "ingest", "gitleaks", report)

	if out := mustCLI(t, db, "list"); !strings.Contains(out, "DEPLOY_TOKEN") {
		t.Errorf("api's finding was removed by another report:\n%s", out)
	}
	mustCLI(t, db, "forget", "api", "web", "ingest:gitleaks:"+report)
}

func TestIngestNameRefusesATakenName(t *testing.T) {
	// Arrange: a folder named app, and a trufflehog report named secrets.
	resetFlags(t)
	db := filepath.Join(t.TempDir(), "k.db")
	mustCLI(t, db, "scan", "--name", "app", writeScanFixtureRepo(t))
	mustCLI(t, db, "ingest", "trufflehog", "--name", "secrets", "../../internal/scan/testdata/trufflehog/basic.jsonl")
	before, runs := mustCLI(t, db, "list"), runCount(t, db)

	for _, name := range []string{"app", "secrets"} {
		t.Run(name, func(t *testing.T) {
			_, err := runCLI("--db", db, "ingest", "gitleaks", "--name", name, writeReport(t, forgetReport))

			if exitCodeFor(err) != exitUsage {
				t.Errorf("err = %v, want exit %d", err, exitUsage)
			}
			if after := mustCLI(t, db, "list"); after != before {
				t.Errorf("list changed:\n%s\nwant:\n%s", after, before)
			}
			if n := runCount(t, db); n != runs {
				t.Errorf("runs = %d, want %d", n, runs)
			}
		})
	}
}

// Without --name a report is known by its path.
func TestIngestWithoutNameKeepsReportsApart(t *testing.T) {
	resetFlags(t)
	db := filepath.Join(t.TempDir(), "k.db")
	first := writeReport(t, forgetReport)
	mustCLI(t, db, "ingest", "gitleaks", first)
	mustCLI(t, db, "ingest", "gitleaks", writeReport(t, "[]"))
	if out := mustCLI(t, db, "list"); !strings.Contains(out, "DEPLOY_TOKEN") {
		t.Errorf("another report's findings were removed:\n%s", out)
	}
	if key := "ingest:gitleaks:" + first; sourceKey(t, db, key) != key {
		t.Errorf("no source is labelled %q", key)
	}
}
