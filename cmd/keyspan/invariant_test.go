// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Raw values the CLI reads and must never print: an inline Secret value, one
// inside a file that fails to parse, and one per finding report field.
var cliRawValues = []string{
	"keyspan-cli-invariant-inline-value",
	"keyspan-cli-invariant-broken-yaml-value",
	"keyspan-cli-invariant-gitleaks-value",
	"keyspan-cli-invariant-trufflehog-raw",
	"keyspan-cli-invariant-trufflehog-rawv2",
}

// writeInvariantInputs writes a repo and two reports holding cliRawValues and
// returns their paths.
func writeInvariantInputs(t *testing.T) (repo, gitleaks, trufflehog string) {
	t.Helper()
	dir := t.TempDir()
	repo = filepath.Join(dir, "repo")
	gitleaks = filepath.Join(dir, "gitleaks.json")
	trufflehog = filepath.Join(dir, "trufflehog.jsonl")
	files := map[string]string{
		filepath.Join(repo, "k8s", "app.yaml"): "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-creds\n  namespace: prod\n" +
			"stringData:\n  DB_PASSWORD: " + cliRawValues[0] + "\n---\n" + deploymentIn("prod", "app-creds"),
		// A duplicate key: the YAML error text quotes it.
		filepath.Join(repo, "k8s", "bad.yaml"): cliRawValues[1] + ": 1\n" + cliRawValues[1] + ": 2\n",
		gitleaks: `[{"RuleID":"generic-api-key","File":"app.env","StartLine":1,"Fingerprint":"app.env:generic-api-key:1",` +
			`"Secret":"` + cliRawValues[2] + `","Match":"DB_PASSWORD=` + cliRawValues[2] + `"}]`,
		trufflehog: `{"DetectorName":"Generic","Raw":"` + cliRawValues[3] + `","SourceMetadata":{"Data":{"Filesystem":{"file":"a.env","line":1}}}}` + "\n" +
			`{"DetectorName":"Generic","RawV2":"` + cliRawValues[4] + `","SourceMetadata":{"Data":{"Filesystem":{"file":"a.env","line":2}}}}` + "\n",
	}
	for path, content := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return repo, gitleaks, trufflehog
}

func TestCLINeverPrintsARawValue(t *testing.T) {
	// Arrange
	repo, gitleaks, trufflehog := writeInvariantInputs(t)
	db := filepath.Join(t.TempDir(), "keyspan.db")
	resetFlags(t)
	t.Cleanup(func() { flagFingerprintInline, flagIncludeLocations = false, false })
	var out bytes.Buffer
	origLog := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(origLog) })

	// Act
	for _, args := range [][]string{
		{"--fingerprint-inline", "scan", repo},
		{"ingest", "gitleaks", gitleaks},
		{"ingest", "trufflehog", trufflehog},
		{"--format", "human", "list"},
		{"--format", "json", "list"},
		{"--format", "human", "--include-locations", "blast-radius", "name:app-creds"},
		{"--format", "json", "--include-locations", "blast-radius", "name:DB_PASSWORD"},
		{"export", "--format", "html", "--include-locations", "--ref", "name:app-creds"},
		{"export", "--format", "json", "--include-locations", "--ref", "name:DB_PASSWORD"},
	} {
		got, err := runCLI(append([]string{"--db", db}, args...)...)
		if err != nil {
			t.Fatalf("keyspan %v: %v\n%s", args, err, got)
		}
		out.WriteString(got)
	}

	// Assert: the run warned about the broken file and printed no raw value.
	if !strings.Contains(out.String(), `warning: "k8s/bad.yaml"`) {
		t.Errorf("no warning for k8s/bad.yaml in:\n%s", out.String())
	}
	for _, raw := range cliRawValues {
		if strings.Contains(out.String(), raw) {
			t.Errorf("raw value %q printed", raw)
		}
	}
}
