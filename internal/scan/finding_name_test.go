// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
)

func TestAssignedName(t *testing.T) {
	tests := []struct {
		name   string
		match  string
		secret string
		want   string
	}{
		{"env assignment", "DATABASE_PASSWORD=s3cr3t-value", "s3cr3t-value", "DATABASE_PASSWORD"},
		{"json key", `"stripeSecretKey": "sk_example_value"`, "sk_example_value", "stripeSecretKey"},
		{"redacted shell export", "export AWS_S3_TOKEN='REDACTED'", "REDACTED", "AWS_S3_TOKEN"},
		{"yaml key", "db-password: hunter2-long", "hunter2-long", "db-password"},
		{"ruby hash arrow", "DATABASE_URL => postgres://u:p@h/db", "postgres://u:p@h/db", "DATABASE_URL"},
		{"key id", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE", "AWS_ACCESS_KEY_ID"},
		{"single word", "password: hunter2-long", "hunter2-long", ""},
		{"generic name", "api_key = abcdef123456", "abcdef123456", ""},
		{"bare token", "ghp_EXAMPLEexampleEXAMPLEexample0000", "ghp_EXAMPLEexampleEXAMPLEexample0000", ""},
		{"credential pair", "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG", "wJalrXUtnFEMI/K7MDENG", ""},
		{"url userinfo", "https://admin:hunter2-long@host", "hunter2-long", ""},
		{"secret twice", "REDACTED=REDACTED", "REDACTED", ""},
		{"github token as key", "ghp_EXAMPLEexampleEXAMPLEexample0000: abc-def-ghi", "abc-def-ghi", ""},
		{"slack token as key", "xoxb-000000000000-EXAMPLEToken: abc-def-ghi", "abc-def-ghi", ""},
		{"aws secret as key", "wJalrXUtnKeyMIbPxRfiCYEXAMPLE: abc-def-ghi", "abc-def-ghi", ""},
		{"aws key id ending in KEY", "AKIAEXAMPLEZZZ2Z3KEY:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", ""},
		{"tail after plus", "q7Lm+Px9zRootToken=hunter2-long-value", "hunter2-long-value", ""},
		{"fragment after bang", "Summer2024!DbPass:s3cr3t-value-xyz", "s3cr3t-value-xyz", ""},
		{"cut at non-ascii", "Grüne-Wiese-Pass:s3cr3t-value-xyz", "s3cr3t-value-xyz", ""},
		{"ruby symbol", `{ :DATABASE_URL => "abc-def-ghi"`, "abc-def-ghi", "DATABASE_URL"},
		{"go assignment", "DB_PASSWORD := abc-def-ghi", "abc-def-ghi", "DB_PASSWORD"},
		{"two digits in a part", "AWS12_TOKEN=abc-def-ghi", "abc-def-ghi", "AWS12_TOKEN"},
		{"three digits in a part", "AWS123_TOKEN=abc-def-ghi", "abc-def-ghi", ""},
		{"16-letter word", "ABCDEFGHIJKLMNOP_TOKEN=abc-def-ghi", "abc-def-ghi", "ABCDEFGHIJKLMNOP_TOKEN"},
		{"17-letter word", "ABCDEFGHIJKLMNOPQ_TOKEN=abc-def-ghi", "abc-def-ghi", ""},
		{"six words", "ONE_TWO_THREE_FOUR_FIVE_TOKEN=abc-def-ghi", "abc-def-ghi", "ONE_TWO_THREE_FOUR_FIVE_TOKEN"},
		{"seven words", "ONE_TWO_THREE_FOUR_FIVE_SIX_TOKEN=abc-def-ghi", "abc-def-ghi", ""},
		{"id not after key", "USER_ID=abc-def-ghi", "abc-def-ghi", ""},
		{"secret not in match", "DATABASE_PASSWORD=REDACTED", "other-value", ""},
		{"empty secret", "DATABASE_PASSWORD=", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := assignedName(tt.match, tt.secret); got != tt.want {
				t.Errorf("assignedName(%q) = %q, want %q", tt.match, got, tt.want)
			}
		})
	}
}

// writeReport writes content to a report file in a new temp dir.
func writeReport(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write report: %v", err)
	}
	return path
}

func findingSecrets(nodes []graph.Node) []graph.Node {
	var out []graph.Node
	for _, n := range nodes {
		if n.Type == graph.NodeSecret {
			out = append(out, n)
		}
	}
	return out
}

func TestGitleaksRedactedFindingsStaySeparate(t *testing.T) {
	// Arrange: redacted findings of one rule: one named by its match, two
	// unnamed on different lines, and two on one line in different columns.
	report := writeReport(t, "gitleaks.json", `[
	  {"RuleID":"generic-api-key","File":"a.env","StartLine":1,"Fingerprint":"c:a.env:generic-api-key:1",
	   "Secret":"REDACTED","Match":"DATABASE_PASSWORD=REDACTED"},
	  {"RuleID":"generic-api-key","File":"b.env","StartLine":2,"Fingerprint":"c:b.env:generic-api-key:2",
	   "Secret":"abcd...","Match":"abcd..."},
	  {"RuleID":"generic-api-key","File":"b.env","StartLine":3,"Fingerprint":"c:b.env:generic-api-key:3",
	   "Secret":"REDACTED","Match":"REDACTED"},
	  {"RuleID":"generic-api-key","File":"c.env","StartLine":1,"StartColumn":1,"Fingerprint":"c:c.env:generic-api-key:1",
	   "Secret":"REDACTED","Match":"A_TOKEN=REDACTED"},
	  {"RuleID":"generic-api-key","File":"c.env","StartLine":1,"StartColumn":18,"Fingerprint":"c:c.env:generic-api-key:1",
	   "Secret":"REDACTED","Match":"B_TOKEN=REDACTED"}]`)

	// Act
	nodes, _, err := NewGitleaksIngester([]byte("s")).Ingest(context.Background(), report)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	// Assert
	assertDistinct(t, nodes, 5)
	want := map[string]string{"DATABASE_PASSWORD": "match", "generic-api-key": "rule", "A_TOKEN": "match", "B_TOKEN": "match"}
	for _, s := range findingSecrets(nodes) {
		if s.Fingerprint != "" {
			t.Errorf("%s: fingerprint = %q, want none for a redacted value", s.Name, s.Fingerprint)
		}
		if s.Attrs["name_source"] != want[s.Name] {
			t.Errorf("%s: name_source = %q, want %q", s.Name, s.Attrs["name_source"], want[s.Name])
		}
	}
}

// assertDistinct checks that nodes hold n findings and n secrets, each with its own id.
func assertDistinct(t *testing.T, nodes []graph.Node, n int) {
	t.Helper()
	ids := map[graph.NodeType]map[string]bool{graph.NodeFinding: {}, graph.NodeSecret: {}}
	for _, node := range nodes {
		ids[node.Type][node.ID] = true
	}
	if len(ids[graph.NodeFinding]) != n || len(ids[graph.NodeSecret]) != n {
		t.Fatalf("distinct findings = %d, secrets = %d, want %d each",
			len(ids[graph.NodeFinding]), len(ids[graph.NodeSecret]), n)
	}
}

func TestTrufflehogRedactedFindingsStaySeparate(t *testing.T) {
	// Arrange: three redacted results of one detector, two on one line.
	line := func(file string) string {
		return `{"DetectorName":"AWS","Raw":"REDACTED","SourceMetadata":{"Data":{"Filesystem":{"file":"` + file + `","line":1}}}}`
	}
	report := writeReport(t, "th.jsonl", line("a.env")+"\n"+line("a.env")+"\n"+line("b.env")+"\n")

	// Act
	nodes, _, err := NewTrufflehogIngester([]byte("s")).Ingest(context.Background(), report)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	// Assert
	assertDistinct(t, nodes, 3)
	for _, s := range findingSecrets(nodes) {
		if s.Fingerprint != "" || s.Attrs["name_source"] != "rule" {
			t.Errorf("secret %+v, want no fingerprint and name_source rule", s)
		}
	}
}
