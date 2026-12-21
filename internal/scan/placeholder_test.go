// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"testing"
)

func TestIsPlaceholder(t *testing.T) {
	placeholders := []string{
		"", "REDACTED", " REDACTED ", "redacted", "[REDACTED]", "<redacted>", "REMOVED", "AKIA...", "abc…",
		"***", "********", "AK****************QZ", "XXXXXXXX", "----", "CHANGEME", "changeme", "change-me",
		"CHANGE_ME", "<password>", "${DB_PASSWORD}", "{{ .Values.pw }}", "$(cat pw)", "todo", "TBD", "••••••••", "●●●●",
	}
	for _, v := range placeholders {
		if !isPlaceholder(v) {
			t.Errorf("isPlaceholder(%q) = false, want true", v)
		}
	}
	values := []string{
		"changeme-7f3a", "hunter2", "password", "admin", "aa", "a**b", "<a>1</a>", "c3VwZXI=",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "abc...def", "ééé-1",
	}
	for _, v := range values {
		if isPlaceholder(v) {
			t.Errorf("isPlaceholder(%q) = true, want false", v)
		}
	}
}

// A report masked by another tool must not make unrelated findings one secret.
func TestMaskedFindingsStaySeparate(t *testing.T) {
	gitleaks := func(file, value string) string {
		return `{"RuleID":"r","File":"` + file + `","StartLine":1,"Fingerprint":"c:` + file + `:r:1","Secret":"` + value + `","Match":"` + value + `"}`
	}
	trufflehog := func(file, value string) string {
		return `{"DetectorName":"AWS","Raw":"` + value + `","SourceMetadata":{"Data":{"Filesystem":{"file":"` + file + `","line":1}}}}`
	}
	ingest := func(t *testing.T, tool, value string) []string {
		t.Helper()
		var ing Ingester
		var path string
		switch tool {
		case "gitleaks":
			ing, path = NewGitleaksIngester([]byte("s")), writeReport(t, "r.json", "["+gitleaks("a.env", value)+","+gitleaks("b.env", value)+"]")
		default:
			ing, path = NewTrufflehogIngester([]byte("s")), writeReport(t, "r.jsonl", trufflehog("a.env", value)+"\n"+trufflehog("b.env", value)+"\n")
		}
		nodes, _, err := ing.Ingest(context.Background(), path)
		if err != nil {
			t.Fatalf("Ingest: %v", err)
		}
		var fps []string
		for _, s := range findingSecrets(nodes) {
			fps = append(fps, s.Fingerprint)
		}
		return fps
	}
	for _, tool := range []string{"gitleaks", "trufflehog"} {
		t.Run(tool, func(t *testing.T) {
			if fps := ingest(t, tool, "***"); len(fps) != 2 || fps[0] != "" || fps[1] != "" {
				t.Errorf("masked fingerprints = %q, want two empty", fps)
			}
			if fps := ingest(t, tool, "s3cr3t-value-1"); len(fps) != 2 || fps[0] == "" || fps[0] != fps[1] {
				t.Errorf("real fingerprints = %q, want two equal", fps)
			}
		})
	}
}
