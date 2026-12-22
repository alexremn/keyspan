// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestScannersWarnOfALinkToAFolder(t *testing.T) {
	const warning = ": a link to a folder is not followed"
	tests := []struct {
		name, link, target string
		want               []string
	}{
		{"folder outside", "modules/shared", "OUTSIDE", []string{"modules/shared" + warning}},
		{"folder inside", "modules/shared", "../real", []string{"modules/shared" + warning}},
		{"file that is not scanned", "notes", "real/notes.txt", nil},
		{"nothing", "gone", "nowhere", nil},
		{"itself", "loop", "loop", nil},
		// What is in these is never read, or read by the scanner of workflows.
		{"plugin cache of Terraform", ".terraform/providers/x/linux_amd64", "OUTSIDE", nil},
		{"folder for the data of Terraform", "infra/.terraform", "OUTSIDE", nil},
		{"packages", "app/node_modules", "OUTSIDE", nil},
		{"folder of git", ".git", "OUTSIDE", nil},
		{"folder of GitHub", ".github", "real", nil},
		{"workflows", ".github/workflows", "../real", nil},
	}
	scanners := map[string]func(ScanOptions) Scanner{
		"k8s":       func(o ScanOptions) Scanner { return newK8sScanner(o) },
		"terraform": func(o ScanOptions) Scanner { return newTerraformScanner(o) },
	}
	for _, tt := range tests {
		for surface, newScanner := range scanners {
			t.Run(tt.name+"/"+surface, func(t *testing.T) {
				root, target := t.TempDir(), tt.target
				if target == "OUTSIDE" {
					target = t.TempDir()
				}
				link := filepath.Join(root, tt.link)
				for _, dir := range []string{filepath.Join(root, "real"), filepath.Dir(link)} {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(filepath.Join(root, "real", "notes.txt"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
				var warnings []string
				s := newScanner(ScanOptions{Repo: "r", Warn: func(file, reason string) { warnings = append(warnings, file+": "+reason) }})

				_, _, err := s.Scan(context.Background(), root)

				if err != nil || !slices.Equal(warnings, tt.want) {
					t.Errorf("warnings = %q, err = %v; want %q", warnings, err, tt.want)
				}
			})
		}
	}
}
