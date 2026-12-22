// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestScannersWarnOfALinkThatMayLeadToAFolder(t *testing.T) {
	const warning = ": a link that may lead to a folder is not followed"
	tests := []struct {
		name, link, target string
		want               []string
	}{
		{"folder outside", "modules/shared", "OUTSIDE", []string{"modules/shared" + warning}},
		{"folder inside", "modules/shared", "../real", []string{"modules/shared" + warning}},
		{"folder that comes later", "a", "real", []string{"a" + warning}},
		{"root", "x/y", "..", []string{"x/y" + warning}},
		{"packages that are not read", "x", "real/node_modules", []string{"x" + warning}},
		{"folder in packages", "x", "real/node_modules/pkg/infra", []string{"x" + warning}},
		{"folder in the folder of git", "x", "real/.git/y", []string{"x" + warning}},
		{"folder of the root", "x", "..", []string{"x" + warning}},
		{"step back after dots", "x", ".../../gone", []string{"x" + warning}},
		{"link", "x", "other", []string{"x" + warning}},
		{"file through a link", "x", "other/notes.txt", []string{"x" + warning}},
		{"file after a step back", "x", "other/../real/notes.txt", []string{"x" + warning}},
		// Not looked up, so that a warning does not tell what exists outside.
		{"nothing outside, by its full path", "x", "/nowhere/x", []string{"x" + warning}},
		{"nothing outside", "x", "../nowhere", []string{"x" + warning}},
		{"very long path", "x", strings.Repeat("d/", 300) + "d", []string{"x" + warning}},
		{"file that is not scanned", "notes", "real/notes.txt", nil},
		{"file by a step back", "modules/x", "../real/notes.txt", nil},
		{"file with two dots", "x", "real/notes..txt", nil},
		{"nothing", "gone", "nowhere", nil},
		{"itself", "loop", "loop", nil},
		{"plugin cache of Terraform", ".terraform/providers/x/linux_amd64", "OUTSIDE", nil},
		{"folder for the data of Terraform", "infra/.terraform", "OUTSIDE", nil},
		{"packages", "app/node_modules", "OUTSIDE", nil},
		{"folder of git", ".git", "OUTSIDE", nil},
		{"folder in the folder of GitHub", ".github/actions", "../real", []string{".github/actions" + warning}},
		{"folder of GitHub that is not at the root", "sub/.github", "../real", []string{"sub/.github" + warning}},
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
				for _, dir := range []string{filepath.Join(root, "real", "node_modules"), filepath.Join(root, "real", ".git"), filepath.Dir(link)} {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(filepath.Join(root, "real", "notes.txt"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				for l, to := range map[string]string{link: target, filepath.Join(root, "other"): "real/notes.txt"} {
					if err := os.Symlink(to, l); err != nil {
						t.Fatal(err)
					}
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

func TestScannersCheckALimitedNumberOfLinks(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, strings.Repeat("d", 200), strings.Repeat("d", 200), strings.Repeat("d", 200))
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	links := []string{filepath.Join(deep, "deep")} // to nothing, but its path is too long to tell
	for i := range maxLinks - 1 {
		links = append(links, filepath.Join(root, fmt.Sprintf("l%04d", i)))
	}
	for _, link := range links {
		if err := os.Symlink("nowhere", link); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"past the limit", "past the limit too"} {
		if err := os.Symlink("/nowhere", filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	var warnings []string
	s := newK8sScanner(ScanOptions{Repo: "r", Warn: func(file, reason string) { warnings = append(warnings, filepath.Base(file)+": "+reason) }})

	_, _, err := s.Scan(context.Background(), root)

	want := []string{"deep: a link that may lead to a folder is not followed", ".: over 5000 symbolic links; the rest are ignored"}
	if err != nil || !slices.Equal(warnings, want) {
		t.Errorf("warnings = %q, err = %v; want %q", warnings, err, want)
	}
}
