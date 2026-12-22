// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// walkFiles calls read, in order, with the path of every regular file under root
// whose relative path match accepts, and that path, which has slashes. It skips
// .git and node_modules, and warns of what it cannot read and of links that may lead
// to a folder, as it follows none.
func walkFiles(ctx context.Context, root string, opts ScanOptions, match func(rel string) bool, read func(path, rel string)) error {
	isUnread := map[string]bool{} // the folders, and as true what the walk does not enter
	var links []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			if path == root {
				return err
			}
			opts.warn(rel, "cannot be read")
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if path != root && (d.Name() == ".git" || d.Name() == "node_modules") {
				isUnread[rel] = true
				return filepath.SkipDir
			}
			isUnread[rel] = false
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			isUnread[rel] = true
		}
		name := rel
		if path == root { // the scan is of one file
			name = d.Name()
		}
		if !match(name) {
			if isUnread[rel] && !isLeftOut(rel) {
				links = append(links, rel)
			}
			return nil
		}
		if !d.Type().IsRegular() {
			opts.warn(rel, "not a regular file")
			return nil
		}
		read(path, rel)
		return nil
	})
	if err != nil {
		return err
	}
	for _, rel := range links {
		target, err := os.Readlink(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || rel == "." || mayLeadToFolder(rel, target, isUnread) {
			opts.warn(rel, "a link that may lead to a folder is not followed")
		}
	}
	return nil
}

// maxLinkPath bounds the work for a link, as the repository chooses where it leads.
const maxLinkPath = 512

// mayLeadToFolder reports whether the link at rel, whose text is target, may lead to
// a folder, given isUnread of the folders and links under the root. It never looks
// the target up: that can be slow, and reach any place on the machine or its network.
func mayLeadToFolder(rel, target string, isUnread map[string]bool) bool {
	target = filepath.ToSlash(target)
	if strings.HasPrefix(target, "/") || filepath.VolumeName(target) != "" {
		return true
	}
	if strings.Contains(strings.TrimLeft(target, "./"), "..") { // x/../y depends on where x leads
		return true
	}
	to := path.Join(path.Dir(rel), target)
	if to == ".." || strings.HasPrefix(to, "../") || len(to) > maxLinkPath {
		return true
	}
	if to == rel {
		return false
	}
	for i, c := range to {
		if c == '/' && isUnread[to[:i]] {
			return true
		}
	}
	_, ok := isUnread[to]
	return ok
}

// isLeftOut reports whether a link at rel gives no warning: folders with these names
// are not read, .terraform is full of links that Terraform makes, and the scanner of
// workflows warns itself.
func isLeftOut(rel string) bool {
	return rel == ".github" || rel == ghaWorkflowsRelpath ||
		slices.ContainsFunc(strings.Split(rel, "/"), func(part string) bool {
			return part == ".git" || part == "node_modules" || part == ".terraform"
		})
}
