// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// walkFiles calls read, in order, with the path of every regular file under root
// whose relative path match accepts, and that path, which has slashes. It skips
// .git and node_modules, and warns of what it cannot read and of links that may lead
// to a folder, as it follows none but root, which the user chose. If root is a link to
// a file, match can accept the name of either.
func walkFiles(ctx context.Context, root string, opts ScanOptions, match func(rel string) bool, read func(path, rel string)) error {
	given := filepath.Base(root)
	if info, err := os.Lstat(root); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if root, err = filepath.EvalSymlinks(root); err != nil {
			return err
		}
	}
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
			if name = d.Name(); !match(name) {
				name = given
			}
		}
		if !match(name) {
			// The scanner of a file with this name warns of it.
			if isUnread[rel] && !isLeftOut(rel) && !isYAMLPath(name) && !isTerraformPath(name) {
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
	for i, rel := range links {
		if i == maxLinks {
			opts.warn(".", fmt.Sprintf("over %d symbolic links; the rest are ignored", maxLinks))
			break
		}
		if mayLeadToFolder(root, rel, isUnread) {
			opts.warn(rel, "a link that may lead to a folder is not followed")
		}
	}
	return nil
}

// The repository chooses how many links it has, and where. These bound the work for
// all of them, and for one: the bytes of its path and its text.
const (
	maxLinks    = 5000
	maxLinkPath = 512
)

// mayLeadToFolder reports whether the link at rel may lead to a folder, given isUnread
// of the folders and links under root. It reads only the link's text, and never looks
// the target up: that can be slow, and reach any place on the machine or its network.
func mayLeadToFolder(root, rel string, isUnread map[string]bool) bool {
	if len(rel) > maxLinkPath {
		return true
	}
	target, err := os.Readlink(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return true
	}
	target = filepath.ToSlash(target)
	if len(rel)+len(target) > maxLinkPath || strings.HasPrefix(target, "/") || filepath.VolumeName(target) != "" {
		return true
	}
	named := false
	for step := range strings.SplitSeq(target, "/") {
		if step == ".." && named { // x/../y depends on where x leads
			return true
		}
		named = named || step != "" && step != "." && step != ".."
	}
	to := path.Join(path.Dir(rel), target)
	if to == ".." || strings.HasPrefix(to, "../") {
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
