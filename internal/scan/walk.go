// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// walkFiles calls read, in order, with the path of every regular file under root
// whose relative path match accepts, and that path, which has slashes. It skips
// .git and node_modules, and warns of what it cannot read and of links to folders,
// which it does not follow.
func walkFiles(ctx context.Context, root string, opts ScanOptions, match func(rel string) bool, read func(path, rel string)) error {
	return filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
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
				return filepath.SkipDir
			}
			return nil
		}
		name := rel
		if path == root { // the scan is of one file
			name = d.Name()
		}
		if !match(name) {
			if d.Type()&os.ModeSymlink != 0 && !isLeftOut(rel) {
				if info, err := os.Stat(path); err == nil && info.IsDir() {
					opts.warn(rel, "a link to a folder is not followed")
				}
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
}

// isLeftOut reports whether a link to a folder at rel needs no warning: nothing in
// such a folder is read, or the scanner of workflows reads it and warns itself.
func isLeftOut(rel string) bool {
	return rel == ".github" || rel == ghaWorkflowsRelpath ||
		slices.ContainsFunc(strings.Split(rel, "/"), func(part string) bool {
			return part == ".git" || part == "node_modules" || part == ".terraform"
		})
}
