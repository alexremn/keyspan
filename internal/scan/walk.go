// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"os"
	"path/filepath"
)

// walkFiles calls read, in order, with the path of every regular file under root
// whose relative path match accepts, and that path, which has slashes. It skips
// .git and node_modules, and warns of what it cannot read.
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
