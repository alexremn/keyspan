// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"

	"github.com/alexremn/keyspan/internal/graph"
)

// Scanner reads a surface rooted at a directory and emits graph nodes/edges.
type Scanner interface {
	Name() string
	Scan(ctx context.Context, root string) ([]graph.Node, []graph.Edge, error)
}

// Ingester reads a single detection report file and emits graph nodes/edges.
type Ingester interface {
	Name() string
	Ingest(ctx context.Context, reportPath string) ([]graph.Node, []graph.Edge, error)
}

// ScanOptions configures a scan run. Salt is the per-DB HMAC salt used for
// fingerprints; FingerprintInline hashes inline k8s Secret values (then discards
// them) so they can correlate with findings — off by default (§5.3). Warn, when
// set, receives each file a scanner skipped or could not fully read, and why; the reason never carries
// file content. Repo is the name of the scanned root, unique in the DB.
type ScanOptions struct {
	FingerprintInline bool
	Salt              []byte
	Warn              func(file, reason string)
	Repo              string
}

// warn reports a skipped or partly read file; it is a no-op when Warn is nil.
func (o ScanOptions) warn(file, reason string) {
	if o.Warn != nil {
		o.Warn(file, reason)
	}
}
