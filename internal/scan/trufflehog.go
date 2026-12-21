// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/normalize"
)

// truffleResult is the subset of a trufflehog JSON-lines result keyspan reads.
// Raw/RawV2 are fingerprinted then discarded — they are NEVER persisted.
type truffleResult struct {
	DetectorName   string `json:"DetectorName"`
	Raw            string `json:"Raw"`
	RawV2          string `json:"RawV2"`
	SourceMetadata struct {
		// One entry, keyed by the kind of source: Filesystem, Git, Github, S3, ...
		Data map[string]truffleLocation `json:"Data"`
	} `json:"SourceMetadata"`
}

type truffleLocation struct {
	File     string `json:"file"`
	Filename string `json:"filename"` // GCS
	Path     string `json:"path"`     // Artifactory, GoogleDrive
	Line     int    `json:"line"`
}

// location returns where the secret was found. A source without files, such as
// Slack, gives only its name: its link is never kept, as a URL can hold a
// credential. File is "" when there is no source.
func (r truffleResult) location() truffleLocation {
	for _, source := range sortedKeys(r.SourceMetadata.Data) {
		loc := r.SourceMetadata.Data[source]
		loc.File = cmp.Or(loc.File, loc.Filename, loc.Path, source)
		return loc
	}
	return truffleLocation{}
}

type truffleIngester struct {
	salt []byte
}

// NewTrufflehogIngester returns an Ingester for trufflehog JSON-lines reports.
func NewTrufflehogIngester(salt []byte) Ingester {
	return &truffleIngester{salt: salt}
}

func (t *truffleIngester) Name() string { return "trufflehog" }

func (t *truffleIngester) Ingest(_ context.Context, reportPath string) ([]graph.Node, []graph.Edge, error) {
	f, err := os.Open(reportPath)
	if err != nil {
		return nil, nil, fmt.Errorf("open trufflehog report: %w", err)
	}
	defer f.Close()

	var nodes []graph.Node
	var edges []graph.Edge
	sc := bufio.NewScanner(f)
	// trufflehog lines can be long (RawV2 inline); allow up to 4 MiB.
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	idx := -1
	for sc.Scan() {
		idx++
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec truffleResult
		if err := json.Unmarshal(line, &rec); err != nil {
			log.Printf("keyspan: skipping trufflehog record file=%s index=%d error-type=invalid-json",
				reportPath, idx)
			continue
		}
		if rec.location().File == "" || rec.DetectorName == "" {
			log.Printf("keyspan: skipping trufflehog record file=%s index=%d error-type=missing-required-field",
				reportPath, idx)
			continue
		}
		fNode, sNode, edge := t.recordToGraph(rec, idx)
		nodes = append(nodes, fNode, sNode)
		edges = append(edges, edge)
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("scan trufflehog report: %w", err)
	}
	return nodes, edges, nil
}

// recordToGraph maps the result at line idx of the report. trufflehog gives no
// column, so idx tells apart two results of one detector on one line.
func (t *truffleIngester) recordToGraph(rec truffleResult, idx int) (graph.Node, graph.Node, graph.Edge) {
	loc := rec.location()
	// Keyed through the DB salt, so the ID does not reveal the file and line.
	locID := normalize.Fingerprint(t.salt, fmt.Sprintf("%s:%d:%s:%d", loc.File, loc.Line, rec.DetectorName, idx))
	findingID := graph.NodeID(graph.NodeFinding, "trufflehog:"+locID)
	finding := graph.Node{
		ID:   findingID,
		Type: graph.NodeFinding,
		Name: rec.DetectorName,
		Attrs: map[string]string{
			"tool":     "trufflehog",
			"file":     loc.File,
			"line":     fmt.Sprintf("%d", loc.Line),
			"detector": rec.DetectorName,
		},
	}

	raw := rec.Raw
	if raw == "" {
		raw = rec.RawV2
	}
	// trufflehog reports no text around the value, so the secret is rule-named.
	secret := findingSecret(t.salt, "trufflehog", locID, raw, "", rec.DetectorName)
	secretID := secret.ID

	edge := graph.Edge{
		ID:         graph.EdgeID(findingID, secretID, graph.EdgeDetectedAs),
		Src:        findingID,
		Dst:        secretID,
		Type:       graph.EdgeDetectedAs,
		Direction:  graph.Directed,
		Confidence: 1.0,
		Provenance: graph.Provenance{
			RuleID:    "detected_as",
			Evidence:  []string{fmt.Sprintf("trufflehog detector %q", rec.DetectorName)},
			Locations: []graph.Location{{File: loc.File, Line: loc.Line, Surface: "trufflehog"}},
		},
	}
	return finding, secret, edge
}
