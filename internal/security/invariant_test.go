// SPDX-License-Identifier: Apache-2.0

package security_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/alexremn/keyspan/internal/correlate"
	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/normalize"
	"github.com/alexremn/keyspan/internal/render"
	"github.com/alexremn/keyspan/internal/scan"
	"github.com/alexremn/keyspan/internal/store"
)

// knownSecret is the RAW value present in every fixture (gitleaks report, k8s
// inline Secret, Terraform). The §16 invariant: it must appear in NONE of the DB bytes,
// any renderer output, any node/edge JSON, or any captured log line.
const knownSecret = "AKIAIOSFODNN7EXAMPLE"

// pairKeyID and pairSecret are the halves of a credential pair found as
// "<key id>:<secret>"; neither half may be stored as the finding's name. The
// second pair's key id ends in KEY, so it looks like a name.
const (
	pairKeyID   = "AKIAI44QH8DHBEXAMPLE"
	pairSecret  = "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY"
	pair2KeyID  = "AKIAEXAMPLEZZZ2Z3KEY"
	pair2Secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

// ownerToken is a made-up token that testdata/.github/CODEOWNERS has as a user
// name; it is longer than any GitHub user name.
const ownerToken = "fake-token-longer-than-any-github-user-name"

// pairFile and pairLine locate the credential-pair finding in gitleaks.json.
const (
	pairFile = "config/creds.txt"
	pairLine = "1"
)

func TestSecurityInvariantNoRawSecretAnywhere(t *testing.T) {
	// Capture ALL standard-library log output for the duration of the run.
	var logBuf bytes.Buffer
	origOut := log.Writer()
	origFlags := log.Flags()
	log.SetOutput(&logBuf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	})

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "keyspan.db")
	root, err := filepath.Abs("testdata")
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	ctx := context.Background()
	correlateAll := func(g *graph.Graph) []graph.Edge {
		return correlate.Correlate(g, correlate.Options{AggressiveNames: false})
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	salt := st.Salt()

	// 1) Ingest the gitleaks finding (raw value -> fingerprint -> discarded).
	runID, err := st.BeginRun("ingest gitleaks", []string{"testdata/gitleaks.json"})
	if err != nil {
		t.Fatalf("BeginRun ingest: %v", err)
	}
	gl := scan.NewGitleaksIngester(salt)
	nodes, edges, err := gl.Ingest(ctx, filepath.Join(root, "gitleaks.json"))
	if err != nil {
		t.Fatalf("gitleaks ingest: %v", err)
	}
	ingestKey := "ingest:gitleaks:" + filepath.Join(root, "gitleaks.json")
	ingestRows := []store.SourceRows{{Source: store.Source{Key: ingestKey, Label: ingestKey}, Nodes: nodes, Edges: edges}}
	if _, err := st.ReplaceSources(runID, ingestRows, correlateAll); err != nil {
		t.Fatalf("ReplaceSources ingest: %v", err)
	}

	// 2) Scan the k8s, gha and Terraform surfaces (with inline fingerprinting on so the inline
	//    Secret value is hashed then discarded, same invariant path).
	runID2, err := st.BeginRun("scan", []string{root})
	if err != nil {
		t.Fatalf("BeginRun scan: %v", err)
	}
	var scanNodes []graph.Node
	var scanEdges []graph.Edge
	scanOpts := scan.ScanOptions{FingerprintInline: true, Salt: salt, Warn: func(file, reason string) {
		log.Printf("%s: %s", file, reason)
	}}
	for _, sc := range scan.Scanners(scanOpts) {
		ns, es, err := sc.Scan(ctx, root)
		if err != nil {
			t.Fatalf("scanner %s: %v", sc.Name(), err)
		}
		scanNodes = append(scanNodes, ns...)
		scanEdges = append(scanEdges, es...)
	}
	// testdata/.github/CODEOWNERS holds the value as an owner and in a comment.
	ownerNodes, ownerEdges := scan.CodeOwners(root, scanOpts, scanEdges)
	scanNodes = append(scanNodes, ownerNodes...)
	scanEdges = append(scanEdges, ownerEdges...)
	// 3) Store the scan and the correlates edges computed over the result.
	scanRows := []store.SourceRows{{Source: store.Source{Key: "scan:" + root, Label: "testdata"}, Nodes: scanNodes, Edges: scanEdges}}
	if _, err := st.ReplaceSources(runID2, scanRows, correlateAll); err != nil {
		t.Fatalf("ReplaceSources scan: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	// 4) Reload and render ALL FOUR formats, with locations ON (the most
	//    revealing setting — the invariant must hold even then).
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()
	g2, err := st2.LoadGraph()
	if err != nil {
		t.Fatalf("LoadGraph reopen: %v", err)
	}

	// The inline Secret was compared by its credential key, so that path ran.
	var inlineFP string
	for _, n := range g2.Nodes() {
		if n.Type == graph.NodeSecret && n.Name == "aws-creds" {
			inlineFP = n.Fingerprint
		}
	}
	if want := normalize.Fingerprint(salt, knownSecret); inlineFP != want {
		t.Errorf("aws-creds fingerprint = %q, want the one of its AWS_SECRET_ACCESS_KEY", inlineFP)
	}

	// Resolve a secret that exists post-scan (the k8s Secret referenced via
	// secretKeyRef; node names are stored canonically). Its blast radius is
	// rendered so the invariant covers a real QueryResult, not an empty one.
	// The credential-pair finding's blast radius is rendered too.
	renderOutputs := map[string][]byte{}
	for _, ref := range []string{"name:aws-creds", "finding:" + findingAt(t, g2, pairFile, pairLine)} {
		id, _, err := g2.ResolveRef(ref)
		if err != nil {
			t.Fatalf("ResolveRef(%q): %v", ref, err)
		}
		result := g2.BlastRadius(id, 0.0)
		for _, format := range []string{"human", "json", "dot", "html"} {
			r, err := render.New(format)
			if err != nil {
				t.Fatalf("render.New(%q): %v", format, err)
			}
			var buf bytes.Buffer
			if err := r.Render(&buf, result, render.Options{IncludeLocations: true, Color: false}); err != nil {
				t.Fatalf("render %s: %v", format, err)
			}
			renderOutputs[ref+" "+format] = buf.Bytes()
			if format == "html" {
				renderOutputs[ref+" html payload"] = decodeHTMLPayload(t, buf.Bytes())
			}
		}
	}

	for _, raw := range []string{knownSecret, pairKeyID, pairSecret, pair2KeyID, pair2Secret, ownerToken} {
		assertAbsent(t, []byte(raw), dbPath, renderOutputs, logBuf.Bytes())
	}
	if !bytes.Contains(renderOutputs["name:aws-creds json"], []byte("@o/sre")) {
		t.Errorf("json output lacks the owner from CODEOWNERS, so the invariant did not cover it")
	}
	for _, reader := range []string{"infra/aws_iam_role.reader", "infra/aws_ecs_task_definition.app [app]", "infra/job/aws_iam_user.job", "infra/aws_iam_role.every", "infra/aws_iam_user.named"} {
		if !bytes.Contains(renderOutputs["name:aws-creds json"], []byte(reader)) {
			t.Errorf("json output lacks %s, so the invariant did not cover Terraform", reader)
		}
	}
	// Assert: the scanned folder's absolute path is absent from every renderer output.
	for format, out := range renderOutputs {
		if bytes.Contains(out, []byte(root)) {
			t.Errorf("scanned folder path leaked into %s renderer output", format)
		}
	}
}

// findingAt returns the ID of the one finding node at file:line in g.
func findingAt(t *testing.T, g *graph.Graph, file, line string) string {
	t.Helper()
	var ids []string
	for _, n := range g.Nodes() {
		if n.Type == graph.NodeFinding && n.Attrs["file"] == file && n.Attrs["line"] == line {
			ids = append(ids, n.ID)
		}
	}
	if len(ids) != 1 {
		t.Fatalf("findings at %s:%s = %v, want one", file, line, ids)
	}
	return ids[0]
}

// decodeHTMLPayload returns the base64 keyspan-data payload of an HTML report
// decoded, since the report embeds its data encoded and a plain search of the
// HTML cannot see it.
func decodeHTMLPayload(t *testing.T, html []byte) []byte {
	t.Helper()
	m := regexp.MustCompile(`id="keyspan-data">([^<]*)<`).FindSubmatch(html)
	if m == nil {
		t.Fatalf("html output has no keyspan-data payload")
	}
	payload, err := base64.StdEncoding.DecodeString(string(m[1]))
	if err != nil {
		t.Fatalf("decode html payload: %v", err)
	}
	return payload
}

// assertAbsent fails if needle appears in any renderer output, the DB or WAL
// file bytes, or the captured logs.
func assertAbsent(t *testing.T, needle []byte, dbPath string, renderOutputs map[string][]byte, logs []byte) {
	t.Helper()
	for format, out := range renderOutputs {
		if bytes.Contains(out, needle) {
			t.Errorf("raw secret leaked into %s renderer output", format)
		}
	}

	// Assert: raw secret absent from the on-disk DB bytes.
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read DB file: %v", err)
	}
	if bytes.Contains(dbBytes, needle) {
		t.Errorf("raw secret leaked into the SQLite DB file bytes")
	}
	// Also check the WAL sidecar if present (writes may sit there pre-checkpoint).
	if walBytes, werr := os.ReadFile(dbPath + "-wal"); werr == nil {
		if bytes.Contains(walBytes, needle) {
			t.Errorf("raw secret leaked into the SQLite WAL file bytes")
		}
	}

	// Assert: raw secret absent from captured logs.
	if bytes.Contains(logs, needle) {
		t.Errorf("raw secret leaked into log output: %s", logs)
	}
}

// The raw values in testdata/trufflehog.jsonl: one result carries its value in
// Raw, the other only in RawV2.
const (
	truffleRaw   = "keyspan-invariant-trufflehog-raw-one"
	truffleRawV2 = "keyspan-invariant-trufflehog-rawv2-two"
)

func TestSecurityInvariantTrufflehogValuesAbsent(t *testing.T) {
	// Arrange
	logs := captureLogs(t)
	dbPath := filepath.Join(t.TempDir(), "keyspan.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	report, err := filepath.Abs(filepath.Join("testdata", "trufflehog.jsonl"))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}

	// Act
	nodes, edges, err := scan.NewTrufflehogIngester(st.Salt()).Ingest(context.Background(), report)
	if err != nil {
		t.Fatalf("trufflehog ingest: %v", err)
	}
	runID, err := st.BeginRun("ingest trufflehog", []string{report})
	if err != nil {
		t.Fatalf("BeginRun: %v", err)
	}
	key := "ingest:trufflehog:" + report
	rows := []store.SourceRows{{Source: store.Source{Key: key, Label: key}, Nodes: nodes, Edges: edges}}
	if _, err := st.ReplaceSources(runID, rows, func(g *graph.Graph) []graph.Edge {
		return correlate.Correlate(g, correlate.Options{})
	}); err != nil {
		t.Fatalf("ReplaceSources: %v", err)
	}
	g, err := st.LoadGraph()
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	outputs := renderEverySecret(t, g)

	// Assert: both values were read (fingerprinted), and none was kept.
	if n := fingerprintedSecrets(g); n != 2 {
		t.Fatalf("fingerprinted secrets = %d, want 2 (Raw and RawV2)", n)
	}
	for _, raw := range []string{truffleRaw, truffleRawV2} {
		assertAbsent(t, []byte(raw), dbPath, outputs, logs.Bytes())
	}
}

// captureLogs sends the standard logger to a buffer until the test ends.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	origOut, origFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	})
	return &buf
}

// renderEverySecret renders the blast radius of every secret in g in every
// format, with locations on, plus each HTML report's decoded payload.
func renderEverySecret(t *testing.T, g *graph.Graph) map[string][]byte {
	t.Helper()
	outputs := map[string][]byte{}
	for _, n := range g.Nodes() {
		if n.Type != graph.NodeSecret {
			continue
		}
		result := g.BlastRadius(n.ID, 0.0)
		for _, format := range []string{"human", "json", "dot", "html"} {
			r, err := render.New(format)
			if err != nil {
				t.Fatalf("render.New(%q): %v", format, err)
			}
			var buf bytes.Buffer
			if err := r.Render(&buf, result, render.Options{IncludeLocations: true}); err != nil {
				t.Fatalf("render %s: %v", format, err)
			}
			outputs[n.ID+" "+format] = buf.Bytes()
			if format == "html" {
				outputs[n.ID+" html payload"] = decodeHTMLPayload(t, buf.Bytes())
			}
		}
	}
	return outputs
}

func fingerprintedSecrets(g *graph.Graph) int {
	n := 0
	for _, node := range g.Nodes() {
		if node.Type == graph.NodeSecret && node.Fingerprint != "" {
			n++
		}
	}
	return n
}

func TestFindingIDsDoNotRevealTheirLocation(t *testing.T) {
	// Arrange: a dir-mode gitleaks report (no commit in the fingerprint), whose
	// plain location is easy to guess: file, rule, line and column.
	dir := t.TempDir()
	report := filepath.Join(dir, "gitleaks.json")
	const fp = "config/app.env:generic-api-key:3"
	content := `[{"RuleID":"generic-api-key","File":"config/app.env","StartLine":3,"StartColumn":7,` +
		`"Fingerprint":"` + fp + `","Secret":"REDACTED","Match":"DB_PASSWORD=REDACTED"}]`
	if err := os.WriteFile(report, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "keyspan.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	// Act
	nodes, edges, err := scan.NewGitleaksIngester(st.Salt()).Ingest(context.Background(), report)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	g := graph.New()
	for _, n := range nodes {
		g.AddNode(n)
	}
	for _, e := range edges {
		g.AddEdge(e)
	}
	outputs := renderEverySecret(t, g)

	// Assert: neither the finding's ID nor its redacted secret's is the plain
	// location's hash.
	for _, id := range []string{
		graph.NodeID(graph.NodeFinding, "gitleaks:"+fp+":7"),
		graph.NodeID(graph.NodeSecret, "finding:gitleaks:"+fp+":7"),
	} {
		for _, n := range nodes {
			if n.ID == id {
				t.Errorf("node %s (%s) is keyed by its plain location", n.ID, n.Type)
			}
		}
		for name, out := range outputs {
			if bytes.Contains(out, []byte(id)) {
				t.Errorf("%s output holds the plain-location ID %s", name, id)
			}
		}
	}
}
