// SPDX-License-Identifier: Apache-2.0

// Package store persists the keyspan graph to SQLite.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/alexremn/keyspan/internal/graph"
	"modernc.org/sqlite" // also registers the database/sql "sqlite" driver
	sqlite3 "modernc.org/sqlite/lib"
)

//go:embed schema.sql
var schemaSQL string

// schemaVersion is the expected PRAGMA user_version for this build.
const schemaVersion = 3

// saltBytes is the length of the per-DB HMAC salt (256-bit).
const saltBytes = 32

// toolVersion is recorded in the runs table; overridden by the binary at wiring time.
const toolVersion = "dev"

// busyTimeout is how long Open waits for other processes; the DSNs repeat it.
const busyTimeout = 5 * time.Second

// Store wraps a SQLite-backed keyspan graph database.
type Store struct {
	db   *sql.DB
	salt []byte
}

// Open opens (or initializes) the keyspan DB at path. It enforces 0600 perms,
// WAL/FK/busy-timeout pragmas, single-writer, schema versioning, and a per-DB salt.
// secure_delete overwrites deleted rows, so they do not stay readable in the file.
func Open(path string) (*Store, error) {
	if err := checkFile(path); err != nil {
		return nil, err
	}
	if err := ensureFile(path); err != nil {
		return nil, err
	}

	dsn := sqliteURI(path) + "?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=secure_delete(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	// SQLite does not wait for busy_timeout when several processes switch a new
	// file to WAL at once.
	deadline := time.Now().Add(busyTimeout)
	salt, err := loadOrInit(db)
	for isBusy(err) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		salt, err = loadOrInit(db)
	}
	if err != nil {
		db.Close()
		return nil, err
	}

	return &Store{db: db, salt: salt}, nil
}

// isBusy reports whether err is SQLite's "database is locked".
func isBusy(err error) bool {
	var e *sqlite.Error
	return errors.As(err, &e) && e.Code()&0xff == sqlite3.SQLITE_BUSY
}

// sqliteURI returns a "file:" URI naming exactly path, so SQLite opens the 0600
// file ensureFile prepared. SQLite's URI parser would otherwise decode '%', cut
// the path at '?' or '#', and read a leading "//" as a host; an absolute path
// therefore gets an empty authority ("file://" + path).
func sqliteURI(path string) string {
	p := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(path)
	if strings.HasPrefix(p, "/") {
		return "file://" + p
	}
	return "file:" + p
}

// minSQLiteSize is SQLite's smallest page. It takes a file of one byte for an
// empty one and would overwrite it.
const minSQLiteSize = 512

// checkFile refuses a file that is not a keyspan DB before anything changes its
// mode or content. A missing or empty file is fine, and so is a DB without tables.
func checkFile(path string) error {
	// SQLite keeps the -wal file beside the file itself, not beside a link to it.
	target, info, err := statTarget(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read db file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%q is not a regular file", path)
	}
	if info.Size() == 0 {
		return nil
	}

	if info.Size() < minSQLiteSize {
		return fmt.Errorf("%q is not a keyspan database", path)
	}

	// A read-only connection to a WAL DB creates a missing -wal file and leaves it
	// behind. Without one all content is in the file itself, so it needs no WAL.
	params := "?mode=ro&_pragma=busy_timeout(5000)"
	if _, err := os.Stat(target + "-wal"); errors.Is(err, fs.ErrNotExist) {
		params += "&immutable=1"
	}
	db, err := sql.Open("sqlite", sqliteURI(target)+params)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	defer db.Close()
	var tables, ours int
	err = db.QueryRow(`SELECT count(*), count(CASE WHEN name IN ('meta', 'runs', 'nodes', 'edges') THEN 1 END)
		FROM sqlite_master WHERE type = 'table'`).Scan(&tables, &ours)
	if err != nil {
		return fmt.Errorf("%q is not a keyspan database, or cannot be read: %w", path, err)
	}
	if tables > 0 && ours < 4 {
		return fmt.Errorf("%q is not a keyspan database", path)
	}
	return nil
}

// statTarget is os.Stat that also returns the path with its links resolved.
func statTarget(path string) (string, fs.FileInfo, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return path, nil, err
	}
	info, err := os.Stat(target)
	return target, info, err
}

// ensureFile creates the DB file with 0600 if it does not exist, else fixes perms.
func ensureFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("create db file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close db file: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod db file: %w", err)
	}
	return nil
}

// loadOrInit returns the salt of a keyspan DB. In a new DB it first writes the
// schema and a salt, in one transaction, so that processes that open it at the
// same time agree on them. Only that takes the write lock.
func loadOrInit(db *sql.DB) ([]byte, error) {
	version, err := readVersion(db)
	if err != nil {
		return nil, err
	}
	if version == schemaVersion {
		if salt, err := readSalt(db); !errors.Is(err, sql.ErrNoRows) {
			return salt, err
		}
	}

	tx, err := db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := initSchema(tx); err != nil {
		return nil, err
	}
	salt, err := loadOrCreateSalt(tx)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit schema: %w", err)
	}
	return salt, nil
}

// rowQuerier is a *sql.DB or a *sql.Tx.
type rowQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

// readVersion returns PRAGMA user_version: 0 for a new DB, else schemaVersion. Any
// other version is refused with a hint to delete the DB file.
func readVersion(q rowQuerier) (int, error) {
	var version int
	if err := q.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return 0, fmt.Errorf("read user_version: %w", err)
	}
	if version != 0 && version != schemaVersion {
		return 0, fmt.Errorf("db schema version %d != expected %d; delete the DB file, then scan and ingest again", version, schemaVersion)
	}
	return version, nil
}

// initSchema creates the schema in a new DB.
func initSchema(tx *sql.Tx) error {
	version, err := readVersion(tx)
	if err != nil || version == schemaVersion {
		return err
	}
	if _, err := tx.Exec(schemaSQL); err != nil {
		return fmt.Errorf("create schema: %w", err)
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
		return fmt.Errorf("set user_version: %w", err)
	}
	return nil
}

// readSalt reads meta.db_salt; the error is sql.ErrNoRows when there is none.
func readSalt(q rowQuerier) ([]byte, error) {
	var hexSalt string
	if err := q.QueryRow("SELECT value FROM meta WHERE key = 'db_salt'").Scan(&hexSalt); err != nil {
		return nil, fmt.Errorf("read salt: %w", err)
	}
	raw, err := hex.DecodeString(hexSalt)
	if err != nil {
		return nil, fmt.Errorf("decode salt: %w", err)
	}
	return raw, nil
}

// loadOrCreateSalt reads meta.db_salt, generating + storing it on first init.
func loadOrCreateSalt(tx *sql.Tx) ([]byte, error) {
	salt, err := readSalt(tx)
	if !errors.Is(err, sql.ErrNoRows) {
		return salt, err
	}
	raw := make([]byte, saltBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	if _, err := tx.Exec(
		"INSERT INTO meta(key, value) VALUES ('db_salt', ?), ('created_at', ?), ('tool_version', ?)",
		hex.EncodeToString(raw), time.Now().UTC().Format(time.RFC3339), toolVersion,
	); err != nil {
		return nil, fmt.Errorf("store meta: %w", err)
	}
	return raw, nil
}

// Salt returns the per-DB HMAC salt.
func (s *Store) Salt() []byte { return s.salt }

// BeginRun records a scan/ingest invocation and returns its run id.
func (s *Store) BeginRun(command string, inputs []string) (int64, error) {
	payload, err := json.Marshal(inputs)
	if err != nil {
		return 0, fmt.Errorf("marshal inputs: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec(
		"INSERT INTO runs(started_at, command, tool_version, inputs) VALUES (?, ?, ?, ?)",
		now, command, toolVersion, string(payload),
	)
	if err != nil {
		return 0, fmt.Errorf("insert run: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("run id: %w", err)
	}
	return id, nil
}

// Source is one scanned folder or one ingested report. Key identifies it;
// Label is the name users see, unique across the DB.
type Source struct{ Key, Label string }

// ErrLabelTaken reports that another source already holds a label.
var ErrLabelTaken = errors.New("source label already taken")

// ErrNoSource reports a label that no source holds.
var ErrNoSource = errors.New("no such source")

// Labels returns the label of every source, sorted.
func (s *Store) Labels() ([]string, error) {
	rows, err := s.db.Query("SELECT label FROM sources ORDER BY label")
	if err != nil {
		return nil, fmt.Errorf("query sources: %w", err)
	}
	defer rows.Close()
	var labels []string
	for rows.Next() {
		var label string
		if err := rows.Scan(&label); err != nil {
			return nil, fmt.Errorf("scan source: %w", err)
		}
		labels = append(labels, label)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sources: %w", err)
	}
	return labels, nil
}

// SourceKey returns the key of the source labelled label, or "" if there is none.
func (s *Store) SourceKey(label string) (string, error) {
	var key string
	err := s.db.QueryRow("SELECT key FROM sources WHERE label = ?", label).Scan(&key)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("read source %q: %w", label, err)
	}
	return key, nil
}

// SourceRows is the full set of nodes and edges one source holds. When Replaces
// names another source's key, that source and all its rows are deleted first,
// so Source can take its label over; if Replaces no longer holds that label,
// the write fails with ErrLabelTaken.
type SourceRows struct {
	Source   Source
	Replaces string
	Nodes    []graph.Node
	Edges    []graph.Edge
}

// ReplaceSources replaces every node and edge each source wrote before with its
// new rows, then replaces all correlates edges with correlate's result over the
// graph those writes leave, and commits all of it in one transaction or none.
// With no rows it only recomputes the correlations. Within one source a repeated
// node keeps its first name and attributes and fills an empty fingerprint from a
// later copy, while a repeated edge ID keeps the last copy. It returns the number
// of correlates edges written.
func (s *Store) ReplaceSources(runID int64, rows []SourceRows, correlate func(*graph.Graph) []graph.Edge) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, r := range rows {
		if err := replaceSource(tx, runID, r); err != nil {
			return 0, err
		}
	}
	return recorrelateAndCommit(tx, runID, correlate)
}

// ForgetSources deletes the sources with the given labels and all their rows,
// then recomputes the correlates edges as ReplaceSources does, all in one
// transaction. If a label belongs to no source it returns ErrNoSource and
// deletes nothing. It then rewrites the file, as secure_delete leaves copies of
// source keys and IDs in the free space of index pages; if only that fails, the
// sources are gone and the error says so. It returns the number of correlates
// edges written.
func (s *Store) ForgetSources(runID int64, labels []string, correlate func(*graph.Graph) []graph.Edge) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, label := range slices.Compact(slices.Sorted(slices.Values(labels))) {
		var key string
		err := tx.QueryRow("SELECT key FROM sources WHERE label = ?", label).Scan(&key)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("%w: %q", ErrNoSource, label)
		}
		if err != nil {
			return 0, fmt.Errorf("read source %q: %w", label, err)
		}
		if err := deleteSource(tx, key); err != nil {
			return 0, err
		}
	}
	n, err := recorrelateAndCommit(tx, runID, correlate)
	if err != nil {
		return 0, err
	}
	if _, err := s.db.Exec("VACUUM"); err != nil {
		return n, fmt.Errorf("sources removed, but the file may still hold their paths: vacuum: %w", err)
	}
	return n, nil
}

// recorrelateAndCommit replaces all correlates edges with correlate's result
// over the graph tx has written, and commits tx.
func recorrelateAndCommit(tx *sql.Tx, runID int64, correlate func(*graph.Graph) []graph.Edge) (int, error) {
	g, err := loadGraph(tx)
	if err != nil {
		return 0, err
	}
	corr := correlate(g)
	if err := replaceCorrelations(tx, runID, corr); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	return len(corr), nil
}

func replaceSource(tx *sql.Tx, runID int64, r SourceRows) error {
	if r.Replaces != "" && r.Replaces != r.Source.Key {
		if err := takeOver(tx, r.Replaces, r.Source.Label); err != nil {
			return err
		}
	}
	if err := claimSource(tx, r.Source); err != nil {
		return err
	}
	if err := clearSource(tx, r.Source.Key); err != nil {
		return err
	}
	if err := insertNodes(tx, runID, r.Source.Key, r.Nodes); err != nil {
		return err
	}
	return insertEdges(tx, runID, r.Source.Key, r.Edges)
}

// clearSource deletes every node and edge the source key wrote.
func clearSource(tx *sql.Tx, key string) error {
	for _, q := range []string{"DELETE FROM edges WHERE source = ?", "DELETE FROM nodes WHERE source = ?"} {
		if _, err := tx.Exec(q, key); err != nil {
			return fmt.Errorf("clear source %q: %w", key, err)
		}
	}
	return nil
}

// takeOver deletes the source key so its label can move, but only if key still
// holds label: another command may have renamed it since it was checked.
func takeOver(tx *sql.Tx, key, label string) error {
	var held string
	err := tx.QueryRow("SELECT label FROM sources WHERE key = ?", key).Scan(&held)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read source %q: %w", key, err)
	}
	if held != label {
		return fmt.Errorf("%w: %q no longer holds %q", ErrLabelTaken, key, label)
	}
	return deleteSource(tx, key)
}

// deleteSource deletes the source key, its nodes and its edges.
func deleteSource(tx *sql.Tx, key string) error {
	if err := clearSource(tx, key); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM sources WHERE key = ?", key); err != nil {
		return fmt.Errorf("delete source %q: %w", key, err)
	}
	return nil
}

// claimSource records src, or returns ErrLabelTaken if another source holds its label.
func claimSource(tx *sql.Tx, src Source) error {
	var key string
	err := tx.QueryRow("SELECT key FROM sources WHERE label = ?", src.Label).Scan(&key)
	switch {
	case err == nil && key != src.Key:
		return fmt.Errorf("%w: %q belongs to %q", ErrLabelTaken, src.Label, key)
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("read source %q: %w", src.Label, err)
	}
	if _, err := tx.Exec(`
		INSERT INTO sources(key, label) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET label = excluded.label`,
		src.Key, src.Label,
	); err != nil {
		return fmt.Errorf("store source %q: %w", src.Key, err)
	}
	return nil
}

func insertNodes(tx *sql.Tx, runID int64, source string, nodes []graph.Node) error {
	stmt, err := tx.Prepare(`
		INSERT INTO nodes(source, id, type, name, fingerprint, attrs, last_run_id)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(source, id) DO UPDATE SET
			fingerprint = COALESCE(nodes.fingerprint, excluded.fingerprint)`)
	if err != nil {
		return fmt.Errorf("prepare nodes: %w", err)
	}
	defer stmt.Close()
	for _, n := range nodes {
		attrs, err := json.Marshal(orEmptyMap(n.Attrs))
		if err != nil {
			return fmt.Errorf("marshal attrs: %w", err)
		}
		if _, err := stmt.Exec(source, n.ID, string(n.Type), n.Name, nullable(n.Fingerprint), string(attrs), runID); err != nil {
			return fmt.Errorf("insert node %s: %w", n.ID, err)
		}
	}
	return nil
}

// insertEdges writes edges; a repeated edge ID keeps the last copy, and foreign
// keys reject an edge whose ends are not nodes of the same source.
func insertEdges(tx *sql.Tx, runID int64, source string, edges []graph.Edge) error {
	stmt, err := tx.Prepare(`
		INSERT INTO edges(source, id, src, dst, type, direction, confidence, provenance, last_run_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(source, id) DO UPDATE SET
			src=excluded.src, dst=excluded.dst, type=excluded.type,
			direction=excluded.direction, confidence=excluded.confidence,
			provenance=excluded.provenance`)
	if err != nil {
		return fmt.Errorf("prepare edges: %w", err)
	}
	defer stmt.Close()
	for _, e := range edges {
		prov, err := json.Marshal(e.Provenance)
		if err != nil {
			return fmt.Errorf("marshal provenance: %w", err)
		}
		if _, err := stmt.Exec(source, e.ID, e.Src, e.Dst, string(e.Type), string(e.Direction), e.Confidence, string(prov), runID); err != nil {
			return fmt.Errorf("insert edge %s: %w", e.ID, err)
		}
	}
	return nil
}

// replaceCorrelations deletes all correlates edges then inserts the supplied set.
func replaceCorrelations(tx *sql.Tx, runID int64, edges []graph.Edge) error {
	if _, err := tx.Exec("DELETE FROM correlations"); err != nil {
		return fmt.Errorf("clear correlates: %w", err)
	}
	for _, e := range edges {
		prov, err := json.Marshal(e.Provenance)
		if err != nil {
			return fmt.Errorf("marshal provenance: %w", err)
		}
		if _, err := tx.Exec(`
			INSERT INTO correlations(id, src, dst, type, direction, confidence, provenance, last_run_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			e.ID, e.Src, e.Dst, string(e.Type), string(e.Direction), e.Confidence, string(prov), runID,
		); err != nil {
			return fmt.Errorf("insert correlate %s: %w", e.ID, err)
		}
	}
	return nil
}

// LoadGraph reads all nodes, edges and correlations into an in-memory graph.
// When several sources hold the same node or edge ID, the row from the source
// whose key sorts first wins, except that a node with no fingerprint takes the
// first one a later row has.
func (s *Store) LoadGraph() (*graph.Graph, error) {
	// One read transaction, so that a scan that commits meanwhile is seen whole or
	// not at all.
	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin read tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	return loadGraph(tx)
}

// querier is what loadGraph needs from *sql.DB and *sql.Tx.
type querier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

func loadGraph(q querier) (*graph.Graph, error) {
	g := graph.New()
	if err := loadNodes(q, g); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, query := range []string{
		"SELECT id, src, dst, type, direction, confidence, provenance FROM edges ORDER BY id, source",
		"SELECT id, src, dst, type, direction, confidence, provenance FROM correlations ORDER BY id",
	} {
		if err := loadEdges(q, g, query, seen); err != nil {
			return nil, err
		}
	}
	return g, nil
}

func loadNodes(q querier, g *graph.Graph) error {
	rows, err := q.Query("SELECT id, type, name, fingerprint, attrs FROM nodes ORDER BY id, source")
	if err != nil {
		return fmt.Errorf("query nodes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, typ, name, attrs string
		var fp sql.NullString
		if err := rows.Scan(&id, &typ, &name, &fp, &attrs); err != nil {
			return fmt.Errorf("scan node: %w", err)
		}
		if n, ok := g.Node(id); ok {
			if n.Fingerprint == "" && fp.Valid {
				n.Fingerprint = fp.String
				g.AddNode(n)
			}
			continue
		}
		m := map[string]string{}
		if err := json.Unmarshal([]byte(attrs), &m); err != nil {
			return fmt.Errorf("unmarshal attrs for %s: %w", id, err)
		}
		g.AddNode(graph.Node{ID: id, Type: graph.NodeType(typ), Name: name, Fingerprint: fp.String, Attrs: m})
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate nodes: %w", err)
	}
	return nil
}

// loadEdges adds the edges query returns, skipping IDs already in seen.
func loadEdges(q querier, g *graph.Graph, query string, seen map[string]bool) error {
	rows, err := q.Query(query)
	if err != nil {
		return fmt.Errorf("query edges: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, src, dst, typ, dir, prov string
		var conf float64
		if err := rows.Scan(&id, &src, &dst, &typ, &dir, &conf, &prov); err != nil {
			return fmt.Errorf("scan edge: %w", err)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		var p graph.Provenance
		if err := json.Unmarshal([]byte(prov), &p); err != nil {
			return fmt.Errorf("unmarshal provenance for %s: %w", id, err)
		}
		g.AddEdge(graph.Edge{
			ID: id, Src: src, Dst: dst,
			Type: graph.EdgeType(typ), Direction: graph.Direction(dir),
			Confidence: conf, Provenance: p,
		})
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate edges: %w", err)
	}
	return nil
}

// Close closes the underlying DB.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close db: %w", err)
	}
	return nil
}

func orEmptyMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
