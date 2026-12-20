-- internal/store/schema.sql
-- SPDX-License-Identifier: Apache-2.0

CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE runs (
  id           INTEGER PRIMARY KEY,
  started_at   TEXT NOT NULL,
  command      TEXT NOT NULL,
  tool_version TEXT NOT NULL,
  inputs       TEXT NOT NULL
);

-- A source is one scanned folder or one ingested report. Rescanning a source
-- replaces every node and edge it wrote before.
CREATE TABLE sources (
  key   TEXT PRIMARY KEY,
  label TEXT NOT NULL UNIQUE
);

CREATE TABLE nodes (
  source      TEXT NOT NULL REFERENCES sources(key),
  id          TEXT NOT NULL,
  type        TEXT NOT NULL,
  name        TEXT NOT NULL,
  fingerprint TEXT,
  attrs       TEXT NOT NULL DEFAULT '{}',
  last_run_id INTEGER NOT NULL REFERENCES runs(id),
  PRIMARY KEY (source, id)
);

CREATE TABLE edges (
  source      TEXT NOT NULL REFERENCES sources(key),
  id          TEXT NOT NULL,
  src         TEXT NOT NULL,
  dst         TEXT NOT NULL,
  type        TEXT NOT NULL,
  direction   TEXT NOT NULL,
  confidence  REAL NOT NULL,
  provenance  TEXT NOT NULL,
  last_run_id INTEGER NOT NULL REFERENCES runs(id),
  PRIMARY KEY (source, id),
  FOREIGN KEY (source, src) REFERENCES nodes(source, id),
  FOREIGN KEY (source, dst) REFERENCES nodes(source, id)
);

-- correlates edges live only here; they span sources and are recomputed after
-- every write.
CREATE TABLE correlations (
  id          TEXT PRIMARY KEY,
  src         TEXT NOT NULL,
  dst         TEXT NOT NULL,
  type        TEXT NOT NULL,
  direction   TEXT NOT NULL,
  confidence  REAL NOT NULL,
  provenance  TEXT NOT NULL,
  last_run_id INTEGER NOT NULL REFERENCES runs(id)
);

CREATE INDEX idx_nodes_id ON nodes(id);
CREATE INDEX idx_edges_id ON edges(id);
CREATE INDEX idx_edges_src ON edges(source, src);
CREATE INDEX idx_edges_dst ON edges(source, dst);
CREATE INDEX idx_nodes_type ON nodes(type);
CREATE INDEX idx_nodes_fingerprint ON nodes(fingerprint);
