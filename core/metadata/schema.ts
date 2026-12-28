// SQLite schema, migration-by-migration.  Every migration is applied in a
// transaction after a consistent backup; checksums are verified on every open
// so an edited migration is refused instead of silently diverging.
//
// Writer / transaction boundary / recovery notes for each table are in
// docs/protocol/schema.md (required by task book §4.5).

export interface Migration {
  readonly version: number;
  readonly name: string;
  readonly sql: string;
}

const M1 = `
CREATE TABLE vault_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) STRICT;

CREATE TABLE devices (
  device_id      TEXT PRIMARY KEY,
  public_key     TEXT NOT NULL,
  name           TEXT NOT NULL,
  added_at       INTEGER NOT NULL,
  added_by       TEXT,
  revoked_at     INTEGER,
  revoked_reason TEXT,
  last_hlc       TEXT
) STRICT;

CREATE TABLE files (
  file_id         TEXT PRIMARY KEY,
  content_type    TEXT NOT NULL,
  created_hlc     TEXT NOT NULL,
  created_device  TEXT NOT NULL,
  deleted_hlc     TEXT,
  deleted_device  TEXT,
  deleted_reason  TEXT
) STRICT;

CREATE TABLE file_versions (
  version_id      TEXT PRIMARY KEY,
  file_id         TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
  size            INTEGER NOT NULL,
  content_blake3  TEXT NOT NULL,
  format_digest   TEXT NOT NULL,
  content_type    TEXT NOT NULL,
  created_hlc     TEXT NOT NULL,
  created_device  TEXT NOT NULL,
  UNIQUE (file_id, version_id)
) STRICT;
CREATE INDEX file_versions_by_file ON file_versions(file_id, created_hlc);

CREATE TABLE version_parents (
  version_id TEXT NOT NULL REFERENCES file_versions(version_id) ON DELETE CASCADE,
  parent_id  TEXT NOT NULL,
  PRIMARY KEY (version_id, parent_id)
) STRICT;
CREATE INDEX version_parents_by_parent ON version_parents(parent_id);

CREATE TABLE manifests (
  version_id      TEXT PRIMARY KEY REFERENCES file_versions(version_id) ON DELETE CASCADE,
  manifest_json   TEXT NOT NULL,
  manifest_digest TEXT NOT NULL
) STRICT;

CREATE TABLE chunks (
  chunk_id    TEXT PRIMARY KEY,
  plain_size  INTEGER NOT NULL,
  stored_size INTEGER NOT NULL
) STRICT;

CREATE TABLE version_chunks (
  version_id  TEXT NOT NULL REFERENCES file_versions(version_id) ON DELETE CASCADE,
  ordinal     INTEGER NOT NULL,
  chunk_id    TEXT NOT NULL,
  plain_size  INTEGER NOT NULL,
  stored_size INTEGER NOT NULL,
  PRIMARY KEY (version_id, ordinal)
) STRICT;
CREATE INDEX version_chunks_by_chunk ON version_chunks(chunk_id);

CREATE TABLE chunk_locations (
  chunk_id          TEXT NOT NULL REFERENCES chunks(chunk_id) ON DELETE CASCADE,
  device_id         TEXT NOT NULL,
  storage_object_id TEXT NOT NULL,
  state             TEXT NOT NULL CHECK (state IN ('present','remote','quarantine')),
  pinned            INTEGER NOT NULL DEFAULT 0,
  verified_at       INTEGER,
  PRIMARY KEY (chunk_id, device_id)
) STRICT;

CREATE TABLE path_ops (
  op_id      TEXT PRIMARY KEY,
  kind       TEXT NOT NULL CHECK (kind IN ('register','remove')),
  file_id    TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
  path       TEXT NOT NULL,
  path_key   TEXT NOT NULL,
  hlc        TEXT NOT NULL,
  device_id  TEXT NOT NULL,
  seq        INTEGER NOT NULL,
  recorded_at INTEGER NOT NULL
) STRICT;
CREATE INDEX path_ops_by_key ON path_ops(path_key, hlc);
CREATE INDEX path_ops_by_file ON path_ops(file_id);

CREATE TABLE tag_ops (
  op_id     TEXT PRIMARY KEY,
  file_id   TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
  tag       TEXT NOT NULL,
  kind      TEXT NOT NULL CHECK (kind IN ('add','remove')),
  observed  TEXT NOT NULL DEFAULT '[]',
  hlc       TEXT NOT NULL,
  device_id TEXT NOT NULL,
  seq       INTEGER NOT NULL
) STRICT;
CREATE INDEX tag_ops_by_file ON tag_ops(file_id, tag);

CREATE TABLE tags (
  file_id TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
  tag     TEXT NOT NULL,
  PRIMARY KEY (file_id, tag)
) STRICT;
CREATE INDEX tags_by_tag ON tags(tag);

CREATE TABLE notes (
  file_id   TEXT PRIMARY KEY REFERENCES files(file_id) ON DELETE CASCADE,
  text      TEXT NOT NULL,
  hlc       TEXT NOT NULL,
  device_id TEXT NOT NULL,
  op_id     TEXT NOT NULL
) STRICT;

CREATE TABLE note_history (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  file_id   TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
  text      TEXT NOT NULL,
  hlc       TEXT NOT NULL,
  device_id TEXT NOT NULL,
  op_id     TEXT NOT NULL,
  UNIQUE (op_id)
) STRICT;

CREATE TABLE relations (
  source_id     TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
  relation_type TEXT NOT NULL,
  target_id     TEXT NOT NULL,
  op_id         TEXT NOT NULL,
  hlc           TEXT NOT NULL,
  deleted       INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (source_id, relation_type, target_id)
) STRICT;

CREATE TABLE tombstones (
  file_id   TEXT PRIMARY KEY REFERENCES files(file_id) ON DELETE CASCADE,
  hlc       TEXT NOT NULL,
  device_id TEXT NOT NULL,
  reason    TEXT NOT NULL
) STRICT;

CREATE TABLE metadata_ops (
  op_id         TEXT PRIMARY KEY,
  device_id     TEXT NOT NULL,
  seq           INTEGER NOT NULL,
  hlc           TEXT NOT NULL,
  kind          TEXT NOT NULL,
  payload_json  TEXT NOT NULL,
  envelope_json TEXT,
  envelope_hash TEXT,
  prev_hash     TEXT,
  origin        TEXT NOT NULL CHECK (origin IN ('local','remote')),
  uploaded      INTEGER NOT NULL DEFAULT 0,
  applied       INTEGER NOT NULL DEFAULT 1,
  recorded_at   INTEGER NOT NULL,
  UNIQUE (device_id, seq)
) STRICT;
CREATE INDEX metadata_ops_unuploaded ON metadata_ops(uploaded, recorded_at);

CREATE TABLE pending_ops (
  op_id         TEXT PRIMARY KEY,
  device_id     TEXT NOT NULL,
  seq           INTEGER NOT NULL,
  envelope_json TEXT NOT NULL,
  received_at   INTEGER NOT NULL
) STRICT;

CREATE TABLE conflicts (
  id           TEXT PRIMARY KEY,
  kind         TEXT NOT NULL CHECK (kind IN ('content','path','note','delete_modify')),
  file_id      TEXT,
  summary      TEXT NOT NULL,
  version_a    TEXT,
  version_b    TEXT,
  path         TEXT,
  detected_hlc TEXT NOT NULL,
  resolved_hlc TEXT,
  resolution   TEXT
) STRICT;
CREATE INDEX conflicts_open ON conflicts(resolved_hlc, kind);

CREATE TABLE sync_cursors (
  remote     TEXT PRIMARY KEY,
  cursor     TEXT NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE device_streams (
  device_id   TEXT PRIMARY KEY,
  last_seq    INTEGER NOT NULL DEFAULT 0,
  last_hlc    TEXT,
  updated_at  INTEGER NOT NULL
) STRICT;

CREATE TABLE sync_jobs (
  id         TEXT PRIMARY KEY,
  kind       TEXT NOT NULL,
  state      TEXT NOT NULL,
  attempts   INTEGER NOT NULL DEFAULT 0,
  next_at    INTEGER NOT NULL,
  payload    TEXT,
  last_error TEXT,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE index_jobs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  file_id    TEXT NOT NULL,
  version_id TEXT NOT NULL,
  state      TEXT NOT NULL DEFAULT 'pending',
  attempts   INTEGER NOT NULL DEFAULT 0,
  queued_at  INTEGER NOT NULL,
  UNIQUE (file_id, version_id)
) STRICT;

CREATE TABLE pairing_invites (
  invite_id  TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at    INTEGER
) STRICT;

CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) STRICT;

CREATE VIRTUAL TABLE search_index USING fts5(
  path, name, body, content_type UNINDEXED, file_id UNINDEXED, version_id UNINDEXED,
  tokenize = 'unicode61 remove_diacritics 2'
);

CREATE VIEW active_paths AS
SELECT po.path_key, po.path, po.file_id, po.op_id, po.hlc, po.device_id
FROM path_ops po
WHERE po.kind = 'register'
  AND NOT EXISTS (
    SELECT 1 FROM path_ops rm
    WHERE rm.kind = 'remove' AND rm.file_id = po.file_id
      AND rm.path_key = po.path_key AND rm.hlc >= po.hlc
  );

CREATE VIEW version_heads AS
SELECT v.version_id, v.file_id, v.created_hlc, v.created_device
FROM file_versions v
WHERE NOT EXISTS (SELECT 1 FROM version_parents p WHERE p.parent_id = v.version_id);

CREATE VIEW current_files AS
SELECT * FROM (
  SELECT f.file_id, f.content_type, f.created_hlc, f.created_device,
         f.deleted_hlc, f.deleted_device, f.deleted_reason,
         v.version_id, v.size, v.content_blake3,
         ROW_NUMBER() OVER (PARTITION BY f.file_id ORDER BY v.created_hlc DESC, v.version_id DESC) AS rn
  FROM files f LEFT JOIN file_versions v ON v.file_id = f.file_id
) WHERE rn = 1;
`;

const M2 = `
ALTER TABLE index_jobs ADD COLUMN error TEXT;

CREATE TABLE directories (
  path_key       TEXT PRIMARY KEY,
  path           TEXT NOT NULL,
  created_hlc    TEXT NOT NULL,
  created_device TEXT NOT NULL,
  deleted_hlc    TEXT,
  deleted_device TEXT
) STRICT;

CREATE TABLE version_selection (
  file_id    TEXT PRIMARY KEY REFERENCES files(file_id) ON DELETE CASCADE,
  version_id TEXT NOT NULL,
  hlc        TEXT NOT NULL,
  device_id  TEXT NOT NULL
) STRICT;
`;

const M3 = `
ALTER TABLE chunk_locations ADD COLUMN uploaded_at INTEGER;
CREATE INDEX chunk_locations_upload ON chunk_locations(device_id, state, uploaded_at);
`;

const M4 = `
ALTER TABLE pending_ops ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE pending_ops ADD COLUMN last_error TEXT;
`;

const M5 = `
CREATE TABLE search_index_map (
  file_id TEXT PRIMARY KEY,
  rowid_value INTEGER NOT NULL UNIQUE
) STRICT;
CREATE INDEX conflicts_by_file ON conflicts(file_id, resolved_hlc);
CREATE INDEX files_by_deleted ON files(deleted_hlc);
`;

const M6 = `
ALTER TABLE files ADD COLUMN current_version_id TEXT;
UPDATE files SET current_version_id = (
  SELECT v.version_id FROM file_versions v
  WHERE v.file_id = files.file_id
    AND NOT EXISTS (SELECT 1 FROM version_parents p WHERE p.parent_id = v.version_id)
  ORDER BY v.created_hlc DESC, v.version_id DESC LIMIT 1
);
CREATE INDEX files_current_version ON files(current_version_id);
`;

const M7 = `
DROP TABLE IF EXISTS search_index;
CREATE VIRTUAL TABLE search_index USING fts5(
  path, name, body, content_type UNINDEXED, file_id UNINDEXED, version_id UNINDEXED,
  tokenize = 'trigram'
);
CREATE TABLE search_docs (
  file_id      TEXT PRIMARY KEY,
  version_id   TEXT NOT NULL,
  path         TEXT NOT NULL,
  name         TEXT NOT NULL,
  body         TEXT NOT NULL,
  content_type TEXT NOT NULL
) STRICT;
DROP TABLE IF EXISTS search_index_map;
CREATE TABLE search_index_map (
  file_id TEXT PRIMARY KEY,
  rowid_value INTEGER NOT NULL UNIQUE
) STRICT;
CREATE INDEX search_docs_path ON search_docs(path);
`;

const M8 = `
ALTER TABLE files ADD COLUMN display_path TEXT;
ALTER TABLE files ADD COLUMN display_path_key TEXT;
ALTER TABLE files ADD COLUMN current_total_chunks INTEGER NOT NULL DEFAULT 0;
ALTER TABLE files ADD COLUMN current_present_chunks INTEGER NOT NULL DEFAULT 0;
ALTER TABLE files ADD COLUMN current_pinned_chunks INTEGER NOT NULL DEFAULT 0;

CREATE TABLE path_winners (
  path_key TEXT PRIMARY KEY,
  path     TEXT NOT NULL,
  file_id  TEXT NOT NULL,
  hlc      TEXT NOT NULL
) STRICT;
CREATE INDEX path_winners_by_file ON path_winners(file_id, hlc);

INSERT INTO path_winners (path_key, path, file_id, hlc)
SELECT path_key, path, file_id, hlc FROM (
  SELECT path_key, path, file_id, hlc,
         ROW_NUMBER() OVER (PARTITION BY path_key ORDER BY hlc DESC, op_id DESC) AS rn
  FROM active_paths
) WHERE rn = 1;

UPDATE files SET display_path_key = (
  SELECT pw.path_key FROM path_winners pw WHERE pw.file_id = files.file_id ORDER BY pw.hlc DESC, pw.path_key LIMIT 1
);
UPDATE files SET display_path = (
  SELECT pw.path FROM path_winners pw WHERE pw.file_id = files.file_id ORDER BY pw.hlc DESC, pw.path_key LIMIT 1
);
CREATE INDEX files_display_path ON files(display_path_key);
`;

const M9 = `
CREATE TABLE poison_ops (
  op_id          TEXT PRIMARY KEY,
  server_seq     INTEGER NOT NULL,
  device_id      TEXT NOT NULL,
  device_seq     INTEGER NOT NULL DEFAULT 0,
  error_code     TEXT NOT NULL,
  error_message  TEXT NOT NULL,
  envelope_json  TEXT NOT NULL,
  attempts       INTEGER NOT NULL DEFAULT 1,
  quarantined_at INTEGER NOT NULL
) STRICT;
CREATE INDEX poison_ops_by_device_seq ON poison_ops(device_id, device_seq);
CREATE INDEX poison_ops_by_server_seq ON poison_ops(server_seq);
`;

export const MIGRATIONS: readonly Migration[] = [
  { version: 1, name: "initial", sql: M1 },
  { version: 2, name: "directories-and-selection", sql: M2 },
  { version: 3, name: "object-upload-tracking", sql: M3 },
  { version: 4, name: "pending-op-diagnostics", sql: M4 },
  { version: 5, name: "fts-rowid-map", sql: M5 },
  { version: 6, name: "current-version-column", sql: M6 },
  { version: 7, name: "trigram-fulltext", sql: M7 },
  { version: 8, name: "path-winners-and-file-stats", sql: M8 },
  { version: 9, name: "poison-op-quarantine", sql: M9 },
];
export const LATEST_SCHEMA_VERSION = MIGRATIONS[MIGRATIONS.length - 1]!.version;
