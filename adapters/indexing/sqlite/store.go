// Package sqlite provides the pure-Go SQLite storage adapter (modernc.org/sqlite)
// for OAP Core objects, topological NDJSON delta-sync cursors, and Bitcoin
// OP_RETURN UTXO baton tips.
package sqlite

import (
	"context"
	"database/sql"
	"time"

	_ "modernc.org/sqlite"
)

// Store wraps a pure-Go SQLite database initialized with OAP v0.5 tables.
type Store struct {
	db *sql.DB
}

const schemaDDL = `
CREATE TABLE IF NOT EXISTS oap_objects (
	object_id    TEXT PRIMARY KEY,
	object_type  TEXT NOT NULL,
	publisher_id TEXT NOT NULL DEFAULT '',
	content_id   TEXT NOT NULL DEFAULT '',
	jcs_json     BLOB NOT NULL,
	created_at   INTEGER NOT NULL,
	ingested_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oap_sync_log (
	cursor      INTEGER PRIMARY KEY AUTOINCREMENT,
	object_id   TEXT NOT NULL UNIQUE REFERENCES oap_objects(object_id),
	object_type TEXT NOT NULL,
	received_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oap_baton_tips (
	namespace_hex TEXT PRIMARY KEY,
	txid          TEXT NOT NULL,
	sequence      INTEGER NOT NULL,
	commitment    TEXT NOT NULL,
	updated_at    INTEGER NOT NULL
);
`

// Open opens or creates a SQLite catalog store at dsn (e.g. ":memory:" or a
// file path) and runs idempotent OAP v0.5 schema migrations.
func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON;`); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.ExecContext(ctx, schemaDDL); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the underlying SQLite connection pool.
func (s *Store) Close() error {
	return s.db.Close()
}

// PutObject inserts an OAP object and appends it to the monotonic sync log in
// a single transaction (no-op if object_id already exists).
func (s *Store) PutObject(
	ctx context.Context,
	objectID string,
	objectType string,
	publisherID string,
	contentID string,
	jcsBytes []byte,
	createdAt int64,
) (cursor int64, err error) {
	now := time.Now().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	res, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO oap_objects (object_id, object_type, publisher_id, content_id, jcs_json, created_at, ingested_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, objectID, objectType, publisherID, contentID, jcsBytes, createdAt, now)
	if err != nil {
		return 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected > 0 {
		logRes, err := tx.ExecContext(ctx, `
			INSERT INTO oap_sync_log (object_id, object_type, received_at)
			VALUES (?, ?, ?)
		`, objectID, objectType, now)
		if err != nil {
			return 0, err
		}
		cursor, err = logRes.LastInsertId()
		if err != nil {
			return 0, err
		}
	} else {
		err = tx.QueryRowContext(ctx, `SELECT cursor FROM oap_sync_log WHERE object_id = ?`, objectID).Scan(&cursor)
		if err != nil {
			return 0, err
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return cursor, nil
}

// GetObjectJCS retrieves the canonical JCS bytes for objectID.
func (s *Store) GetObjectJCS(ctx context.Context, objectID string) ([]byte, error) {
	var raw []byte
	if err := s.db.QueryRowContext(ctx, `SELECT jcs_json FROM oap_objects WHERE object_id = ?`, objectID).Scan(&raw); err != nil {
		return nil, err
	}
	return raw, nil
}
