// Package sqlite provides the pure-Go SQLite storage adapter (modernc.org/sqlite)
// for OAP Core objects, topological NDJSON delta-sync cursors, selective catalog
// federation filters, local peer provenance, v0.5/v0.6 catalog checkpoints, and
// Bitcoin OP_RETURN UTXO baton tips.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"openarchiveprotocol.org/oap/core/checkpoint"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
	"openarchiveprotocol.org/oap/core/lifecycle"
	"openarchiveprotocol.org/oap/core/manifest"
)

var (
	ErrMissingPrerequisite = errors.New("oap/sqlite: prerequisite keyset or detached tree not yet stored")
	ErrUnsupportedType     = errors.New("oap/sqlite: unsupported OAP core object type")
	ErrTargetNotFound      = errors.New("oap/sqlite: target manifest or item not found in catalog")
)

// LocalRoot maps a verified content_id ("oap:blob:..." or "oap:tree:...") to a
// local file or directory path registered by `oap publish` for `oap serve`.
type LocalRoot struct {
	ContentID  string
	Kind       string // "blob" | "tree"
	SourcePath string
	UpdatedAt  int64
}

// SyncRow represents one topologically ordered entry in the NDJSON sync stream.
type SyncRow struct {
	Cursor     int64
	ObjectID   string
	ObjectType string
	ReceivedAt int64
	JCSBytes   []byte
}

// SyncFilter parameterizes selective catalog federation queries on GET /sync
// (oap.http-sync@0.6 §5), preserving topological prerequisites (keysets and
// detached trees) ahead of matching manifests, events, and locations.
type SyncFilter struct {
	Types           []string
	Domain          string
	PublisherPrefix string
}

// PeerProvenance captures local originating-peer provenance for a synced record
// without altering the publisher's signed JCS bytes (oap.http-sync@0.6 §5.4).
type PeerProvenance struct {
	ObjectID         string
	SourcePeerOrigin string
	SourceNodeID     string
	ReceivedAt       int64
}

// CheckpointRow represents a persisted full or incremental checkpoint.
type CheckpointRow struct {
	Sequence     uint32
	CheckpointID string
	Mode         string
	HeaderJCS    []byte
	BundleCBOR   []byte
	AnchorTxID   string
	BTIH         string
	CreatedAt    int64
}

// Store wraps a pure-Go SQLite database initialized with OAP v0.5/v0.6 tables.
type Store struct {
	db *sql.DB
}

const schemaDDL = `
CREATE TABLE IF NOT EXISTS oap_objects (
	object_id       TEXT PRIMARY KEY,
	object_type     TEXT NOT NULL,
	publisher_id    TEXT NOT NULL DEFAULT '',
	keyset_sequence INTEGER NOT NULL DEFAULT 0,
	content_id      TEXT NOT NULL DEFAULT '',
	jcs_json        BLOB NOT NULL,
	created_at      INTEGER NOT NULL,
	ingested_at     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oap_keysets
	ON oap_objects(publisher_id, keyset_sequence)
	WHERE object_type = 'keyset';

CREATE TABLE IF NOT EXISTS oap_sync_log (
	cursor      INTEGER PRIMARY KEY AUTOINCREMENT,
	object_id   TEXT NOT NULL UNIQUE REFERENCES oap_objects(object_id),
	object_type TEXT NOT NULL,
	received_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oap_checkpoints (
	sequence      INTEGER PRIMARY KEY,
	checkpoint_id TEXT NOT NULL UNIQUE,
	mode          TEXT NOT NULL,
	header_jcs    BLOB NOT NULL,
	bundle_cbor   BLOB NOT NULL,
	anchor_txid   TEXT NOT NULL DEFAULT '',
	btih          TEXT NOT NULL DEFAULT '',
	created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oap_peer_cursors (
	peer_url    TEXT PRIMARY KEY,
	last_cursor INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oap_peer_provenance (
	object_id          TEXT NOT NULL REFERENCES oap_objects(object_id),
	source_peer_origin TEXT NOT NULL,
	source_node_id     TEXT NOT NULL DEFAULT '',
	received_at        INTEGER NOT NULL,
	PRIMARY KEY (object_id, source_peer_origin)
);

CREATE TABLE IF NOT EXISTS oap_baton_tips (
	namespace_hex TEXT PRIMARY KEY,
	txid          TEXT NOT NULL,
	sequence      INTEGER NOT NULL,
	commitment    TEXT NOT NULL,
	updated_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oap_local_roots (
	content_id  TEXT PRIMARY KEY,
	kind        TEXT NOT NULL,
	source_path TEXT NOT NULL,
	updated_at  INTEGER NOT NULL
);
`

// Open opens or creates a SQLite catalog store at dsn (e.g. ":memory:" or a
// file path) and runs idempotent OAP v0.5/v0.6 schema migrations.
func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON;`); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.ExecContext(ctx, schemaDDL); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Backfill btih column on existing pre-v0.6 SQLite databases.
	_, _ = db.ExecContext(ctx, `ALTER TABLE oap_checkpoints ADD COLUMN btih TEXT NOT NULL DEFAULT '';`)
	return &Store{db: db}, nil
}

// Close closes the underlying SQLite connection pool.
func (s *Store) Close() error {
	return s.db.Close()
}

// PutObject inserts a pre-validated OAP object and appends it to the monotonic
// sync log in a single transaction (no-op if object_id already exists).
func (s *Store) PutObject(
	ctx context.Context,
	objectID string,
	objectType string,
	publisherID string,
	contentID string,
	jcsBytes []byte,
	createdAt int64,
) (cursor int64, err error) {
	return s.putObjectWithKeysetSeq(ctx, objectID, objectType, publisherID, 0, contentID, jcsBytes, createdAt)
}

func (s *Store) putObjectWithKeysetSeq(
	ctx context.Context,
	objectID string,
	objectType string,
	publisherID string,
	keysetSeq uint64,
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
		INSERT OR IGNORE INTO oap_objects
			(object_id, object_type, publisher_id, keyset_sequence, content_id, jcs_json, created_at, ingested_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, objectID, objectType, publisherID, int64(keysetSeq), contentID, jcsBytes, createdAt, now)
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

// GetObjectJCS retrieves the canonical JCS bytes for objectID. For publisher IDs
// ("oap-pub:..."), it returns the latest stored keyset sequence.
func (s *Store) GetObjectJCS(ctx context.Context, objectID string) ([]byte, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, `SELECT jcs_json FROM oap_objects WHERE object_id = ?`, objectID).Scan(&raw)
	if err == nil {
		return raw, nil
	}
	if errors.Is(err, sql.ErrNoRows) && strings.HasPrefix(objectID, "oap-pub:") {
		err2 := s.db.QueryRowContext(ctx, `
			SELECT jcs_json FROM oap_objects
			WHERE object_type = 'keyset' AND publisher_id = ?
			ORDER BY keyset_sequence DESC LIMIT 1
		`, objectID).Scan(&raw)
		if err2 == nil {
			return raw, nil
		}
	}
	return nil, err
}

// GetKeysetJCS retrieves the raw canonical JCS bytes of (publisherID, sequence).
func (s *Store) GetKeysetJCS(ctx context.Context, publisherID string, sequence uint64) ([]byte, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT jcs_json FROM oap_objects
		WHERE object_type = 'keyset' AND publisher_id = ? AND keyset_sequence = ?
	`, publisherID, int64(sequence)).Scan(&raw)
	return raw, err
}

// GetKeyset loads a specific verified Keyset Descriptor by (publisherID, sequence).
func (s *Store) GetKeyset(ctx context.Context, publisherID string, sequence uint64) (*keyset.Descriptor, error) {
	raw, err := s.GetKeysetJCS(ctx, publisherID, sequence)
	if err != nil {
		return nil, err
	}
	var desc keyset.Descriptor
	if err := json.Unmarshal(raw, &desc); err != nil {
		return nil, err
	}
	return &desc, nil
}

// ListAuthorityKeysetsJCS returns contiguous JCS keyset bytes [0..maxSeq] for authorityID.
func (s *Store) ListAuthorityKeysetsJCS(ctx context.Context, authorityID string, maxSeq uint64) ([][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT jcs_json FROM oap_objects
		WHERE object_type = 'keyset' AND publisher_id = ? AND keyset_sequence <= ?
		ORDER BY keyset_sequence ASC
	`, authorityID, int64(maxSeq))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}

// ListAllCatalogObjects returns all non-checkpoint catalog objects in topological
// sync-cursor order alongside their CatalogObject representations.
func (s *Store) ListAllCatalogObjects(ctx context.Context) ([]checkpoint.CatalogObject, [][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT o.object_id, o.jcs_json
		FROM oap_sync_log l
		JOIN oap_objects o ON o.object_id = l.object_id
		WHERE o.object_type != 'checkpoint'
		ORDER BY l.cursor ASC
	`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var objs []checkpoint.CatalogObject
	var jcsList [][]byte
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, nil, err
		}
		objs = append(objs, checkpoint.CatalogObject{ObjectID: id, JCSBytes: raw})
		jcsList = append(jcsList, raw)
	}
	return objs, jcsList, rows.Err()
}

// IngestVerifiedRecord cryptographically validates rawRecordJSON (enforcing
// strict JCS, deterministic IDs, prerequisite existence for topological sync
// ordering, and publisher/announcer signature policies) and stores it.
func (s *Store) IngestVerifiedRecord(ctx context.Context, rawRecordJSON []byte) (objectID string, cursor int64, err error) {
	canon, err := jcs.Canonicalize(rawRecordJSON)
	if err != nil {
		return "", 0, err
	}
	var header struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(canon, &header); err != nil {
		return "", 0, err
	}

	switch header.Type {
	case "keyset":
		var ks keyset.Descriptor
		if err := json.Unmarshal(canon, &ks); err != nil {
			return "", 0, err
		}
		if ks.Sequence == 0 {
			verified, err := keyset.VerifyGenesis(canon)
			if err != nil {
				return "", 0, err
			}
			c, err := s.putObjectWithKeysetSeq(ctx, verified.PublisherID, "keyset", verified.PublisherID, 0, "", canon, verified.CreatedAt)
			return verified.PublisherID, c, err
		}
		prevRaw, err := s.GetKeysetJCS(ctx, ks.PublisherID, ks.Sequence-1)
		if err != nil {
			return "", 0, fmt.Errorf("%w: keyset (%s, seq %d)", ErrMissingPrerequisite, ks.PublisherID, ks.Sequence-1)
		}
		if _, err := keyset.VerifyRotation(prevRaw, canon); err != nil {
			return "", 0, err
		}
		objKey := fmt.Sprintf("%s#%d", ks.PublisherID, ks.Sequence)
		c, err := s.putObjectWithKeysetSeq(ctx, objKey, "keyset", ks.PublisherID, ks.Sequence, "", canon, ks.CreatedAt)
		return objKey, c, err

	case "tree":
		dt, err := manifest.VerifyDetachedTree(canon)
		if err != nil {
			return "", 0, err
		}
		c, err := s.putObjectWithKeysetSeq(ctx, dt.TreeObjectID, "tree", "", 0, dt.ContentID, canon, 0)
		return dt.TreeObjectID, c, err

	case "manifest":
		var peek manifest.Manifest
		if err := json.Unmarshal(canon, &peek); err != nil {
			return "", 0, err
		}
		ks, err := s.GetKeyset(ctx, peek.PublisherID, peek.KeysetSequence)
		if err != nil {
			return "", 0, fmt.Errorf("%w: keyset (%s, seq %d)", ErrMissingPrerequisite, peek.PublisherID, peek.KeysetSequence)
		}
		if peek.Content.TreeMode == "detached" && peek.Content.TreeObjectID != "" {
			if _, err := s.GetObjectJCS(ctx, peek.Content.TreeObjectID); err != nil {
				return "", 0, fmt.Errorf("%w: detached tree %s", ErrMissingPrerequisite, peek.Content.TreeObjectID)
			}
		}
		verifiedM, err := manifest.VerifyManifest(canon, ks)
		if err != nil {
			return "", 0, err
		}
		c, err := s.putObjectWithKeysetSeq(ctx, verifiedM.ManifestID, "manifest", verifiedM.PublisherID, verifiedM.KeysetSequence, verifiedM.Content.ID, canon, verifiedM.CreatedAt)
		return verifiedM.ManifestID, c, err

	case "event":
		var peek lifecycle.Event
		if err := json.Unmarshal(canon, &peek); err != nil {
			return "", 0, err
		}
		ks, err := s.GetKeyset(ctx, peek.PublisherID, peek.KeysetSequence)
		if err != nil {
			return "", 0, fmt.Errorf("%w: keyset (%s, seq %d)", ErrMissingPrerequisite, peek.PublisherID, peek.KeysetSequence)
		}
		if peek.PrevEventID != nil && *peek.PrevEventID != "" {
			if _, err := s.GetObjectJCS(ctx, *peek.PrevEventID); err != nil {
				return "", 0, fmt.Errorf("%w: prev_event_id %s", ErrMissingPrerequisite, *peek.PrevEventID)
			}
		}
		if peek.ManifestID != "" {
			if _, err := s.GetObjectJCS(ctx, peek.ManifestID); err != nil {
				return "", 0, fmt.Errorf("%w: manifest_id %s", ErrMissingPrerequisite, peek.ManifestID)
			}
		}
		verifiedEv, err := lifecycle.VerifyEvent(canon, ks)
		if err != nil {
			return "", 0, err
		}
		c, err := s.putObjectWithKeysetSeq(ctx, verifiedEv.EventID, "event", verifiedEv.PublisherID, verifiedEv.KeysetSequence, "", canon, verifiedEv.CreatedAt)
		return verifiedEv.EventID, c, err

	case "location":
		var peek manifest.Location
		if err := json.Unmarshal(canon, &peek); err != nil {
			return "", 0, err
		}
		ks, err := s.GetKeyset(ctx, peek.AnnouncerID, peek.KeysetSequence)
		if err != nil {
			return "", 0, fmt.Errorf("%w: announcer keyset (%s, seq %d)", ErrMissingPrerequisite, peek.AnnouncerID, peek.KeysetSequence)
		}
		verifiedLoc, err := manifest.VerifyLocation(canon, ks)
		if err != nil {
			return "", 0, err
		}
		c, err := s.putObjectWithKeysetSeq(ctx, verifiedLoc.LocationID, "location", verifiedLoc.AnnouncerID, verifiedLoc.KeysetSequence, verifiedLoc.ContentID, canon, verifiedLoc.CreatedAt)
		return verifiedLoc.LocationID, c, err

	case "checkpoint":
		var peek checkpoint.Header
		if err := json.Unmarshal(canon, &peek); err != nil {
			return "", 0, err
		}
		ks, err := s.GetKeyset(ctx, peek.AuthorityID, peek.KeysetSequence)
		if err != nil {
			return "", 0, fmt.Errorf("%w: authority keyset (%s, seq %d)", ErrMissingPrerequisite, peek.AuthorityID, peek.KeysetSequence)
		}
		verifiedChk, err := checkpoint.Verify(canon, nil, ks)
		if err != nil {
			return "", 0, err
		}
		c, err := s.putObjectWithKeysetSeq(ctx, verifiedChk.CheckpointID, "checkpoint", verifiedChk.AuthorityID, verifiedChk.KeysetSequence, "", canon, verifiedChk.CreatedAt)
		return verifiedChk.CheckpointID, c, err

	default:
		return "", 0, fmt.Errorf("%w: %q", ErrUnsupportedType, header.Type)
	}
}

// ReverifyAll runs full cryptographic and structural re-verification across
// every stored object in topological sync order and checks catalog Super-Roots
// against the latest stored checkpoint (if present).
func (s *Store) ReverifyAll(ctx context.Context) (objectCount int, blake3RootHex string, sha3RootHex string, err error) {
	staging, err := Open(ctx, ":memory:")
	if err != nil {
		return 0, "", "", err
	}
	defer staging.Close()

	objs, jcsList, err := s.ListAllCatalogObjects(ctx)
	if err != nil {
		return 0, "", "", err
	}
	for _, raw := range jcsList {
		if _, _, err := staging.IngestVerifiedRecord(ctx, raw); err != nil {
			return 0, "", "", err
		}
	}
	if len(objs) == 0 {
		return 0, "", "", nil
	}
	b3, s3, err := checkpoint.ComputeSuperRoots(objs)
	if err != nil {
		return 0, "", "", err
	}
	return len(objs), fmt.Sprintf("%x", b3[:]), fmt.Sprintf("%x", s3[:]), nil
}

// LatestCursor returns the highest monotonic sync cursor (0 if empty).
func (s *Store) LatestCursor(ctx context.Context) (int64, error) {
	var c sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(cursor) FROM oap_sync_log`).Scan(&c); err != nil {
		return 0, err
	}
	if !c.Valid {
		return 0, nil
	}
	return c.Int64, nil
}

// ListSyncAfter fetches up to limit records strictly after afterCursor in
// topological ingestion order, optionally filtered by object types.
func (s *Store) ListSyncAfter(ctx context.Context, afterCursor int64, limit int, filterTypes []string) ([]SyncRow, bool, error) {
	return s.ListSyncAfterFiltered(ctx, afterCursor, limit, SyncFilter{Types: filterTypes})
}

// ListSyncAfterFiltered fetches up to limit records strictly after afterCursor
// in topological ingestion order, supporting selective federation filters
// (types, domain, publisher_prefix) while preserving prerequisite keyset and
// detached tree records ahead of dependent manifests, events, and locations.
func (s *Store) ListSyncAfterFiltered(ctx context.Context, afterCursor int64, limit int, filter SyncFilter) ([]SyncRow, bool, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}

	pubPrefix := strings.TrimSpace(filter.PublisherPrefix)
	domain := strings.TrimSpace(filter.Domain)
	if pubPrefix == "" && domain == "" {
		query := `
			SELECT l.cursor, l.object_id, l.object_type, l.received_at, o.jcs_json
			FROM oap_sync_log l
			JOIN oap_objects o ON o.object_id = l.object_id
			WHERE l.cursor > ?
		`
		args := []any{afterCursor}
		if len(filter.Types) > 0 {
			placeholders := make([]string, len(filter.Types))
			for i, ft := range filter.Types {
				placeholders[i] = "?"
				args = append(args, strings.TrimSpace(ft))
			}
			query += ` AND l.object_type IN (` + strings.Join(placeholders, ",") + `)`
		}
		query += ` ORDER BY l.cursor ASC LIMIT ?`
		args = append(args, limit+1)

		rows, err := s.db.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, false, err
		}
		defer rows.Close()

		var out []SyncRow
		for rows.Next() {
			var r SyncRow
			if err := rows.Scan(&r.Cursor, &r.ObjectID, &r.ObjectType, &r.ReceivedAt, &r.JCSBytes); err != nil {
				return nil, false, err
			}
			out = append(out, r)
		}
		if err := rows.Err(); err != nil {
			return nil, false, err
		}
		hasMore := false
		if len(out) > limit {
			hasMore = true
			out = out[:limit]
		}
		return out, hasMore, nil
	}

	// Selective federation path: precompute matching manifests, publishers, and
	// detached tree object IDs so prerequisite keysets and detached trees are
	// emitted at their natural topological cursors ahead of dependent records.
	allowedTypes := map[string]bool{}
	for _, ft := range filter.Types {
		if trimmed := strings.TrimSpace(ft); trimmed != "" {
			allowedTypes[trimmed] = true
		}
	}

	matchingPubs := map[string]bool{}
	matchingManifests := map[string]bool{}
	matchingContents := map[string]bool{}
	matchingTrees := map[string]bool{}

	mRows, err := s.db.QueryContext(ctx, `
		SELECT object_id, publisher_id, content_id, jcs_json
		FROM oap_objects WHERE object_type = 'manifest'
	`)
	if err != nil {
		return nil, false, err
	}
	for mRows.Next() {
		var oid, pubID, cid string
		var raw []byte
		if err := mRows.Scan(&oid, &pubID, &cid, &raw); err != nil {
			_ = mRows.Close()
			return nil, false, err
		}
		if pubPrefix != "" && !strings.HasPrefix(pubID, pubPrefix) {
			continue
		}
		if domain != "" && !manifestMatchesDomain(raw, domain) {
			continue
		}
		matchingManifests[oid] = true
		matchingPubs[pubID] = true
		if cid != "" {
			matchingContents[cid] = true
		}
		var peek struct {
			Content struct {
				TreeObjectID string `json:"tree_object_id"`
			} `json:"content"`
		}
		if json.Unmarshal(raw, &peek) == nil && peek.Content.TreeObjectID != "" {
			matchingTrees[peek.Content.TreeObjectID] = true
		}
	}
	if err := mRows.Err(); err != nil {
		_ = mRows.Close()
		return nil, false, err
	}
	_ = mRows.Close()

	rows, err := s.db.QueryContext(ctx, `
		SELECT l.cursor, l.object_id, l.object_type, l.received_at, o.publisher_id, o.content_id, o.jcs_json
		FROM oap_sync_log l
		JOIN oap_objects o ON o.object_id = l.object_id
		WHERE l.cursor > ?
		ORDER BY l.cursor ASC
	`, afterCursor)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	var out []SyncRow
	hasMore := false
	for rows.Next() {
		var r SyncRow
		var pubID, cid string
		if err := rows.Scan(&r.Cursor, &r.ObjectID, &r.ObjectType, &r.ReceivedAt, &pubID, &cid, &r.JCSBytes); err != nil {
			return nil, false, err
		}
		if len(allowedTypes) > 0 && !allowedTypes[r.ObjectType] {
			continue
		}

		keep := false
		switch r.ObjectType {
		case "keyset":
			if domain != "" {
				keep = matchingPubs[pubID]
			} else {
				keep = strings.HasPrefix(pubID, pubPrefix)
			}
		case "tree":
			keep = matchingTrees[r.ObjectID] || (cid != "" && matchingContents[cid])
		case "manifest":
			keep = matchingManifests[r.ObjectID]
		case "event":
			if pubPrefix != "" && !strings.HasPrefix(pubID, pubPrefix) {
				keep = false
			} else if domain != "" {
				keep = matchingPubs[pubID]
			} else {
				keep = true
			}
		case "location":
			if pubPrefix != "" && !strings.HasPrefix(pubID, pubPrefix) {
				keep = false
			} else if domain != "" {
				keep = cid != "" && matchingContents[cid] && matchingPubs[pubID]
			} else {
				keep = true
			}
		case "checkpoint":
			keep = pubPrefix == "" && domain == ""
		}

		if !keep {
			continue
		}
		if len(out) == limit {
			hasMore = true
			break
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return out, hasMore, nil
}

func manifestMatchesDomain(rawManifestJCS []byte, domain string) bool {
	norm := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "oap.")
	if norm == "" {
		return true
	}
	var peek struct {
		LogicalItemID string `json:"logical_item_id"`
		Metadata      struct {
			Extensions map[string]json.RawMessage `json:"extensions"`
		} `json:"metadata"`
	}
	if json.Unmarshal(rawManifestJCS, &peek) != nil {
		return false
	}
	for extKey := range peek.Metadata.Extensions {
		lowerKey := strings.ToLower(extKey)
		if lowerKey == "oap."+norm || strings.HasPrefix(lowerKey, "oap."+norm+"@") {
			return true
		}
	}
	return strings.HasPrefix(strings.ToLower(peek.LogicalItemID), "oap-item:"+norm+":")
}

// RecordPeerProvenance records local originating-peer provenance for objectID
// outside the publisher's signed JCS bytes (oap.http-sync@0.6 §5.4).
func (s *Store) RecordPeerProvenance(ctx context.Context, objectID, sourcePeerOrigin, sourceNodeID string, receivedAt int64) error {
	if receivedAt <= 0 {
		receivedAt = time.Now().Unix()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT OR REPLACE INTO oap_peer_provenance
			(object_id, source_peer_origin, source_node_id, received_at)
		VALUES (?, ?, ?, ?)
	`, objectID, strings.TrimRight(sourcePeerOrigin, "/"), sourceNodeID, receivedAt)
	return err
}

// ListPeerProvenance returns all recorded originating peers for objectID.
func (s *Store) ListPeerProvenance(ctx context.Context, objectID string) ([]PeerProvenance, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT object_id, source_peer_origin, source_node_id, received_at
		FROM oap_peer_provenance
		WHERE object_id = ?
		ORDER BY received_at ASC, source_peer_origin ASC
	`, objectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PeerProvenance
	for rows.Next() {
		var p PeerProvenance
		if err := rows.Scan(&p.ObjectID, &p.SourcePeerOrigin, &p.SourceNodeID, &p.ReceivedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PutCheckpoint stores a verified checkpoint header, CBOR snapshot bundle,
// optional Bitcoin anchor txid, and optional BTIH locator.
func (s *Store) PutCheckpoint(ctx context.Context, row CheckpointRow) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT OR REPLACE INTO oap_checkpoints
			(sequence, checkpoint_id, mode, header_jcs, bundle_cbor, anchor_txid, btih, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, int64(row.Sequence), row.CheckpointID, row.Mode, row.HeaderJCS, row.BundleCBOR, row.AnchorTxID, row.BTIH, row.CreatedAt)
	if err != nil {
		return err
	}
	_, err = s.putObjectWithKeysetSeq(ctx, row.CheckpointID, "checkpoint", "", 0, "", row.HeaderJCS, row.CreatedAt)
	return err
}

// GetCheckpoint returns a full persisted CheckpointRow by sequence.
func (s *Store) GetCheckpoint(ctx context.Context, sequence uint32) (*CheckpointRow, error) {
	var r CheckpointRow
	var seq64 int64
	err := s.db.QueryRowContext(ctx, `
		SELECT sequence, checkpoint_id, mode, header_jcs, bundle_cbor, anchor_txid, btih, created_at
		FROM oap_checkpoints WHERE sequence = ?
	`, int64(sequence)).Scan(&seq64, &r.CheckpointID, &r.Mode, &r.HeaderJCS, &r.BundleCBOR, &r.AnchorTxID, &r.BTIH, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	r.Sequence = uint32(seq64)
	return &r, nil
}

// GetCheckpointBundle returns the raw Deterministic CBOR bundle for sequence.
func (s *Store) GetCheckpointBundle(ctx context.Context, sequence uint32) ([]byte, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, `SELECT bundle_cbor FROM oap_checkpoints WHERE sequence = ?`, int64(sequence)).Scan(&raw)
	return raw, err
}

// LatestCheckpoints returns the latest baseline full checkpoint and any
// subsequent incremental checkpoints with sequence > full.Sequence.
func (s *Store) LatestCheckpoints(ctx context.Context) (baselineFull *CheckpointRow, incrementals []CheckpointRow, latestSeq *uint32, err error) {
	var maxSeq sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(sequence) FROM oap_checkpoints`).Scan(&maxSeq); err != nil {
		return nil, nil, nil, err
	}
	if !maxSeq.Valid {
		return nil, nil, nil, nil
	}
	ms := uint32(maxSeq.Int64)
	latestSeq = &ms

	var full CheckpointRow
	var seq64 int64
	err = s.db.QueryRowContext(ctx, `
		SELECT sequence, checkpoint_id, mode, header_jcs, bundle_cbor, anchor_txid, btih, created_at
		FROM oap_checkpoints
		WHERE mode = 'full'
		ORDER BY sequence DESC LIMIT 1
	`).Scan(&seq64, &full.CheckpointID, &full.Mode, &full.HeaderJCS, &full.BundleCBOR, &full.AnchorTxID, &full.BTIH, &full.CreatedAt)
	if err == nil {
		full.Sequence = uint32(seq64)
		baselineFull = &full
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil, err
	}

	minSeq := int64(-1)
	if baselineFull != nil {
		minSeq = int64(baselineFull.Sequence)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT sequence, checkpoint_id, mode, header_jcs, bundle_cbor, anchor_txid, btih, created_at
		FROM oap_checkpoints
		WHERE mode = 'incremental' AND sequence > ?
		ORDER BY sequence ASC
	`, minSeq)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r CheckpointRow
		var s64 int64
		if err := rows.Scan(&s64, &r.CheckpointID, &r.Mode, &r.HeaderJCS, &r.BundleCBOR, &r.AnchorTxID, &r.BTIH, &r.CreatedAt); err != nil {
			return nil, nil, nil, err
		}
		r.Sequence = uint32(s64)
		incrementals = append(incrementals, r)
	}
	return baselineFull, incrementals, latestSeq, rows.Err()
}

// GetPeerCursor retrieves the last synced cursor for peerScopeKey (0 if unseen).
func (s *Store) GetPeerCursor(ctx context.Context, peerScopeKey string) (int64, error) {
	var c int64
	err := s.db.QueryRowContext(ctx, `SELECT last_cursor FROM oap_peer_cursors WHERE peer_url = ?`, peerScopeKey).Scan(&c)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return c, err
}

// SetPeerCursor updates the synced cursor checkpoint for peerScopeKey.
func (s *Store) SetPeerCursor(ctx context.Context, peerScopeKey string, cursor int64) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT OR REPLACE INTO oap_peer_cursors (peer_url, last_cursor, updated_at)
		VALUES (?, ?, ?)
	`, peerScopeKey, cursor, time.Now().Unix())
	return err
}
