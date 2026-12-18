package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"openarchiveprotocol.org/oap/core/lifecycle"
)

// RegisterLocalRoot records a local regular file ("blob") or directory ("tree")
// backing contentID so `oap serve` can serve verified bytes over /files/<content_id>.
func (s *Store) RegisterLocalRoot(ctx context.Context, contentID, kind, sourcePath string) error {
	if contentID == "" || (kind != "blob" && kind != "tree") || sourcePath == "" {
		return errors.New("oap/sqlite: invalid local root registration")
	}
	absPath, err := filepath.Abs(sourcePath)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT OR REPLACE INTO oap_local_roots (content_id, kind, source_path, updated_at)
		VALUES (?, ?, ?, ?)
	`, contentID, kind, absPath, time.Now().Unix())
	return err
}

// GetLocalRoot retrieves the registered local source file or directory for contentID.
func (s *Store) GetLocalRoot(ctx context.Context, contentID string) (*LocalRoot, error) {
	var r LocalRoot
	err := s.db.QueryRowContext(ctx, `
		SELECT content_id, kind, source_path, updated_at
		FROM oap_local_roots WHERE content_id = ?
	`, contentID).Scan(&r.ContentID, &r.Kind, &r.SourcePath, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// BuildLifecycleEngine replays all stored keysets and lifecycle events into a
// fresh lifecycle.Engine for deterministic item status and head-manifest resolution.
func (s *Store) BuildLifecycleEngine(ctx context.Context) (*lifecycle.Engine, error) {
	eng := lifecycle.NewEngine(0)

	ksRows, err := s.db.QueryContext(ctx, `
		SELECT jcs_json FROM oap_objects
		WHERE object_type = 'keyset'
		ORDER BY publisher_id ASC, keyset_sequence ASC
	`)
	if err != nil {
		return nil, err
	}
	var keysets [][]byte
	for ksRows.Next() {
		var raw []byte
		if err := ksRows.Scan(&raw); err != nil {
			_ = ksRows.Close()
			return nil, err
		}
		keysets = append(keysets, raw)
	}
	if err := ksRows.Err(); err != nil {
		_ = ksRows.Close()
		return nil, err
	}
	_ = ksRows.Close()

	for _, rawKS := range keysets {
		if _, err := eng.IngestKeyset(rawKS); err != nil {
			return nil, err
		}
	}

	evRows, err := s.db.QueryContext(ctx, `
		SELECT o.jcs_json
		FROM oap_sync_log l
		JOIN oap_objects o ON o.object_id = l.object_id
		WHERE o.object_type = 'event'
		ORDER BY l.cursor ASC
	`)
	if err != nil {
		return nil, err
	}
	var events [][]byte
	for evRows.Next() {
		var raw []byte
		if err := evRows.Scan(&raw); err != nil {
			_ = evRows.Close()
			return nil, err
		}
		events = append(events, raw)
	}
	if err := evRows.Err(); err != nil {
		_ = evRows.Close()
		return nil, err
	}
	_ = evRows.Close()

	for _, rawEv := range events {
		if _, err := eng.IngestEvent(rawEv, 0); err != nil {
			return nil, err
		}
	}
	return eng, nil
}

// ResolveTargetManifestJCS resolves a user target identifier — an immutable
// manifest_id ("oap-manifest:..."), a content_id ("oap:blob:..." / "oap:tree:..."),
// or a logical_item_id ("oap-item:...") — to canonical Manifest JCS bytes.
// When resolving an "oap-item:...", lifecycle events are evaluated and revoked
// or tombstoned items are rejected.
func (s *Store) ResolveTargetManifestJCS(ctx context.Context, target string) ([]byte, *lifecycle.ItemState, error) {
	target = strings.TrimSpace(target)
	switch {
	case strings.HasPrefix(target, "oap-manifest:"):
		var raw []byte
		err := s.db.QueryRowContext(ctx, `
			SELECT jcs_json FROM oap_objects
			WHERE object_type = 'manifest' AND object_id = ?
		`, target).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, fmt.Errorf("%w: %s", ErrTargetNotFound, target)
		}
		return raw, nil, err

	case strings.HasPrefix(target, "oap:blob:") || strings.HasPrefix(target, "oap:tree:"):
		var raw []byte
		err := s.db.QueryRowContext(ctx, `
			SELECT jcs_json FROM oap_objects
			WHERE object_type = 'manifest' AND content_id = ?
			ORDER BY created_at DESC, ingested_at DESC LIMIT 1
		`, target).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, fmt.Errorf("%w: %s", ErrTargetNotFound, target)
		}
		return raw, nil, err

	case strings.HasPrefix(target, "oap-item:"):
		eng, err := s.BuildLifecycleEngine(ctx)
		if err != nil {
			return nil, nil, err
		}
		if st, ok := eng.ResolveItem(target); ok {
			if st.Status != lifecycle.StatusActive || st.ActiveManifestID == "" {
				return nil, st, fmt.Errorf("oap/sqlite: logical item %s is %s", target, st.Status)
			}
			raw, err := s.GetObjectJCS(ctx, st.ActiveManifestID)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return nil, st, fmt.Errorf("%w: active manifest %s for %s", ErrTargetNotFound, st.ActiveManifestID, target)
				}
				return nil, st, err
			}
			return raw, st, nil
		}

		// Fallback for bridged manifests (e.g. kind:2003 imports) that do not
		// emit standalone lifecycle event records.
		rows, err := s.db.QueryContext(ctx, `
			SELECT jcs_json FROM oap_objects
			WHERE object_type = 'manifest'
			ORDER BY created_at DESC, ingested_at DESC
		`)
		if err != nil {
			return nil, nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return nil, nil, err
			}
			var peek struct {
				LogicalItemID string `json:"logical_item_id"`
			}
			if json.Unmarshal(raw, &peek) == nil && peek.LogicalItemID == target {
				return raw, nil, nil
			}
		}
		if err := rows.Err(); err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: %s", ErrTargetNotFound, target)

	default:
		return nil, nil, fmt.Errorf("oap/sqlite: unrecognized target identifier %q (expected oap-manifest:..., oap:blob:..., oap:tree:..., or oap-item:...)", target)
	}
}

// ListLocationsForContent returns canonical JCS bytes for all stored location
// announcements matching contentID, newest first.
func (s *Store) ListLocationsForContent(ctx context.Context, contentID string) ([][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT jcs_json FROM oap_objects
		WHERE object_type = 'location' AND content_id = ?
		ORDER BY created_at DESC, ingested_at DESC
	`, contentID)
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
