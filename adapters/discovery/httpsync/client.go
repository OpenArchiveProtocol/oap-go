package httpsync

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"openarchiveprotocol.org/oap/adapters/indexing/sqlite"
	"openarchiveprotocol.org/oap/core/cbor"
)

// SyncEnvelope models one NDJSON line emitted by GET /.well-known/open-archive/v0.5/sync.
type SyncEnvelope struct {
	Cursor     string          `json:"cursor"`
	ReceivedAt int64           `json:"received_at"`
	Record     json.RawMessage `json:"record"`
}

// Client pulls and cryptographically verifies OAP records from remote HTTP sync peers.
type Client struct {
	HTTPClient *http.Client
	BatchLimit int
}

// SyncAll pulls all pending NDJSON delta-sync batches from peerOrigin (starting
// from the persisted peer cursor in destStore), cryptographically verifying
// every record via destStore.IngestVerifiedRecord before advancing the cursor.
func (c *Client) SyncAll(ctx context.Context, peerOrigin string, destStore *sqlite.Store) (syncedRecords int, finalCursor int64, err error) {
	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	limit := c.BatchLimit
	if limit <= 0 {
		limit = 500
	}
	origin := strings.TrimRight(peerOrigin, "/")

	cursor, err := destStore.GetPeerCursor(ctx, origin)
	if err != nil {
		return 0, 0, err
	}

	for {
		u := fmt.Sprintf("%s%ssync?after=%d&limit=%d", origin, WellKnownPrefix, cursor, limit)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return syncedRecords, cursor, err
		}
		resp, err := hc.Do(req)
		if err != nil {
			return syncedRecords, cursor, err
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			_ = resp.Body.Close()
			return syncedRecords, cursor, fmt.Errorf("httpsync: peer returned %d: %s", resp.StatusCode, string(body))
		}

		scanner := bufio.NewScanner(resp.Body)
		// Support large post-quantum signed manifests up to 4 MiB per NDJSON line.
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

		batchCount := 0
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var env SyncEnvelope
			if err := json.Unmarshal(line, &env); err != nil {
				_ = resp.Body.Close()
				return syncedRecords, cursor, fmt.Errorf("httpsync: decode NDJSON line: %w", err)
			}
			lineCursor, err := strconv.ParseInt(env.Cursor, 10, 64)
			if err != nil {
				_ = resp.Body.Close()
				return syncedRecords, cursor, fmt.Errorf("httpsync: invalid cursor %q", env.Cursor)
			}
			if _, _, err := destStore.IngestVerifiedRecord(ctx, env.Record); err != nil {
				_ = resp.Body.Close()
				return syncedRecords, cursor, fmt.Errorf("httpsync: record at cursor %d failed verification: %w", lineCursor, err)
			}
			cursor = lineCursor
			if err := destStore.SetPeerCursor(ctx, origin, cursor); err != nil {
				_ = resp.Body.Close()
				return syncedRecords, cursor, err
			}
			syncedRecords++
			batchCount++
		}
		scanErr := scanner.Err()
		hasMore := resp.Header.Get("X-OAP-Has-More") == "true"
		_ = resp.Body.Close()
		if scanErr != nil {
			return syncedRecords, cursor, scanErr
		}
		if !hasMore || batchCount == 0 {
			break
		}
	}
	return syncedRecords, cursor, nil
}

// FetchObjectAsJCS fetches an OAP object by ID from peerOrigin using binary
// application/oap+cbor transport and restores canonical RFC 8785 JCS bytes.
func (c *Client) FetchObjectAsJCS(ctx context.Context, peerOrigin string, objectID string) ([]byte, error) {
	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	origin := strings.TrimRight(peerOrigin, "/")
	u := origin + WellKnownPrefix + "objects/" + url.PathEscape(objectID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", ContentTypeOAPCBOR)

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("httpsync: fetch %s status %d", objectID, resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if strings.Contains(resp.Header.Get("Content-Type"), ContentTypeOAPCBOR) {
		return cbor.ToCanonicalJCS(raw)
	}
	return raw, nil
}
