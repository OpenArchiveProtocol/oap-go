package httpsync

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"openarchiveprotocol.org/oap/adapters/indexing/sqlite"
	"openarchiveprotocol.org/oap/core/cbor"
	"openarchiveprotocol.org/oap/core/crypto"
)

var ErrDowngradeForbidden = errors.New("oap/httpsync: version downgrade forbidden after non-404/410 failure")

// NodeCapabilities represents the response from GET /.well-known/open-archive/<ver>/node.
type NodeCapabilities struct {
	SpecVersion              string   `json:"spec_version"`
	OAPVersion               string   `json:"oap_version"`
	NodeID                   string   `json:"node_id"`
	CatalogNamespace         string   `json:"catalog_namespace"`
	Profiles                 []string `json:"profiles"`
	SupportedEncodings       []string `json:"supported_encodings"`
	LatestCursor             string   `json:"latest_cursor"`
	LatestCheckpointSequence *uint32  `json:"latest_checkpoint_sequence,omitempty"`
	NegotiatedPrefix         string   `json:"-"`
}

// SyncEnvelope models one NDJSON line emitted by GET /.well-known/open-archive/<ver>/sync.
type SyncEnvelope struct {
	Cursor     string          `json:"cursor"`
	ReceivedAt int64           `json:"received_at"`
	Record     json.RawMessage `json:"record"`
}

// Client pulls and cryptographically verifies OAP records and checkpoints from
// remote HTTP sync peers, negotiating v0.6 first with safe 404/410 fallback to v0.5.
type Client struct {
	HTTPClient     *http.Client
	BatchLimit     int
	MaxBundleBytes int // Default 64 MiB
	RequestZstd    bool
	Filter         sqlite.SyncFilter // Optional selective federation subscription filter
}

func (c *Client) hc() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

// DiscoverNode probes GET /.well-known/open-archive/v0.6/node first. Only on
// HTTP 404 or 410 does it fall back to /.well-known/open-archive/v0.5/node
// (never downgrading on TLS errors, 5xx errors, or malformed JSON).
func (c *Client) DiscoverNode(ctx context.Context, peerOrigin string) (*NodeCapabilities, error) {
	origin := strings.TrimRight(peerOrigin, "/")
	caps, status, err := c.fetchNodeAtPrefix(ctx, origin, WellKnownPrefixV06)
	if err == nil {
		if caps.SpecVersion == "" {
			caps.SpecVersion = "0.6"
		}
		caps.NegotiatedPrefix = WellKnownPrefixV06
		return caps, nil
	}
	if status != http.StatusNotFound && status != http.StatusGone {
		return nil, fmt.Errorf("%w: v0.6 probe failed: %v", ErrDowngradeForbidden, err)
	}

	caps05, _, err05 := c.fetchNodeAtPrefix(ctx, origin, WellKnownPrefixV05)
	if err05 != nil {
		return nil, err05
	}
	caps05.SpecVersion = "0.5"
	caps05.NegotiatedPrefix = WellKnownPrefixV05
	return caps05, nil
}

func (c *Client) fetchNodeAtPrefix(ctx context.Context, origin string, prefix string) (*NodeCapabilities, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+prefix+"node", nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.hc().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	var caps NodeCapabilities
	if err := json.Unmarshal(body, &caps); err != nil {
		return nil, resp.StatusCode, err
	}
	if caps.OAPVersion != "0.5" {
		return nil, resp.StatusCode, fmt.Errorf("unsupported oap_version %q", caps.OAPVersion)
	}
	return &caps, http.StatusOK, nil
}

// ScopedCursorKey builds a cursor persistence key scoped to origin, catalog
// namespace, negotiated spec version, and filter types (oap.http-sync@0.6 §2).
func ScopedCursorKey(origin, namespace, specVersion, filterTypes string) string {
	return ScopedFederationCursorKey(origin, namespace, specVersion, filterTypes, "", "")
}

// ScopedFederationCursorKey scopes a follower's monotonic sync cursor to
// (origin, catalog_namespace, spec_version, types, domain, publisher_prefix).
func ScopedFederationCursorKey(origin, namespace, specVersion, filterTypes, domain, publisherPrefix string) string {
	base := fmt.Sprintf("%s|ns=%s|ver=%s|types=%s", strings.TrimRight(origin, "/"), namespace, specVersion, filterTypes)
	if domain != "" || publisherPrefix != "" {
		return fmt.Sprintf("%s|domain=%s|pub=%s", base, domain, publisherPrefix)
	}
	return base
}

// SyncAll negotiates v0.6 (or v0.5 on 404/410), scopes the persisted cursor to
// (origin, namespace, version, filters), pulls all pending NDJSON delta-sync
// batches, cryptographically verifies every record before advancing the cursor,
// and records local peer provenance outside the signed JCS bytes.
func (c *Client) SyncAll(ctx context.Context, peerOrigin string, destStore *sqlite.Store) (syncedRecords int, finalCursor int64, err error) {
	limit := c.BatchLimit
	if limit <= 0 {
		limit = 500
	}
	origin := strings.TrimRight(peerOrigin, "/")

	caps, err := c.DiscoverNode(ctx, origin)
	if err != nil {
		return 0, 0, err
	}
	typesJoined := strings.Join(c.Filter.Types, ",")
	scopeKey := ScopedFederationCursorKey(origin, caps.CatalogNamespace, caps.SpecVersion, typesJoined, c.Filter.Domain, c.Filter.PublisherPrefix)

	cursor, err := destStore.GetPeerCursor(ctx, scopeKey)
	if err != nil {
		return 0, 0, err
	}

	for {
		params := url.Values{}
		params.Set("after", strconv.FormatInt(cursor, 10))
		params.Set("limit", strconv.Itoa(limit))
		if typesJoined != "" {
			params.Set("types", typesJoined)
		}
		if c.Filter.Domain != "" {
			params.Set("domain", c.Filter.Domain)
		}
		if c.Filter.PublisherPrefix != "" {
			params.Set("publisher_prefix", c.Filter.PublisherPrefix)
		}
		u := fmt.Sprintf("%s%ssync?%s", origin, caps.NegotiatedPrefix, params.Encode())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return syncedRecords, cursor, err
		}
		resp, err := c.hc().Do(req)
		if err != nil {
			return syncedRecords, cursor, err
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			_ = resp.Body.Close()
			return syncedRecords, cursor, fmt.Errorf("httpsync: peer returned %d: %s", resp.StatusCode, string(body))
		}

		scanner := bufio.NewScanner(resp.Body)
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
			objID, _, err := destStore.IngestVerifiedRecord(ctx, env.Record)
			if err != nil {
				_ = resp.Body.Close()
				return syncedRecords, cursor, fmt.Errorf("httpsync: record at cursor %d failed verification: %w", lineCursor, err)
			}
			if err := destStore.RecordPeerProvenance(ctx, objID, origin, caps.NodeID, env.ReceivedAt); err != nil {
				_ = resp.Body.Close()
				return syncedRecords, cursor, err
			}
			cursor = lineCursor
			if err := destStore.SetPeerCursor(ctx, scopeKey, cursor); err != nil {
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

// FetchCheckpointBundle fetches a checkpoint .oap.cbor bundle (optionally with
// Accept-Encoding: zstd), enforces bounded decompression, and verifies
// expectedBLAKE3 and expectedSHA256 over the uncompressed outer file bytes.
func (c *Client) FetchCheckpointBundle(
	ctx context.Context,
	peerOrigin string,
	bundlePath string,
	expectedBLAKE3 string,
	expectedSHA256 string,
) ([]byte, error) {
	maxB := c.MaxBundleBytes
	if maxB <= 0 {
		maxB = 64 * 1024 * 1024
	}
	origin := strings.TrimRight(peerOrigin, "/")
	fullURL := bundlePath
	if strings.HasPrefix(bundlePath, "/") {
		fullURL = origin + bundlePath
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, err
	}
	if c.RequestZstd {
		req.Header.Set("Accept-Encoding", "zstd")
	} else {
		req.Header.Set("Accept-Encoding", "identity")
	}

	resp, err := c.hc().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("httpsync: checkpoint status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxB)+1024))
	if err != nil {
		return nil, err
	}
	ce := strings.TrimSpace(resp.Header.Get("Content-Encoding"))
	var uncompressed []byte
	switch {
	case ce == "" || strings.EqualFold(ce, "identity"):
		if len(raw) > maxB {
			return nil, ErrZstdSizeLimit
		}
		uncompressed = raw
	case strings.EqualFold(ce, "zstd") && c.RequestZstd:
		uncompressed, err = DecodeZstdFrameBounded(raw, maxB)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("httpsync: unexpected Content-Encoding %q", ce)
	}

	if expectedBLAKE3 != "" {
		b3, _ := crypto.Hash(crypto.HashBLAKE3, uncompressed)
		if hex.EncodeToString(b3[:]) != strings.ToLower(expectedBLAKE3) {
			return nil, errors.New("httpsync: outer checkpoint bundle_blake3 mismatch")
		}
	}
	if expectedSHA256 != "" {
		s256 := sha256.Sum256(uncompressed)
		if hex.EncodeToString(s256[:]) != strings.ToLower(expectedSHA256) {
			return nil, errors.New("httpsync: outer checkpoint bundle_sha256 mismatch")
		}
	}
	return uncompressed, nil
}

// FetchObjectAsJCS fetches an OAP object by ID from peerOrigin using binary
// application/oap+cbor transport and restores canonical RFC 8785 JCS bytes.
func (c *Client) FetchObjectAsJCS(ctx context.Context, peerOrigin string, objectID string) ([]byte, error) {
	origin := strings.TrimRight(peerOrigin, "/")
	caps, err := c.DiscoverNode(ctx, origin)
	if err != nil {
		return nil, err
	}
	u := origin + caps.NegotiatedPrefix + "objects/" + url.PathEscape(objectID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", ContentTypeOAPCBOR)

	resp, err := c.hc().Do(req)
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
