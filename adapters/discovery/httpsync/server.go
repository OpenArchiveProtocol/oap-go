// Package httpsync implements OAP v0.5 and v0.6 stateless HTTP discovery,
// capability negotiation (/.well-known/open-archive/v0.6/node with v0.5
// fallback), topological NDJSON delta-sync, JCS/CBOR content-addressed object
// resolution, and uncompressed .oap.cbor checkpoint bootstrap with optional
// Content-Encoding: zstd transfer negotiation.
package httpsync

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"openarchiveprotocol.org/oap/adapters/indexing/sqlite"
	"openarchiveprotocol.org/oap/adapters/recovery/bitcoin"
	"openarchiveprotocol.org/oap/core/cbor"
	"openarchiveprotocol.org/oap/core/crypto"
)

// WellKnownPrefixV06 is the primary OAP v0.6 HTTP mount prefix.
const WellKnownPrefixV06 = "/.well-known/open-archive/v0.6/"

// WellKnownPrefixV05 (aliased as WellKnownPrefix) is preserved during migration.
const (
	WellKnownPrefixV05 = "/.well-known/open-archive/v0.5/"
	WellKnownPrefix    = WellKnownPrefixV05
)

const (
	ContentTypeNDJSON  = "application/x-ndjson"
	ContentTypeOAPCBOR = "application/oap+cbor"
	ContentTypeJSON    = "application/json; charset=utf-8"
)

// ServerConfig configures an OAP v0.5/v0.6 HTTP delta-sync node.
type ServerConfig struct {
	NodeID           string   // Optional "oap-pub:blake3:..."
	CatalogNamespace string   // e.g. "oap-ns:nostrface.co"
	Profiles         []string // v0.6 profiles (defaults include oap.core@0.6, oap.http-sync@0.6, oap.https@1.0, oap.ipfs@1.0)
	DisableV06       bool     // Test hook to simulate legacy v0.5-only peers
}

// Server exposes both /.well-known/open-archive/v0.6/* and v0.5/* plus
// /files/<content_id> byte-serving for locally published blobs and trees.
type Server struct {
	cfg   ServerConfig
	store *sqlite.Store
	mux   *http.ServeMux
}

// NewServer constructs an HTTP handler implementing oap.http-sync@0.6 and v0.5.
func NewServer(cfg ServerConfig, store *sqlite.Store) *Server {
	if len(cfg.Profiles) == 0 {
		cfg.Profiles = []string{
			"oap.core@0.6",
			"oap.http-sync@0.6",
			"oap.https@1.0",
			"oap.ipfs@1.0",
			"oap.bitcoin-opreturn@0.6",
		}
	}
	if cfg.CatalogNamespace == "" {
		cfg.CatalogNamespace = "oap-ns:default"
	}
	s := &Server{
		cfg:   cfg,
		store: store,
		mux:   http.NewServeMux(),
	}

	s.mountVersion(WellKnownPrefixV05, "0.5")
	if !cfg.DisableV06 {
		s.mountVersion(WellKnownPrefixV06, "0.6")
	}
	s.mux.HandleFunc("/files/", s.handleFiles)
	return s
}

func (s *Server) mountVersion(prefix string, specVer string) {
	s.mux.HandleFunc(prefix+"node", func(w http.ResponseWriter, r *http.Request) {
		s.handleNode(w, r, specVer)
	})
	s.mux.HandleFunc(prefix+"sync", s.handleSync)
	s.mux.HandleFunc(prefix+"objects/", func(w http.ResponseWriter, r *http.Request) {
		s.handleObjects(w, r, prefix)
	})
	s.mux.HandleFunc(prefix+"checkpoints/latest", func(w http.ResponseWriter, r *http.Request) {
		s.handleCheckpointsLatest(w, r, prefix, specVer)
	})
	s.mux.HandleFunc(prefix+"checkpoints/", func(w http.ResponseWriter, r *http.Request) {
		s.handleCheckpointBundle(w, r, prefix, specVer)
	})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleNode(w http.ResponseWriter, r *http.Request, specVer string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	latestCursor, err := s.store.LatestCursor(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _, latestChkSeq, err := s.store.LatestCheckpoints(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	profiles := s.cfg.Profiles
	if specVer == "0.5" {
		profiles = []string{"oap.core@0.5", "oap.http-sync@0.5"}
	}
	resp := map[string]any{
		"oap_version":         "0.5",
		"node_id":             s.cfg.NodeID,
		"catalog_namespace":   s.cfg.CatalogNamespace,
		"profiles":            profiles,
		"supported_encodings": []string{"application/json", ContentTypeOAPCBOR},
		"latest_cursor":       strconv.FormatInt(latestCursor, 10),
	}
	if specVer == "0.6" {
		resp["spec_version"] = "0.6"
	}
	if latestChkSeq != nil {
		resp["latest_checkpoint_sequence"] = *latestChkSeq
	}

	w.Header().Set("Content-Type", ContentTypeJSON)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	var after int64
	if rawAfter := strings.TrimSpace(q.Get("after")); rawAfter != "" {
		parsed, err := strconv.ParseInt(rawAfter, 10, 64)
		if err != nil || parsed < 0 {
			http.Error(w, "invalid after cursor", http.StatusBadRequest)
			return
		}
		after = parsed
	}
	limit := 500
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = parsed
	}
	var types []string
	if rawTypes := strings.TrimSpace(q.Get("types")); rawTypes != "" {
		for _, part := range strings.Split(rawTypes, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				types = append(types, trimmed)
			}
		}
	}
	domain := strings.TrimSpace(q.Get("domain"))
	pubPrefix := strings.TrimSpace(q.Get("publisher_prefix"))
	if len(types) > 16 || len(domain) > 64 || len(pubPrefix) > 80 {
		http.Error(w, "sync filter exceeds protocol bounds", http.StatusBadRequest)
		return
	}

	rows, hasMore, err := s.store.ListSyncAfterFiltered(r.Context(), after, limit, sqlite.SyncFilter{
		Types:           types,
		Domain:          domain,
		PublisherPrefix: pubPrefix,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	nextCursor := after
	if len(rows) > 0 {
		nextCursor = rows[len(rows)-1].Cursor
	}
	w.Header().Set("Content-Type", ContentTypeNDJSON)
	w.Header().Set("X-OAP-Next-Cursor", strconv.FormatInt(nextCursor, 10))
	w.Header().Set("X-OAP-Has-More", strconv.FormatBool(hasMore))
	w.WriteHeader(http.StatusOK)

	for _, row := range rows {
		line := fmt.Sprintf(
			`{"cursor":"%d","received_at":%d,"record":%s}`+"\n",
			row.Cursor,
			row.ReceivedAt,
			string(row.JCSBytes),
		)
		_, _ = w.Write([]byte(line))
	}
}

func (s *Server) handleObjects(w http.ResponseWriter, r *http.Request, prefix string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	encodedID := strings.TrimPrefix(r.URL.Path, prefix+"objects/")
	objectID, err := url.PathUnescape(encodedID)
	if err != nil || objectID == "" {
		http.Error(w, "invalid object_id", http.StatusBadRequest)
		return
	}

	jcsBytes, err := s.store.GetObjectJCS(r.Context(), objectID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "object not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	if strings.HasPrefix(objectID, "oap-treeobj:") ||
		strings.HasPrefix(objectID, "oap-manifest:") ||
		strings.HasPrefix(objectID, "oap-event:") ||
		strings.HasPrefix(objectID, "oap-chk:") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}

	if strings.Contains(r.Header.Get("Accept"), ContentTypeOAPCBOR) {
		cborBytes, err := cbor.FromJSON(jcsBytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", ContentTypeOAPCBOR)
		_, _ = w.Write(cborBytes)
		return
	}

	w.Header().Set("Content-Type", ContentTypeJSON)
	_, _ = w.Write(jcsBytes)
}

func (s *Server) handleCheckpointsLatest(w http.ResponseWriter, r *http.Request, prefix string, specVer string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	baseFull, incs, _, err := s.store.LatestCheckpoints(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	nsTag := bitcoin.NamespaceTag(s.cfg.CatalogNamespace)

	formatDesc := func(row sqlite.CheckpointRow) map[string]any {
		b3, _ := crypto.Hash(crypto.HashBLAKE3, row.BundleCBOR)
		s256 := sha256.Sum256(row.BundleCBOR)
		m := map[string]any{
			"sequence":      row.Sequence,
			"checkpoint_id": row.CheckpointID,
			"bundle_url":    fmt.Sprintf("%scheckpoints/%d.oap.cbor", prefix, row.Sequence),
			"bundle_blake3": hex.EncodeToString(b3[:]),
			"bundle_sha256": hex.EncodeToString(s256[:]),
		}
		if row.AnchorTxID != "" {
			anchorProf := "oap.bitcoin-opreturn@0.5"
			if specVer == "0.6" && row.BTIH != "" {
				anchorProf = "oap.bitcoin-opreturn@0.6"
			}
			anchorMap := map[string]any{
				"profile":    anchorProf,
				"txid":       row.AnchorTxID,
				"vout":       0,
				"baton_vout": 1,
			}
			if row.BTIH != "" {
				anchorMap["btih"] = row.BTIH
			}
			m["anchor"] = anchorMap
		}
		return m
	}

	out := map[string]any{
		"oap_version":             "0.5",
		"catalog_namespace":       s.cfg.CatalogNamespace,
		"namespace_tag_hex":       hex.EncodeToString(nsTag[:]),
		"incremental_checkpoints": []map[string]any{},
	}
	if specVer == "0.6" {
		out["spec_version"] = "0.6"
	}
	if baseFull != nil {
		out["baseline_full_checkpoint"] = formatDesc(*baseFull)
	} else {
		out["baseline_full_checkpoint"] = nil
	}
	incList := make([]map[string]any, 0, len(incs))
	for _, inc := range incs {
		incList = append(incList, formatDesc(inc))
	}
	out["incremental_checkpoints"] = incList

	w.Header().Set("Content-Type", ContentTypeJSON)
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) handleCheckpointBundle(w http.ResponseWriter, r *http.Request, prefix string, specVer string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, prefix+"checkpoints/")
	seqStr := strings.TrimSuffix(name, ".oap.cbor")
	seq64, err := strconv.ParseUint(seqStr, 10, 32)
	if err != nil {
		http.Error(w, "invalid checkpoint sequence", http.StatusBadRequest)
		return
	}
	bundle, err := s.store.GetCheckpointBundle(r.Context(), uint32(seq64))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "checkpoint not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	b3, _ := crypto.Hash(crypto.HashBLAKE3, bundle)
	w.Header().Set("Content-Type", ContentTypeOAPCBOR)
	w.Header().Set("X-OAP-Bundle-BLAKE3", hex.EncodeToString(b3[:]))
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("Vary", "Accept-Encoding")

	if specVer == "0.6" && acceptsEncoding(r.Header.Get("Accept-Encoding"), "zstd") {
		w.Header().Set("Content-Encoding", "zstd")
		_, _ = w.Write(EncodeZstdFrame(bundle))
		return
	}
	_, _ = w.Write(bundle)
}

func acceptsEncoding(hdr string, token string) bool {
	for _, part := range strings.Split(hdr, ",") {
		sub := strings.TrimSpace(part)
		if semi := strings.IndexByte(sub, ';'); semi >= 0 {
			params := strings.TrimSpace(sub[semi+1:])
			sub = strings.TrimSpace(sub[:semi])
			if strings.Contains(strings.ReplaceAll(params, " ", ""), "q=0") &&
				!strings.Contains(params, "q=0.") {
				continue
			}
		}
		if strings.EqualFold(sub, token) {
			return true
		}
	}
	return false
}
