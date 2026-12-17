// Package httpsync implements the OAP v0.5 stateless HTTP discovery,
// topological NDJSON delta-sync, JCS/CBOR content-addressed object resolution,
// and checkpoint bootstrap profile (oap.http-sync@0.5) mounted under
// /.well-known/open-archive/v0.5/.
package httpsync

import (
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

// WellKnownPrefix is the collision-free HTTP mount prefix for OAP v0.5.
const WellKnownPrefix = "/.well-known/open-archive/v0.5/"

const (
	ContentTypeNDJSON  = "application/x-ndjson"
	ContentTypeOAPCBOR = "application/oap+cbor"
	ContentTypeJSON    = "application/json; charset=utf-8"
)

// ServerConfig configures an OAP v0.5 HTTP delta-sync node.
type ServerConfig struct {
	NodeID           string   // Optional "oap-pub:blake3:..."
	CatalogNamespace string   // e.g. "oap-ns:nostrface.co"
	Profiles         []string // Defaults to ["oap.core@0.5", "oap.http-sync@0.5"]
}

// Server exposes /.well-known/open-archive/v0.5/{node,sync,objects/*,checkpoints/*}.
type Server struct {
	cfg   ServerConfig
	store *sqlite.Store
	mux   *http.ServeMux
}

// NewServer constructs an HTTP handler implementing oap.http-sync@0.5.
func NewServer(cfg ServerConfig, store *sqlite.Store) *Server {
	if len(cfg.Profiles) == 0 {
		cfg.Profiles = []string{"oap.core@0.5", "oap.http-sync@0.5"}
	}
	if cfg.CatalogNamespace == "" {
		cfg.CatalogNamespace = "oap-ns:default"
	}
	s := &Server{
		cfg:   cfg,
		store: store,
		mux:   http.NewServeMux(),
	}
	s.mux.HandleFunc(WellKnownPrefix+"node", s.handleNode)
	s.mux.HandleFunc(WellKnownPrefix+"sync", s.handleSync)
	s.mux.HandleFunc(WellKnownPrefix+"objects/", s.handleObjects)
	s.mux.HandleFunc(WellKnownPrefix+"checkpoints/latest", s.handleCheckpointsLatest)
	s.mux.HandleFunc(WellKnownPrefix+"checkpoints/", s.handleCheckpointBundle)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleNode(w http.ResponseWriter, r *http.Request) {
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

	resp := map[string]any{
		"oap_version":         "0.5",
		"node_id":             s.cfg.NodeID,
		"catalog_namespace":   s.cfg.CatalogNamespace,
		"profiles":            s.cfg.Profiles,
		"supported_encodings": []string{"application/json", ContentTypeOAPCBOR},
		"latest_cursor":       strconv.FormatInt(latestCursor, 10),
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

	rows, hasMore, err := s.store.ListSyncAfter(r.Context(), after, limit, types)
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

func (s *Server) handleObjects(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	encodedID := strings.TrimPrefix(r.URL.Path, WellKnownPrefix+"objects/")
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

	// Immutable content-addressed IDs can be cached indefinitely by HTTP mirrors.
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

func (s *Server) handleCheckpointsLatest(w http.ResponseWriter, r *http.Request) {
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
		m := map[string]any{
			"sequence":      row.Sequence,
			"checkpoint_id": row.CheckpointID,
			"bundle_url":    fmt.Sprintf("%scheckpoints/%d.oap.cbor", WellKnownPrefix, row.Sequence),
		}
		if row.AnchorTxID != "" {
			m["anchor"] = map[string]any{
				"profile":    "oap.bitcoin-opreturn@0.5",
				"txid":       row.AnchorTxID,
				"vout":       0,
				"baton_vout": 1,
			}
		}
		return m
	}

	out := map[string]any{
		"oap_version":             "0.5",
		"catalog_namespace":       s.cfg.CatalogNamespace,
		"namespace_tag_hex":       hex.EncodeToString(nsTag[:]),
		"incremental_checkpoints": []map[string]any{},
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

func (s *Server) handleCheckpointBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, WellKnownPrefix+"checkpoints/")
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
	_, _ = w.Write(bundle)
}
