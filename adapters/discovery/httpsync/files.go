package httpsync

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/filetree"
)

// handleFiles serves locally published blob (/files/<content_id>) and tree
// (/files/<content_id>/<rel_path>) artifacts with strong RFC 9110 ETags,
// byte-range resume (206 Partial Content / If-Range / 416), Canonical Packing
// v1.1 exclusion filtering, and symlink root-containment checks.
func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rawTail := strings.TrimPrefix(r.URL.Path, "/files/")
	if rawTail == "" {
		http.NotFound(w, r)
		return
	}

	var contentID, relPath string
	if idx := strings.IndexByte(rawTail, '/'); idx >= 0 {
		contentID = rawTail[:idx]
		relPath = rawTail[idx+1:]
	} else {
		contentID = rawTail
	}
	if unescaped, err := url.PathUnescape(contentID); err == nil && unescaped != "" {
		contentID = unescaped
	}

	root, err := s.store.GetLocalRoot(r.Context(), contentID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	switch root.Kind {
	case "blob":
		if relPath != "" {
			http.NotFound(w, r)
			return
		}
		resolved, err := filepath.EvalSymlinks(root.SourcePath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		f, err := os.Open(resolved)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		b3, _ := crypto.Hash(crypto.HashBLAKE3, []byte(contentID))
		w.Header().Set("ETag", fmt.Sprintf(`"oap-%s"`, hex.EncodeToString(b3[:])))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		http.ServeContent(w, r, "", time.Time{}, f)

	case "tree":
		if relPath == "" {
			http.NotFound(w, r)
			return
		}
		if err := filetree.ValidateRelativePath(relPath); err != nil {
			http.Error(w, "invalid relative path", http.StatusBadRequest)
			return
		}
		segs := strings.Split(relPath, "/")
		for i, seg := range segs {
			if filetree.ShouldExcludeComponent(seg, i < len(segs)-1) {
				http.NotFound(w, r)
				return
			}
		}

		realRoot, err := filepath.EvalSymlinks(root.SourcePath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		realRoot, err = filepath.Abs(realRoot)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		candidate := filepath.Join(realRoot, filepath.FromSlash(relPath))
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			if os.IsNotExist(err) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		resolved, err = filepath.Abs(resolved)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		rootPrefix := realRoot
		if !strings.HasSuffix(rootPrefix, string(filepath.Separator)) {
			rootPrefix += string(filepath.Separator)
		}
		if resolved == realRoot || !strings.HasPrefix(resolved, rootPrefix) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		f, err := os.Open(resolved)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		b3, _ := crypto.Hash(crypto.HashBLAKE3, []byte(contentID+"\x00"+relPath))
		w.Header().Set("ETag", fmt.Sprintf(`"oap-%s"`, hex.EncodeToString(b3[:])))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		http.ServeContent(w, r, "", time.Time{}, f)

	default:
		http.NotFound(w, r)
	}
}
