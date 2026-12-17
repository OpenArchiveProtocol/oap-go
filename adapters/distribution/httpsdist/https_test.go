package httpsdist

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"openarchiveprotocol.org/oap/core/crypto"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func handlerTransport(h http.Handler) http.RoundTripper {
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Result(), nil
	})
}

func TestValidateEndpointAndResolveTreeFileURL(t *testing.T) {
	const validMirror = "https://mirror.example/archive.txt"
	if _, err := ValidateEndpointURL(validMirror, false, false, false); err != nil {
		t.Fatalf("expected valid URL: %v", err)
	}
	tlsPrefix := "https" + "://"
	bad := []struct {
		raw  string
		tree bool
	}{
		{"http://mirror.example/archive.txt", false},
		{tlsPrefix + "user:pass@mirror.example/archive.txt", false},
		{validMirror + "#frag", false},
		{tlsPrefix + "127.0.0.1/archive.txt", false},
		{tlsPrefix + "10.0.0.5/archive.txt", false},
		{tlsPrefix + "localhost/archive.txt", false},
		{tlsPrefix + "mirror.example/dir", true},
		{tlsPrefix + "mirror.example/dir/?token=1", true},
	}
	for _, tc := range bad {
		if _, err := ValidateEndpointURL(tc.raw, tc.tree, false, false); err == nil {
			t.Fatalf("expected error for %q (tree=%v)", tc.raw, tc.tree)
		}
	}

	resolved, err := ResolveTreeFileURL("http://mirror.example/base/", "weights/model v1.safetensors", true, false)
	if err != nil {
		t.Fatalf("ResolveTreeFileURL: %v", err)
	}
	if resolved != "http://mirror.example/base/weights/model%20v1.safetensors" {
		t.Fatalf("unexpected resolved URL: %s", resolved)
	}
	if _, err := ResolveTreeFileURL("http://mirror.example/base/", "../secret", true, false); err == nil {
		t.Fatal("expected traversal path rejection")
	}
}

func TestResumableBlobFetch206And200FallbackAnd416(t *testing.T) {
	ctx := context.Background()
	payload := bytes.Repeat([]byte("open-archive-v0.6-resumable-chunk!"), 32)
	sum, _ := crypto.Hash(crypto.HashSHA256, payload)
	blobID := "oap:blob:" + crypto.FormatDigest(crypto.HashSHA256, sum)
	targetURL := "http://mirror.example/archive.txt"
	strongETag := `"v1-strong-etag"`

	// 1. Strong ETag match -> 206 Partial Content resume
	var sawRange string
	var sawIfRange string
	var sawAcceptEnc string
	mux206 := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAcceptEnc = r.Header.Get("Accept-Encoding")
		sawRange = r.Header.Get("Range")
		sawIfRange = r.Header.Get("If-Range")
		if sawRange == "bytes=100-" && sawIfRange == strongETag {
			rem := payload[100:]
			w.Header().Set("ETag", strongETag)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 100-%d/%d", len(payload)-1, len(payload)))
			w.Header().Set("Content-Length", strconv.Itoa(len(rem)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(rem)
			return
		}
		t.Fatalf("unexpected non-range request: Range=%q If-Range=%q", sawRange, sawIfRange)
	})

	client := &Client{
		Transfer:          handlerTransport(mux206),
		AllowInsecureHTTP: true,
	}
	got, err := client.FetchVerifiedBlob(ctx, targetURL, blobID, uint64(len(payload)), &PartialState{
		FinalURL:      targetURL,
		StrongETag:    strongETag,
		ExpectedOAPID: blobID,
		PartialBytes:  payload[:100],
	})
	if err != nil {
		t.Fatalf("206 resume failed: %v", err)
	}
	if sawAcceptEnc != "identity" {
		t.Fatalf("expected Accept-Encoding: identity, got %q", sawAcceptEnc)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("206 resumed payload mismatch")
	}

	// 2. Weak ETag -> MUST NOT send If-Range, downloads full 200 OK cleanly
	mux200 := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" || r.Header.Get("If-Range") != "" {
			t.Fatalf("weak ETag must not trigger Range/If-Range headers")
		}
		w.Header().Set("ETag", `"v2-etag"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})
	client.Transfer = handlerTransport(mux200)
	got200, err := client.FetchVerifiedBlob(ctx, targetURL, blobID, uint64(len(payload)), &PartialState{
		FinalURL:      targetURL,
		StrongETag:    `W/"weak-etag"`,
		ExpectedOAPID: blobID,
		PartialBytes:  []byte("stale-corrupt-prefix"),
	})
	if err != nil || !bytes.Equal(got200, payload) {
		t.Fatalf("200 fallback failed: %v", err)
	}

	// 3. 416 Range Not Satisfiable when local prefix is ALREADY complete -> verified without restart
	var calls416Complete int
	mux416Complete := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls416Complete++
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		_, _ = w.Write([]byte("range error html body must never be appended"))
	})
	client.Transfer = handlerTransport(mux416Complete)
	got416Done, err := client.FetchVerifiedBlob(ctx, targetURL, blobID, uint64(len(payload)), &PartialState{
		FinalURL:      targetURL,
		StrongETag:    strongETag,
		ExpectedOAPID: blobID,
		PartialBytes:  payload,
	})
	if err != nil || !bytes.Equal(got416Done, payload) || calls416Complete != 1 {
		t.Fatalf("416 complete shortcut failed: calls=%d err=%v", calls416Complete, err)
	}

	// 4. 416 Range Not Satisfiable with incomplete stale prefix -> discards prefix & restarts from 0
	var calls416Restart int
	mux416Restart := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls416Restart++
		if strings.HasPrefix(r.Header.Get("Range"), "bytes=") {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			_, _ = w.Write([]byte("error body"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})
	client.Transfer = handlerTransport(mux416Restart)
	got416Restart, err := client.FetchVerifiedBlob(ctx, targetURL, blobID, uint64(len(payload)), &PartialState{
		FinalURL:      targetURL,
		StrongETag:    strongETag,
		ExpectedOAPID: blobID,
		PartialBytes:  []byte("oversized-stale-bytes"),
	})
	if err != nil || !bytes.Equal(got416Restart, payload) || calls416Restart != 2 {
		t.Fatalf("416 restart failed: calls=%d err=%v", calls416Restart, err)
	}

	// 5. Reject unsolicited Content-Encoding: gzip (oap.https@1.0 §2)
	muxGzip := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})
	client.Transfer = handlerTransport(muxGzip)
	if _, err := client.FetchVerifiedBlob(ctx, targetURL, blobID, uint64(len(payload)), nil); !errors.Is(err, ErrContentEncoding) {
		t.Fatalf("expected ErrContentEncoding, got %v", err)
	}
}
