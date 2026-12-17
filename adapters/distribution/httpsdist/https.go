// Package httpsdist implements the OAP v0.6 HTTPS mirrors and resumable
// downloads distribution profile (oap.https@1.0): strict HTTPS URL & path
// validation, SSRF/downgrade redirect protection, identity-only encoding,
// RFC 9110 strong-ETag If-Range resume (206 / 200 / 416 handling), and final
// OAP blob/tree cryptographic verification before exposing bytes.
package httpsdist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/filetree"
)

var (
	ErrInvalidHTTPSURL     = errors.New("oap/https: invalid or unsafe HTTPS mirror URL")
	ErrContentEncoding     = errors.New("oap/https: server returned non-identity Content-Encoding")
	ErrSizeLimitExceeded   = errors.New("oap/https: response exceeded declared or configured byte limit")
	ErrInvalidContentRange = errors.New("oap/https: invalid or mismatched 206 Content-Range / ETag")
	ErrDigestMismatch      = errors.New("oap/https: downloaded bytes failed OAP content_id verification")
)

// ValidateEndpointURL validates an oap.https@1.0 endpoint URL. If isTreeBase is
// true, rawURL MUST end with "/" and omit any query string. Credentials,
// fragments, non-HTTPS schemes (unless allowInsecureHTTP is explicitly set for
// offline tests), and private/loopback IPs (unless allowLocalNetwork is set)
// are rejected.
func ValidateEndpointURL(rawURL string, isTreeBase bool, allowInsecureHTTP bool, allowLocalNetwork bool) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidHTTPSURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowInsecureHTTP && scheme == "http") {
		return nil, fmt.Errorf("%w: scheme %q forbidden", ErrInvalidHTTPSURL, u.Scheme)
	}
	if u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%w: empty host, credentials, or fragment forbidden", ErrInvalidHTTPSURL)
	}
	if isTreeBase {
		if !strings.HasSuffix(u.Path, "/") || u.RawQuery != "" {
			return nil, fmt.Errorf("%w: tree base URL must end in '/' and omit query string", ErrInvalidHTTPSURL)
		}
	}
	if !allowLocalNetwork {
		host := u.Hostname()
		if strings.EqualFold(host, "localhost") {
			return nil, fmt.Errorf("%w: loopback host forbidden", ErrInvalidHTTPSURL)
		}
		if ip := net.ParseIP(host); ip != nil {
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				return nil, fmt.Errorf("%w: local/private IP %s forbidden", ErrInvalidHTTPSURL, ip.String())
			}
		}
	}
	return u, nil
}

// ResolveTreeFileURL safely resolves a verified relative OAP FileTree path
// against a validated directory base URL ending in "/", percent-encoding each
// path component independently.
func ResolveTreeFileURL(baseURL string, relPath string, allowInsecureHTTP bool, allowLocalNetwork bool) (string, error) {
	u, err := ValidateEndpointURL(baseURL, true, allowInsecureHTTP, allowLocalNetwork)
	if err != nil {
		return "", err
	}
	if err := filetree.ValidateRelativePath(relPath); err != nil {
		return "", err
	}
	parts := strings.Split(relPath, "/")
	encoded := make([]string, len(parts))
	for i, seg := range parts {
		encoded[i] = url.PathEscape(seg)
	}
	out := *u
	out.Path = u.Path + strings.Join(parts, "/")
	out.RawPath = u.EscapedPath() + strings.Join(encoded, "/")
	return out.String(), nil
}

// IsStrongETag reports whether etag is a non-empty RFC 9110 strong entity-tag
// (quoted string NOT prefixed by "W/").
func IsStrongETag(etag string) bool {
	s := strings.TrimSpace(etag)
	return len(s) >= 2 && !strings.HasPrefix(s, "W/") && !strings.HasPrefix(s, "w/") && s[0] == '"' && s[len(s)-1] == '"'
}

// PartialState holds retained prefix bytes and strong validator metadata for
// RFC 9110 If-Range resumable downloads.
type PartialState struct {
	FinalURL        string
	StrongETag      string
	ExpectedOAPID   string
	PartialBytes    []byte
}

// Client downloads and cryptographically verifies blobs and trees over HTTPS.
type Client struct {
	Transfer          http.RoundTripper // Optional custom RoundTripper (defaults to http.DefaultTransport)
	MaxBytes          int64             // Default 512 MiB when <= 0
	AllowInsecureHTTP bool              // Test-only opt-in for httptest
	AllowLocalNetwork bool              // Test-only opt-in for loopback/in-process handlers
}

func (c *Client) maxBytes(declaredSize uint64) int64 {
	limit := c.MaxBytes
	if limit <= 0 {
		limit = 512 * 1024 * 1024
	}
	if declaredSize > 0 && int64(declaredSize) < limit {
		return int64(declaredSize)
	}
	return limit
}

func (c *Client) httpClient() *http.Client {
	rt := c.Transfer
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &http.Client{
		Transport: rt,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("oap/https: too many redirects")
			}
			// Never downgrade HTTPS -> HTTP across redirects.
			if len(via) > 0 && strings.EqualFold(via[0].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("%w: HTTPS->HTTP downgrade on redirect", ErrInvalidHTTPSURL)
			}
			if _, err := ValidateEndpointURL(req.URL.String(), false, c.AllowInsecureHTTP, c.AllowLocalNetwork); err != nil {
				return err
			}
			if len(via) > 0 && !strings.EqualFold(via[0].URL.Host, req.URL.Host) {
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
			}
			return nil
		},
	}
}

// FetchVerifiedBlob fetches rawURL (optionally resuming from partial when
// partial != nil and carries a matching FinalURL + StrongETag + ExpectedOAPID),
// enforces Accept-Encoding: identity and size limits, and verifies expectedBlobID
// ("oap:blob:<alg>:<64-hex>") before returning the verified bytes.
func (c *Client) FetchVerifiedBlob(
	ctx context.Context,
	rawURL string,
	expectedBlobID string,
	declaredSize uint64,
	partial *PartialState,
) ([]byte, error) {
	alg, wantDigest, err := parseOAPBlobID(expectedBlobID)
	if err != nil {
		return nil, err
	}
	if _, err := ValidateEndpointURL(rawURL, false, c.AllowInsecureHTTP, c.AllowLocalNetwork); err != nil {
		return nil, err
	}

	var prefix []byte
	var savedETag string
	if partial != nil &&
		partial.FinalURL == rawURL &&
		partial.ExpectedOAPID == expectedBlobID &&
		IsStrongETag(partial.StrongETag) &&
		len(partial.PartialBytes) > 0 {
		prefix = append([]byte(nil), partial.PartialBytes...)
		savedETag = partial.StrongETag
	}

	data, err := c.fetchRawWithResume(ctx, rawURL, declaredSize, prefix, savedETag, func(candidate []byte) bool {
		if declaredSize > 0 && uint64(len(candidate)) != declaredSize {
			return false
		}
		got, herr := crypto.Hash(alg, candidate)
		return herr == nil && got == wantDigest
	})
	if err != nil {
		return nil, err
	}
	if declaredSize > 0 && uint64(len(data)) != declaredSize {
		return nil, fmt.Errorf("%w: got %d bytes, expected %d", ErrDigestMismatch, len(data), declaredSize)
	}
	gotDigest, err := crypto.Hash(alg, data)
	if err != nil || gotDigest != wantDigest {
		return nil, fmt.Errorf("%w: expected %s", ErrDigestMismatch, expectedBlobID)
	}
	return data, nil
}

// FetchRawBytesWithLimit fetches an exact byte resource (such as an uncompressed
// checkpoint.oap.cbor bundle) under oap.https@1.0 transport rules, supporting
// optional partial resume.
func (c *Client) FetchRawBytesWithLimit(ctx context.Context, rawURL string, partial *PartialState) ([]byte, string, error) {
	if _, err := ValidateEndpointURL(rawURL, false, c.AllowInsecureHTTP, c.AllowLocalNetwork); err != nil {
		return nil, "", err
	}
	var prefix []byte
	var savedETag string
	if partial != nil && partial.FinalURL == rawURL && IsStrongETag(partial.StrongETag) && len(partial.PartialBytes) > 0 {
		prefix = append([]byte(nil), partial.PartialBytes...)
		savedETag = partial.StrongETag
	}
	var observedETag string
	data, err := c.fetchRawWithResumeETag(ctx, rawURL, 0, prefix, savedETag, nil, &observedETag)
	return data, observedETag, err
}

func (c *Client) fetchRawWithResume(
	ctx context.Context,
	targetURL string,
	declaredSize uint64,
	prefix []byte,
	savedETag string,
	alreadyValid func([]byte) bool,
) ([]byte, error) {
	var etag string
	return c.fetchRawWithResumeETag(ctx, targetURL, declaredSize, prefix, savedETag, alreadyValid, &etag)
}

func (c *Client) fetchRawWithResumeETag(
	ctx context.Context,
	targetURL string,
	declaredSize uint64,
	prefix []byte,
	savedETag string,
	alreadyValid func([]byte) bool,
	outETag *string,
) ([]byte, error) {
	hc := c.httpClient()
	maxTotal := c.maxBytes(declaredSize)

	doReq := func(useRange bool) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept-Encoding", "identity")
		if useRange && len(prefix) > 0 && IsStrongETag(savedETag) {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", len(prefix)))
			req.Header.Set("If-Range", savedETag)
		}
		return hc.Do(req)
	}

	triedRange := len(prefix) > 0 && IsStrongETag(savedETag)
	resp, err := doReq(triedRange)
	if err != nil {
		return nil, err
	}

	// RFC 9110 §14.2 / oap.https@1.0 §3: On 416, check if local copy is already
	// complete; otherwise restart from zero without appending the error body.
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && triedRange {
		_ = resp.Body.Close()
		if alreadyValid != nil && alreadyValid(prefix) {
			return prefix, nil
		}
		prefix = nil
		triedRange = false
		resp, err = doReq(false)
		if err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()

	if ce := strings.TrimSpace(resp.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return nil, fmt.Errorf("%w: %q", ErrContentEncoding, ce)
	}
	if outETag != nil {
		*outETag = strings.TrimSpace(resp.Header.Get("ETag"))
	}

	switch resp.StatusCode {
	case http.StatusPartialContent:
		if !triedRange {
			return nil, fmt.Errorf("%w: unexpected 206 without Range request", ErrInvalidContentRange)
		}
		if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "multipart/byteranges") {
			return nil, fmt.Errorf("%w: multipart/byteranges forbidden", ErrInvalidContentRange)
		}
		respETag := strings.TrimSpace(resp.Header.Get("ETag"))
		if respETag != savedETag {
			return nil, fmt.Errorf("%w: strong ETag changed from %s to %s", ErrInvalidContentRange, savedETag, respETag)
		}
		start, end, total, err := parseSingleContentRange(resp.Header.Get("Content-Range"))
		if err != nil {
			return nil, err
		}
		if start != int64(len(prefix)) || total > maxTotal {
			return nil, fmt.Errorf("%w: start=%d want=%d total=%d", ErrInvalidContentRange, start, len(prefix), total)
		}
		if declaredSize > 0 && uint64(total) != declaredSize {
			return nil, fmt.Errorf("%w: Content-Range total %d != declared %d", ErrInvalidContentRange, total, declaredSize)
		}
		expectedRem := end - start + 1
		tail, err := readBounded(resp.Body, expectedRem)
		if err != nil {
			return nil, err
		}
		if int64(len(tail)) != expectedRem {
			return nil, fmt.Errorf("%w: truncated 206 body (%d != %d)", ErrInvalidContentRange, len(tail), expectedRem)
		}
		combined := make([]byte, 0, int64(len(prefix))+expectedRem)
		combined = append(combined, prefix...)
		combined = append(combined, tail...)
		if int64(len(combined)) != total {
			return nil, fmt.Errorf("%w: combined size %d != total %d", ErrInvalidContentRange, len(combined), total)
		}
		return combined, nil

	case http.StatusOK:
		// 200 OK discards any retained partial prefix and reads fresh transfer.
		return readBounded(resp.Body, maxTotal)

	default:
		return nil, fmt.Errorf("oap/https: unexpected HTTP status %d", resp.StatusCode)
	}
}

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	limited := io.LimitReader(r, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: > %d bytes", ErrSizeLimitExceeded, maxBytes)
	}
	return data, nil
}

func parseSingleContentRange(hdr string) (start, end, total int64, err error) {
	s := strings.TrimSpace(hdr)
	if !strings.HasPrefix(s, "bytes ") {
		return 0, 0, 0, fmt.Errorf("%w: %q", ErrInvalidContentRange, hdr)
	}
	rest := strings.TrimPrefix(s, "bytes ")
	slash := strings.IndexByte(rest, '/')
	dash := strings.IndexByte(rest, '-')
	if slash <= 0 || dash <= 0 || dash >= slash {
		return 0, 0, 0, fmt.Errorf("%w: %q", ErrInvalidContentRange, hdr)
	}
	start, err1 := strconv.ParseInt(rest[:dash], 10, 64)
	end, err2 := strconv.ParseInt(rest[dash+1:slash], 10, 64)
	total, err3 := strconv.ParseInt(rest[slash+1:], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || start < 0 || end < start || total <= end {
		return 0, 0, 0, fmt.Errorf("%w: %q", ErrInvalidContentRange, hdr)
	}
	return start, end, total, nil
}

func parseOAPBlobID(id string) (crypto.HashAlg, [32]byte, error) {
	var zero [32]byte
	if !strings.HasPrefix(id, "oap:blob:") {
		return "", zero, fmt.Errorf("oap/https: expected oap:blob:<alg>:<hex>, got %q", id)
	}
	return crypto.ParseDigest(strings.TrimPrefix(id, "oap:blob:"))
}
